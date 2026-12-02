//! The one way a home is erased: "Forget this vault on this device".
//!
//! [`destroy`] makes the home unopenable at once: it overwrites the staged
//! header, if a change left one, and then the header, in place with zeros,
//! syncing each, so no password or factor finds the home again; then it
//! writes the erasure's journal (the neutral names in the folder) and
//! removes the zeroed headers. [`clear`] then removes everything else, in the background:
//! every name in the journal, anything left beside them, the journal, and
//! the folder. Nothing else is overwritten: everything left is ciphertext
//! under keys only the destroyed header held, and on SSDs and copy-on-write
//! file systems an overwrite would not reach the old blocks anyway.
//!
//! Every step can be repeated, so a crash or a closed app at any point is
//! finished by running both halves again on the next start. A folder is being erased when
//! it holds a journal, or a header or staged header of the header's size
//! that is all zeros, as the first steps leave them; nothing opens it.
use crate::layout::{ERASURE, ERASURE_REPLACEMENT, HEADER, HEADER_REPLACEMENT};
use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};
use vor_fs::StorageDir;

/// The longest journal a home's folder writes: a few short names.
const MAX_JOURNAL_BYTES: u64 = 4096;

/// The folders this process is clearing now, which a resume leaves alone.
static CLEARING: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// The durable steps of an erasure, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The header and the staged header, if a change left one, are zeros
    /// on disk: nothing opens the home from here on.
    HeadersZeroed,
    /// The journal names what is left.
    Journaled,
    /// The zeroed headers are gone.
    HeadersRemoved,
    /// One name of the journal is gone.
    Removed,
    /// The journal and the folder are gone.
    Finished,
}

/// A checkpoint after each step; an error there stops the erasure as a
/// crash would.
pub(crate) type Checkpoint<'a> = &'a mut dyn FnMut(Step) -> io::Result<()>;

/// Whether the folder at `directory` is being erased.
pub(crate) fn is_erasing(directory: &Path, header_bytes: u64) -> bool {
    directory.join(ERASURE).is_file()
        || [HEADER_REPLACEMENT, HEADER]
            .iter()
            .any(|name| is_zeroed(&directory.join(name), header_bytes))
}

fn is_zeroed(path: &Path, header_bytes: u64) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file() || metadata.len() != header_bytes {
        return false;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(header_bytes + 1).read_to_end(&mut bytes))
        .is_ok_and(|_| bytes.iter().all(|byte| *byte == 0))
}

/// Make the home in `folder` unopenable and journal the rest: the first
/// half of an erasure, quick enough to finish before answering.
pub(crate) fn destroy(folder: &StorageDir, checkpoint: Checkpoint<'_>) -> io::Result<()> {
    let directory = folder.path();
    overwrite(&directory.join(HEADER_REPLACEMENT))?;
    overwrite(&directory.join(HEADER))?;
    checkpoint(Step::HeadersZeroed)?;
    if !directory.join(ERASURE).is_file() {
        write_journal(folder)?;
    }
    checkpoint(Step::Journaled)?;
    remove_file(&directory.join(HEADER_REPLACEMENT))?;
    remove_file(&directory.join(HEADER))?;
    vor_fs::sync_directory(directory)?;
    checkpoint(Step::HeadersRemoved)
}

/// Remove everything in the folder at `directory` that [`destroy`]
/// journaled, then the folder itself: the second half of an erasure.
pub(crate) fn clear(directory: &Path, checkpoint: Checkpoint<'_>) -> io::Result<()> {
    let names = read_journal(directory)?;
    for name in &names {
        remove_entry(&directory.join(name))?;
        checkpoint(Step::Removed)?;
    }
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_name() != ERASURE {
            remove_entry(&entry.path())?;
        }
    }
    remove_file(&directory.join(ERASURE))?;
    match std::fs::remove_dir(directory) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    if let Some(parent) = directory.parent() {
        vor_fs::sync_directory(parent)?;
    }
    checkpoint(Step::Finished)
}

/// [`clear`], unless this process is clearing the same folder already.
pub(crate) fn clear_once(directory: &Path, checkpoint: Checkpoint<'_>) -> io::Result<()> {
    if !CLEARING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(directory.to_owned())
    {
        return Ok(());
    }
    let cleared = clear(directory, checkpoint);
    CLEARING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(directory);
    cleared
}

/// Whether this process is clearing the folder at `directory` now.
pub(crate) fn clearing(directory: &Path) -> bool {
    CLEARING
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .contains(directory)
}

/// Overwrite the file at `path` with zeros, in place, and sync it. A file
/// that is gone needs nothing.
fn overwrite(path: &Path) -> io::Result<()> {
    let metadata = match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        metadata => metadata?,
    };
    if !metadata.is_file() {
        return Ok(());
    }
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    let zeros = vec![0u8; usize::try_from(metadata.len()).unwrap_or(0)];
    file.write_all(&zeros)?;
    file.sync_all()
}

/// The names in the folder, the journal's own excepted, as the journal
/// keeps them: borsh, staged beside it and renamed into place.
fn write_journal(folder: &StorageDir) -> io::Result<()> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(folder.path())? {
        let name = entry?.file_name();
        let Some(name) = name.to_str() else { continue };
        if ![ERASURE, ERASURE_REPLACEMENT, HEADER, HEADER_REPLACEMENT].contains(&name) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    let bytes = borsh::to_vec(&names)?;
    Ok(folder.replace(
        ERASURE,
        ERASURE_REPLACEMENT,
        &bytes,
        &mut vor_fs::no_checkpoint,
    )?)
}

/// The names the journal in `directory` keeps, each one plain name inside
/// the folder.
fn read_journal(directory: &Path) -> io::Result<Vec<String>> {
    let mut bytes = Vec::new();
    std::fs::File::open(directory.join(ERASURE))?
        .take(MAX_JOURNAL_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "journal too long",
        ));
    }
    let names: Vec<String> = borsh::from_slice(&bytes)?;
    if names
        .iter()
        .any(|name| name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\']))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "journal names a path",
        ));
    }
    Ok(names)
}

fn remove_file(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Remove the file or folder at `path`, whichever it is; one that is gone
/// needs nothing.
fn remove_entry(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(metadata) if metadata.is_dir() => match std::fs::remove_dir_all(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
        Ok(_) => remove_file(path),
    }
}
