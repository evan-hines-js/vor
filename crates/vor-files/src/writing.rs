//! The one way Vor writes a file and places it: a shared copy it imports, and
//! an ordinary copy a person saves. The file's exact temporary path is
//! journaled in file state, in its own committed transaction, before the file
//! exists. Linux filesystems that support unnamed temporary files need no
//! journal entry: only the finished file receives a name. The file is
//! written, flushed, placed without replacing any file, and its
//! directory flushed; only then is the journal entry removed, together with
//! whatever records the placed file. Opening file state deletes every
//! journaled temporary file a crash left, so no file Vor wrote outlives a
//! crash untracked, and nothing is recorded before its data is placed.
use crate::{
    store::{JournalNames, StoreError, StoreGate},
    transfer::{Disk, Durability},
};
use std::path::{Path, PathBuf};

/// A normalized absolute directory and a random temporary-file token. The
/// file is named by the token alone, so a folder shows nothing about who
/// wrote it or what it will become.
pub(crate) struct JournalPath {
    directory: PathBuf,
    token: [u8; 16],
    path: PathBuf,
}
impl JournalPath {
    fn new(directory: &Path, token: [u8; 16]) -> Result<Self, StoreError> {
        let path = directory.join(vor_ids::hex_id::encode_bytes(token));
        Self::decode(path.to_str().ok_or(StoreError::Path)?)
    }
    pub(crate) fn decode(encoded: &str) -> Result<Self, StoreError> {
        let path = Path::new(encoded);
        if !path.is_absolute()
            || path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
            || path.components().collect::<PathBuf>().as_os_str() != path.as_os_str()
        {
            return Err(StoreError::JournalPath);
        }
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(StoreError::JournalPath)?;
        let token = vor_ids::hex_id::decode_array(name).map_err(|_| StoreError::JournalPath)?;
        Ok(Self {
            directory: path.parent().ok_or(StoreError::JournalPath)?.to_owned(),
            token,
            path: path.to_owned(),
        })
    }
    pub(crate) fn as_path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn encode(&self) -> Result<String, StoreError> {
        let path = self
            .directory
            .join(vor_ids::hex_id::encode_bytes(self.token));
        path.to_str().map(str::to_owned).ok_or(StoreError::Path)
    }
}

pub(crate) fn absolute_directory(path: &Path) -> std::io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let path = if path
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        path.canonicalize()?
    } else {
        path
    };
    if !path.is_dir() {
        return Err(std::io::ErrorKind::NotADirectory.into());
    }
    Ok(path)
}

/// A journaled temporary path. Dropping it removes the journal entry once
/// the disk says nothing is at that path; otherwise, or when the disk or the
/// store fails, the entry stays for the next opening of file state to delete.
struct Entry<'a> {
    gate: &'a StoreGate,
    path: JournalPath,
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        if matches!(self.gate.disk().entry(self.path.as_path()), Ok(None)) {
            let _ = self.gate.with_store(|store| store.unjournal(&self.path));
        }
    }
}

/// A new file being written at its journaled temporary path. Dropping it
/// deletes the file, then its journal entry.
pub(crate) struct Writing<'a> {
    output: Output<'a>,
    directory: PathBuf,
    disk: &'a dyn Disk,
}

enum Output<'a> {
    Named(tempfile::NamedTempFile, Entry<'a>),
    #[cfg(target_os = "linux")]
    Unnamed(vor_fs::UnnamedExport),
}

impl<'a> Writing<'a> {
    /// Journal a temporary path in `directory` under the next of `names`,
    /// then create the file there. The names are random, drawn from the
    /// vault's entropy, so that a crash between the two steps journals a path
    /// no other file has; recovery deletes only that path.
    pub(crate) fn begin(
        gate: &'a StoreGate,
        directory: &Path,
        names: &JournalNames,
    ) -> Result<Self, StoreError> {
        let disk = gate.disk().as_ref();
        let directory = absolute_directory(directory)?;
        #[cfg(target_os = "linux")]
        if let Some(file) = disk.unnamed_export(&directory)? {
            return Ok(Self {
                output: Output::Unnamed(file),
                directory,
                disk,
            });
        }
        for token in names.tokens() {
            let path = JournalPath::new(&directory, token)?;
            if !gate.with_store(|store| store.journal(&path))?? {
                continue;
            }
            let entry = Entry { gate, path };
            match disk.create(entry.path.as_path()) {
                Ok(file) => {
                    let temp = match tempfile::TempPath::try_from_path(entry.path.as_path()) {
                        Ok(temp) => temp,
                        Err(error) => {
                            // The file was created just now, by this call.
                            disk.remove(entry.path.as_path())?;
                            return Err(error.into());
                        }
                    };
                    let file = tempfile::NamedTempFile::from_parts(file, temp);
                    return Ok(Self {
                        output: Output::Named(file, entry),
                        directory: directory.clone(),
                        disk,
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Another file holds this name; it is never Vor's to delete.
                    gate.with_store(|store| store.unjournal(&entry.path))??;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(StoreError::Io(std::io::ErrorKind::AlreadyExists.into()))
    }

    pub(crate) fn file(&mut self) -> &mut std::fs::File {
        match &mut self.output {
            Output::Named(file, _) => file.as_file_mut(),
            #[cfg(target_os = "linux")]
            Output::Unnamed(file) => file.file(),
        }
    }

    /// Give the file the system's mark of a file that came from elsewhere,
    /// before any of its bytes are written; it keeps the mark when placed.
    pub(crate) fn mark_from_elsewhere(&self) -> Result<vor_fs::OriginMark, StoreError> {
        match &self.output {
            Output::Named(file, _) => Ok(vor_fs::mark_from_elsewhere(file.as_file(), file.path())?),
            #[cfg(target_os = "linux")]
            Output::Unnamed(_) => Ok(vor_fs::OriginMark::SystemHasNone),
        }
    }

    /// Flush the written file to stable storage.
    pub(crate) fn flush(mut self) -> Result<Flushed<'a>, StoreError> {
        let disk = self.disk;
        disk.sync_file(self.file())?;
        Ok(Flushed(self))
    }
}

/// A written file, flushed, still at its temporary path.
pub(crate) struct Flushed<'a>(Writing<'a>);

impl<'a> Flushed<'a> {
    /// Rename the file to `name` in its directory unless something is
    /// already there, which hands the file back, then flush the directory.
    pub(crate) fn place(
        self,
        destination: &crate::payload::FileName,
    ) -> Result<Result<Placed<'a>, Self>, StoreError> {
        let Writing {
            output,
            directory,
            disk,
        } = self.0;
        let destination = directory.join(destination.as_str());
        let placed = match output {
            Output::Named(file, entry) => match disk.place(file, &destination) {
                Ok(()) => Ok(Some(entry)),
                Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(Output::Named(error.file, entry))
                }
                Err(error) => return Err(error.error.into()),
            },
            #[cfg(target_os = "linux")]
            Output::Unnamed(file) => match file.publish(&destination) {
                Ok(()) => Ok(None),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    Err(Output::Unnamed(file))
                }
                Err(error) => return Err(error.into()),
            },
        };
        let entry = match placed {
            Ok(entry) => entry,
            Err(output) => {
                return Ok(Err(Self(Writing {
                    output,
                    directory,
                    disk,
                })))
            }
        };
        let durability = if disk.sync_directory(&directory).is_ok() {
            Durability::Durable
        } else {
            Durability::Unconfirmed
        };
        Ok(Ok(Placed {
            _entry: entry,
            path: destination,
            durability,
        }))
    }
}

/// A file renamed into place. Dropping it removes its journal entry and
/// leaves the file.
pub(crate) struct Placed<'a> {
    _entry: Option<Entry<'a>>,
    path: PathBuf,
    durability: Durability,
}

impl Placed<'_> {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the rename is known to survive a crash.
    pub(crate) fn durability(&self) -> Durability {
        self.durability
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_decode_accepts_only_owned_temporary_names() {
        let directory = tempfile::tempdir().unwrap();
        let token = "00000000000000000000000000000000";
        let valid = directory.path().join(token);
        for path in [
            directory.path().join("report.pdf"),
            directory.path().join("abc"),
            directory.path().join("0000000000000000000000000000000A"),
            directory.path().join(format!("{token}.part")),
            valid.join("..").join("report.pdf"),
            Path::new("relative").join(token),
        ] {
            assert!(matches!(
                JournalPath::decode(path.to_str().unwrap()),
                Err(StoreError::JournalPath)
            ));
        }
        assert_eq!(
            JournalPath::decode(valid.to_str().unwrap())
                .unwrap()
                .as_path(),
            valid
        );
    }
}
