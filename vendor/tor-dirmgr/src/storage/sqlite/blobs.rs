//! Where a [`SqliteStore`](super::SqliteStore) keeps its blobs:
//! files in a directory, or process memory.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use fs_mistrust::CheckedDir;
use web_time_compat::SystemTimeExt;

use crate::storage::InputString;
use crate::{Error, Result};

/// The blobs of a store
pub(super) enum Blobs {
    /// One file per blob, in a checked directory
    Disk(CheckedDir),
    /// Blobs held in memory, by name
    Memory(RefCell<HashMap<String, MemoryBlob>>),
}

/// A blob held in memory
pub(super) struct MemoryBlob {
    /// The blob's contents
    contents: Vec<u8>,
    /// When the blob was saved, in place of a file's modification time
    pub(super) saved: SystemTime,
}

/// A blob present in the store, as found when listing it
pub(super) struct BlobEntry {
    /// The blob's name
    pub(super) name: OsString,
    /// When the blob was last written
    pub(super) modified: std::io::Result<SystemTime>,
}

impl Blobs {
    /// A new, empty set of blobs in memory
    pub(super) fn new_in_memory() -> Self {
        Blobs::Memory(RefCell::new(HashMap::new()))
    }

    /// Read the blob `name`
    ///
    /// Returns `None` if the blob is listed nowhere (see `blob_consistency`).
    pub(super) fn read(&self, name: &str) -> Result<Option<InputString>> {
        match self {
            Blobs::Disk(dir) => {
                let file = match dir.open(name, OpenOptions::new().read(true)) {
                    Ok(file) => file,
                    Err(fs_mistrust::Error::NotFound(_)) => return Ok(None),
                    Err(e) => return Err(e.into()),
                };
                InputString::load(file)
                    .map_err(|err| Error::CacheFile {
                        action: "loading",
                        fname: PathBuf::from(name),
                        error: Arc::new(err),
                    })
                    .map(Some)
            }
            Blobs::Memory(blobs) => Ok(blobs
                .borrow()
                .get(name)
                .map(|blob| InputString::from(blob.contents.clone()))),
        }
    }

    /// Write `contents` as the blob `name`, replacing any blob of that name
    pub(super) fn write(&self, name: &str, contents: &[u8]) -> Result<()> {
        match self {
            Blobs::Disk(dir) => {
                let full_path = dir.join(name)?;
                dir.write_and_replace(name, contents).map_err(|e| match e {
                    fs_mistrust::Error::Io { err, .. } => Error::CacheFile {
                        action: "saving",
                        fname: full_path,
                        error: err,
                    },
                    err => err.into(),
                })
            }
            Blobs::Memory(blobs) => {
                blobs.borrow_mut().insert(
                    name.to_owned(),
                    MemoryBlob {
                        contents: contents.to_vec(),
                        saved: SystemTime::get(),
                    },
                );
                Ok(())
            }
        }
    }

    /// Remove the blob `name`
    pub(super) fn remove(&self, name: &str) -> Result<()> {
        match self {
            Blobs::Disk(dir) => Ok(dir.remove_file(name)?),
            Blobs::Memory(blobs) => {
                blobs.borrow_mut().remove(name);
                Ok(())
            }
        }
    }

    /// Every blob present, and when each was last written
    pub(super) fn list(&self) -> Result<Vec<BlobEntry>> {
        match self {
            Blobs::Disk(dir) => Ok(dir
                .read_directory(".")?
                .flatten()
                .map(|ent| BlobEntry {
                    name: ent.file_name(),
                    modified: ent.metadata().and_then(|md| md.modified()),
                })
                .collect()),
            Blobs::Memory(blobs) => Ok(blobs
                .borrow()
                .iter()
                .map(|(name, blob)| BlobEntry {
                    name: name.into(),
                    modified: Ok(blob.saved),
                })
                .collect()),
        }
    }

    /// The directory holding the blobs on disk
    #[cfg(test)]
    pub(super) fn disk(&self) -> &CheckedDir {
        match self {
            Blobs::Disk(dir) => dir,
            Blobs::Memory(_) => panic!("blobs in memory"),
        }
    }
}
