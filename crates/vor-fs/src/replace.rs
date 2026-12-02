//! The one durable replacement of a small file in a [`StorageDir`]: the new
//! bytes are staged beside the file, flushed, renamed over it, and the
//! directory flushed, so a crash leaves the old file or the new one, whole.
//! A checkpoint runs after each durable step; an error there stops the
//! replacement as a crash at that step would, so every crash point is
//! representable in tests.
use crate::{FileName, StorageDir};
use std::io::{self, Write};

/// The durable steps of a replacement, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replacement {
    Written,
    Synced,
    Renamed,
    DirectorySynced,
}

impl Replacement {
    /// Every step, in order.
    pub const STEPS: [Self; 4] = [
        Self::Written,
        Self::Synced,
        Self::Renamed,
        Self::DirectorySynced,
    ];
}

/// What runs after each durable step of a replacement.
pub type Checkpoint<'a> = &'a mut dyn FnMut(Replacement) -> io::Result<()>;

/// A checkpoint that lets every step pass.
///
/// # Errors
/// Never returns an error.
pub fn no_checkpoint(_: Replacement) -> io::Result<()> {
    Ok(())
}

/// Why a replacement did not finish.
#[derive(Debug)]
pub enum ReplaceError {
    /// It stopped before or at the rename; what the rename left stands.
    Failed(io::Error),
    /// The new file is in place, but the directory did not confirm that it
    /// survives a crash.
    Unconfirmed(io::Error),
}

impl std::fmt::Display for ReplaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Failed(error) => write!(f, "{error}"),
            Self::Unconfirmed(error) => write!(f, "the replacement was not confirmed: {error}"),
        }
    }
}

impl std::error::Error for ReplaceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Failed(error) | Self::Unconfirmed(error) => Some(error),
        }
    }
}

impl From<ReplaceError> for io::Error {
    fn from(error: ReplaceError) -> Self {
        match error {
            ReplaceError::Failed(error) | ReplaceError::Unconfirmed(error) => error,
        }
    }
}

/// Bytes written durably as the file `name` in `directory`, which replace
/// another file only once [`Staged::commit`] renames them over it.
#[must_use = "a staged file is committed or discarded"]
pub struct Staged<'a> {
    directory: &'a StorageDir,
    name: FileName<'a>,
}

impl StorageDir {
    /// Write `bytes` durably as the file `staged` in this directory. A
    /// failure removes the staged file again.
    ///
    /// # Errors
    /// Rejects an invalid filename before touching the filesystem. Returns
    /// file creation, write, flush, or checkpoint errors while staging.
    pub fn stage<'a>(
        &'a self,
        staged: &'a str,
        bytes: &[u8],
        checkpoint: Checkpoint<'_>,
    ) -> io::Result<Staged<'a>> {
        let name = FileName::new(staged)?;
        let written = (|| {
            let mut file = self
                .open_options()
                .write(true)
                .create(true)
                .truncate(true)
                .open(name.as_str())?;
            file.write_all(bytes)?;
            checkpoint(Replacement::Written)?;
            file.sync_all()?;
            checkpoint(Replacement::Synced)
        })();
        let staged = Staged {
            directory: self,
            name,
        };
        if let Err(error) = written {
            let _ = staged.discard();
            return Err(error);
        }
        Ok(staged)
    }

    /// Replace the file `target` in this directory with `bytes`, staged as
    /// `staged` first.
    ///
    /// # Errors
    /// Returns [`ReplaceError::Failed`] if staging or renaming fails, including
    /// invalid filenames and checkpoint failures. Returns
    /// [`ReplaceError::Unconfirmed`] if the final directory flush or its
    /// checkpoint fails after the replacement is in place.
    pub fn replace(
        &self,
        target: &str,
        staged: &str,
        bytes: &[u8],
        checkpoint: Checkpoint<'_>,
    ) -> Result<(), ReplaceError> {
        self.stage(staged, bytes, &mut *checkpoint)
            .map_err(ReplaceError::Failed)?
            .commit(target, checkpoint)
    }
}

impl Staged<'_> {
    /// Rename the staged file over `target`, then flush the directory.
    ///
    /// # Errors
    /// Returns [`ReplaceError::Failed`] for an invalid target, a failed rename,
    /// or its checkpoint failure. Returns [`ReplaceError::Unconfirmed`] if
    /// the directory flush or final checkpoint fails after the rename.
    pub fn commit(self, target: &str, checkpoint: Checkpoint<'_>) -> Result<(), ReplaceError> {
        let path = self.directory.path();
        let renamed = crate::FileName::new(target)
            .and_then(|target| {
                std::fs::rename(path.join(self.name.as_str()), path.join(target.as_str()))
            })
            .and_then(|()| checkpoint(Replacement::Renamed));
        if let Err(error) = renamed {
            let _ = self.discard();
            return Err(ReplaceError::Failed(error));
        }
        crate::sync_directory(path)
            .and_then(|()| checkpoint(Replacement::DirectorySynced))
            .map_err(ReplaceError::Unconfirmed)
    }

    /// Remove the staged file; the file it would replace stands.
    ///
    /// # Errors
    /// Returns removal errors other than an already absent file.
    pub fn discard(self) -> io::Result<()> {
        match std::fs::remove_file(self.directory.path().join(self.name.as_str())) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}
