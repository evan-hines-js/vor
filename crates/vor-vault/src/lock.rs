//! The vault's exclusive OS-level lock. Every engine that opens or creates a
//! vault holds its vault's lock for its whole lifetime. The operating system
//! releases it when its holder is dropped or its process exits.
use crate::VaultError;
use std::{
    fs::{File, TryLockError},
    path::Path,
};
use vor_fs::{StorageDir, StorageKind};

/// Held by an open vault engine or pending join. Owns no key material.
pub(crate) struct VaultLock {
    _file: File,
    storage: StorageKind,
}

impl VaultLock {
    /// Acquire before touching the database at `vault`. Fails with
    /// `AlreadyOpen` while any other engine, in this or another process,
    /// holds the same vault.
    pub(crate) fn acquire(vault: &Path) -> Result<Self, VaultError> {
        let directory = vor_fs::create_storage_dir_all(&crate::layout::state_dir(vault))
            .map_err(VaultError::Lock)?;
        Self::hold(&directory, crate::layout::LOCK)
    }

    /// Acquire before reading or changing anything of the home in
    /// `directory` past its header. Fails with `AlreadyOpen` while any
    /// other process, or another handle in this one, holds it open.
    pub(crate) fn home(directory: &StorageDir) -> Result<Self, VaultError> {
        Self::hold(directory, crate::layout::HOME_LOCK)
    }

    fn hold(directory: &StorageDir, name: &str) -> Result<Self, VaultError> {
        let file = lock_file(directory, name).map_err(VaultError::Lock)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                _file: file,
                storage: directory.kind(),
            }),
            Err(TryLockError::WouldBlock) => Err(VaultError::AlreadyOpen),
            Err(TryLockError::Error(error)) => Err(VaultError::Lock(error)),
        }
    }

    /// Whether the vault's files sit where other people on this computer
    /// can change them.
    pub(crate) fn storage(&self) -> StorageKind {
        self.storage
    }
}

/// The empty lock file `name` in `directory`, created with it.
fn lock_file(directory: &StorageDir, name: &str) -> std::io::Result<File> {
    directory
        .open_options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(name)
}
