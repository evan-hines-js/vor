//! The private vault of a desktop home: the person's own secrets and
//! files, on this device only. It holds no network of any kind, no Sync,
//! no invitations and no file hosting, and no request can ask it for one:
//! each request that reaches the network names one shared vault by its
//! `SharedRef`, which cannot name this one. It reads and writes entries,
//! shares files into its own encrypted storage, and saves copies of them.
use crate::files::{FileLayer, FileWake};
use std::sync::Arc;
use tokio::sync::{Mutex, MutexGuard};
use vor_vault::local::LocalVault;

/// Locking drops it: the file layer first, which stops every file job and
/// releases each handle the jobs held, then the vault, and its key with it.
pub(crate) struct PrivateVault {
    files: FileLayer,
    local: Arc<Mutex<LocalVault>>,
}

impl PrivateVault {
    /// The unlocked private vault `local`, with its file layer open.
    pub fn open(
        local: LocalVault,
        disk: Arc<dyn vor_files::transfer::Disk>,
        pool: Arc<dyn crate::blocking_pool::BlockingPool>,
    ) -> Self {
        let local = Arc::new(Mutex::new(local));
        let files = FileLayer::open(
            &mut local.blocking_lock(),
            local.clone(),
            disk,
            pool,
            Arc::new(FileWake::default()),
        );
        Self { files, local }
    }

    /// The vault, for one command.
    pub fn vault(&self) -> MutexGuard<'_, LocalVault> {
        self.local.blocking_lock()
    }

    pub fn file_layer(&self) -> &FileLayer {
        &self.files
    }

    pub fn file_layer_mut(&mut self) -> &mut FileLayer {
        &mut self.files
    }

    /// Whether the vault's files are still there, as they are unless the
    /// drive holding the home was pulled out.
    pub fn reachable(&self) -> bool {
        self.local.blocking_lock().store_reachable()
    }
}
