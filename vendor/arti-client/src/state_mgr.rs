//! The state manager a [`TorClient`](crate::TorClient) keeps its persistent state in.

use std::sync::Arc;

use futures::future::Either;
use serde::{Serialize, de::DeserializeOwned};
use tor_persist::{JsonStore, JsonStoreStateMgr, LockStatus, StateMgr};

use crate::config::TorClientConfig;
use crate::err::ErrorDetail;

/// Where a client keeps its persistent state (guards, vanguards, circuit timeouts)
#[derive(Clone, Debug)]
pub(crate) enum ClientStateMgr {
    /// Files under `state_dir`
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    Fs(tor_persist::FsStateMgr),
    /// A JSON store: the embedder's, or memory with `storage.memory_only`
    Store(JsonStoreStateMgr),
}

impl ClientStateMgr {
    /// The state manager for `config`, in `store` if the embedder supplied one
    pub(crate) fn new(
        config: &TorClientConfig,
        store: Option<Arc<dyn JsonStore>>,
    ) -> Result<Self, ErrorDetail> {
        if let Some(store) = store {
            return Ok(ClientStateMgr::Store(JsonStoreStateMgr::new(store)));
        }
        if config.storage.memory_only() {
            return Ok(ClientStateMgr::Store(JsonStoreStateMgr::new_in_memory()));
        }
        #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
        {
            let (state_dir, mistrust) = config.state_dir()?;
            tor_persist::FsStateMgr::from_path_and_mistrust(state_dir, mistrust)
                .map(ClientStateMgr::Fs)
                .map_err(ErrorDetail::StateMgrSetup)
        }
        #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
        {
            unimplemented!()
        }
    }

    /// Return a future that resolves once this state manager is dropped
    pub(crate) fn wait_for_unlock(
        &self,
    ) -> impl futures::Future<Output = ()> + Send + Sync + 'static + use<> {
        match self {
            #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
            ClientStateMgr::Fs(mgr) => Either::Left(mgr.wait_for_unlock()),
            ClientStateMgr::Store(mgr) => Either::Right(mgr.wait_for_unlock()),
        }
    }
}

/// Call `$method` on whichever state manager `$self` holds
macro_rules! delegate {
    ($self:ident . $method:ident ( $($arg:expr),* )) => {
        match $self {
            #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
            ClientStateMgr::Fs(mgr) => mgr.$method($($arg),*),
            ClientStateMgr::Store(mgr) => mgr.$method($($arg),*),
        }
    };
}

impl StateMgr for ClientStateMgr {
    fn load<D>(&self, key: &str) -> Result<Option<D>, tor_persist::Error>
    where
        D: DeserializeOwned,
    {
        delegate!(self.load(key))
    }
    fn store<S>(&self, key: &str, val: &S) -> Result<(), tor_persist::Error>
    where
        S: Serialize,
    {
        delegate!(self.store(key, val))
    }
    fn can_store(&self) -> bool {
        delegate!(self.can_store())
    }
    fn try_lock(&self) -> Result<LockStatus, tor_persist::Error> {
        delegate!(self.try_lock())
    }
    fn unlock(&self) -> Result<(), tor_persist::Error> {
        delegate!(self.unlock())
    }
}
