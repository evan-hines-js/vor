//! A [`StateMgr`] over a store of JSON documents that the embedding program supplies.
//!
//! Programs that must not keep Arti's state in files,
//! or that keep it somewhere of their own (such as an encrypted database),
//! implement [`JsonStore`] and give Arti a [`JsonStoreStateMgr`].
//! [`MemoryJsonStore`] keeps the documents in memory only.

use crate::err::{Action, ErrorSource, Resource};
use crate::{Error, LockStatus, Result, StateMgr};
use futures::FutureExt as _;
use oneshot_fused_workaround as oneshot;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// A store of JSON documents, by key, supplied by the embedding program
///
/// Each key names one kind of state, such as `"guards"`.
/// The store must return the document most recently stored under a key,
/// or `None` if there is none.
///
/// Exclusive use of the store, across processes, is up to the embedding program:
/// a [`JsonStoreStateMgr`] only locks against its own clones.
pub trait JsonStore: Debug + Send + Sync + 'static {
    /// The document stored under `key`, if any
    fn load(&self, key: &str) -> std::io::Result<Option<String>>;
    /// Store `json` under `key`, replacing any earlier document
    fn store(&self, key: &str, json: String) -> std::io::Result<()>;
}

/// A [`JsonStore`] that keeps its documents in memory, for as long as it exists
#[derive(Debug, Default)]
pub struct MemoryJsonStore {
    /// The documents, by key
    documents: Mutex<HashMap<String, String>>,
}

impl JsonStore for MemoryJsonStore {
    fn load(&self, key: &str) -> std::io::Result<Option<String>> {
        Ok(self
            .documents
            .lock()
            .expect("Lock poisoned")
            .get(key)
            .cloned())
    }
    fn store(&self, key: &str, json: String) -> std::io::Result<()> {
        self.documents
            .lock()
            .expect("Lock poisoned")
            .insert(key.to_owned(), json);
        Ok(())
    }
}

/// A [`StateMgr`] that keeps its state in a [`JsonStore`]
///
/// It writes nothing to the filesystem itself.
/// Its lock excludes only other clones of the same manager.
#[derive(Clone, Debug)]
pub struct JsonStoreStateMgr {
    /// The state shared by every clone
    inner: Arc<Inner>,
}

/// The shared part of a [`JsonStoreStateMgr`]
#[derive(Debug)]
struct Inner {
    /// Where the documents go
    store: Arc<dyn JsonStore>,
    /// Whether this manager (and its clones) holds the lock
    locked: AtomicBool,
    /// Dropped with the last clone, which resolves `dropped_rx`
    #[allow(dead_code)] // the only purpose of this field is to be dropped.
    dropped_tx: oneshot::Sender<void::Void>,
    /// Resolves once the last clone is dropped
    dropped_rx: futures::future::Shared<oneshot::Receiver<void::Void>>,
}

impl JsonStoreStateMgr {
    /// A state manager over `store`, not yet locked
    pub fn new(store: Arc<dyn JsonStore>) -> Self {
        let (dropped_tx, dropped_rx) = oneshot::channel();
        JsonStoreStateMgr {
            inner: Arc::new(Inner {
                store,
                locked: AtomicBool::new(false),
                dropped_tx,
                dropped_rx: dropped_rx.shared(),
            }),
        }
    }

    /// Return a future that resolves once every clone of this manager is dropped
    pub fn wait_for_unlock(
        &self,
    ) -> impl futures::Future<Output = ()> + Send + Sync + 'static + use<> {
        self.inner.dropped_rx.clone().map(|_| ())
    }

    /// A state manager whose state lasts only as long as it and its clones
    pub fn new_in_memory() -> Self {
        Self::new(Arc::new(MemoryJsonStore::default()))
    }

    /// The `Error` for a failure to `action` the document `key`
    fn error(action: Action, key: &str, source: impl Into<ErrorSource>) -> Error {
        Error::new(
            source,
            action,
            Resource::JsonStore {
                key: key.to_owned(),
            },
        )
    }
}

impl StateMgr for JsonStoreStateMgr {
    fn load<D>(&self, key: &str) -> Result<Option<D>>
    where
        D: DeserializeOwned,
    {
        let json = self
            .inner
            .store
            .load(key)
            .map_err(|e| Self::error(Action::Loading, key, e))?;
        json.map(|json| serde_json::from_str(&json))
            .transpose()
            .map_err(|e| Self::error(Action::Loading, key, e))
    }

    fn store<S>(&self, key: &str, val: &S) -> Result<()>
    where
        S: Serialize,
    {
        if !self.can_store() {
            return Err(Self::error(Action::Storing, key, ErrorSource::NoLock));
        }
        let json =
            serde_json::to_string(val).map_err(|e| Self::error(Action::Storing, key, e))?;
        self.inner
            .store
            .store(key, json)
            .map_err(|e| Self::error(Action::Storing, key, e))
    }

    fn can_store(&self) -> bool {
        self.inner.locked.load(Ordering::SeqCst)
    }

    fn try_lock(&self) -> Result<LockStatus> {
        Ok(if self.inner.locked.swap(true, Ordering::SeqCst) {
            LockStatus::AlreadyHeld
        } else {
            LockStatus::NewlyAcquired
        })
    }

    fn unlock(&self) -> Result<()> {
        self.inner.locked.store(false, Ordering::SeqCst);
        Ok(())
    }
}

#[cfg(test)]
mod test {
    // @@ begin test lint list maintained by maint/add_warning @@
    #![allow(clippy::bool_assert_comparison)]
    #![allow(clippy::clone_on_copy)]
    #![allow(clippy::dbg_macro)]
    #![allow(clippy::mixed_attributes_style)]
    #![allow(clippy::print_stderr)]
    #![allow(clippy::print_stdout)]
    #![allow(clippy::single_char_pattern)]
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::unchecked_time_subtraction)]
    #![allow(clippy::useless_vec)]
    #![allow(clippy::needless_pass_by_value)]
    #![allow(clippy::string_slice)] // See arti#2571
    //! <!-- @@ end test lint list maintained by maint/add_warning @@ -->
    use super::*;
    use tor_error::{ErrorKind, HasKind as _};

    /// A store that records what it is given, and can be preloaded
    #[derive(Debug, Default)]
    struct Recording(Mutex<Vec<(String, String)>>);
    impl JsonStore for Recording {
        fn load(&self, key: &str) -> std::io::Result<Option<String>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, json)| json.clone()))
        }
        fn store(&self, key: &str, json: String) -> std::io::Result<()> {
            self.0.lock().unwrap().push((key.to_owned(), json));
            Ok(())
        }
    }

    #[test]
    fn round_trip_through_the_store() {
        let store = Arc::new(Recording::default());
        store.store("guards", "[1,2,3]".to_owned()).unwrap();
        let mgr = JsonStoreStateMgr::new(store.clone());

        assert_eq!(mgr.load::<Vec<u8>>("guards").unwrap(), Some(vec![1, 2, 3]));
        assert_eq!(mgr.load::<Vec<u8>>("vanguards").unwrap(), None);

        // Storing needs the lock, which clones share.
        assert!(!mgr.can_store());
        let err = mgr.store("guards", &vec![4_u8]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadApiUsage);
        let clone = mgr.clone();
        assert_eq!(clone.try_lock().unwrap(), LockStatus::NewlyAcquired);
        assert_eq!(mgr.try_lock().unwrap(), LockStatus::AlreadyHeld);
        mgr.store("guards", &vec![4_u8]).unwrap();
        assert_eq!(clone.load::<Vec<u8>>("guards").unwrap(), Some(vec![4]));
        assert_eq!(store.0.lock().unwrap().last().unwrap(), &("guards".to_owned(), "[4]".to_owned()));

        mgr.unlock().unwrap();
        assert!(!clone.can_store());
    }

    #[test]
    fn corrupt_document() {
        let store = Arc::new(Recording::default());
        store.store("guards", "not json".to_owned()).unwrap();
        let mgr = JsonStoreStateMgr::new(store);
        let err = mgr.load::<Vec<u8>>("guards").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PersistentStateCorrupted);
    }

    #[test]
    fn wait_for_unlock_resolves_when_the_last_clone_drops() {
        use futures::FutureExt as _;
        let mgr = JsonStoreStateMgr::new_in_memory();
        let clone = mgr.clone();
        let mut stopped = Box::pin(mgr.wait_for_unlock());
        drop(mgr);
        assert!((&mut stopped).now_or_never().is_none());
        drop(clone);
        assert!(stopped.now_or_never().is_some());
    }

    #[test]
    fn in_memory() {
        let mgr = JsonStoreStateMgr::new_in_memory();
        let _ = mgr.try_lock().unwrap();
        mgr.store("circuit_timeouts", &7_u32).unwrap();
        assert_eq!(mgr.clone().load::<u32>("circuit_timeouts").unwrap(), Some(7));
        assert_eq!(JsonStoreStateMgr::new_in_memory().load::<u32>("circuit_timeouts").unwrap(), None);
    }
}
