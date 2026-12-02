//! In-memory backing for a [`StateDirectory`](super::StateDirectory)
//!
//! Each instance is a set of serialised storage items,
//! a lock flag, and a last-modification time,
//! held for as long as some clone of the `StateDirectory` exists.
//! Nothing reaches the filesystem.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use web_time_compat::SystemTime;

use crate::slug::{Slug, SlugRef};

/// The instances of an in-memory state directory, shared by its clones
#[derive(Debug, Clone, Default)]
pub(super) struct Store {
    /// Every instance, by kind and identity
    instances: Arc<Mutex<HashMap<InstanceKey, Instance>>>,
}

/// An instance's kind and identity
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct InstanceKey {
    /// The instance's kind
    kind: Slug,
    /// The instance's identity
    id: Slug,
}

/// The state of one instance
#[derive(Debug)]
struct Instance {
    /// Whether an `InstanceLock` for this instance exists
    locked: bool,
    /// When the instance was last acquired or written to
    modified: SystemTime,
    /// Serialised storage items, by key
    items: HashMap<Slug, String>,
}

impl Store {
    /// Lock the instances table
    fn table(&self) -> MutexGuard<'_, HashMap<InstanceKey, Instance>> {
        self.instances.lock().expect("state directory lock poisoned")
    }

    /// Acquire `kind/id`, creating it if need be, and mark it modified
    ///
    /// Returns `None` if the instance is already locked.
    pub(super) fn acquire(&self, kind: &SlugRef, id: &SlugRef, now: SystemTime) -> Option<InstanceLock> {
        let key = InstanceKey {
            kind: kind.to_owned(),
            id: id.to_owned(),
        };
        let mut table = self.table();
        let instance = table.entry(key.clone()).or_insert_with(|| Instance {
            locked: false,
            modified: now,
            items: HashMap::new(),
        });
        if instance.locked {
            return None;
        }
        instance.locked = true;
        instance.modified = now;
        Some(InstanceLock {
            store: self.clone(),
            key,
        })
    }

    /// Lock an existing instance `kind/id` without marking it modified
    ///
    /// Returns `None` if the instance is absent or already locked.
    pub(super) fn lock_existing(&self, kind: &SlugRef, id: &SlugRef) -> Option<InstanceLock> {
        let key = InstanceKey {
            kind: kind.to_owned(),
            id: id.to_owned(),
        };
        let mut table = self.table();
        let instance = table.get_mut(&key)?;
        if instance.locked {
            return None;
        }
        instance.locked = true;
        Some(InstanceLock {
            store: self.clone(),
            key,
        })
    }

    /// The identities of every instance of `kind`
    pub(super) fn list(&self, kind: &SlugRef) -> Vec<Slug> {
        self.table()
            .keys()
            .filter(|key| *key.kind == *kind)
            .map(|key| key.id.clone())
            .collect()
    }

    /// When `kind/id` was last modified, or `None` if it does not exist
    pub(super) fn modified(&self, kind: &SlugRef, id: &SlugRef) -> Option<SystemTime> {
        let key = InstanceKey {
            kind: kind.to_owned(),
            id: id.to_owned(),
        };
        self.table().get(&key).map(|instance| instance.modified)
    }

    /// The serialised item `item` of `kind/id`, if present
    pub(super) fn peek(&self, kind: &SlugRef, id: &SlugRef, item: &SlugRef) -> Option<String> {
        let key = InstanceKey {
            kind: kind.to_owned(),
            id: id.to_owned(),
        };
        self.table()
            .get(&key)
            .and_then(|instance| instance.items.get(item).cloned())
    }
}

/// Exclusive access to one in-memory instance
///
/// Dropping it releases the instance.
#[derive(Debug)]
pub(super) struct InstanceLock {
    /// The store holding the instance
    store: Store,
    /// Which instance
    key: InstanceKey,
}

impl InstanceLock {
    /// Run `f` on this instance's state
    fn with<R>(&self, f: impl FnOnce(&mut Instance) -> R) -> R {
        let mut table = self.store.table();
        let instance = table
            .get_mut(&self.key)
            .expect("locked in-memory instance vanished");
        f(instance)
    }

    /// The instance's kind
    pub(super) fn kind(&self) -> &SlugRef {
        &self.key.kind
    }

    /// The instance's identity
    pub(super) fn id(&self) -> &SlugRef {
        &self.key.id
    }

    /// The serialised item `item`, if present
    pub(super) fn load(&self, item: &SlugRef) -> Option<String> {
        self.with(|instance| instance.items.get(item).cloned())
    }

    /// Replace the serialised item `item`, and mark the instance modified
    pub(super) fn store(&self, item: &SlugRef, value: String, now: SystemTime) {
        self.with(|instance| {
            instance.items.insert(item.to_owned(), value);
            instance.modified = now;
        });
    }

    /// Remove the item `item`; marks the instance modified if it was present
    pub(super) fn delete(&self, item: &SlugRef, now: SystemTime) {
        self.with(|instance| {
            if instance.items.remove(item).is_some() {
                instance.modified = now;
            }
        });
    }

    /// Remove the instance and everything it holds
    pub(super) fn purge(self) {
        // Drop finds the instance gone and has nothing to release.
        self.store.table().remove(&self.key);
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        if let Some(instance) = self.store.table().get_mut(&self.key) {
            instance.locked = false;
        }
    }
}
