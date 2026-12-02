//! One lifetime of an open vault, or of one network attempt, and the leases
//! asynchronous work holds on it. A lease is taken when work starts and
//! names the lifetime it began in; it grants nothing once that lifetime has
//! ended, by a lock, a reopen or an invalidation. A lease owns no engine or
//! key material.
#[cfg(all(test, vor_loom))]
use loom::sync::Arc;
#[cfg(not(all(test, vor_loom)))]
use std::sync::Arc;

use futures::{
    channel::oneshot,
    future::{FutureExt, Shared},
};

/// The current lifetime. Replacing or dropping it ends every lease on it.
#[derive(Debug)]
pub struct Lifetime {
    identity: Arc<()>,
    ended: Shared<oneshot::Receiver<()>>,
    _end: oneshot::Sender<()>,
}

/// A claim on the lifetime it was taken in. It keeps that lifetime's
/// identity, so no later lifetime can be mistaken for it.
#[derive(Clone, Debug)]
pub struct Lease {
    identity: Arc<()>,
    ended: Shared<oneshot::Receiver<()>>,
}

impl Lifetime {
    #[must_use]
    pub fn new() -> Self {
        let (end, ended) = oneshot::channel();
        Self {
            identity: Arc::new(()),
            ended: ended.shared(),
            _end: end,
        }
    }

    #[must_use]
    pub fn lease(&self) -> Lease {
        Lease {
            identity: self.identity.clone(),
            ended: self.ended.clone(),
        }
    }

    /// Whether `lease` was taken in this lifetime: the one check every
    /// leased action makes.
    #[must_use]
    pub fn grants(&self, lease: &Lease) -> bool {
        Arc::ptr_eq(&self.identity, &lease.identity)
    }
}

impl Lease {
    /// Resolves when the owning lifetime ends. Owns no engine or runtime.
    pub async fn ended(&self) {
        let _ = self.ended.clone().await;
    }
}

impl Default for Lifetime {
    fn default() -> Self {
        Self::new()
    }
}

/// Every interleaving of work that starts with a lease and later acts under
/// the holder's mutex, against a lock and a reopen of that holder.
#[cfg(all(test, vor_loom))]
mod loom_models {
    use super::{Lease, Lifetime};
    use loom::sync::{Arc, Mutex};

    /// The open vault's lifetime, if it is open, and how many lifetimes
    /// have ended: the model's witness of expiry.
    struct Holder {
        lifetime: Option<Lifetime>,
        ended: usize,
    }

    fn holder() -> Arc<Mutex<Holder>> {
        Arc::new(Mutex::new(Holder {
            lifetime: Some(Lifetime::new()),
            ended: 0,
        }))
    }

    fn lock(holder: &Mutex<Holder>) -> loom::sync::MutexGuard<'_, Holder> {
        holder.lock().expect("model mutex")
    }

    /// Act under `lease` if it still grants, returning whether it did. An
    /// action under a lease taken before `ended` lifetimes had ended, with
    /// more ended now, acts under an expired lease.
    fn act(holder: &Mutex<Holder>, lease: &Lease, ended_when_taken: usize) -> bool {
        let holder = lock(holder);
        let granted = holder
            .lifetime
            .as_ref()
            .is_some_and(|lifetime| lifetime.grants(lease));
        assert_eq!(
            granted,
            holder.ended == ended_when_taken,
            "a lease acts exactly while its lifetime lasts"
        );
        granted
    }

    /// Lock, then reopen with a new lifetime.
    fn lock_and_reopen(holder: &Mutex<Holder>) {
        {
            let mut holder = lock(holder);
            holder.lifetime = None;
            holder.ended += 1;
        }
        lock(holder).lifetime = Some(Lifetime::new());
    }

    fn model(test: impl Fn() + Sync + Send + 'static) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(test);
    }

    #[test]
    fn a_task_never_acts_under_a_lease_a_lock_or_reopen_ended() {
        model(|| {
            let holder = holder();
            let tasks: Vec<_> = (0..2)
                .map(|_| {
                    let (lease, ended) = {
                        let holder = lock(&holder);
                        let lifetime = holder.lifetime.as_ref().expect("open");
                        (lifetime.lease(), holder.ended)
                    };
                    let holder = holder.clone();
                    loom::thread::spawn(move || {
                        act(&holder, &lease, ended);
                        act(&holder, &lease, ended);
                    })
                })
                .collect();
            lock_and_reopen(&holder);
            for task in tasks {
                task.join().expect("task");
            }
        });
    }
}

#[cfg(all(test, not(vor_loom)))]
mod tests {
    use super::Lifetime;

    #[test]
    fn ending_a_lifetime_wakes_all_leases_including_late_waiters() {
        futures::executor::block_on(async {
            let lifetime = Lifetime::new();
            let first = lifetime.lease();
            let second = first.clone();
            let mut waiting = Box::pin(first.ended());
            let mut other = Box::pin(second.ended());
            assert!(futures::poll!(&mut waiting).is_pending());
            assert!(futures::poll!(&mut other).is_pending());
            drop(lifetime);
            assert!(futures::poll!(&mut waiting).is_ready());
            assert!(futures::poll!(&mut other).is_ready());
            assert!(futures::poll!(Box::pin(first.ended())).is_ready());
            assert!(!Lifetime::new().grants(&first));
        });
    }
}
