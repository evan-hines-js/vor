//! The membership generation: the epoch that started this vault's address
//! generation, which moves in the same transaction as every commit that
//! removes a device. An add or a key refresh keeps it: nobody left. It is
//! published to watchers once that commit is in effect, and ends when the
//! vault locks. A data stream reads it immediately before each write,
//! without the vault mutex, so nothing crosses a membership change.
#[cfg(all(test, vor_loom))]
use loom::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
#[cfg(not(all(test, vor_loom)))]
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};

#[derive(Debug)]
struct Published {
    epoch: AtomicU64,
    open: AtomicBool,
}

/// The publishing side, held only by the unlocked vault.
#[derive(Debug)]
pub(crate) struct MembershipGeneration(Arc<Published>);

impl MembershipGeneration {
    pub(crate) fn new(epoch: vor_core::EpochId) -> Self {
        Self(Arc::new(Published {
            epoch: AtomicU64::new(epoch.get()),
            open: AtomicBool::new(true),
        }))
    }

    /// Called once a commit to `epoch` is durable and in effect.
    pub(crate) fn publish(&self, epoch: vor_core::EpochId) {
        self.0.epoch.fetch_max(epoch.get(), Ordering::SeqCst);
    }

    pub(crate) fn watch(&self) -> GenerationWatch {
        GenerationWatch {
            published: self.0.clone(),
            seen: AtomicU64::new(self.0.epoch.load(Ordering::SeqCst)),
        }
    }
}

impl Drop for MembershipGeneration {
    fn drop(&mut self) {
        self.0.open.store(false, Ordering::SeqCst);
    }
}

/// The generation one stream was admitted at. Adapters may inspect its
/// lease, but cannot renew it or substitute another vault's generation.
/// ```compile_fail
/// fn revive(watch: &vor_vault::generation::GenerationWatch) {
///     watch.catch_up();
/// }
/// ```
#[derive(Debug)]
pub struct GenerationWatch {
    published: Arc<Published>,
    seen: AtomicU64,
}

impl GenerationWatch {
    /// Whether the vault is still unlocked and no membership commit took
    /// effect since this watch began or was last moved on.
    #[must_use]
    pub fn unchanged(&self) -> bool {
        self.published.open.load(Ordering::SeqCst)
            && self.published.epoch.load(Ordering::SeqCst) == self.seen.load(Ordering::SeqCst)
    }

    /// Receive through this stream's watch. The only advancement path owns
    /// the authorization and durable ingestion; merely knowing an epoch or
    /// holding another watch never grants permission to advance this one.
    ///
    /// ```compile_fail
    /// fn revive(watch: &vor_vault::generation::GenerationWatch) {
    ///     watch.catch_up();
    /// }
    /// ```
    pub(crate) fn receive(
        &self,
        vault: &mut crate::Vault,
        peer: &vor_crypto::connection::AuthenticatedPeer,
        payload: &crate::connection::Payload,
    ) -> Result<(), crate::connection::PeerError> {
        use vor_crypto::connection::{Behind, Meeting};
        if !Arc::ptr_eq(&self.published, &vault.membership_generation.0) || !self.unchanged() {
            return Err(crate::connection::PeerError::MembershipChanged);
        }
        // Another stream's commit ends this one. In particular replaying an
        // already-applied commit must not absorb an unrelated newer epoch.
        vault.receive_from(peer, payload)?;
        if matches!(payload, crate::connection::Payload::MembershipCommit(_))
            && peer.meeting() == Meeting::CatchUp(Behind::Local)
        {
            // Ingestion authorized the peer and committed this payload with
            // exclusive access to this vault. Capture that exact generation:
            // a later commit must invalidate us even if it races with apply.
            AppliedCommit {
                watch: self,
                epoch: vor_core::EpochId::new(self.published.epoch.load(Ordering::SeqCst)),
            }
            .advance();
        }
        Ok(())
    }
}

/// Proof of the commit this watch's receive path authorized and applied.
/// Private, not cloneable, and bound to the watch it may advance.
struct AppliedCommit<'a> {
    watch: &'a GenerationWatch,
    epoch: vor_core::EpochId,
}

impl AppliedCommit<'_> {
    fn advance(self) {
        self.watch.seen.store(self.epoch.get(), Ordering::SeqCst);
    }
}

/// Every interleaving of a membership commit, or the lock, with streams
/// checking before each write. `published` is set once `publish` (or the
/// lock) has returned; a write that begins after it must find the
/// generation changed.
#[cfg(all(test, vor_loom))]
mod loom_models {
    use super::{AppliedCommit, GenerationWatch, MembershipGeneration};
    use loom::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    /// One write, which must not pass its check if it began only after
    /// the publication returned.
    fn write(watch: &GenerationWatch, published: &AtomicBool) {
        let began_after = published.load(Ordering::SeqCst);
        let allowed = watch.unchanged();
        assert!(
            !(began_after && allowed),
            "a write that began after the publication was allowed"
        );
    }

    fn model(test: impl Fn() + Sync + Send + 'static) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(test);
    }

    #[test]
    fn no_write_passes_after_a_membership_commit_is_published() {
        model(|| {
            let generation = MembershipGeneration::new(vor_core::EpochId::new(1));
            let published = Arc::new(AtomicBool::new(false));
            let streams: Vec<_> = (0..2)
                .map(|_| {
                    let watch = generation.watch();
                    let published = published.clone();
                    loom::thread::spawn(move || {
                        write(&watch, &published);
                        write(&watch, &published);
                    })
                })
                .collect();
            generation.publish(vor_core::EpochId::new(2));
            published.store(true, Ordering::SeqCst);
            for stream in streams {
                stream.join().expect("stream");
            }
        });
    }

    #[test]
    fn no_write_passes_after_the_vault_locks() {
        model(|| {
            let generation = MembershipGeneration::new(vor_core::EpochId::new(1));
            let watch = generation.watch();
            let published = Arc::new(AtomicBool::new(false));
            let stream = loom::thread::spawn({
                let published = published.clone();
                move || {
                    write(&watch, &published);
                    write(&watch, &published);
                }
            });
            drop(generation);
            published.store(true, Ordering::SeqCst);
            stream.join().expect("stream");
        });
    }

    /// The exchange that carried a commit moves its own watch on to the
    /// generation taken after it, while a stream admitted before the commit
    /// stays ended; the next commit ends the carrying exchange too.
    #[test]
    fn a_followed_stream_passes_until_the_next_commit_and_no_further() {
        model(|| {
            let generation = MembershipGeneration::new(vor_core::EpochId::new(1));
            let carried = Arc::new(generation.watch());
            let earlier = generation.watch();
            generation.publish(vor_core::EpochId::new(2));
            AppliedCommit {
                watch: &carried,
                epoch: vor_core::EpochId::new(2),
            }
            .advance();
            let published = Arc::new(AtomicBool::new(false));
            let streams = [
                loom::thread::spawn({
                    let (carried, published) = (carried.clone(), published.clone());
                    move || write(&carried, &published)
                }),
                loom::thread::spawn(move || {
                    assert!(!earlier.unchanged(), "a commit it did not carry ends it");
                }),
            ];
            generation.publish(vor_core::EpochId::new(3));
            published.store(true, Ordering::SeqCst);
            for stream in streams {
                stream.join().expect("stream");
            }
            assert!(!carried.unchanged());
        });
    }
}

#[cfg(all(test, not(vor_loom)))]
mod tests {
    use super::*;

    #[test]
    fn publishing_an_older_epoch_cannot_revive_an_ended_watch() {
        let generation = MembershipGeneration::new(vor_core::EpochId::new(1));
        let watch = generation.watch();
        generation.publish(vor_core::EpochId::new(2));
        assert!(!watch.unchanged());
        generation.publish(vor_core::EpochId::new(1));
        assert!(!watch.unchanged());
    }

    #[test]
    fn proof_advances_only_its_bound_watch() {
        let first = MembershipGeneration::new(vor_core::EpochId::new(1));
        let second = MembershipGeneration::new(vor_core::EpochId::new(2));
        let watch = first.watch();
        let other = second.watch();
        first.publish(vor_core::EpochId::new(3));
        AppliedCommit {
            watch: &watch,
            epoch: vor_core::EpochId::new(3),
        }
        .advance();
        assert!(watch.unchanged());
        assert!(other.unchanged());
    }

    #[test]
    fn a_later_commit_cannot_be_absorbed_by_an_earlier_proof() {
        let generation = MembershipGeneration::new(vor_core::EpochId::new(1));
        let watch = generation.watch();
        generation.publish(vor_core::EpochId::new(2));
        let applied = AppliedCommit {
            watch: &watch,
            epoch: vor_core::EpochId::new(2),
        };
        generation.publish(vor_core::EpochId::new(3));
        applied.advance();
        assert!(!watch.unchanged());
    }
    #[test]
    fn an_applied_commit_cannot_revive_a_locked_watch() {
        let generation = MembershipGeneration::new(vor_core::EpochId::new(1));
        let watch = generation.watch();
        generation.publish(vor_core::EpochId::new(2));
        let applied = AppliedCommit {
            watch: &watch,
            epoch: vor_core::EpochId::new(2),
        };
        drop(generation);
        applied.advance();
        assert!(!watch.unchanged());
    }
}
