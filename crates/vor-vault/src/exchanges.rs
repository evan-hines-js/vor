//! The receive progress and finished exchanges of one open engine: with which member, and in
//! what order. Every sweep that ends with both snapshots acknowledged is
//! recorded here, whichever side dialed, so a Sync goal counts a member as
//! reached however the exchange came about. The record lives in memory with
//! the engine and ends with it on lock.
use futures::{
    channel::oneshot,
    future::{FutureExt, Shared},
};
use std::collections::BTreeMap;
use vor_ids::DeviceKey;

/// A point in the order of finished exchanges, taken when work starts.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct ExchangeMark(u64);

/// Evidence that this engine durably accepted new authenticated state from
/// the selected peer after a round began. Only the engine can construct it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceivedChanges(());

/// Resolves at the next finished exchange, or when the engine closes.
#[derive(Clone)]
pub struct FinishedNotice(Shared<oneshot::Receiver<()>>);

impl FinishedNotice {
    pub async fn arrived(self) {
        let _ = self.0.await;
    }
}

pub(crate) struct FinishedExchanges {
    sequence: u64,
    last: BTreeMap<DeviceKey, ExchangeMark>,
    received: BTreeMap<DeviceKey, ExchangeMark>,
    /// Dropped and replaced at each finished exchange, which wakes every
    /// notice taken before it.
    next: oneshot::Sender<()>,
    notice: Shared<oneshot::Receiver<()>>,
}

impl FinishedExchanges {
    pub(crate) fn new() -> Self {
        let (next, notice) = oneshot::channel();
        Self {
            sequence: 0,
            last: BTreeMap::new(),
            received: BTreeMap::new(),
            next,
            notice: notice.shared(),
        }
    }

    pub(crate) fn record(&mut self, peer: DeviceKey) {
        self.sequence += 1;
        self.last.insert(peer, ExchangeMark(self.sequence));
        let (next, notice) = oneshot::channel();
        self.notice = notice.shared();
        drop(std::mem::replace(&mut self.next, next));
    }

    pub(crate) fn received(&mut self, peer: DeviceKey) {
        self.sequence += 1;
        self.received.insert(peer, ExchangeMark(self.sequence));
    }

    pub(crate) fn received_since(
        &self,
        peer: DeviceKey,
        mark: ExchangeMark,
    ) -> Option<ReceivedChanges> {
        self.received
            .get(&peer)
            .filter(|last| **last > mark)
            .map(|_| ReceivedChanges(()))
    }

    pub(crate) fn mark(&self) -> ExchangeMark {
        ExchangeMark(self.sequence)
    }

    pub(crate) fn since(&self, peer: DeviceKey, mark: ExchangeMark) -> bool {
        self.last.get(&peer).is_some_and(|last| *last > mark)
    }

    pub(crate) fn notice(&self) -> FinishedNotice {
        FinishedNotice(self.notice.clone())
    }
}
