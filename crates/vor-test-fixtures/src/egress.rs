//! A Tor egress port the test scripts: it hands out the streams it was
//! given, in order, then reports Tor unavailable, and records every
//! destination it was asked to dial.
use std::{collections::VecDeque, sync::Arc};
use tokio::sync::Mutex;
use vor_onion::egress::{EgressUnavailable, OutboundStream, TorDestination, TorEgressPort};

pub struct ScriptedEgress {
    streams: Mutex<VecDeque<OutboundStream>>,
    calls: Mutex<Vec<TorDestination>>,
}

impl ScriptedEgress {
    #[must_use]
    pub fn new(streams: impl IntoIterator<Item = OutboundStream>) -> Arc<Self> {
        Arc::new(Self {
            streams: Mutex::new(streams.into_iter().collect()),
            calls: Mutex::new(Vec::new()),
        })
    }

    /// Every destination dialed so far, in order.
    pub async fn calls(&self) -> Vec<TorDestination> {
        self.calls.lock().await.clone()
    }
}

#[async_trait::async_trait]
impl TorEgressPort for ScriptedEgress {
    async fn connect(
        &self,
        destination: TorDestination,
    ) -> Result<OutboundStream, EgressUnavailable> {
        self.calls.lock().await.push(destination);
        self.streams
            .lock()
            .await
            .pop_front()
            .ok_or(EgressUnavailable)
    }
}
