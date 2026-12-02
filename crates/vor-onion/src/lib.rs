//! The network of one vault's device: dialing other devices' services, and
//! hosting its own from keys held only in memory. Streams carry frames and
//! are anonymous until the application authentication exchange completes.
#![forbid(unsafe_code)]

/// Unread frames buffered per stream direction. Peer protocols alternate
/// request and response, so a shallow queue suffices; with the frame cap this
/// bounds unread memory per admitted stream to 16 MiB before backpressure
/// applies. A caller not yet admitted gets one first message buffered.
pub(crate) const STREAM_CHANNEL_DEPTH: usize = 16;

/// Each member's share of introductions at a hosted service: one per this
/// many seconds. Sync pacing never dials a member more often.
pub const INTRODUCTION_SECONDS: u64 = 25;

#[cfg(feature = "tor")]
pub mod bridges;
pub mod egress;
pub mod framing;
pub mod handlers;
mod host;
#[cfg(feature = "http-client")]
pub mod http_client;
#[cfg(feature = "loopback")]
pub mod loopback;
#[cfg(feature = "sim")]
pub mod mock;
pub mod onion;
#[cfg(feature = "tor")]
pub mod real;
pub mod stall;
mod stream;
#[cfg(feature = "tor")]
pub mod tor_state;

pub use host::{
    ClientDiscovery, DialPort, HostError, Hosted, Ingress, OnionHostPort, Ports, Reach, SyncDial,
};
#[cfg(feature = "loopback")]
pub use loopback::Loopback;
#[cfg(feature = "sim")]
pub use mock::{
    InvalidDelayRange, Launches, Links, MockDescriptor, MockDial, MockHost, MockNetwork,
    MockNetworkBuilder, Traffic, REFUSED_LAUNCH,
};
pub use onion::ServicePort;
#[cfg(feature = "tor")]
pub use real::{TorEgress, TorTransportError};
pub use stall::{AttemptEnd, Progress, Reconnect, StallRule, Stalled, Watched};
pub use stream::{Arrival, TransportReceiver, TransportSender, TransportStream, Unadmitted};
#[cfg(feature = "tor")]
pub use tor_state::{RelayChoices, UnreadableRelayChoices};

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum TransportError {
    #[error("peer not reachable")]
    PeerNotFound,
    #[error("stream closed")]
    Closed,
}
