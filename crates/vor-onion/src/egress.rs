//! Outbound byte connections through Tor, and this device's onion ingress.
//! Destinations cannot contain DNS names or choose a direct-network fallback.
use async_trait::async_trait;
use std::num::NonZeroU16;
use tokio::io::{AsyncRead, AsyncWrite};
use vor_ids::OnionAddress;

use crate::onion::ServicePort;

/// Where a stream goes. The kind of destination decides the circuits it may
/// share: every member's service, for sync and downloads alike, shares one
/// scope, and external services share another.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum TorDestination {
    Member(MemberDestination),
    External(ExternalDestination),
}

impl std::fmt::Debug for TorDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TorDestination([REDACTED])")
    }
}

/// One virtual port of a vault member's onion service.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct MemberDestination {
    service: OnionAddress,
    port: ServicePort,
}

impl MemberDestination {
    #[must_use]
    pub const fn new(service: OnionAddress, port: ServicePort) -> Self {
        Self { service, port }
    }

    #[must_use]
    pub const fn service(&self) -> OnionAddress {
        self.service
    }

    #[must_use]
    pub const fn port(&self) -> ServicePort {
        self.port
    }
}

/// A service outside the vault: an onion service and
/// its port.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ExternalDestination {
    service: OnionAddress,
    port: NonZeroU16,
}

impl ExternalDestination {
    #[must_use]
    pub const fn onion(service: OnionAddress, port: NonZeroU16) -> Self {
        Self { service, port }
    }

    #[must_use]
    pub const fn service(&self) -> OnionAddress {
        self.service
    }

    #[must_use]
    pub const fn port(&self) -> NonZeroU16 {
        self.port
    }
}

pub trait ByteStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> ByteStream for T {}
pub type OutboundStream = Box<dyn ByteStream>;

#[derive(Debug, thiserror::Error)]
#[error("Tor destination unavailable")]
pub struct EgressUnavailable;

/// Production implementation dials exclusively through Tor, on the circuit
/// scope of the destination's kind. Tests supply a controlled stream/failure
/// here. TLS and HTTP run above this port, retaining their own authenticated
/// server identity independently of the dial address.
#[async_trait]
pub trait TorEgressPort: Send + Sync {
    async fn connect(
        &self,
        destination: TorDestination,
    ) -> Result<OutboundStream, EgressUnavailable>;
}

/// Raw onion ingress for one service port. The listener owns its queue and
/// bounds accepted streams waiting for a handler.
#[async_trait]
pub trait OnionListenerPort: Send + Sync {
    async fn accept(&self) -> Result<OutboundStream, EgressUnavailable>;
}
