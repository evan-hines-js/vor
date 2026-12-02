//! The virtual ports of a device's onion services. Tor carries the virtual
//! port of every arriving stream, which selects its protocol: framed vault
//! sync, or raw file downloads. Streams to any other port are refused.
use std::num::NonZeroU16;

/// The virtual ports of a device's onion service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServicePort {
    /// Framed, Noise-authenticated vault sync.
    Sync,
    /// Fixed-size encrypted file records.
    Files,
}

impl ServicePort {
    #[must_use]
    pub const fn number(self) -> NonZeroU16 {
        match self {
            Self::Sync => NonZeroU16::MIN,
            Self::Files => NonZeroU16::MIN.saturating_add(1),
        }
    }

    #[must_use]
    pub fn from_number(port: u16) -> Option<Self> {
        [Self::Sync, Self::Files]
            .into_iter()
            .find(|candidate| candidate.number().get() == port)
    }
}
