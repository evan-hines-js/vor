//! The single bounded decoder for every frame inside a peer channel. A frame
//! carries plain typed values; the Noise channel it crosses is its only
//! protection. Protocol selection happens after decoding.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use borsh::{BorshDeserialize, BorshSerialize};
use vor_core::prune::InventoryId;
use vor_crypto::{
    connection::{ExchangeOutcome, SignedConnectionAcknowledgement},
    pairing::SignedAccessRequest,
};
use zeroize::Zeroizing;

pub(crate) mod fragment;
pub use fragment::Fragment;

use super::EntryAvailability;
use crate::pairing::AccessPoll;
pub use crate::protocol::Payload;

#[derive(BorshSerialize, BorshDeserialize)]
pub enum PeerFrame {
    Data(Payload),
    Fragment(Fragment),
    End {
        outcome: ExchangeOutcome,
        digest: [u8; 32],
    },
    Acknowledgement(SignedConnectionAcknowledgement),
    Progress(SignedConnectionAcknowledgement),
    InventorySummary(vor_crypto::connection::InventorySummary),
    InventoryAgreement(super::InventoryAgreement),
    EntryQuery(InventoryId),
    EntryAvailability(EntryAvailability),
    AccessRequest(SignedAccessRequest),
    AccessReply(AccessPoll),
}

#[derive(Debug, thiserror::Error)]
#[error("invalid peer frame")]
pub struct FrameError;

impl PeerFrame {
    /// The frame's bytes, which may hold secret entry values and are wiped
    /// when dropped.
    ///
    /// # Errors
    /// Returns `FrameError` if serialization fails or the encoded frame exceeds
    /// the shared Noise frame-size limit.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, FrameError> {
        let bytes = vor_ids::wiped::to_borsh(self).map_err(|_| FrameError)?;
        if bytes.len() > vor_crypto::noise::MAX_FRAME_BYTES {
            return Err(FrameError);
        }
        Ok(bytes)
    }
    ///
    /// # Errors
    /// Returns `FrameError` for an oversized or malformed frame, including
    /// trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() > vor_crypto::noise::MAX_FRAME_BYTES {
            return Err(FrameError);
        }
        borsh::from_slice(bytes).map_err(|_| FrameError)
    }
}

impl std::fmt::Debug for PeerFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Data(_) => "Data(..)",
            Self::Fragment(_) => "Fragment(..)",
            Self::End { .. } => "End(..)",
            Self::Acknowledgement(_) => "Acknowledgement(..)",
            Self::Progress(_) => "Progress(..)",
            Self::InventorySummary(_) => "InventorySummary(..)",
            Self::InventoryAgreement(_) => "InventoryAgreement(..)",
            Self::EntryQuery(_) => "EntryQuery(..)",
            Self::EntryAvailability(_) => "EntryAvailability(..)",
            Self::AccessRequest(_) => "AccessRequest(..)",
            Self::AccessReply(_) => "AccessReply(..)",
        })
    }
}
