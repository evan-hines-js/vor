//! Wire representations stop here. The engine receives decoded domain values.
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
use std::io;
use vor_core::{prune::PruneRecord, vault::SealedVersion};
use vor_crypto::{keys::KeyGrant, MembershipCommit};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::store::vault::AuthorityRecord;
use vor_crypto::membership::{MembershipReceipt, MembershipRequest};

// The largest entry version and the largest prune record, with their frame
// and payload tags and length, fit one frame.
const _: () = assert!(vor_core::vault::MAX_ENTRY_BYTES + 16 <= vor_crypto::noise::MAX_FRAME_BYTES);
const _: () = assert!(vor_core::prune::MAX_PRUNE_BYTES + 16 <= vor_crypto::noise::MAX_FRAME_BYTES);
const _: () = assert!(
    vor_crypto::approvals::MAX_APPROVAL_REQUEST_BYTES + 16 <= vor_crypto::noise::MAX_FRAME_BYTES
);
const _: () =
    assert!(vor_crypto::keys::MAX_KEY_GRANT_BYTES + 16 <= vor_crypto::noise::MAX_FRAME_BYTES);

/// What a `Data` frame carries, decoded into its validated domain value: a
/// sealed entry version under its author's signature, a prune record or a
/// key grant under the vault authority key's, a membership request, an MLS
/// commit under its own signature, the committer's receipt, or an authority
/// record: the committer's approval request or the authority's approval.
/// Whether the
/// peer that sent it may send it is decided by
/// `Vault::authorize_peer_frame`.
pub enum Payload {
    Entry(Box<SealedVersion>),
    Prune(Box<PruneRecord>),
    MembershipRequest(MembershipRequest),
    MembershipCommit(MembershipCommit),
    MembershipReceipt(MembershipReceipt),
    Authority(Box<AuthorityRecord>),
    Grant(Box<KeyGrant>),
}

// Only this boundary representation holds serialized nested objects. Never
// expose it to the engine or derive Debug for buffers containing secrets.
#[derive(BorshSerialize, BorshDeserialize, Zeroize, ZeroizeOnDrop)]
enum WirePayload {
    Entry(Vec<u8>),
    MembershipRequest(Vec<u8>),
    MembershipCommit(Vec<u8>),
    MembershipReceipt(Vec<u8>),
    Prune(Vec<u8>),
    Authority(Vec<u8>),
    Grant(Vec<u8>),
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid sync payload")
}

impl BorshDeserialize for Payload {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let wire = WirePayload::deserialize_reader(reader)?;
        Ok(match &wire {
            WirePayload::Entry(bytes) => Self::Entry(Box::new(
                SealedVersion::decode(bytes).map_err(|_| invalid())?,
            )),
            WirePayload::Grant(bytes) => {
                Self::Grant(Box::new(KeyGrant::decode(bytes).map_err(|_| invalid())?))
            }
            WirePayload::Prune(bytes) => {
                Self::Prune(Box::new(PruneRecord::decode(bytes).map_err(|_| invalid())?))
            }
            WirePayload::MembershipRequest(bytes) => {
                Self::MembershipRequest(borsh::from_slice(bytes)?)
            }
            WirePayload::MembershipCommit(bytes) => {
                Self::MembershipCommit(MembershipCommit::decode(bytes).map_err(|_| invalid())?)
            }
            WirePayload::MembershipReceipt(bytes) => {
                Self::MembershipReceipt(borsh::from_slice(bytes)?)
            }
            WirePayload::Authority(bytes) => Self::Authority(Box::new(
                AuthorityRecord::decode(bytes).map_err(|_| invalid())?,
            )),
        })
    }
}

impl BorshSerialize for Payload {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        let wire = match self {
            Self::Entry(entry) => WirePayload::Entry(entry.encode()),
            Self::Prune(record) => WirePayload::Prune(record.encode()),
            Self::Grant(grant) => WirePayload::Grant(grant.encode()),
            Self::MembershipRequest(request) => {
                WirePayload::MembershipRequest(borsh::to_vec(request)?)
            }
            Self::MembershipCommit(commit) => WirePayload::MembershipCommit(commit.encode()),
            Self::MembershipReceipt(receipt) => {
                WirePayload::MembershipReceipt(borsh::to_vec(receipt)?)
            }
            Self::Authority(record) => WirePayload::Authority(record.encode()),
        };
        wire.serialize(writer)
    }
}

impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Entry(_) => "Entry(..)",
            Self::Prune(_) => "Prune(..)",
            Self::Grant(_) => "Grant(..)",
            Self::MembershipRequest(_) => "MembershipRequest(..)",
            Self::MembershipCommit(_) => "MembershipCommit(..)",
            Self::MembershipReceipt(_) => "MembershipReceipt(..)",
            Self::Authority(_) => "Authority(..)",
        })
    }
}
