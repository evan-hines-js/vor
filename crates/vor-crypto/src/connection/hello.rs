//! Decoding a hello, the typed JSON payload of a Noise handshake's first
//! message, from a caller this device has not admitted yet.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use super::{ChainDigest, ConnectionError};
use crate::pairing::InvitationId;
use vor_core::EpochId;
use vor_ids::DeviceKey;

/// A decoded hello. Membership and keys are checked by admission.
pub enum Hello {
    /// A member offering to meet at its epoch.
    Member(MemberHello),
    /// A device holding an invitation, about to submit an access request.
    Join(JoinHello),
}

/// A member names its device, its epoch, and its membership fingerprint,
/// and carries what it holds of the committer's signatures: its
/// attestation of the commit that entered the member's epoch, and the
/// proof that the committer's device ran twice once the member holds one.
/// Both are checked only against the committer's key, by whoever reads them.
pub struct MemberHello {
    pub(super) device: DeviceKey,
    pub(super) epoch: EpochId,
    pub(super) chain: ChainDigest,
    evidence: Box<HelloEvidence>,
}

/// The committer's signatures a hello carries, decoded at the hello and
/// checked against the committer's key only by whoever reads them.
pub struct HelloEvidence {
    pub(super) entered: Option<crate::split::CommitAttestation>,
    pub(super) split: Option<crate::split::UnverifiedSplit>,
}

impl HelloEvidence {
    /// What a hello carries: `entered`, the attestation of the commit that
    /// entered the sender's epoch when the sender applied or made that
    /// commit, and `split`, the proof of a split the sender holds.
    #[must_use]
    pub fn new(
        entered: Option<crate::split::CommitAttestation>,
        split: Option<&crate::split::CommitterSplit>,
    ) -> Self {
        Self {
            entered,
            split: split.map(crate::split::CommitterSplit::claim),
        }
    }

    /// The attestation of the commit that entered the sender's epoch.
    #[must_use]
    pub fn entered(&self) -> Option<crate::split::CommitAttestation> {
        self.entered
    }

    /// The split the sender claims to hold.
    #[must_use]
    pub fn split(&self) -> Option<crate::split::UnverifiedSplit> {
        self.split
    }
}

impl MemberHello {
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.device
    }
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }
    #[must_use]
    pub fn evidence(&self) -> &HelloEvidence {
        &self.evidence
    }
}

/// A joiner names the invitation it holds. The hello travels encrypted to the
/// owner's static key, so only the owner learns which invitation it is.
pub struct JoinHello {
    pub(super) invitation: InvitationId,
}

impl JoinHello {
    #[must_use]
    pub fn invitation(&self) -> InvitationId {
        self.invitation
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub(super) enum HelloWire {
    #[serde(rename = "vor.member.v2")]
    Member {
        device: String,
        epoch: u64,
        chain: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entered: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        split: Option<String>,
    },
    #[serde(rename = "vor.join.v1")]
    Join { invitation: String },
}

/// The longest encoded split a hello carries: two attestations.
const MAX_SPLIT_BYTES: usize = 512;
/// The longest encoded attestation a hello carries.
const MAX_ATTESTATION_BYTES: usize = MAX_SPLIT_BYTES / 2;

fn member_hello(
    device: &str,
    epoch: u64,
    chain: &str,
    entered: Option<String>,
    split: Option<String>,
) -> Result<MemberHello, ConnectionError> {
    let entered = entered
        .map(|text| {
            vor_ids::hex_id::decode_bounded(&text, MAX_ATTESTATION_BYTES)
                .ok()
                .and_then(|bytes| crate::split::CommitAttestation::decode(&bytes).ok())
                .ok_or(ConnectionError::Unauthorized)
        })
        .transpose()?;
    let split = split
        .map(|text| {
            vor_ids::hex_id::decode_bounded(&text, MAX_SPLIT_BYTES)
                .ok()
                .and_then(|bytes| crate::split::UnverifiedSplit::decode(&bytes).ok())
                .ok_or(ConnectionError::Unauthorized)
        })
        .transpose()?;
    Ok(MemberHello {
        device: vor_ids::hex_id::decode(device).map_err(|_| ConnectionError::Unauthorized)?,
        epoch: EpochId::new(epoch),
        chain: ChainDigest(decode_hex32(chain)?),
        evidence: Box::new(HelloEvidence { entered, split }),
    })
}

fn decode_hex32(text: &str) -> Result<[u8; 32], ConnectionError> {
    vor_ids::hex_id::decode_array(text).map_err(|_| ConnectionError::Unauthorized)
}

impl Hello {
    /// Decode a first message's hello; a reply is not one.
    ///
    /// # Errors
    /// Returns `Unauthorized` for invalid JSON, unknown fields or message types,
    /// malformed identifiers, or malformed or oversized attached evidence.
    /// Successful decoding does not establish membership or authenticate evidence.
    pub fn decode(bytes: &[u8]) -> Result<Self, ConnectionError> {
        match serde_json::from_slice(bytes).map_err(|_| ConnectionError::Unauthorized)? {
            HelloWire::Join { invitation } => Ok(Self::Join(JoinHello {
                invitation: InvitationId::from_bytes(decode_hex32(&invitation)?),
            })),
            HelloWire::Member {
                device,
                epoch,
                chain,
                entered,
                split,
            } => Ok(Self::Member(member_hello(
                &device, epoch, &chain, entered, split,
            )?)),
        }
    }
}
