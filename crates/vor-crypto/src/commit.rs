//! Decoding a membership commit from a member's bytes: its borsh framing,
//! the MLS framing inside, and the committer's attestation of both.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use super::{
    approvals, membership, split, CryptoError, EpochId, GroupId, MembershipCommit, MAX_MEMBERS,
};
use borsh::BorshDeserialize;
use openmls::prelude::{ContentType, MlsMessageIn, ProtocolMessage, WireFormat};
use tls_codec::Deserialize;

/// The wire form of a membership commit: the MLS commit, for a refresh
/// commit each referenced proposal with the device that sent it, the
/// authority's approvals of its actions, the resulting policy roster, and
/// the committer's attestation of all four.
#[derive(BorshDeserialize)]
struct WireCommit {
    commit: Vec<u8>,
    refreshes: Vec<([u8; 32], membership::KeyRefresh)>,
    approvals: Vec<approvals::Approval>,
    after: Vec<u8>,
    committer: vor_ids::DeviceKey,
    attestation: split::CommitAttestation,
}

/// The vault and epoch an MLS commit's framing names, with its message.
pub(crate) fn framing(commit: &[u8]) -> Result<(ProtocolMessage, GroupId, EpochId), CryptoError> {
    let mut input = commit;
    let message = MlsMessageIn::tls_deserialize(&mut input)
        .map_err(|e| CryptoError::TlsCodec(format!("deserialize commit: {e:?}")))?;
    if !input.is_empty() {
        return Err(CryptoError::NotACommit("trailing bytes"));
    }
    let protocol = message
        .try_into_protocol_message()
        .map_err(|_| CryptoError::NotACommit("not a protocol message"))?;
    if protocol.content_type() != ContentType::Commit {
        return Err(CryptoError::NotACommit("non-commit MLS message"));
    }
    // Members accept plaintext handshakes for key refresh proposals
    // only; every commit stays encrypted.
    if protocol.wire_format() != WireFormat::PrivateMessage {
        return Err(CryptoError::NotACommit("unencrypted commit"));
    }
    let group = GroupId::try_from(protocol.group_id().as_slice())
        .map_err(|_| CryptoError::NotACommit("invalid group id"))?;
    let epoch = EpochId::new(protocol.epoch().as_u64());
    Ok((protocol, group, epoch))
}

impl MembershipCommit {
    /// Verify this transition from a trusted policy checkpoint without MLS
    /// secrets. The caller must retain the returned roster as the next
    /// checkpoint; a decoded roster alone is not a trusted starting point.
    ///
    /// # Errors
    /// Rejects a stale or skipped epoch, a forged committer attestation, or
    /// any change not authorized by the shared approval policy.
    pub fn advance_roster(&self, before: &super::Roster) -> Result<super::Roster, CryptoError> {
        if self.epoch != before.epoch() {
            return Err(CryptoError::InvalidApproval);
        }
        self.attestation.verify(self.group, self.committer)?;
        approvals::ApprovalPolicy::new(self.group, before).accepts(
            self.committer,
            &self.after,
            &self.approvals,
        )?;
        Ok((*self.after).clone())
    }

    /// Decode a commit and authenticate its committer attestation.
    ///
    /// # Errors
    /// Returns `NotACommit` for invalid framing, excessive refreshes or approvals,
    /// or invalid refresh device keys; `TlsCodec` for malformed MLS encoding;
    /// or `InvalidAttestation` for a mismatched or unauthentic attestation.
    pub fn decode(encoded: &[u8]) -> Result<Self, CryptoError> {
        let wire: WireCommit = borsh::from_slice(encoded)
            .map_err(|_| CryptoError::NotACommit("invalid commit framing"))?;
        if wire.refreshes.len() > MAX_MEMBERS {
            return Err(CryptoError::NotACommit("too many refreshes"));
        }
        if wire.approvals.len() > approvals::MAX_COMMIT_APPROVALS {
            return Err(CryptoError::NotACommit("too many approvals"));
        }
        let (protocol, group, epoch) = framing(&wire.commit)?;
        if wire.attestation.epoch() != epoch
            || wire.attestation.digest()
                != super::commit_digest(&wire.commit, &wire.refreshes, &wire.approvals, &wire.after)
        {
            return Err(CryptoError::InvalidAttestation);
        }
        wire.attestation.verify(group, wire.committer)?;
        let after = super::Roster::decode_policy(&wire.after, group)?;
        Ok(Self {
            after: Box::new(after),
            protocol: Box::new(protocol),
            group,
            epoch,
            committer: wire.committer,
            attestation: wire.attestation,
            approvals: wire.approvals,
            encoded: encoded.to_vec(),
            refreshes: wire
                .refreshes
                .into_iter()
                .map(|(device, refresh)| {
                    vor_ids::DeviceKey::from_bytes(&device)
                        .map(|device| (device, refresh))
                        .map_err(|_| CryptoError::NotACommit("invalid refresh device"))
                })
                .collect::<Result<_, _>>()?,
        })
    }
}
