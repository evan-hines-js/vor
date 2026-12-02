//! The committer's signature on each commit it makes, and the proof that its
//! device ran twice. The committer orders the vault's commits, so it signs
//! exactly one commit for each epoch it leaves. Two signed commits for one
//! epoch come only from a device holding its signing key twice: a copy of
//! the committer's device, or one restored from a backup. Any device can
//! check the proof with the committer's device key alone.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::CryptoError;
use borsh::{BorshDeserialize, BorshSerialize};
use vor_core::EpochId;
use vor_ids::{
    sign,
    sign::{SignDomain, SignedStatement, Statement},
};
use vor_ids::{DeviceKey, GroupId, Signature};

/// The committer's signature on one commit: the vault, the epoch the commit
/// leaves, and the digest of the commit with the refreshes it names.
#[derive(Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct CommitAttestation {
    group: GroupId,
    epoch: EpochId,
    digest: [u8; 32],
    signature: Signature,
}

impl std::fmt::Debug for CommitAttestation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitAttestation")
            .field("epoch", &self.epoch)
            .field("digest", &vor_ids::hex_id::encode_bytes(self.digest))
            .finish_non_exhaustive()
    }
}

fn statement(group: GroupId, epoch: EpochId, digest: &[u8; 32]) -> Statement {
    Statement::new(
        SignDomain::CommitAttestation,
        &[group.as_bytes(), &epoch.get().to_be_bytes(), digest],
    )
}

impl CommitAttestation {
    /// The committer's signature on the commit with `digest` leaving `epoch`.
    pub(crate) fn sign(
        signer: &crate::Identity,
        group: GroupId,
        epoch: EpochId,
        digest: [u8; 32],
    ) -> Result<Self, CryptoError> {
        let signature = sign::sign(signer, &statement(group, epoch, &digest))
            .map_err(|_| CryptoError::InvalidAttestation)?;
        Ok(Self {
            group,
            epoch,
            digest,
            signature,
        })
    }

    /// The epoch the attested commit leaves.
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The one check of an attestation: vault `group`'s committer signed it.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidAttestation`] for another vault or a
    /// signature that does not verify under the expected committer.
    pub fn verify(&self, group: GroupId, committer: DeviceKey) -> Result<(), CryptoError> {
        if self.group != group {
            return Err(CryptoError::InvalidAttestation);
        }
        sign::Verified::try_from((
            SignedStatement::new(
                statement(self.group, self.epoch, &self.digest),
                self.signature,
            ),
            &committer,
        ))
        .map(|_| ())
        .map_err(|_| CryptoError::InvalidAttestation)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }

    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidAttestation`] for malformed bytes.
    /// Signatures are checked when the decoded claim is verified or proved.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidAttestation)
    }
}

/// Two commits vault `group`'s committer signed for one epoch, checked.
/// Constructed only by [`CommitterSplit::prove`], which every decoded claim
/// also passes, so holding one is holding the proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitterSplit {
    /// The two attestations, lower digest first, so one split has one form.
    first: CommitAttestation,
    second: CommitAttestation,
}

/// A claimed split, decoded from its bytes and not yet proved against a
/// vault's committer: the form a hello carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct UnverifiedSplit {
    first: CommitAttestation,
    second: CommitAttestation,
}

impl UnverifiedSplit {
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidAttestation`] for malformed bytes.
    /// Signatures are checked when the decoded claim is verified or proved.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidAttestation)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }

    /// The split this claim proves in vault `group` under `committer`.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidAttestation`] unless both attestations
    /// verify for this vault and committer, name one epoch, and differ in digest.
    pub fn prove(
        self,
        group: GroupId,
        committer: DeviceKey,
    ) -> Result<CommitterSplit, CryptoError> {
        CommitterSplit::prove(self.first, self.second, group, committer)
    }
}

impl CommitterSplit {
    /// The split `a` and `b` prove: both signed by `committer` for vault
    /// `group`, leaving one epoch, for different commits.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidAttestation`] for wrong vaults or
    /// signatures, different epochs, or equal commit digests.
    pub fn prove(
        a: CommitAttestation,
        b: CommitAttestation,
        group: GroupId,
        committer: DeviceKey,
    ) -> Result<Self, CryptoError> {
        a.verify(group, committer)?;
        b.verify(group, committer)?;
        if a.epoch != b.epoch || a.digest == b.digest {
            return Err(CryptoError::InvalidAttestation);
        }
        let (first, second) = if a.digest < b.digest { (a, b) } else { (b, a) };
        Ok(Self { first, second })
    }

    /// The epoch both commits leave.
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.first.epoch()
    }

    /// The split as a hello carries it to another device, which proves it
    /// again.
    #[must_use]
    pub fn claim(&self) -> UnverifiedSplit {
        UnverifiedSplit {
            first: self.first,
            second: self.second,
        }
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.claim().encode()
    }

    /// Decode and prove a split of vault `group` under `committer`.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidAttestation`] for malformed encoding or
    /// attestations that do not prove two distinct commits at one epoch under
    /// the expected vault and committer.
    pub fn decode(bytes: &[u8], group: GroupId, committer: DeviceKey) -> Result<Self, CryptoError> {
        UnverifiedSplit::decode(bytes)?.prove(group, committer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GroupSession, Identity};

    fn owner(group: GroupId) -> GroupSession {
        GroupSession::create(
            Identity::for_vault(
                vor_test_fixtures::test_master_key(),
                group,
                crate::provider::seeded(4501, "owner"),
            )
            .unwrap(),
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap()
    }

    #[test]
    fn two_signed_commits_for_one_epoch_prove_a_split_and_nothing_else_does() {
        let group = GroupId::from_bytes([45; 32]);
        let session = owner(group);
        let committer = session.device_id().unwrap();
        let attest = |epoch, digest| {
            CommitAttestation::sign(&session.identity, group, EpochId::new(epoch), [digest; 32])
                .unwrap()
        };
        let split = CommitterSplit::prove(attest(3, 1), attest(3, 2), group, committer).unwrap();
        assert_eq!(split.epoch(), EpochId::new(3));
        assert_eq!(
            CommitterSplit::decode(&split.encode(), group, committer).unwrap(),
            CommitterSplit::prove(attest(3, 2), attest(3, 1), group, committer).unwrap()
        );
        for (a, b) in [(attest(3, 1), attest(3, 1)), (attest(3, 1), attest(4, 2))] {
            assert!(CommitterSplit::prove(a, b, group, committer).is_err());
        }
        let other = GroupId::from_bytes([46; 32]);
        assert!(CommitterSplit::prove(attest(3, 1), attest(3, 2), other, committer).is_err());
        let member = vor_test_fixtures::clock::fixture_device(1);
        assert!(CommitterSplit::prove(attest(3, 1), attest(3, 2), group, member).is_err());
        let mut forged = attest(3, 2);
        forged.digest = [9; 32];
        assert!(CommitterSplit::prove(attest(3, 1), forged, group, committer).is_err());
    }
}
