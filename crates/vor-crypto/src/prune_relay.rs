//! A current member's authenticated export of exact prune history. The
//! committer asks what to prune; the exporter vouches only within its level.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::{
    policy_checkpoint::PolicyCheckpoint, prune_ask::SignedPruneAsk, prune_evidence::PruneEvidence,
    CryptoError, GroupSession,
};
use borsh::{BorshDeserialize, BorshSerialize};
use vor_core::{prune::PruneRecord, vault::SealedVersion, EpochId};
use vor_ids::{
    sign::{self, HashDomain, SignDomain, Statement},
    DeviceKey, Signature,
};

/// A signature bound to the exporting member, current epoch, committer's ask,
/// and every carried version and prune. It grants no authority to approve.
#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct PruneRelay {
    exporter: DeviceKey,
    epoch: EpochId,
    signature: Signature,
}

impl PruneRelay {
    /// The fixed-size signed envelope; the history travels separately.
    pub const ENCODED_BYTES: usize = 32 + 8 + 64;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }

    /// Decode framing only. [`Self::verify`] checks the signature and policy.
    ///
    /// # Errors
    /// Rejects malformed, truncated or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != Self::ENCODED_BYTES {
            return Err(CryptoError::InvalidApproval);
        }
        borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidApproval)
    }

    /// Authenticate the exact export before applying the shared author rules.
    /// A departed exporter or a different policy epoch must obtain fresh proof.
    ///
    /// # Errors
    /// Rejects a stale epoch, non-member exporter, changed request or history,
    /// invalid signature, or records the exporter's permission cannot vouch for.
    pub fn verify(
        &self,
        policy: &PolicyCheckpoint,
        request: SignedPruneAsk,
        versions: Vec<SealedVersion>,
        prunes: Vec<PruneRecord>,
    ) -> Result<PruneEvidence, CryptoError> {
        if policy.roster().epoch() != self.epoch
            || policy.roster().admitted(self.exporter).is_none()
        {
            return Err(CryptoError::InvalidPermissions);
        }
        let statement = statement(self.exporter, self.epoch, &request, &versions, &prunes);
        self.exporter
            .verify(&statement, &self.signature)
            .map_err(|_| CryptoError::InvalidApproval)?;
        PruneEvidence::from_exporter(policy, request, versions, prunes, self.exporter)
    }
}

impl GroupSession {
    /// Sign the exact ciphertext history exported by this member. The receiver
    /// independently checks its policy and this member's relay capability.
    ///
    /// # Errors
    /// Rejects an invalid committer request, a departed local device, or signing
    /// failure. No authority key or data key is used.
    pub fn attest_prune_history(
        &self,
        request: &SignedPruneAsk,
        versions: &[SealedVersion],
        prunes: &[PruneRecord],
    ) -> Result<PruneRelay, CryptoError> {
        self.verify_prune_ask(request)?;
        let exporter = self.device_id()?;
        if self.roster.admitted(exporter).is_none() {
            return Err(CryptoError::InvalidPermissions);
        }
        let epoch = self.epoch();
        let signature = sign::sign(
            &self.identity,
            &statement(exporter, epoch, request, versions, prunes),
        )
        .map_err(|_| CryptoError::InvalidApproval)?;
        Ok(PruneRelay {
            exporter,
            epoch,
            signature,
        })
    }
}

fn statement(
    exporter: DeviceKey,
    epoch: EpochId,
    request: &SignedPruneAsk,
    versions: &[SealedVersion],
    prunes: &[PruneRecord],
) -> Statement {
    // Hash one record at a time; never assemble another copy of the entire
    // encrypted history. Separate framed lists bind order, count and type.
    let versions: Vec<u8> = versions
        .iter()
        .flat_map(|version| HashDomain::PruneHistoryRecord.digest(&[&version.encode()]))
        .collect();
    let prunes: Vec<u8> = prunes
        .iter()
        .flat_map(|prune| HashDomain::PruneHistoryRecord.digest(&[&prune.encode()]))
        .collect();
    Statement::new(
        SignDomain::PruneRelay,
        &[
            exporter.as_bytes(),
            &epoch.get().to_be_bytes(),
            &request.encode(),
            &versions,
            &prunes,
        ],
    )
}
