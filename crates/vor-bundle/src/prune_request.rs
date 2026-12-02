//! Ciphertext carried to an offline authority; receipt alone grants no approval.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use std::io::Read;

use vor_core::prune::{PruneRecord, MAX_PRUNE_BYTES};
use vor_core::vault::{SealedVersion, MAX_ENTRY_BYTES};
use vor_crypto::policy_batch::{PolicyBatch, MAX_POLICY_BATCH_BYTES};
use vor_crypto::policy_checkpoint::PolicyCheckpoint;
use vor_crypto::prune_ask::{SignedPruneAsk, MAX_PRUNE_ASK_BYTES};
use vor_crypto::prune_evidence::PruneEvidence;
use vor_crypto::prune_relay::PruneRelay;

use crate::wire::{append_record, MAX_PLAN_BYTES};
use crate::BundleError;

/// A bounded prune request and encrypted history, not yet authorized against
/// the recipient's policy. No peer-provided checkpoint or plaintext is carried.
pub struct PruneRequest {
    policy: PolicyBatch,
    request: SignedPruneAsk,
    relay: PruneRelay,
    versions: Vec<SealedVersion>,
    prunes: Vec<PruneRecord>,
}

impl PruneRequest {
    /// Maximum encoded request, including history and policy transitions.
    pub const MAX_BYTES: usize = MAX_PLAN_BYTES;

    /// Assemble scoped ciphertext for the paired approval computer.
    ///
    /// # Errors
    /// Rejects mixed vaults or entries and an oversized encoding. Authorization
    /// and completeness are checked separately by [`Self::verify`].
    pub fn new(
        policy: PolicyBatch,
        request: SignedPruneAsk,
        relay: PruneRelay,
        versions: Vec<SealedVersion>,
        prunes: Vec<PruneRecord>,
    ) -> Result<Self, BundleError> {
        let group = policy.group();
        let entry = request.unchecked().entry();
        if request.unchecked().group() != group
            || versions
                .iter()
                .any(|version| version.clock().group() != group || version.entry() != entry)
            || prunes
                .iter()
                .any(|record| record.group() != group || record.entry() != entry)
        {
            return Err(BundleError::Malformed);
        }
        let carried = Self {
            policy,
            request,
            relay,
            versions,
            prunes,
        };
        carried.encode()?;
        Ok(carried)
    }

    #[must_use]
    pub fn policy(&self) -> &PolicyBatch {
        &self.policy
    }

    #[must_use]
    pub fn request(&self) -> &SignedPruneAsk {
        &self.request
    }

    /// Authenticate against a locally retained checkpoint, advancing only a
    /// private copy until every carried record and requested revision checks.
    ///
    /// # Errors
    /// Rejects invalid policy transitions, requests or historical author evidence.
    pub fn verify(
        self,
        local: &PolicyCheckpoint,
    ) -> Result<PruneEvidence, vor_crypto::CryptoError> {
        let mut policy = local.clone();
        self.policy.apply(&mut policy)?;
        self.relay
            .verify(&policy, self.request, self.versions, self.prunes)
    }

    /// Encode bounded, length-delimited records using the approved-plan framing.
    ///
    /// # Errors
    /// Rejects a request exceeding [`Self::MAX_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, BundleError> {
        let mut bytes = vec![1];
        for count in [self.versions.len(), self.prunes.len()] {
            bytes.extend_from_slice(
                &u32::try_from(count)
                    .map_err(|_| BundleError::TooLarge)?
                    .to_be_bytes(),
            );
        }
        append_record(&mut bytes, &self.policy.encode())?;
        append_record(&mut bytes, &self.request.encode())?;
        append_record(&mut bytes, &self.relay.encode())?;
        for version in &self.versions {
            append_record(&mut bytes, &version.encode())?;
        }
        for record in &self.prunes {
            append_record(&mut bytes, &record.encode())?;
        }
        Ok(bytes)
    }

    /// Decode the complete bounded payload. Entry and prune signatures check
    /// here; the request and policy authorization require [`Self::verify`].
    ///
    /// # Errors
    /// Rejects malformed, truncated, oversized or trailing data and bad records.
    pub fn decode(bytes: &[u8]) -> Result<Self, BundleError> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(BundleError::TooLarge);
        }
        let ([1], mut rest) = bytes
            .split_first_chunk::<1>()
            .ok_or(BundleError::Malformed)?
        else {
            return Err(BundleError::Malformed);
        };
        let mut version_count = [0; 4];
        let mut prune_count = [0; 4];
        rest.read_exact(&mut version_count)
            .map_err(|_| BundleError::Malformed)?;
        rest.read_exact(&mut prune_count)
            .map_err(|_| BundleError::Malformed)?;
        let versions = u32::from_be_bytes(version_count);
        let prunes = u32::from_be_bytes(prune_count);
        let count = u64::from(versions)
            .checked_add(u64::from(prunes))
            .ok_or(BundleError::Malformed)?;
        let available = u64::try_from(rest.len() / 4).map_err(|_| BundleError::Malformed)?;
        if count > available {
            return Err(BundleError::Malformed);
        }
        let policy = PolicyBatch::decode(read_record(&mut rest, MAX_POLICY_BATCH_BYTES)?)
            .map_err(|_| BundleError::Malformed)?;
        let request = SignedPruneAsk::decode(read_record(&mut rest, MAX_PRUNE_ASK_BYTES)?)
            .map_err(|_| BundleError::Malformed)?;
        let relay = PruneRelay::decode(read_record(&mut rest, PruneRelay::ENCODED_BYTES)?)
            .map_err(|_| BundleError::Malformed)?;
        let mut checked_versions = Vec::new();
        for _ in 0..versions {
            checked_versions.push(
                SealedVersion::decode(read_record(&mut rest, MAX_ENTRY_BYTES)?)
                    .map_err(|_| BundleError::Malformed)?,
            );
        }
        let mut checked_prunes = Vec::new();
        for _ in 0..prunes {
            checked_prunes.push(
                PruneRecord::decode(read_record(&mut rest, MAX_PRUNE_BYTES)?)
                    .map_err(|_| BundleError::Malformed)?,
            );
        }
        if !rest.is_empty() {
            return Err(BundleError::Malformed);
        }
        Self::new(policy, request, relay, checked_versions, checked_prunes)
    }
}

/// Borrow a complete record without allocating from an untrusted length.
fn read_record<'a>(rest: &mut &'a [u8], max: usize) -> Result<&'a [u8], BundleError> {
    let (length, payload) = rest
        .split_first_chunk::<4>()
        .ok_or(BundleError::Malformed)?;
    let len = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| BundleError::Malformed)?;
    if len > max {
        return Err(BundleError::TooLarge);
    }
    let (record, remaining) = payload
        .split_at_checked(len)
        .ok_or(BundleError::Malformed)?;
    *rest = remaining;
    Ok(record)
}
