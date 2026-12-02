//! Bounded courier history, verified against a receiver's own policy checkpoint.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::{policy_checkpoint::PolicyCheckpoint, CryptoError, MembershipCommit};
use vor_core::EpochId;
use vor_ids::GroupId;

/// Bounds both courier allocation and work per policy batch. A longer history
/// continues from the successfully applied batch's `through` epoch.
pub const MAX_POLICY_BATCH_BYTES: usize = 64 * 1024 * 1024;
const MAX_COMMITS: u64 = 128;
const HEADER_BYTES: usize = 48;

/// Untrusted carried transitions, never a replacement policy snapshot.
/// Decoding checks framing; only `apply` authenticates the transitions against
/// locally trusted policy. No MLS secrets or plaintext entries are retained.
#[derive(Clone)]
pub struct PolicyBatch {
    group: GroupId,
    after: EpochId,
    through: EpochId,
    records: Vec<u8>,
}

impl PolicyBatch {
    #[must_use]
    pub fn new(group: GroupId, after: EpochId) -> Self {
        Self {
            group,
            after,
            through: after,
            records: Vec::new(),
        }
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }

    #[must_use]
    pub fn after(&self) -> EpochId {
        self.after
    }

    #[must_use]
    pub fn through(&self) -> EpochId {
        self.through
    }

    /// Append the next transition. `false` means this batch is full: send it
    /// and continue from `through`, without skipping the unappended commit.
    ///
    /// # Errors
    /// Rejects another group, a gap, overflow, or an individually oversized
    /// commit that could never fit in a batch.
    pub fn push(&mut self, commit: &MembershipCommit) -> Result<bool, CryptoError> {
        if commit.group_id() != self.group || commit.epoch() != self.through {
            return Err(CryptoError::InvalidPermissions);
        }
        let next = self.through.next().ok_or(CryptoError::InvalidPermissions)?;
        let encoded = commit.encode();
        if encoded.len() > MAX_POLICY_BATCH_BYTES - HEADER_BYTES - 4 {
            return Err(CryptoError::InvalidPermissions);
        }
        let count = self
            .through
            .get()
            .checked_sub(self.after.get())
            .ok_or(CryptoError::InvalidPermissions)?;
        let bytes = self
            .records
            .len()
            .checked_add(encoded.len())
            .and_then(|length| length.checked_add(HEADER_BYTES + 4))
            .ok_or(CryptoError::InvalidPermissions)?;
        if count == MAX_COMMITS || bytes > MAX_POLICY_BATCH_BYTES {
            return Ok(false);
        }
        let length = u32::try_from(encoded.len()).map_err(|_| CryptoError::InvalidPermissions)?;
        self.records.extend_from_slice(&length.to_be_bytes());
        self.records.extend_from_slice(&encoded);
        self.through = next;
        Ok(true)
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(self.group.as_bytes());
        bytes.extend_from_slice(&self.after.get().to_be_bytes());
        bytes.extend_from_slice(&self.through.get().to_be_bytes());
        bytes.extend_from_slice(&self.records);
        bytes
    }

    /// Decode bounded framing, without trusting the claimed policy range.
    ///
    /// # Errors
    /// Rejects oversized input, invalid ranges, missing records or trailing data.
    pub fn decode(mut bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_POLICY_BATCH_BYTES {
            return Err(CryptoError::InvalidPermissions);
        }
        let group = GroupId::from_bytes(take_array(&mut bytes)?);
        let after = EpochId::new(u64::from_be_bytes(take_array(&mut bytes)?));
        let through = EpochId::new(u64::from_be_bytes(take_array(&mut bytes)?));
        let count = through
            .get()
            .checked_sub(after.get())
            .ok_or(CryptoError::InvalidPermissions)?;
        if count > MAX_COMMITS {
            return Err(CryptoError::InvalidPermissions);
        }
        let records = bytes;
        for _ in 0..count {
            take_record(&mut bytes)?;
        }
        if !bytes.is_empty() {
            return Err(CryptoError::InvalidPermissions);
        }
        Ok(Self {
            group,
            after,
            through,
            records: records.to_vec(),
        })
    }

    /// Authenticate new transitions, publishing no state on any failure.
    /// Already observed prefixes are decoded and checked for group and position;
    /// they cannot replace locally trusted policy or roll it back.
    /// The caller persists the checkpoint before acknowledging `through`.
    ///
    /// # Errors
    /// Rejects the wrong vault or starting epoch, corrupt commits, unauthorized
    /// transitions, gaps, and truncated or trailing records.
    pub fn apply(&self, checkpoint: &mut PolicyCheckpoint) -> Result<(), CryptoError> {
        if checkpoint.group() != self.group || checkpoint.roster().epoch() < self.after {
            return Err(CryptoError::InvalidPermissions);
        }
        let mut bytes = self.records.as_slice();
        let known = checkpoint.roster().epoch();
        let commits = (self.after.get()..self.through.get()).filter_map(|epoch| {
            let decoded = (|| {
                let commit = MembershipCommit::decode(take_record(&mut bytes)?)?;
                if commit.group_id() != self.group || commit.epoch().get() != epoch {
                    return Err(CryptoError::InvalidPermissions);
                }
                Ok(commit)
            })();
            match decoded {
                Ok(commit) if commit.epoch() < known => None,
                other => Some(other),
            }
        });
        // Decode and verification share the checkpoint's atomic staging path.
        // The private framing invariant guarantees exactly this many records.
        checkpoint.advance(commits)
    }
}

fn take_array<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], CryptoError> {
    let (head, rest) = bytes
        .split_first_chunk::<N>()
        .ok_or(CryptoError::InvalidPermissions)?;
    *bytes = rest;
    Ok(*head)
}

fn take_record<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], CryptoError> {
    let length = usize::try_from(u32::from_be_bytes(take_array(bytes)?))
        .map_err(|_| CryptoError::InvalidPermissions)?;
    let (record, rest) = bytes
        .split_at_checked(length)
        .ok_or(CryptoError::InvalidPermissions)?;
    *bytes = rest;
    Ok(record)
}
