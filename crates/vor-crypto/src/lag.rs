//! Revocation lag, as the committer tells every member. A device applies a
//! removal only when it meets the committer at or after the epoch the
//! removal entered, so the committer alone knows which current devices
//! have not seen it. It signs that as a lag notice: for its current epoch,
//! each current device whose highest proved epoch is below the vault's
//! latest removal. Every member checks a notice against its own roster in
//! one function ([`GroupSession::verify_lag_notice`]) and works out from
//! its own record of past membership which removals each device has not
//! seen ([`GroupSession::unseen_removals`]).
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
use std::collections::BTreeSet;
use vor_core::EpochId;
use vor_ids::sign::{self, SignDomain, Statement};
use vor_ids::{DeviceKey, GroupId, Signature};

/// The largest encoded signed lag notice.
pub const MAX_LAG_NOTICE_BYTES: usize = 32 + 32 + 8 + 8 + 4 + crate::MAX_MEMBERS * 40 + 64;

/// What the committer `committer` of vault `group` knew at its epoch
/// `epoch`, its `sequence`th notice there: every current device in
/// `behind`, with the highest epoch it proved, has not applied the vault's
/// latest removal.
#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct LagNotice {
    group: GroupId,
    committer: DeviceKey,
    epoch: EpochId,
    sequence: u64,
    behind: Vec<(DeviceKey, EpochId)>,
}

impl LagNotice {
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    /// Each lagging device with the highest epoch it proved, in device
    /// order.
    #[must_use]
    pub fn behind(&self) -> &[(DeviceKey, EpochId)] {
        &self.behind
    }
    /// Whether this notice replaces `kept`: a later epoch, or a later
    /// notice at the same one.
    #[must_use]
    pub fn supersedes(&self, kept: &Self) -> bool {
        (self.epoch, self.sequence) > (kept.epoch, kept.sequence)
    }
    fn statement(&self) -> Statement {
        Statement::new(SignDomain::LagNotice, &[&vor_ids::encoding::borsh(self)])
    }
}

/// A lag notice under its committer's device signature.
#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct SignedLagNotice {
    notice: LagNotice,
    signature: Signature,
}

impl sign::Message for SignedLagNotice {
    fn statement(&self) -> Statement {
        self.notice.statement()
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
}

impl SignedLagNotice {
    /// The notice as signed, before any check.
    #[must_use]
    pub fn unchecked(&self) -> &LagNotice {
        &self.notice
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }

    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidApproval`] for oversized or malformed
    /// bytes. Membership and signature checks occur in
    /// [`crate::GroupSession::verify_lag_notice`].
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_LAG_NOTICE_BYTES {
            return Err(CryptoError::InvalidApproval);
        }
        borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidApproval)
    }
}

/// Which removals one lagging device has not seen, as this device can tell.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Unseen {
    /// The removals of these devices, all made while this device was a
    /// member.
    Removals(BTreeSet<DeviceKey>),
    /// A removal made before this device joined, whose device it never
    /// knew.
    BeforeYouJoined,
}

impl<S: std::borrow::Borrow<crate::GroupSession>> crate::Committer<S> {
    /// This committer's `sequence`th lag notice at its current epoch, naming
    /// `behind`: the one producer of lag notices.
    ///
    /// # Errors
    /// Propagates failure to identify this device, or returns
    /// [`CryptoError::InvalidApproval`] if signing fails.
    pub fn lag_notice(
        &self,
        sequence: u64,
        behind: impl IntoIterator<Item = (DeviceKey, EpochId)>,
    ) -> Result<SignedLagNotice, CryptoError> {
        let session = self.session();
        let behind: std::collections::BTreeMap<_, _> = behind.into_iter().collect();
        let notice = LagNotice {
            group: session.group_id(),
            committer: session.device_id()?,
            epoch: session.epoch(),
            sequence,
            behind: behind.into_iter().collect(),
        };
        let signature = sign::sign(&session.identity, &notice.statement())
            .map_err(|_| CryptoError::InvalidApproval)?;
        Ok(SignedLagNotice { notice, signature })
    }
}

impl crate::GroupSession {
    /// The one check of a lag notice: this vault's current committer signed
    /// it at this device's epoch, and every device it names is a current
    /// member other than the committer, once, in order, with an epoch below
    /// the vault's latest removal.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidApproval`] for a wrong vault, committer,
    /// epoch, or signature, too many devices, or a list that violates the
    /// current-membership, ordering, and removal-epoch rules above.
    pub fn verify_lag_notice(&self, signed: &SignedLagNotice) -> Result<LagNotice, CryptoError> {
        let notice = &signed.notice;
        let committer = self.committer();
        if notice.group != self.group_id()
            || notice.committer != committer
            || notice.epoch != self.epoch()
            || notice.behind.len() > crate::MAX_MEMBERS
        {
            return Err(CryptoError::InvalidApproval);
        }
        sign::Verified::try_from((signed, &committer)).map_err(|_| CryptoError::InvalidApproval)?;
        let removed_since = self.roster().removed_since();
        let mut previous = None;
        for (device, floor) in &notice.behind {
            if previous.is_some_and(|previous| previous >= *device)
                || *device == committer
                || !self.contains_device(*device)
                || *floor >= removed_since
            {
                return Err(CryptoError::InvalidApproval);
            }
            previous = Some(*device);
        }
        Ok(notice.clone())
    }

    /// The removals a device whose highest proved epoch is `floor` has not
    /// seen, as this device's record of past membership tells: the devices
    /// removed after `floor` while this device was a member, or a removal
    /// before it joined. `None` when it has seen every removal.
    #[must_use]
    pub fn unseen_removals(&self, floor: EpochId) -> Option<Unseen> {
        if floor >= self.roster().removed_since() {
            return None;
        }
        if floor < self.past.held_from() {
            return Some(Unseen::BeforeYouJoined);
        }
        let removed = self.past.removed_after(floor);
        if removed.is_empty() {
            Some(Unseen::BeforeYouJoined)
        } else {
            Some(Unseen::Removals(removed))
        }
    }
}
