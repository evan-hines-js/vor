//! Portable authority records, separate from the approving home's custody
//! and locally compared join codes. Construction checks every authority
//! record before a consumer can apply any of the batch.
use crate::{approvals::Approval, keys::KeyGrant, CryptoError};
use vor_core::prune::PruneRecord;
use vor_ids::{AuthorityKey, GroupId};

/// An authority approval with the encrypted grants that accompany it.
#[derive(Clone, Debug)]
pub struct SignedApproval {
    pub approval: Approval,
    pub grants: Vec<KeyGrant>,
}

/// A nonempty batch of authority records for one vault and authority.
/// Membership state and grant applicability are checked by the receiving vault.
#[derive(Clone)]
pub struct ApprovedRecords {
    group: GroupId,
    authority: AuthorityKey,
    approvals: Vec<SignedApproval>,
    prunes: Vec<PruneRecord>,
}

impl ApprovedRecords {
    /// Check the entire batch's signatures and scope before retaining it.
    /// `PruneRecord` already verifies its signature when signed or decoded.
    ///
    /// # Errors
    /// Rejects an empty batch, an invalid approval, or a record from another
    /// vault or authority.
    pub fn new(
        group: GroupId,
        authority: AuthorityKey,
        approvals: Vec<SignedApproval>,
        prunes: Vec<PruneRecord>,
    ) -> Result<Self, CryptoError> {
        if approvals.is_empty() && prunes.is_empty() {
            return Err(CryptoError::InvalidApproval);
        }
        for signed in &approvals {
            signed.approval.verify(group, authority)?;
            if signed
                .grants
                .iter()
                .any(|grant| grant.group() != group || grant.authority() != authority)
            {
                return Err(CryptoError::InvalidApproval);
            }
        }
        if prunes
            .iter()
            .any(|record| record.group() != group || record.authority() != authority)
        {
            return Err(CryptoError::InvalidApproval);
        }
        Ok(Self {
            group,
            authority,
            approvals,
            prunes,
        })
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }

    #[must_use]
    pub fn authority(&self) -> AuthorityKey {
        self.authority
    }

    /// Bind this already verified batch to its receiving vault.
    ///
    /// # Errors
    /// Rejects a different vault or authority.
    pub fn require_scope(
        &self,
        group: GroupId,
        authority: AuthorityKey,
    ) -> Result<(), CryptoError> {
        if self.group != group || self.authority != authority {
            return Err(CryptoError::InvalidApproval);
        }
        Ok(())
    }

    #[must_use]
    pub fn approvals(&self) -> &[SignedApproval] {
        &self.approvals
    }

    #[must_use]
    pub fn prunes(&self) -> &[PruneRecord] {
        &self.prunes
    }
}
