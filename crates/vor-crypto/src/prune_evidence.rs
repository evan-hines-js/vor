//! Authenticated history carried to an authority that no longer belongs to
//! the MLS group. This proves scope and authorized authorship, not that pruning is due:
//! the approval session must open it and apply the shared history rules.
use crate::{
    policy_checkpoint::PolicyCheckpoint,
    prune_ask::{PruneAsk, SignedPruneAsk},
    CryptoError,
};
use std::collections::BTreeSet;
use vor_core::{prune::PruneRecord, vault::SealedVersion};

/// A committer's request and its history, all bound to one vault and entry.
/// No caller can mutate the checked records after construction.
#[derive(Clone)]
pub struct PruneEvidence {
    policy: PolicyCheckpoint,
    request: SignedPruneAsk,
    ask: PruneAsk,
    versions: Vec<SealedVersion>,
    prunes: Vec<PruneRecord>,
}

impl PruneEvidence {
    /// The caller authenticates the exporter's signature over this exact history.
    pub(crate) fn from_exporter(
        policy: &PolicyCheckpoint,
        request: SignedPruneAsk,
        versions: Vec<SealedVersion>,
        prunes: Vec<PruneRecord>,
        exporter: vor_ids::DeviceKey,
    ) -> Result<Self, CryptoError> {
        let roster = policy.roster();
        let group = roster.group();
        let authority = roster.authority();
        let committer = roster.committer();
        let ask = request.verify(group, committer)?;
        let mut held = BTreeSet::new();
        for version in &versions {
            if version.clock().group() != group
                || version.clock().authority() != authority
                || version.entry() != ask.entry()
                || !held.insert(version.revision())
            {
                return Err(CryptoError::InvalidApproval);
            }
            policy
                .authorize_author(version, exporter)
                .map_err(|_| CryptoError::InvalidPermissions)?;
        }
        if ask.due().any(|(revision, _)| !held.contains(&revision)) {
            return Err(CryptoError::InvalidApproval);
        }
        let mut removed = BTreeSet::new();
        for prune in &prunes {
            if prune.group() != group
                || prune.authority() != authority
                || prune.entry() != ask.entry()
            {
                return Err(CryptoError::InvalidApproval);
            }
            for revision in prune.pruned().keys() {
                if held.contains(revision) || !removed.insert(*revision) {
                    return Err(CryptoError::InvalidApproval);
                }
            }
        }
        Ok(Self {
            policy: policy.clone(),
            request,
            ask,
            versions,
            prunes,
        })
    }

    #[must_use]
    pub fn policy(&self) -> &PolicyCheckpoint {
        &self.policy
    }

    #[must_use]
    pub fn request(&self) -> &SignedPruneAsk {
        &self.request
    }

    #[must_use]
    pub fn ask(&self) -> &PruneAsk {
        &self.ask
    }

    #[must_use]
    pub fn versions(&self) -> &[SealedVersion] {
        &self.versions
    }

    #[must_use]
    pub fn prunes(&self) -> &[PruneRecord] {
        &self.prunes
    }
}
