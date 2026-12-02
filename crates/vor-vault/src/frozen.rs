//! A vault whose committer's device ran twice. The committer signs exactly
//! one commit for each epoch it leaves (`vor_crypto::split`). Two commits it
//! signed for one epoch prove that its keys run on two machines: a copy of
//! the committer's device, or one restored from a backup, and nothing tells
//! which one is the original. A device that holds such a proof freezes its
//! membership for good: it applies no commit again and, as the committer,
//! makes none, opens no invitation and refreshes no keys. Entries still
//! sync between devices at one epoch with one history. Every hello it sends
//! carries the proof, so every device it meets freezes too.
//!
//! The committer's own device also freezes when a member shows it its own
//! attestation of a commit leaving this device's epoch or a later one: this
//! state is older than its own device's latest commit, so another copy runs
//! on. That proof convinces only this device, which then commits nothing.
use crate::authority::Role;
use crate::{Vault, VaultAccess, VaultError};
use vor_crypto::connection::{HelloEvidence, MemberHello};
use vor_crypto::split::{CommitAttestation, CommitterSplit};

/// Why a device's membership froze.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frozen {
    /// Two commits one committer signed for one epoch.
    Split(CommitterSplit),
    /// This device is the committer, and its key signed this commit leaving
    /// this device's epoch or a later one.
    Overtaken(CommitAttestation),
}

impl VaultAccess<'_> {
    /// Why this device's membership froze, or `None`.
    ///
    /// # Errors
    /// Propagates storage and frozen-membership evidence decoding or validation errors.
    pub fn membership_frozen(&self) -> Result<Option<Frozen>, VaultError> {
        self.vault.frozen()
    }
}

impl Vault {
    pub(crate) fn frozen(&self) -> Result<Option<Frozen>, VaultError> {
        Ok(self
            .store
            .frozen(self.session.group_id(), self.session.committer())?)
    }

    /// The one refusal of every membership change once membership froze.
    pub(crate) fn require_unfrozen(&self) -> Result<(), VaultError> {
        match self.frozen()? {
            None => Ok(()),
            Some(_) => Err(VaultError::MembershipFrozen),
        }
    }

    /// What this device's hello carries: the attestation of the commit
    /// that entered its epoch, and the proof of a split it holds.
    pub(crate) fn hello_evidence(&self) -> Result<HelloEvidence, VaultError> {
        let entered = self
            .store
            .membership_commit(self.epoch())?
            .map(|commit| commit.attestation());
        let split = match self.frozen()? {
            Some(Frozen::Split(split)) => Some(split),
            Some(Frozen::Overtaken(_)) | None => None,
        };
        Ok(HelloEvidence::new(entered, split.as_ref()))
    }

    /// Read what a member's hello shows of the committer: a proof of a
    /// split, or an attestation that differs from the commit this device
    /// holds for that epoch, or, on the committer's own device, one at or
    /// past this device's epoch. Each is checked against the committer's
    /// key alone, so it counts whoever sent it; anything that does not
    /// verify is ignored. Whether membership froze here now.
    pub(crate) fn examine(&mut self, hello: &MemberHello) -> Result<bool, VaultError> {
        let group = self.session.group_id();
        let committer = self.session.committer();
        let evidence = hello.evidence();
        if let Some(split) = evidence
            .split()
            .and_then(|claim| claim.prove(group, committer).ok())
        {
            return self.freeze(&Frozen::Split(split));
        }
        match evidence.entered() {
            Some(attestation) if attestation.verify(group, committer).is_ok() => {
                self.compare(attestation)
            }
            Some(_) | None => Ok(false),
        }
    }

    /// Compare an attestation by the committer with what this device holds
    /// of the commit leaving the same epoch, under the device that framed
    /// that commit.
    pub(crate) fn compare(&mut self, attestation: CommitAttestation) -> Result<bool, VaultError> {
        let epoch = attestation.epoch();
        let overtaken = match self.access()?.role() {
            Role::Committer(committer) => committer.overtaken_at(epoch),
            Role::Member(_) => false,
        };
        if overtaken {
            return self.freeze(&Frozen::Overtaken(attestation));
        }
        let Some(next) = epoch.next() else {
            return Ok(false);
        };
        let Some(held) = self.store.membership_commit(next)? else {
            return Ok(false);
        };
        match CommitterSplit::prove(
            held.attestation(),
            attestation,
            self.session.group_id(),
            held.committer(),
        ) {
            Ok(split) => self.freeze(&Frozen::Split(split)),
            Err(_) => Ok(false),
        }
    }

    fn freeze(&mut self, frozen: &Frozen) -> Result<bool, VaultError> {
        let froze = self.store.record_frozen(frozen)?;
        if froze {
            self.membership_changed();
        }
        Ok(froze)
    }
}
