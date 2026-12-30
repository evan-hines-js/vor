//! Authorized membership snapshots and explicit removal intent.
use crate::authority::{Committer, Refusal};
use crate::{Vault, VaultAccess, VaultAccessMut, VaultError};
use vor_core::vault::AccessLevel;
use vor_crypto::membership::{RejectionReason, RemovalId};
use vor_ids::DeviceKey;

pub struct Member {
    pub device: DeviceKey,
    pub level: AccessLevel,
    /// What this device refused from the member: the reason to consider
    /// removing it.
    pub evidence: crate::evidence::Evidence,
    /// The join code this device keeps for the member, when the two joined
    /// through each other: the owner and each device it admitted.
    pub verification: Option<JoinVerification>,
}

/// Whether this device's person compared a join code and marked it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationStatus {
    Unverified,
    Verified,
}

/// A join code this device keeps, with its own check of it. Each device
/// marks its own; the other device's mark never reaches it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JoinVerification {
    pub code: vor_crypto::pairing::JoinCode,
    pub status: VerificationStatus,
}

/// An invitation the owner's device still answers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenInvitation {
    pub id: vor_crypto::pairing::InvitationId,
    /// When it stops answering, used or not.
    pub expires_at: vor_core::UnixSeconds,
    /// The joining device it holds until the owner verifies its join code.
    pub held: Option<DeviceKey>,
}

/// A current member the owner has not seen on its current epoch, and the
/// highest epoch it has proved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaggingMember {
    pub device: DeviceKey,
    pub floor: vor_core::EpochId,
    /// Removed devices that can still compute an address the owner keeps for
    /// this member. Its descriptor is encrypted to the lagging members, so
    /// they cannot connect, but they can see that it is still published.
    pub exposed_to: std::collections::BTreeSet<DeviceKey>,
}

pub struct PendingRemoval {
    pub id: RemovalId,
    pub device: DeviceKey,
}

/// A removal request the committer settled without removing anyone.
pub struct DeclinedRemoval {
    pub id: RemovalId,
    pub device: DeviceKey,
    pub reason: RejectionReason,
}

/// A display snapshot, never an authorization credential. Members see their
/// own requests; the committer sees every request; the device holding the
/// authority key sees what waits for its approval.
pub struct MembershipView {
    pub local: DeviceKey,
    /// The device the roster names committer: the one that answers
    /// invitations and orders every change.
    pub committer: DeviceKey,
    pub members: Vec<Member>,
    pub pending: Vec<PendingRemoval>,
    pub declined: Vec<DeclinedRemoval>,
    /// Every admission and removal the committer asked the vault's
    /// authority to approve that no approval answers yet, wherever the
    /// authority's home is.
    pub awaiting: Vec<vor_crypto::approvals::Asked>,
}

impl Vault {
    ///
    /// # Errors
    /// Propagates access, roster lookup, and stored evidence, verification,
    /// request, or rejection decoding errors.
    pub fn membership_view(&self) -> Result<MembershipView, VaultError> {
        let access = self.access()?;
        let local = access.device;
        let committer = access.role().is_committer();
        let members = self
            .session
            .roster()
            .members()
            .map(|(_, device)| {
                Ok(Member {
                    device,
                    level: self.session.member_level(device)?,
                    evidence: self.store.evidence(device)?,
                    verification: self.store.join_verification(device)?,
                })
            })
            .collect::<Result<_, VaultError>>()?;
        let visible =
            |removal: &vor_crypto::membership::Removal| committer || removal.requester() == local;
        let mut pending = Vec::new();
        for request in &access.pending_membership()? {
            if let Some(removal) = request.removal().filter(visible) {
                pending.push(PendingRemoval {
                    id: removal.id(),
                    device: removal.target(),
                });
            }
        }
        let mut declined = Vec::new();
        for (_, rejection) in self.store.declined_removals()? {
            let removal = rejection.removal();
            if visible(&removal) {
                declined.push(DeclinedRemoval {
                    id: removal.id(),
                    device: removal.target(),
                    reason: rejection.reason(),
                });
            }
        }
        Ok(MembershipView {
            local,
            committer: self.session.committer(),
            members,
            pending,
            declined,
            awaiting: self
                .unapproved_requests()?
                .into_iter()
                .map(|(_, asked)| asked)
                .collect(),
        })
    }

    /// The device of the request `row` holds until its join code is
    /// verified, until it is admitted.
    fn held_joiner(
        &self,
        row: &crate::store::vault::InvitationRow,
    ) -> Result<Option<DeviceKey>, VaultError> {
        let crate::store::vault::InvitationRow::Claimed(claimed) = row else {
            return Ok(None);
        };
        match self
            .store
            .access_request(claimed.request(), self.session.committer())?
        {
            Some(
                vor_crypto::pairing::AccessRequestState::AwaitingVerification(pending)
                | vor_crypto::pairing::AccessRequestState::ApprovedQueued(pending),
            ) => Ok(self
                .verified_request(&self.session, &pending)
                .ok()
                .map(|verified| verified.device())),
            Some(_) | None => Ok(None),
        }
    }

    ///
    /// # Errors
    /// Rejects a frozen vault, lost access, or an ineligible removal target.
    /// Propagates request storage and queueing errors.
    pub fn request_removal(&mut self, device: DeviceKey) -> Result<RemovalId, VaultError> {
        self.require_unfrozen()?;
        let mut access = self.access_mut()?;
        if access
            .vault
            .session
            .removal_target_rejection(device)
            .is_some()
        {
            return Err(VaultError::Invalid);
        }
        // An ambiguous API response can be retried without minting another intent.
        let requester = access.device;
        for request in access.read().pending_membership()? {
            if let Some(removal) = request
                .removal()
                .filter(|removal| removal.requester() == requester && removal.target() == device)
            {
                return Ok(removal.id());
            }
        }
        access.queue_removal(device)
    }
}

impl VaultAccess<'_> {
    /// The invitations the owner's device answers now; the committer only.
    ///
    /// # Errors
    /// Rejects a caller that is not the committer. Propagates clock, invitation,
    /// and access-request storage or decoding errors.
    pub fn open_invitations(&self) -> Result<Vec<OpenInvitation>, VaultError> {
        self.role()
            .committer(Refusal::Queued)?
            .access()
            .answerable_invitations()
    }

    fn answerable_invitations(&self) -> Result<Vec<OpenInvitation>, VaultError> {
        let vault = self.vault;
        let now = vault.session.provider().unix_seconds()?;
        vault
            .store
            .answerable_invitations(now, vault.session.committer())?
            .into_iter()
            .map(|row| {
                Ok(OpenInvitation {
                    id: row.id(),
                    expires_at: row.answerable_until(),
                    held: vault.held_joiner(&row)?,
                })
            })
            .collect()
    }

    /// The join code this device keeps for `device`, with its own check.
    ///
    /// # Errors
    /// Propagates join-verification storage and decoding errors. A missing
    /// verification record produces `None`.
    pub fn join_verification(
        &self,
        device: DeviceKey,
    ) -> Result<Option<JoinVerification>, VaultError> {
        Ok(self.vault.store.join_verification(device)?)
    }

    /// The members the owner must still bring across; the committer only.
    ///
    /// # Errors
    /// Rejects a caller that is not the committer. Propagates stored member and
    /// retained address-generation errors.
    pub fn lagging_members(&self) -> Result<Vec<LaggingMember>, VaultError> {
        self.role().committer(Refusal::Queued)?.lagging_members()
    }
}

impl Committer<VaultAccess<'_>> {
    fn lagging_members(&self) -> Result<Vec<LaggingMember>, VaultError> {
        let vault = self.access().vault;
        let epoch = vault.epoch();
        let mut lagging = Vec::new();
        for member in vault.store.lagging_members()? {
            let mut exposed_to = std::collections::BTreeSet::new();
            for held in [Some(member.floor()), member.floor().next()]
                .into_iter()
                .flatten()
                .filter(|held| *held < epoch)
            {
                let generation = vault.store.generation_at(held)?;
                exposed_to.extend(vault.session.departed_from_generation(generation.epoch()));
            }
            lagging.push(LaggingMember {
                device: member.device(),
                floor: member.floor(),
                exposed_to,
            });
        }
        Ok(lagging)
    }
}

impl VaultAccessMut<'_> {
    /// This person compared `device`'s join code and found it the same. A
    /// joiner waiting for the authority's approval is approved only through
    /// an approved plan (`Vault::plan`), which keeps its code verified.
    ///
    /// # Errors
    /// Returns `NoJoinCode` if no saved code can be marked. Propagates storage errors.
    pub fn mark_verified(self, device: DeviceKey) -> Result<(), VaultError> {
        if self.vault.store.mark_verified(device)? {
            Ok(())
        } else {
            Err(VaultError::NoJoinCode)
        }
    }
}

impl Committer<VaultAccessMut<'_>> {
    /// Lagging member `device` proved it holds `epoch`. Whether the record
    /// changed. Only the committer keeps the record, and only the admission
    /// and transfer paths that check the proof raise it:
    ///
    /// ```compile_fail
    /// fn raise(vault: &mut vor_vault::Vault, device: vor_ids::DeviceKey) {
    ///     let _ = vault
    ///         .access_mut()
    ///         .unwrap()
    ///         .member_reached(device, vor_core::EpochId::new(1));
    /// }
    /// ```
    pub(crate) fn member_reached(
        &mut self,
        device: DeviceKey,
        epoch: vor_core::EpochId,
    ) -> Result<bool, VaultError> {
        let vault = self.vault();
        let changed = vault.store.member_reached(device, epoch, vault.epoch())?;
        if changed {
            vault.services_changed();
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use vor_ids::GroupId;

    const GROUP: GroupId = GroupId::from_bytes([41; 32]);

    fn remove(owner: &mut Vault, device: DeviceKey) {
        let id = owner.access_mut().unwrap().queue_removal(device).unwrap();
        crate::test_support::approve_in(owner, &[crate::approve::Ask::Removal(id)]).unwrap();
    }

    fn reached(owner: &mut Vault, device: DeviceKey, epoch: vor_core::EpochId) -> bool {
        owner
            .access_mut()
            .unwrap()
            .role()
            .committer(Refusal::Queued)
            .unwrap()
            .member_reached(device, epoch)
            .unwrap()
    }

    fn record(owner: &Vault) -> Vec<(DeviceKey, vor_core::EpochId)> {
        let mut rows: Vec<_> = owner
            .access()
            .unwrap()
            .lagging_members()
            .unwrap()
            .into_iter()
            .map(|member| (member.device, member.floor))
            .collect();
        rows.sort();
        rows
    }

    /// The epochs whose address secrets the owner's database holds.
    fn retained(path: &Path) -> Vec<vor_core::EpochId> {
        let connection = vor_test_fixtures::faults::raw_store(
            path,
            &vor_test_fixtures::test_master_key_arc(),
            GROUP,
        )
        .unwrap();
        let mut statement = connection
            .prepare("SELECT epoch FROM retained_epochs ORDER BY epoch")
            .unwrap();
        statement
            .query_map([], |row| row.get(0).map(vor_core::EpochId::new))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    #[test]
    fn a_commit_records_who_must_catch_up_and_retains_exactly_the_needed_epochs() {
        let directory = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        let provider = |label: &str| vor_test_fixtures::provider(3310, label, &clock);
        let mut owner = Vault::create(
            &directory.path().join("0.db"),
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::identity(GROUP, provider("member-0")),
            vor_test_fixtures::authority_root(),
        )
        .unwrap();
        let ids: Vec<DeviceKey> = (1..4)
            .map(|i| {
                crate::test_support::join(
                    &mut owner,
                    &directory.path().join(format!("{i}.db")),
                    provider(&format!("member-{i}")),
                    provider(&format!("member-{i}-open")),
                )
                .device_id()
                .unwrap()
            })
            .collect();
        // Every member proves the owner's epoch, so no one lags.
        for id in &ids {
            let epoch = owner.epoch();
            reached(&mut owner, *id, epoch);
        }
        let path = directory.path().join("0.db");
        let start = owner.epoch();
        assert_eq!(record(&owner).len(), 0);
        assert_eq!(retained(&path).len(), 0);

        // Removing the third member leaves the other two behind at `start`.
        remove(&mut owner, ids[2]);
        let mut expected = vec![(ids[0], start), (ids[1], start)];
        expected.sort();
        assert_eq!(record(&owner), expected);
        assert_eq!(retained(&path), vec![start]);

        // A second change keeps the older floor and retains the epoch just left;
        // the removed member's row goes with it.
        remove(&mut owner, ids[1]);
        assert_eq!(record(&owner), vec![(ids[0], start)]);
        let next = start.next().expect("next epoch");
        assert_eq!(retained(&path), vec![start, next]);

        // The member proves the next epoch: its floor rises and the epoch below
        // it is no longer needed. A floor never falls.
        assert!(reached(&mut owner, ids[0], next));
        assert_eq!(record(&owner), vec![(ids[0], next)]);
        assert_eq!(retained(&path), vec![next]);
        assert!(!reached(&mut owner, ids[0], start));

        // Proving the current epoch clears the record entirely.
        let epoch = owner.epoch();
        assert!(reached(&mut owner, ids[0], epoch));
        assert_eq!(record(&owner).len(), 0);
        assert_eq!(retained(&path).len(), 0);
        assert!(!reached(&mut owner, ids[0], epoch));
    }
}
