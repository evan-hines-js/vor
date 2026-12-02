//! Requesting access and admitting it are distinct durable operations.
//! A request that redeems an invitation waits for the authority's approval,
//! given after its person compares the join code, before the committer
//! admits it through the membership queue.
use crate::authority::{Committer, Refusal};
use crate::{Vault, VaultAccess, VaultAccessMut, VaultError};
use vor_core::admission::InvitationPolicy;
use vor_crypto::pairing::{
    AccessRequestId, AccessRequestState, SignedAccessRequest, VerifiedAccessRequest,
};

pub use crate::store::vault::{
    invitation_answers_until, JoinerContact, BOUND_INVITATION_LIFETIME, MAX_OPEN_INVITATIONS,
};
use crate::store::{Queue, StaleState, StoreError};

/// Which invitations end before admission.
#[derive(Clone, Copy)]
enum Ending {
    /// Every one that stopped answering by now.
    Lapsed,
    /// This one, now.
    Now(vor_crypto::pairing::InvitationId),
}

#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub enum AccessPoll {
    /// The request waits for the authority's approval, which its person
    /// gives after comparing its join code.
    AwaitingVerification,
    Granted(Box<vor_crypto::pairing::SignedAccessGrant>),
    /// The vault already holds `MAX_MEMBERS` devices, counting requests on
    /// their way in. The invitation stays unused.
    Full,
    /// The invitation this request claimed ended before admission. The
    /// answer says nothing more.
    Ended,
}

impl Vault {
    /// A new invitation at its own address, an independent key derived from
    /// a seed kept with the invitation. The owner hosts that address while
    /// the invitation is answerable. Its joiner is admitted under `policy`.
    ///
    /// # Errors
    /// Rejects lost access, a non-committer, frozen membership, or the invitation
    /// limit. Propagates entropy, clock, invitation signing, and storage errors.
    pub fn create_invitation(
        &mut self,
        policy: &InvitationPolicy,
    ) -> Result<vor_crypto::pairing::Invitation, VaultError> {
        let mut committer = self
            .access_mut()?
            .role()
            .committer(Refusal::Owner(crate::OwnerAction::Invite))?;
        let device = committer.read().access().device;
        let vault = committer.vault();
        vault.require_unfrozen()?;
        let seed = vor_keys::InvitationSeed::from_bytes(vault.session.provider().random_array()?);
        let address = vor_crypto::device::DeviceSecrets::invitation_service(
            &vault.master_key,
            vault.session.group_id(),
            device,
            &seed,
        )
        .address();
        let invitation = committer.read().invitation(address)?;
        let vault = committer.vault();
        vault.end_lapsed_invitations()?;
        let now = vault.session.provider().unix_seconds()?;
        match vault.store.save_invitation(&invitation, &seed, policy, now) {
            Err(StoreError::Full(Queue::Invitations)) => {
                return Err(VaultError::TooManyInvitations)
            }
            saved => saved?,
        }
        vault.services_changed();
        Ok(invitation)
    }

    /// End every invitation that stopped answering by now.
    pub(crate) fn end_lapsed_invitations(&mut self) -> Result<(), VaultError> {
        self.end_invitations(Ending::Lapsed)
    }

    /// The one place invitations end before their joiners are admitted.
    fn end_invitations(&mut self, ending: Ending) -> Result<(), VaultError> {
        let now = self.session.provider().unix_seconds()?;
        let (ended, forgotten) = match ending {
            Ending::Lapsed => (
                self.store.expire_invitations(now)?,
                self.store.forget_ended_invitations(now)?,
            ),
            Ending::Now(id) => (vec![self.store.end_invitation(id, now)?], false),
        };
        if forgotten || !ended.is_empty() {
            self.services_changed();
        }
        if !ended.is_empty() {
            // The committer lets go of its approval requests for the
            // joiners these invitations held, so nothing approves them.
            self.act_on_approvals(crate::approvals::Focus::Background)?;
        }
        Ok(())
    }

    /// `request` verified by `session` against the invitation it is bound
    /// to: the check every step after recording repeats.
    pub(crate) fn verified_request(
        &self,
        session: &vor_crypto::GroupSession,
        request: &SignedAccessRequest,
    ) -> Result<VerifiedAccessRequest, VaultError> {
        match self
            .store
            .invitation(request.invitation().id(), session.committer())?
        {
            Some(crate::store::vault::InvitationRow::Claimed(claimed))
                if claimed.request() == request.id() =>
            {
                Ok(session.verify_access_request(request, claimed.invitation())?)
            }
            _ => Err(VaultError::Invalid),
        }
    }

    /// The access the invitation `id` redeemed grants: the one input of
    /// the admission it gets.
    pub(crate) fn invited_access(
        &self,
        id: AccessRequestId,
    ) -> Result<vor_core::vault::MemberAccess, VaultError> {
        Ok(self
            .store
            .invitation_policy_for_request(id)?
            .ok_or(VaultError::Invalid)?
            .access)
    }
}

impl VaultAccess<'_> {
    /// Export approval only from the durable membership receipt. Pending requests
    /// and failed commits cannot produce an authenticated Welcome.
    ///
    /// # Errors
    /// Rejects a non-committer or a request without a durable granted transition.
    /// Propagates request decoding and access-grant signing errors.
    pub fn access_grant(
        &self,
        id: AccessRequestId,
    ) -> Result<vor_crypto::pairing::SignedAccessGrant, VaultError> {
        self.role().committer(Refusal::Queued)?.access_grant(id)
    }

    ///
    /// # Errors
    /// Rejects a non-committer. Propagates stored access-request decoding errors.
    pub fn access_requests(&self) -> Result<Vec<AccessRequestState>, VaultError> {
        let committer = self.role().committer(Refusal::Queued)?;
        let vault = committer.access().vault;
        Ok(vault.store.access_requests(vault.session.committer())?)
    }
}

impl Committer<VaultAccess<'_>> {
    fn access_grant(
        &self,
        id: AccessRequestId,
    ) -> Result<vor_crypto::pairing::SignedAccessGrant, VaultError> {
        let vault = self.access().vault;
        match vault
            .store
            .access_request(id, vault.session.committer())?
            .ok_or(VaultError::Invalid)?
        {
            AccessRequestState::Granted {
                request,
                transition,
            } => self.sign_access_grant(&request, &transition),
            AccessRequestState::AwaitingVerification(_) | AccessRequestState::ApprovedQueued(_) => {
                Err(VaultError::Invalid)
            }
        }
    }
}

impl VaultAccessMut<'_> {
    /// End invitation `id` before admission: an unused one stops answering,
    /// and a bound one refuses the request that redeemed it. An admitted
    /// member leaves only by removal.
    ///
    /// # Errors
    /// Rejects a non-committer, an ended invitation, or an already admitted joiner.
    /// Propagates storage, clock, and approval-settlement errors.
    pub fn cancel_invitation(
        self,
        id: vor_crypto::pairing::InvitationId,
    ) -> Result<(), VaultError> {
        let mut committer = self
            .role()
            .committer(Refusal::Owner(crate::OwnerAction::Invite))?;
        let vault = committer.vault();
        vault
            .store
            .invitation(id, vault.session.committer())?
            .ok_or(VaultError::InvitationEnded)?;
        match vault.end_invitations(Ending::Now(id)) {
            Err(VaultError::Storage(StoreError::Stale(StaleState::Invitation))) => {
                Err(VaultError::InvitationAdmitted)
            }
            ended => ended,
        }
    }
}

impl Committer<VaultAccessMut<'_>> {
    /// Submission and polling reuse the saved request. Every request carries
    /// a one-use invitation proof; the first poll records it, and the
    /// committer asks the authority to approve it through the vault. Each
    /// poll acts on the approvals this device carries, so an approval that
    /// arrived admits the request, and answers with the grant once granted.
    /// Reached only through `answer_access`.
    pub(crate) fn poll_access(
        &mut self,
        request: &SignedAccessRequest,
    ) -> Result<AccessPoll, VaultError> {
        let id = match self.request_access(request) {
            Err(VaultError::Full) => return Ok(AccessPoll::Full),
            other => other?,
        };
        self.vault()
            .act_on_approvals(crate::approvals::Focus::Admission(id))?;
        // A committed grant may be delivered again after an acknowledgement
        // was lost.
        let vault = self.vault();
        match vault
            .store
            .access_request(id, vault.session.committer())?
            .ok_or(VaultError::Invalid)?
        {
            AccessRequestState::Granted { .. } => {}
            AccessRequestState::AwaitingVerification(_) | AccessRequestState::ApprovedQueued(_) => {
                return Ok(AccessPoll::AwaitingVerification)
            }
        }
        Ok(AccessPoll::Granted(Box::new(self.read().access_grant(id)?)))
    }

    /// Record `request` against the open invitation it redeems, binding that
    /// invitation, or recognise the exact request already bound to it. A
    /// request that would not fit in the vault is refused before recording.
    pub(crate) fn request_access(
        &mut self,
        request: &SignedAccessRequest,
    ) -> Result<AccessRequestId, VaultError> {
        let vault = self.vault();
        let committer = vault.session.committer();
        if let Some(saved) = vault.store.access_request(request.id(), committer)? {
            // Exact retries refer to an already validated durable request.
            if saved.request().encode() != request.encode() {
                return Err(VaultError::Invalid);
            }
            return Ok(request.id());
        }
        let slot = vault
            .store
            .invitation(request.invitation().id(), committer)?
            .ok_or(VaultError::Invalid)?;
        let verified = vault
            .session
            .verify_access_request(request, slot.invitation())?;
        if !vault.session.has_seat_for(vault.store.reserved_seats()?) {
            return Err(VaultError::Full);
        }
        let now = vault.session.provider().unix_seconds()?;
        vault
            .store
            .record_access_request(&verified, committer, now)?;
        Ok(verified.id())
    }
}
