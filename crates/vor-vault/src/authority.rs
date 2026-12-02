//! The committer and the authority: two roles, one state machine behind one
//! port.
//!
//! One device in each vault, the one its roster names, is the committer. It
//! orders every membership change into MLS commits. The vault's authority
//! key approves each action a commit performs: an admission, a removal, a
//! settings change, or naming another committer. Each change the committer
//! makes is an [`AuthorityInput`]: a queued admission or removal to settle,
//! with the authority's approval of exactly that action; a queued request
//! that can never apply, to decline; the due batch of key refreshes, which
//! need no approval; or an approved settings or committer change. The state
//! machine decides an input from the committer's session and its store
//! alone, entropy and clock included, so equal state and equal inputs give
//! equal decisions: the same signed commits, the same receipts, the same
//! log of commits in the store. [`apply`] makes a decision durable in one
//! store transaction, the MLS state, the archived commit and every receipt
//! together. The state machine never signs an approval: every approval
//! arrives in its input.
//!
//! The vault reaches the state machine only through [`AuthorityPort`]. Its
//! one adapter, [`SingleDevice`], decides and applies each input on this
//! device as it arrives. A replicated adapter orders inputs in a shared log
//! and applies each one on every replica through the same two functions.
//!
//! [`Committer`] is the committer's role itself: held only under a current
//! grant to the vault ([`crate::VaultAccess`] or [`crate::VaultAccessMut`]),
//! and only on the committer's device, as that grant's [`Role`] decides.
//! Every decision only the committer makes takes it, the state machine's
//! inputs and the catch-up of lagging members alike. A device holds the
//! authority key when its home's root derives it (`Vault::publish_owed`).
//! Approvals reach the committer, and the committer's approval requests
//! reach the authority, only through the vault itself
//! ([`crate::approvals`]): on a device holding both roles the same records
//! pass in process.
use crate::store::vault::{AuthorityRecord, CommitSource, CoordinatedCommit};
use crate::{
    membership_commit::StagedMembership, OwnerAction, Vault, VaultAccess, VaultAccessMut,
    VaultError,
};
use vor_core::{prune::PruneRecord, time::UnixSeconds, EpochId};
use vor_crypto::approvals::{
    Action, Admission, Approval, ApprovalRequest, AuthoritySigner, SettingsChange,
};
use vor_crypto::membership::{
    MembershipAction, MembershipReceipt, MembershipRequest, RejectionReason,
};
use vor_crypto::{
    membership::{KeyRefresh, MembershipRequestId, Removal, RemovalId},
    pairing::AccessRequestId,
    CryptoError, GroupSession, MembershipCommit,
};
use vor_ids::DeviceKey;

/// One change the vault asks its committer to make.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AuthorityInput {
    /// Settle one queued admission or removal under the authority's
    /// approval of exactly that action.
    Settle(Settleable, Approval),
    /// Decline one queued removal that can never apply, or recognise a
    /// request settled before. It commits nothing.
    Decline(Settleable),
    /// Decline every queued key refresh that can no longer apply and, an
    /// interval after the last refresh commit, commit the rest together
    /// with the committer's own, at `now`.
    Refresh { now: UnixSeconds },
    /// Make the settings change `approval` approves, with the prune
    /// records a new version limit calls for, signed by the authority on
    /// this device, written in the same transaction. A committer the
    /// approval reaches from elsewhere gets none: those prune records
    /// travel as records of their own.
    Settings {
        approval: Approval,
        prunes: Vec<PruneRecord>,
    },
    /// Name the committer `approval` names.
    Committer(Approval),
}

/// A queued request the committer settles on its own, one at a time. Key
/// refreshes settle only in the committer's refresh batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Settleable {
    Admission(AccessRequestId),
    Removal(RemovalId),
}

impl Settleable {
    fn request_id(self) -> MembershipRequestId {
        match self {
            Self::Admission(id) => MembershipRequestId::Admission(id),
            Self::Removal(id) => MembershipRequestId::Removal(id),
        }
    }
}

/// What the committer decided for one input, once it is durable.
#[derive(Clone, Debug)]
pub(crate) enum AuthorityOutput {
    /// A settled admission or removal; its receipt is in the store.
    Answered,
    /// A refresh batch, a settings change or a committer change, and the
    /// refresh receipts it settled.
    Committed {
        commit: Box<MembershipCommit>,
        receipts: Vec<MembershipReceipt>,
    },
    /// Refreshes declined with no commit; their receipts are stored.
    Declined,
    /// Nothing to change.
    Unchanged,
}

#[cfg(test)]
impl AuthorityOutput {
    /// Every receipt the input settled.
    pub(crate) fn receipts(&self) -> &[MembershipReceipt] {
        match self {
            Self::Committed { receipts, .. } => receipts,
            Self::Answered | Self::Declined | Self::Unchanged => &[],
        }
    }
}

/// A decision of the state machine, not yet durable. Only [`decide`] makes
/// one, and only [`apply`] stores it.
pub(crate) enum Decision {
    Unchanged,
    /// The request was settled earlier; its receipt is in the store.
    Settled,
    /// A removal that can never apply, declined by this receipt.
    Rejected(MembershipReceipt),
    /// Queued refreshes that can no longer apply, declined with no commit.
    Declined(Vec<MembershipReceipt>),
    Commit(Box<StagedCommit>),
}

/// A commit the committer made: its staged session, the commit with its
/// approvals, and what the commit settles.
pub(crate) struct StagedCommit {
    session: GroupSession,
    commit: MembershipCommit,
    settles: Settles,
}

/// What one commit settles with it.
enum Settles {
    Admission {
        request: vor_crypto::membership::MembershipRequest,
        receipt: MembershipReceipt,
        access: vor_core::vault::MemberAccess,
    },
    Removal {
        request: vor_crypto::membership::MembershipRequest,
        receipt: MembershipReceipt,
    },
    Refresh {
        receipts: Vec<MembershipReceipt>,
        now: UnixSeconds,
    },
    /// A settings or committer change, with the prunes a new limit writes.
    Governance { prunes: Vec<PruneRecord> },
}

/// The one way the vault reaches its committer: every input the committer
/// decides passes through here, under the committer's role.
pub(crate) trait AuthorityPort {
    /// Order `input` after every input decided before it, decide it, and
    /// make the decision durable on this device. What was decided.
    fn submit(
        &mut self,
        committer: &mut Committer<VaultAccessMut<'_>>,
        input: &AuthorityInput,
    ) -> Result<AuthorityOutput, VaultError>;
}

/// The committer as one device: each input is decided and applied on this
/// device as it arrives, in the order it arrives.
pub(crate) struct SingleDevice;

impl AuthorityPort for SingleDevice {
    fn submit(
        &mut self,
        committer: &mut Committer<VaultAccessMut<'_>>,
        input: &AuthorityInput,
    ) -> Result<AuthorityOutput, VaultError> {
        let decision = decide(&committer.read(), input)?;
        apply(committer, decision)
    }
}

/// This device's role as its vault's committer, held under the current
/// grant `G`. Only [`Role`] makes one.
pub(crate) struct Committer<G> {
    grant: G,
}

/// The role a current grant holds: the committer's, or a member's.
pub(crate) enum Role<G> {
    Committer(Committer<G>),
    Member(G),
}

/// How a device without the committer's role is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    /// The request waits in the membership queue for the committer.
    Queued,
    /// Only the vault owner's device does this.
    Owner(OwnerAction),
}

impl<G> Role<G> {
    /// The committer's role, or `refusal` on any other device.
    pub(crate) fn committer(self, refusal: Refusal) -> Result<Committer<G>, VaultError> {
        match self {
            Self::Committer(committer) => Ok(committer),
            Self::Member(_) => Err(match refusal {
                Refusal::Queued => VaultError::NotCommitter,
                Refusal::Owner(action) => VaultError::OwnerOnly(action),
            }),
        }
    }

    pub(crate) fn is_committer(&self) -> bool {
        matches!(self, Self::Committer(_))
    }
}

/// Whether `session`'s own device is its vault's committer: the one check
/// of the role.
pub(crate) fn holds_role(session: &GroupSession) -> bool {
    session.as_committer().is_ok()
}

impl VaultAccess<'_> {
    /// The role this grant holds.
    pub(crate) fn role(self) -> Role<Self> {
        if holds_role(&self.vault.session) {
            Role::Committer(Committer { grant: self })
        } else {
            Role::Member(self)
        }
    }
}

impl VaultAccessMut<'_> {
    /// The role this grant holds.
    pub(crate) fn role(self) -> Role<Self> {
        if holds_role(&self.vault.session) {
            Role::Committer(Committer { grant: self })
        } else {
            Role::Member(self)
        }
    }

    /// The committer's role for the commit carrying `approval`: the current
    /// committer's, or that of the device `approval` names in its place.
    pub(crate) fn named_by(self, approval: &Approval) -> Role<Self> {
        if self.vault.session.as_named_committer(approval).is_ok() {
            Role::Committer(Committer { grant: self })
        } else {
            Role::Member(self)
        }
    }
}

/// The vault authority's prune records of `pruned` in `entry`, each
/// revision with what it leaves behind, signed with the vault's authority
/// key `authority` as an approved plan is signed (`crate::approve`): the one
/// signing of a prune.
pub(crate) fn sign_prune(
    authority: &AuthoritySigner,
    entry: vor_core::vault::EntryId,
    pruned: Vec<(vor_core::vault::RevisionId, vor_core::vault::PrunedVersion)>,
) -> Result<Vec<PruneRecord>, VaultError> {
    if pruned.is_empty() {
        return Ok(Vec::new());
    }
    Ok(authority.sign_prune(entry, pruned)?)
}

impl<'a> Committer<VaultAccess<'a>> {
    /// The grant this role is held under.
    pub(crate) fn access(&self) -> VaultAccess<'a> {
        self.grant
    }

    fn vault(&self) -> &'a Vault {
        self.grant.vault
    }

    fn crypto(&self) -> Result<vor_crypto::Committer<&'a GroupSession>, VaultError> {
        Ok(self.vault().session.as_committer()?)
    }

    /// A new invitation to the vault at its own `address`.
    pub(crate) fn invitation(
        &self,
        address: vor_ids::OnionAddress,
    ) -> Result<vor_crypto::pairing::Invitation, VaultError> {
        Ok(self.crypto()?.create_invitation(address)?)
    }

    /// The grant the committer signs for an admitted `request`.
    pub(crate) fn sign_access_grant(
        &self,
        request: &vor_crypto::pairing::SignedAccessRequest,
        transition: &vor_crypto::membership::MembershipTransition,
    ) -> Result<vor_crypto::pairing::SignedAccessGrant, VaultError> {
        Ok(self.crypto()?.sign_access_grant(request, transition)?)
    }

    /// Whether the committer's attestation of a commit leaving `epoch`
    /// shows this state overtaken: the epoch is this device's own or later,
    /// so another copy of this device committed past it.
    pub(crate) fn overtaken_at(&self, epoch: EpochId) -> bool {
        epoch >= self.vault().session.epoch()
    }

    /// The highest epoch lagging member `device` proved, while the
    /// committer keeps it on the catch-up record.
    pub(crate) fn lagging_floor(&self, device: DeviceKey) -> Result<Option<EpochId>, VaultError> {
        let vault = self.vault();
        Ok(vault
            .store
            .lagging_member(device)?
            .map(|member| member.floor())
            .filter(|floor| *floor < vault.session.epoch()))
    }

    /// The epoch the committer recorded `device` as having proved, or its
    /// own epoch when it keeps no record of the device lagging.
    fn proved_floor(&self, device: DeviceKey) -> Result<EpochId, VaultError> {
        Ok(self
            .lagging_floor(device)?
            .unwrap_or(self.vault().session.epoch()))
    }

    /// Where a catch-up with `device` starts: the epoch it proved, or an
    /// earlier epoch `named` in its hello at which the device was a member.
    /// A copy whose twin proved later epochs, or a restored backup, holds
    /// only that earlier epoch, and every commit after it carries only what
    /// the device held then. A device it reaches through those commits that
    /// refreshes its leaf with a proposal it never queued ends it as a copy
    /// (`refreshes_another_copy`).
    pub(crate) fn catch_up_start(
        &self,
        device: DeviceKey,
        named: EpochId,
    ) -> Result<EpochId, VaultError> {
        let floor = self.proved_floor(device)?;
        Ok(
            if named < floor && self.vault().session.was_member_at(device, named) {
                named
            } else {
                floor
            },
        )
    }

    /// The epoch an admitted member proves it holds, with the committer's
    /// own: a peer meeting matched the current fingerprint, and a member
    /// behind proves its epoch only with that epoch's retained fingerprint.
    /// A bare epoch number proves nothing.
    pub(crate) fn proof(
        &self,
        admission: &vor_crypto::connection::Admission,
    ) -> Result<Option<(EpochId, EpochId)>, VaultError> {
        use vor_crypto::connection::{Behind, Meeting};
        let vault = self.vault();
        let proved = match admission.meeting() {
            Meeting::Peers => true,
            Meeting::CatchUp(Behind::Peer) => vault
                .store
                .retained_epoch(admission.epoch())?
                .is_some_and(|retained| admission.proves(&retained)),
            Meeting::CatchUp(Behind::Local) => false,
        };
        Ok(proved.then(|| (admission.epoch(), vault.session.epoch())))
    }

    /// The commit after `after` for member `device`, if the member's proved
    /// floor allows it. A member applies the commit `j → j+1` only from `j`,
    /// and only the committer sends commits, so a member is never more than
    /// one commit past the floor recorded here. `None` once the member is
    /// current or until it proves the epoch named by `after`.
    pub(crate) fn catch_up_commit(
        &self,
        device: DeviceKey,
        after: EpochId,
    ) -> Result<Option<CatchUp>, VaultError> {
        let Some(next) = after.next() else {
            return Ok(None);
        };
        if next > self.vault().session.epoch() || after > self.proved_floor(device)? {
            return Ok(None);
        }
        Ok(Some(match self.vault().store.membership_commit(next)? {
            Some(commit) => CatchUp::Commit(Box::new(commit)),
            None => CatchUp::Missing(next),
        }))
    }

    /// The one decision that a queued `removal` can never apply.
    fn removal_rejection(&self, removal: Removal) -> Option<RejectionReason> {
        let session = &self.vault().session;
        if !session.contains_device(removal.requester()) {
            return Some(RejectionReason::RequesterNotMember);
        }
        session.removal_target_rejection(removal.target())
    }

    /// What this committer asks the authority to approve: the action of each
    /// request it holds, every admission its invitations hold and every
    /// queued removal that can apply, with its signed request for each one
    /// this device does not carry yet; and every queued removal that can
    /// never apply, which it declines without an approval.
    fn asks(&self) -> Result<Asks, VaultError> {
        let vault = self.vault();
        let crypto = self.crypto()?;
        let group = vault.session.group_id();
        let committer = vault.session.committer();
        let mut asks = Asks::default();
        for state in vault.store.access_requests(committer)? {
            let (vor_crypto::pairing::AccessRequestState::AwaitingVerification(request)
            | vor_crypto::pairing::AccessRequestState::ApprovedQueued(request)) = state
            else {
                continue;
            };
            let Some(crate::store::vault::InvitationRow::Claimed(claimed)) = vault
                .store
                .invitation(request.invitation().id(), committer)?
            else {
                continue;
            };
            let Ok(verified) = vault.verified_request(&vault.session, &request) else {
                continue;
            };
            let access = vault.invited_access(request.id())?;
            let asked =
                ApprovalRequest::new(group, Action::Admit(Admission::of(&verified, access)));
            if asks.hold(&vault.store, &asked)? {
                asks.signed
                    .push(crypto.ask_admission(&verified, claimed.invitation(), access)?);
            }
        }
        for request in vault.store.pending_membership()? {
            let Some(removal) = request.removal() else {
                continue;
            };
            if self.removal_rejection(removal).is_some() {
                asks.declined.push(removal.id());
                continue;
            }
            let asked = ApprovalRequest::new(group, vault.session.removal_of(removal.target())?);
            if asks.hold(&vault.store, &asked)? {
                asks.signed.push(crypto.ask_removal(&removal)?);
            }
        }
        Ok(asks)
    }

    /// The access request `admission` approves, as this committer holds it:
    /// verified against its invitation, at that invitation's access. `None`
    /// when this committer holds no such request, or holds it with another
    /// device, code or access.
    fn admission_of(
        &self,
        admission: Admission,
    ) -> Result<Option<vor_crypto::pairing::SignedAccessRequest>, VaultError> {
        use vor_crypto::pairing::AccessRequestState;
        let vault = self.vault();
        let request = match vault
            .store
            .access_request(admission.request, vault.session.committer())?
        {
            Some(
                AccessRequestState::AwaitingVerification(request)
                | AccessRequestState::ApprovedQueued(request),
            ) => request,
            Some(AccessRequestState::Granted { .. }) | None => return Ok(None),
        };
        let Ok(verified) = vault.verified_request(&vault.session, &request) else {
            return Ok(None);
        };
        let held = Admission::of(&verified, vault.invited_access(request.id())?);
        Ok((held == admission).then_some(request))
    }
}

/// What the committer asks the authority, as [`Committer::asks`] finds it.
#[derive(Default)]
struct Asks {
    /// The encoded approval request of every request it holds.
    held: std::collections::BTreeSet<Vec<u8>>,
    /// A signed request for each one this device does not carry yet.
    signed: Vec<vor_crypto::approvals::SignedApprovalRequest>,
    /// The queued removals that can never apply.
    declined: Vec<RemovalId>,
}

impl Asks {
    /// Count `asked` as held; whether it still needs its signed request.
    fn hold(
        &mut self,
        store: &crate::store::vault::EntryStore,
        asked: &ApprovalRequest,
    ) -> Result<bool, VaultError> {
        self.held.insert(asked.encode());
        Ok(!store.holds_request(asked)?)
    }
}

impl Committer<VaultAccessMut<'_>> {
    /// The role under a read grant, for the committer's decisions.
    pub(crate) fn read(&self) -> Committer<VaultAccess<'_>> {
        Committer {
            grant: self.grant.read(),
        }
    }

    /// The vault this role changes.
    pub(crate) fn vault(&mut self) -> &mut Vault {
        &mut *self.grant.vault
    }

    /// Have the committer decide `input`, durably, through this device's
    /// port: on the committer's device, the device itself.
    pub(crate) fn submit(&mut self, input: &AuthorityInput) -> Result<AuthorityOutput, VaultError> {
        SingleDevice.submit(self, input)
    }

    /// Ask the authority, through the vault, to approve every request this
    /// committer holds, each once, and decline every queued removal that can
    /// never apply. The record of a request it no longer holds leaves this
    /// device.
    pub(crate) fn ask_for_approvals(&mut self, now: UnixSeconds) -> Result<(), VaultError> {
        let Asks {
            held,
            signed,
            declined,
        } = self.read().asks()?;
        for removal in declined {
            self.submit(&AuthorityInput::Decline(Settleable::Removal(removal)))?;
        }
        let lapsed: Vec<_> = self
            .grant
            .vault
            .store
            .authority_records()?
            .into_iter()
            .filter_map(|(key, record)| match record {
                AuthorityRecord::Request(signed) if !held.contains(&signed.request().encode()) => {
                    Some(key)
                }
                AuthorityRecord::Request(_)
                | AuthorityRecord::Approval(_)
                | AuthorityRecord::Lag(_)
                | AuthorityRecord::PruneAsk(_) => None,
            })
            .collect();
        self.grant.vault.store.forget_records(&lapsed, now)?;
        for request in signed {
            self.grant
                .vault
                .store
                .keep_record(&AuthorityRecord::Request(request), now)?;
        }
        Ok(())
    }

    /// Apply `approval` once, through this device's port, when this
    /// committer holds what it approves: an access request it holds is
    /// queued and settled, a removal settles the queued request of that
    /// removal or the committer's own, and a settings or committer change
    /// is made. An approval of nothing this committer holds, or one the
    /// state machine refuses, changes nothing.
    pub(crate) fn apply_approval(
        &mut self,
        approval: &Approval,
        prunes: &[PruneRecord],
    ) -> Result<(), VaultError> {
        let input = match approval.action() {
            Action::Admit(admission) => {
                let Some(request) = self.read().admission_of(admission)? else {
                    return Ok(());
                };
                let committer = self.grant.vault.session.committer();
                self.grant
                    .vault
                    .store
                    .queue_admission(&MembershipRequest::new(
                        committer,
                        MembershipAction::Add(request),
                    ))?;
                AuthorityInput::Settle(Settleable::Admission(admission.request), *approval)
            }
            Action::Remove { device, .. } => {
                AuthorityInput::Settle(Settleable::Removal(self.removal_of(device)?), *approval)
            }
            Action::Settings { .. } => AuthorityInput::Settings {
                approval: *approval,
                prunes: prunes.to_vec(),
            },
            Action::Committer { .. } => AuthorityInput::Committer(*approval),
        };
        match self.submit(&input) {
            Ok(_)
            | Err(VaultError::Crypto(CryptoError::InvalidApproval | CryptoError::NotCommitter)) => {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// The queued removal of `device` an approval of its removal settles:
    /// the committer's own request, else a member's, else the committer's
    /// own queued now. Any other request for `device` is declined once the
    /// removal applies.
    fn removal_of(&mut self, device: DeviceKey) -> Result<RemovalId, VaultError> {
        let committer = self.grant.vault.session.committer();
        let queued: Vec<_> = self
            .grant
            .vault
            .store
            .pending_membership()?
            .into_iter()
            .filter_map(|request| {
                request
                    .removal()
                    .filter(|removal| removal.target() == device)
            })
            .collect();
        if let Some(removal) = queued
            .iter()
            .find(|removal| removal.requester() == committer)
            .or_else(|| queued.first())
        {
            return Ok(removal.id());
        }
        self.grant.queue_removal(device)
    }
}

/// The next commit a lagging member takes.
pub(crate) enum CatchUp {
    Commit(Box<MembershipCommit>),
    /// The store holds no commit entering this epoch.
    Missing(EpochId),
}

/// The state machine's decision on `input`, from the committer's session
/// and its store alone. Nothing is written.
pub(crate) fn decide(
    committer: &Committer<VaultAccess<'_>>,
    input: &AuthorityInput,
) -> Result<Decision, VaultError> {
    match input {
        AuthorityInput::Settle(request, approval) => settle(committer, *request, Some(approval)),
        AuthorityInput::Decline(request) => settle(committer, *request, None),
        AuthorityInput::Refresh { now } => refresh(committer, *now),
        AuthorityInput::Settings { approval, prunes } => settings(committer, approval, prunes),
        AuthorityInput::Committer(approval) => {
            let mut staged = committer.vault().stage_session()?;
            let commit = MembershipCommit::decode(
                &staged
                    .as_named_committer_mut(approval)?
                    .name_committer(approval)?,
            )?;
            Ok(Decision::Commit(Box::new(StagedCommit {
                session: staged,
                commit,
                settles: Settles::Governance { prunes: Vec::new() },
            })))
        }
    }
}

/// Make `decision` durable: the MLS state, the archived commit and every
/// receipt in one store transaction. A request that already has a receipt
/// fails that write, and a failed write leaves the previous state.
pub(crate) fn apply(
    committer: &mut Committer<VaultAccessMut<'_>>,
    decision: Decision,
) -> Result<AuthorityOutput, VaultError> {
    Ok(match decision {
        Decision::Unchanged => AuthorityOutput::Unchanged,
        Decision::Settled => AuthorityOutput::Answered,
        Decision::Rejected(receipt) => {
            committer.vault().store.complete_membership(&receipt)?;
            AuthorityOutput::Answered
        }
        Decision::Declined(receipts) => {
            committer.vault().store.decline_refreshes(&receipts)?;
            AuthorityOutput::Declined
        }
        Decision::Commit(staged) => {
            let StagedCommit {
                session,
                commit,
                settles,
            } = *staged;
            let source = match &settles {
                Settles::Admission {
                    request,
                    receipt,
                    access,
                } => CommitSource::Coordinated(CoordinatedCommit::add(request, receipt, *access)?),
                Settles::Removal { request, receipt } => {
                    CommitSource::Coordinated(CoordinatedCommit::remove(request, receipt)?)
                }
                Settles::Refresh { receipts, now } => CommitSource::Refresh {
                    commit: &commit,
                    receipts,
                    now: *now,
                },
                Settles::Governance { prunes } => CommitSource::Governance {
                    commit: &commit,
                    prunes,
                    now: committer.vault().session.provider().unix_seconds()?,
                },
            };
            let stage = StagedMembership::committer(&committer.read(), session, source);
            committer.vault().commit_staged(stage)?;
            let commit = Box::new(commit);
            match settles {
                Settles::Admission { .. } | Settles::Removal { .. } => AuthorityOutput::Answered,
                Settles::Refresh { receipts, .. } => {
                    AuthorityOutput::Committed { commit, receipts }
                }
                Settles::Governance { .. } => AuthorityOutput::Committed {
                    commit,
                    receipts: Vec::new(),
                },
            }
        }
    })
}

/// A stored request whose action is not the kind its id names.
fn mismatched_request() -> VaultError {
    crate::store::StoreError::Corrupt {
        table: crate::store::Table::MembershipRequests,
        column: crate::store::Column::Encoded,
    }
    .into()
}

/// `approval`, when it approves exactly `expected` in this vault.
fn approving(approval: Option<&Approval>, expected: Action) -> Result<&Approval, VaultError> {
    approval
        .filter(|approval| approval.action() == expected)
        .ok_or(VaultError::Crypto(CryptoError::InvalidApproval))
}

/// Settle queued `request`: its receipt when it was settled before, a
/// rejection when it is a removal that can never apply, and otherwise the
/// commit performing it under `approval`, which must approve exactly it.
fn settle(
    committer: &Committer<VaultAccess<'_>>,
    request: Settleable,
    approval: Option<&Approval>,
) -> Result<Decision, VaultError> {
    let vault = committer.vault();
    let (queued, existing) = vault.store.membership_request(&request.request_id())?;
    if existing.is_some() {
        return Ok(Decision::Settled);
    }
    // MLS signs each commit under the epoch it leaves, so offline members
    // verify it before advancing.
    let (staged, commit, settles) = match request {
        Settleable::Removal(_) => {
            let removal = queued.removal().ok_or_else(mismatched_request)?;
            if let Some(reason) = committer.removal_rejection(removal) {
                return Ok(Decision::Rejected(removal.rejected(vault.epoch(), reason)));
            }
            let approval = approving(approval, vault.session.removal_of(removal.target())?)?;
            let mut staged = vault.stage_session()?;
            let commit =
                MembershipCommit::decode(&staged.as_committer_mut()?.remove_member(approval)?)?;
            let receipt = removal
                .applied(commit.clone())
                .map_err(|_| VaultError::Invalid)?;
            (
                staged,
                commit,
                Settles::Removal {
                    request: queued,
                    receipt,
                },
            )
        }
        Settleable::Admission(id) => {
            let MembershipAction::Add(asked) = queued.action() else {
                return Err(mismatched_request());
            };
            if !vault.session.contains_device(queued.requester()) {
                return Err(VaultError::Invalid);
            }
            let mut staged = vault.stage_session()?;
            let access = vault.invited_access(id)?;
            let verified = vault.verified_request(&staged, asked)?;
            let approval = approving(approval, Action::Admit(Admission::of(&verified, access)))?;
            let outcome = staged
                .as_committer_mut()?
                .add_access_request(&verified, approval)?;
            let commit = MembershipCommit::decode(outcome.commit())?;
            let carry = vault.carry_for(&staged, verified.device())?;
            let receipt = MembershipReceipt::admitted(
                asked,
                commit.clone(),
                outcome.welcome().clone(),
                carry,
            )
            .map_err(|_| VaultError::Invalid)?;
            (
                staged,
                commit,
                Settles::Admission {
                    request: queued,
                    receipt,
                    access,
                },
            )
        }
    };
    Ok(Decision::Commit(Box::new(StagedCommit {
        session: staged,
        commit,
        settles,
    })))
}

fn refresh(
    committer: &Committer<VaultAccess<'_>>,
    now: UnixSeconds,
) -> Result<Decision, VaultError> {
    let vault = committer.vault();
    let epoch = vault.epoch();
    let mut applicable = Vec::new();
    let mut receipts = Vec::new();
    for request in vault.store.pending_membership()? {
        let Some(refresh) = request.refresh() else {
            continue;
        };
        match vault
            .session
            .refresh_standing(refresh.requester(), refresh.proposal())
        {
            Ok(()) => applicable.push(refresh),
            Err(refusal) => receipts.push(refresh.rejected(epoch, refusal)),
        }
    }
    if !vault.refresh_due(now)? {
        return Ok(Decision::Declined(receipts));
    }
    let mut staged = vault.stage_session()?;
    let offered: Vec<(DeviceKey, KeyRefresh)> = applicable
        .iter()
        .map(|refresh| (refresh.requester(), refresh.proposal().clone()))
        .collect();
    let batch = staged.as_committer_mut()?.commit_refreshes(&offered)?;
    let commit = MembershipCommit::decode(batch.commit())?;
    for (refresh, decision) in applicable.iter().zip(batch.decisions()) {
        receipts.push(match decision {
            Ok(()) => refresh
                .applied(commit.clone())
                .map_err(|_| VaultError::Invalid)?,
            Err(refusal) => refresh.rejected(epoch, *refusal),
        });
    }
    Ok(Decision::Commit(Box::new(StagedCommit {
        session: staged,
        commit,
        settles: Settles::Refresh { receipts, now },
    })))
}

/// The settings change `approval` approves. A change to the settings the
/// vault already has changes nothing.
fn settings(
    committer: &Committer<VaultAccess<'_>>,
    approval: &Approval,
    prunes: &[PruneRecord],
) -> Result<Decision, VaultError> {
    let vault = committer.vault();
    let Action::Settings { change, .. } = approval.action() else {
        return Err(CryptoError::InvalidApproval.into());
    };
    let unchanged = match change {
        SettingsChange::VersionLimit(limit) => vault.session.version_limit() == limit,
        SettingsChange::OnionRetention(retention) => vault.session.onion_retention() == retention,
        SettingsChange::Retention(retention) => vault.session.retention() == retention,
    };
    if unchanged {
        return Ok(Decision::Unchanged);
    }
    let mut staged = vault.stage_session()?;
    let commit = MembershipCommit::decode(&staged.as_committer_mut()?.change_settings(approval)?)?;
    Ok(Decision::Commit(Box::new(StagedCommit {
        session: staged,
        commit,
        settles: Settles::Governance {
            prunes: prunes.to_vec(),
        },
    })))
}

#[cfg(test)]
mod tests;
