//! Authenticated transport operations. The connection state machine and core
//! mutation path are independent of sockets, task scheduling, and timeouts.
use crate::authority::{Refusal, Role};
use crate::store::vault::InvitationStanding;
use crate::{
    transfer::{TransferCursor, TransferError, TransferStep},
    Vault, VaultAccess, VaultError,
};
use vor_crypto::connection::{
    AcknowledgementDigest, Admission, AuthenticatedPeer, Behind, ConnectionError, Hello,
    JoinAdmission, Meeting, MemberHello, SignedConnectionAcknowledgement,
};
use vor_crypto::device::Contact;
use vor_crypto::kem::KemSecret;
use vor_crypto::noise::{Accepted, NoiseKey, NoisePublic};
use vor_ids::{DeviceKey, GroupId};
pub mod channel;
pub mod frame;
mod handshake;
mod inventory;
pub use crate::store::vault::AuthorityRecord;
pub use frame::{FrameError, Payload, PeerFrame};
pub use handshake::{initiate_join, Connection, Dialing, JoinDialing, Responded};
pub use inventory::{EntryAvailability, InventoryAgreement};
pub(crate) use inventory::{EntryDelivery, PreparedEntry, PreparedInventory};

#[derive(Debug, thiserror::Error)]
pub enum PeerError {
    #[error(transparent)]
    Authentication(#[from] ConnectionError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Transfer(#[from] TransferError),
    #[error("invalid vault connection frame or protocol order")]
    Protocol,
    #[error("vault membership changed during the exchange")]
    MembershipChanged,
    #[error("the peer sent more frames than its window while leaving the replies unread")]
    RepliesOwed,
    #[error("the member dialed again inside its pace window")]
    Paced,
    /// Scheduling exhaustion, not evidence of misconduct. A later round can
    /// resume from the last acknowledged snapshot cursor.
    #[error("the exchange yielded after frames without transfer progress")]
    Yielded,
}

/// What an answered first message turned out to be.
#[derive(Debug)]
pub(crate) enum Arrived {
    /// An admitted member.
    Member(Box<Admission>),
    Join(JoinAdmission),
}

/// What one frame from a peer asks of this device, for the per-frame check.
#[derive(Clone, Copy)]
pub(crate) enum Frame<'a> {
    /// Ingest the payload of a `Data` frame.
    Data(&'a Payload),
    /// Answer an entry query.
    EntryQuery,
    /// Bytes sealed inside the channel that decode to no frame.
    Undecodable,
}

/// Per-peer export scope. Fields and variants are private: a cursor for one
/// meeting cannot be converted into another's by an adapter.
#[derive(Clone, Debug)]
pub(crate) struct PeerTransferCursor {
    source: DeviceKey,
    group: GroupId,
    recipient: DeviceKey,
    phase: PeerTransferPhase,
}

impl PeerTransferCursor {
    fn authorize(&self, vault: &Vault, peer: &AuthenticatedPeer) -> Result<(), PeerError> {
        vault.session.authorize_connection(peer)?;
        if self.source != vault.access()?.device
            || self.group != vault.session.group_id()
            || self.recipient != peer.device()
        {
            return Err(ConnectionError::Unauthorized.into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
enum PeerTransferPhase {
    /// Peers at one epoch: the full sweep.
    Current(TransferCursor),
    /// The committer resumes after the last epoch this cursor proved.
    CatchUp { after: vor_core::EpochId },
    /// This device is behind the committer it met: it exports nothing.
    Behind,
}

#[derive(Debug)]
pub(crate) enum PeerTransferStep {
    Compare(PreparedInventory),
    Offer(PreparedEntry),
    Send {
        payload: Payload,
        next: PeerTransferCursor,
    },
    Complete,
    /// This meeting carried membership only; reconnect at the new epoch.
    Retry,
}

impl Vault {
    /// The one permission check of every frame that carries vault content,
    /// decided by the admitted connection's authenticated peer and the live
    /// roster alone. The connection still holds (`authorize_connection`), and
    /// the meeting and the peer's role allow the frame: between peers at one
    /// epoch, entries from a current writer, each under its own author's
    /// signature checked as it decoded, a membership request only from the
    /// device it names as its requester, receipts only from the membership
    /// committer, authority records from any member, since each carries the
    /// signature it is checked by, and entry queries; to a member catching
    /// up, commits only
    /// from the committer, under their own MLS signature. Every path that
    /// ingests or answers a peer's frame calls this first, and a sweep calls
    /// it for bytes that decode to no frame: junk, an entry under a
    /// signature its author did not make, a request naming no device. A
    /// frame no honest client sends counts against the peer (`evidence`); a
    /// frame the meeting does not allow, which honest peers send in a race,
    /// is refused without counting.
    pub(crate) fn authorize_peer_frame(
        &mut self,
        peer: &AuthenticatedPeer,
        frame: Frame<'_>,
    ) -> Result<(), PeerError> {
        use crate::evidence::Refusal as Evidence;
        self.session.authorize_connection(peer)?;
        let sender = peer.device();
        let from_committer = sender == self.session.committer();
        // A member behind takes commits from the member ahead that serves
        // it, which the committer named in place of its own committer may
        // be; each commit passes the approval policy as it applies.
        let catching_up = peer.meeting() == Meeting::CatchUp(Behind::Local);
        let refusal = match frame {
            Frame::Data(Payload::MembershipReceipt(_)) if !from_committer => {
                Some((Evidence::MembershipChange, VaultError::NotCommitter))
            }
            Frame::Data(Payload::MembershipCommit(_)) if !from_committer && !catching_up => {
                Some((Evidence::MembershipChange, VaultError::NotCommitter))
            }
            Frame::Data(Payload::MembershipRequest(request))
                if request.requester() != sender
                    || matches!(
                        request.action(),
                        vor_crypto::membership::MembershipAction::Add(_)
                    ) =>
            {
                Some((Evidence::ForeignRequest, VaultError::Invalid))
            }
            Frame::Data(Payload::Entry(_) | Payload::Prune(_) | Payload::Grant(_)) => {
                if self.session.relays(sender) {
                    None
                } else {
                    Some((Evidence::Forged, VaultError::ReadOnly))
                }
            }
            Frame::Undecodable => Some((Evidence::Forged, VaultError::Invalid)),
            Frame::Data(_) | Frame::EntryQuery => None,
        };
        if let Some((refusal, error)) = refusal {
            return Err(self.refuse(sender, refusal, error).into());
        }
        let allowed = matches!(
            (peer.meeting(), frame),
            (
                Meeting::Peers,
                Frame::EntryQuery
                    | Frame::Data(
                        Payload::Entry(_)
                            | Payload::Prune(_)
                            | Payload::Grant(_)
                            | Payload::MembershipRequest(_)
                            | Payload::MembershipReceipt(_)
                            | Payload::Authority(_)
                    )
            ) | (
                Meeting::CatchUp(Behind::Local),
                Frame::Data(Payload::MembershipCommit(_))
            )
        );
        if !allowed {
            return Err(VaultError::Invalid.into());
        }
        Ok(())
    }

    pub(crate) fn acknowledge_peer<D: AcknowledgementDigest>(
        &self,
        peer: &AuthenticatedPeer,
        digest: &D,
    ) -> Result<SignedConnectionAcknowledgement, ConnectionError> {
        self.session.acknowledge_connection(peer, digest)
    }
    pub(crate) fn verify_peer_acknowledgement<D: AcknowledgementDigest>(
        &self,
        peer: &AuthenticatedPeer,
        digest: &D,
        acknowledgement: &SignedConnectionAcknowledgement,
    ) -> Result<(), ConnectionError> {
        self.session
            .verify_connection_acknowledgement(peer, digest, acknowledgement)
            .map(|_| ())
    }
    /// This device's Noise static key for this vault, derived from the master
    /// key and never stored. It changes only with the vault or the device.
    #[must_use]
    pub(crate) fn noise_key(&self) -> &NoiseKey {
        self.secrets.noise()
    }

    /// This device's static ML-KEM-768 key for this vault, derived like its
    /// Noise key; members encapsulate their first message's pre-shared key
    /// to it.
    #[must_use]
    pub(crate) fn kem_key(&self) -> &KemSecret {
        self.secrets.kem()
    }

    /// The pre-shared key of first messages at invitation `id`'s address.
    /// An invitation the owner no longer keeps answers nothing.
    pub(crate) fn invitation_psk(
        &self,
        id: vor_crypto::pairing::InvitationId,
    ) -> Result<vor_crypto::noise::InvitationPsk, PeerError> {
        self.store
            .invitation_psk(id)
            .map_err(VaultError::from)?
            .ok_or(PeerError::Protocol)
    }

    /// Handshake entropy from the vault's controlled provider.
    pub(crate) fn random_seed(&self) -> Result<[u8; 32], VaultError> {
        Ok(self.session.provider().random_array()?)
    }

    /// This device's typed hello: its device, epoch, membership fingerprint,
    /// and what it holds of the committer's signatures (`frozen`).
    pub(crate) fn member_hello(&self) -> Result<Vec<u8>, PeerError> {
        Ok(self.session.member_hello(&self.hello_evidence()?)?)
    }

    /// Read `hello` for evidence of a split, then admit it: once membership
    /// froze, only peers at one epoch with one history meet.
    fn admit_member(
        &mut self,
        hello: &MemberHello,
        remote: NoisePublic,
        expected: Option<DeviceKey>,
    ) -> Result<Admission, PeerError> {
        self.examine(hello)?;
        let admission = self.session.admit(hello, remote, expected);
        let apart = match &admission {
            Ok(admission) => admission.meeting() != Meeting::Peers,
            Err(error) => matches!(error, ConnectionError::Fork),
        };
        if apart && self.frozen()?.is_some() {
            return Err(VaultError::MembershipFrozen.into());
        }
        Ok(admission?)
    }

    /// Admit the responder this device dialed at `contact`, whose Noise key
    /// the handshake proved.
    pub(crate) fn admit(
        &mut self,
        hello: &MemberHello,
        contact: &Contact,
    ) -> Result<Admission, PeerError> {
        let admission = self.admit_member(hello, contact.noise(), Some(contact.device()))?;
        let meeting = self
            .generation_of(contact)?
            .map(|generation| (crate::store::vault::Met::Dialed, generation));
        self.admitted(&admission, meeting)?;
        Ok(admission)
    }

    /// The single responder check, made before anything is sent: a first
    /// message from a member on an epoch service, or on an invitation service
    /// from the device that invitation admitted, or a joiner naming the
    /// invitation whose service it arrived on. A caller failing it receives
    /// no reply. Only this device can read a first message, and only its
    /// sender can finish the handshake, so what is done here is what that
    /// sender could ask for anew. A member is paced (`pacing`) straight
    /// after it proved who it is: a connection inside its window gets no
    /// reply.
    pub(crate) fn answer(
        &mut self,
        payload: &[u8],
        arrival: &Accepted,
        served: crate::plan::Served,
        now: std::time::Instant,
    ) -> Result<Arrived, PeerError> {
        use crate::plan::Served;
        match Hello::decode(payload)? {
            Hello::Join(hello) if served != Served::Invitation(hello.invitation()) => {
                Err(ConnectionError::Unauthorized.into())
            }
            Hello::Member(hello) => {
                let admission = self.admit_member(&hello, arrival.remote(), None)?;
                self.pace(&admission, now)?;
                let meeting = match served {
                    Served::Generation(generation) => {
                        Some((crate::store::vault::Met::Admitted, generation))
                    }
                    Served::Invitation(invitation) => {
                        self.invitation_admits(invitation, &admission)?;
                        None
                    }
                };
                // At any of this device's generation addresses the joiner
                // proved it no longer needs its invitation's: both keep that
                // generation until they meet in a later one.
                if meeting.is_some() {
                    self.finish_invitation_of(&admission)?;
                }
                self.admitted(&admission, meeting)?;
                Ok(Arrived::Member(Box::new(admission)))
            }
            Hello::Join(hello) => {
                let admission = self.session.admit_join(&hello)?;
                if self.access()?.invitation_standing(&admission)?.is_none() {
                    return Err(ConnectionError::Unauthorized.into());
                }
                Ok(Arrived::Join(admission))
            }
        }
    }

    /// Accept `admission` in its member's pace window at `now`, held for
    /// the shortest window of this vault's size, or refuse it.
    fn pace(&mut self, admission: &Admission, now: std::time::Instant) -> Result<(), PeerError> {
        let epochs = crate::pacing::Epochs {
            local: self.epoch(),
            peer: admission.epoch(),
        };
        let held = crate::pacing::Pace::of(self.session.roster().devices().len()).held();
        self.pacing
            .responder
            .accept(admission.device(), epochs, now, held)
            .map_err(|crate::pacing::Paced| PeerError::Paced)
    }

    /// The owner's reply hello to an answered joiner.
    pub(crate) fn join_reply(&self, admission: &JoinAdmission) -> Result<Vec<u8>, PeerError> {
        Ok(self.session.join_reply(admission)?)
    }

    /// Serve the access request of an answered joiner. It must carry the
    /// invitation the joiner named in its hello. The request that claimed an
    /// invitation which ended before admission hears only that it ended.
    ///
    /// # Errors
    /// Rejects a request for another invitation, invalid admission, or a caller
    /// without committer access. Propagates invitation storage, request validation,
    /// and approval polling errors.
    pub fn answer_access(
        &mut self,
        admission: &JoinAdmission,
        request: &vor_crypto::pairing::SignedAccessRequest,
    ) -> Result<crate::pairing::AccessPoll, PeerError> {
        if request.invitation().id() != admission.invitation() {
            return Err(ConnectionError::Unauthorized.into());
        }
        let access = self.access_mut()?;
        let standing = access.read().invitation_standing(admission)?;
        match standing {
            Some(InvitationStanding::Answerable) => Ok(access
                .role()
                .committer(Refusal::Queued)?
                .poll_access(request)?),
            Some(InvitationStanding::Ended(ended)) if ended == request.id() => {
                Ok(crate::pairing::AccessPoll::Ended)
            }
            Some(InvitationStanding::Ended(_)) | None => Err(ConnectionError::Unauthorized.into()),
        }
    }

    /// A member hello on the service of `invitation` is answered only from
    /// the device that invitation admitted, at the epoch it joined or later:
    /// its first syncs, while the owner's address at that epoch may not be
    /// up yet. The address is that device's alone and already known to it.
    fn invitation_admits(
        &self,
        invitation: vor_crypto::pairing::InvitationId,
        admission: &Admission,
    ) -> Result<(), PeerError> {
        match self
            .store
            .invitation_member(invitation)
            .map_err(VaultError::from)?
        {
            Some((device, joined))
                if device == admission.device() && admission.epoch() >= joined =>
            {
                Ok(())
            }
            _ => Err(ConnectionError::Unauthorized.into()),
        }
    }

    /// A member admitted at an epoch address proved it holds its grant and
    /// reached that address, which finishes the invitation that admitted it.
    fn finish_invitation_of(&mut self, admission: &Admission) -> Result<(), PeerError> {
        if self
            .store
            .finish_invitation(admission.device())
            .map_err(VaultError::from)?
        {
            self.services_changed();
        }
        Ok(())
    }

    /// Record one admission durably, in one write: where the two devices
    /// met (`meeting`, the generation of the address the stream crossed),
    /// and on the committer the epoch the member proved, which raises its
    /// floor. A session advertises only an epoch it committed durably. The
    /// vault's data keys are settled first, so the exchange carries every
    /// grant owed.
    fn admitted(
        &mut self,
        admission: &Admission,
        meeting: Option<(
            crate::store::vault::Met,
            vor_crypto::addresses::GenerationId,
        )>,
    ) -> Result<(), PeerError> {
        self.settle_keys()?;
        let proof = match self.access()?.role() {
            Role::Committer(committer) => committer.proof(admission)?,
            Role::Member(_) => None,
        };
        let meeting = meeting.map(|(met, generation)| (met, generation.started_at()));
        if self
            .store
            .admitted(admission.device(), meeting, proof)
            .map_err(VaultError::from)?
        {
            self.services_changed();
        }
        Ok(())
    }

    pub(crate) fn begin_peer_transfer(
        &self,
        peer: &AuthenticatedPeer,
    ) -> Result<PeerTransferCursor, PeerError> {
        self.session.authorize_connection(peer)?;
        let access = self.access()?;
        let source = access.device;
        let phase = match peer.meeting() {
            Meeting::Peers => PeerTransferPhase::Current(access.begin_transfer()?),
            Meeting::CatchUp(Behind::Peer) => PeerTransferPhase::CatchUp {
                after: access
                    .role()
                    .committer(Refusal::Queued)?
                    .catch_up_start(peer.device(), peer.epoch())?,
            },
            Meeting::CatchUp(Behind::Local) => PeerTransferPhase::Behind,
        };
        Ok(PeerTransferCursor {
            source,
            group: self.session.group_id(),
            recipient: peer.device(),
            phase,
        })
    }
    /// Resume only acknowledged progress from an unchanged local snapshot.
    /// The hint grants no access: each next step rechecks current membership.
    /// A member meeting the owner at its epoch first evaluates its key
    /// refresh, so a refresh it queues travels in this exchange.
    pub(crate) fn resume_peer_transfer(
        &mut self,
        peer: &AuthenticatedPeer,
    ) -> Result<PeerTransferCursor, PeerError> {
        self.session.authorize_connection(peer)?;
        if peer.meeting() == Meeting::Peers && peer.device() == self.session.committer() {
            self.refresh_keys()?;
        }
        let mut fresh = self.begin_peer_transfer(peer)?;
        if peer.meeting() == Meeting::Peers && matches!(fresh.phase, PeerTransferPhase::Current(_))
        {
            if let Some(saved) = self.transfer_checkpoints.get(&peer.device()) {
                if self.access()?.validate_transfer_cursor(saved).is_ok() {
                    fresh.phase = PeerTransferPhase::Current(saved.clone());
                    return Ok(fresh);
                }
            }
        }
        self.transfer_checkpoints.remove(&peer.device());
        Ok(fresh)
    }

    /// Called only after verifying durable progress or a connection-bound
    /// presence proof. Older concurrent exchanges cannot move a hint backwards.
    pub(crate) fn checkpoint_peer_transfer(
        &mut self,
        peer: &AuthenticatedPeer,
        cursor: &PeerTransferCursor,
    ) -> Result<(), PeerError> {
        cursor.authorize(self, peer)?;
        let next = match &cursor.phase {
            PeerTransferPhase::Current(next) => next,
            PeerTransferPhase::CatchUp { after } => {
                self.access_mut()?
                    .role()
                    .committer(Refusal::Queued)?
                    .member_reached(peer.device(), *after)?;
                return Ok(());
            }
            PeerTransferPhase::Behind => return Ok(()),
        };
        let access = self.access()?;
        access.validate_transfer_cursor(next)?;
        if let Some(previous) = self.transfer_checkpoints.get(&peer.device()) {
            if access.validate_transfer_cursor(previous).is_ok() && !previous.precedes(next) {
                return Ok(());
            }
        }
        // Optional hints, not replicated vault state: one per current member
        // met at this epoch, cleared by every membership commit.
        self.transfer_checkpoints
            .insert(peer.device(), next.clone());
        Ok(())
    }

    /// End a completed sweep with `peer`, and record that this device
    /// reached someone in the vault now. The device then applies the
    /// vault's history rules (`settle_history`), acts on the
    /// authority records the exchange delivered (`act_on_approvals`), and
    /// the committer evaluates its key refresh, committing a due batch with
    /// what this exchange delivered.
    pub(crate) fn finish_peer_transfer(
        &mut self,
        peer: &AuthenticatedPeer,
    ) -> Result<(), VaultError> {
        // Completed sweeps discard the optimization. The next sweep inventories
        // everything again, including after the recipient restores a backup.
        self.transfer_checkpoints.remove(&peer.device());
        self.store
            .record_reached(self.session.provider().unix_seconds()?)?;
        self.settle_history()?;
        self.act_on_approvals(crate::approvals::Focus::Background)?;
        if self.access()?.role().is_committer() && !self.handing_over()? {
            self.refresh_keys()?;
        }
        Ok(())
    }

    /// Record a sweep with `peer` that finished with both snapshots
    /// acknowledged. Every finished sweep, dialed or answered, ends here.
    pub(crate) fn exchange_finished(&mut self, peer: DeviceKey) {
        self.finished_exchanges.record(peer);
    }

    /// The point in this engine's finished exchanges that work starting now
    /// counts from.
    #[must_use]
    pub fn exchange_mark(&self) -> crate::exchanges::ExchangeMark {
        self.finished_exchanges.mark()
    }

    /// Whether an exchange with `peer` finished after `mark`: the one record
    /// a Sync goal consults to count a member as reached.
    #[must_use]
    pub fn finished_since(&self, peer: DeviceKey, mark: crate::exchanges::ExchangeMark) -> bool {
        self.finished_exchanges.since(peer, mark)
    }

    /// New authenticated state accepted from this peer, independent of
    /// whether either direction completed. Local writes cannot mint evidence.
    #[must_use]
    pub fn received_since(
        &self,
        peer: DeviceKey,
        mark: crate::exchanges::ExchangeMark,
    ) -> Option<crate::exchanges::ReceivedChanges> {
        self.finished_exchanges.received_since(peer, mark)
    }

    /// Resolves at the next finished exchange with anyone, or when this
    /// engine closes.
    #[must_use]
    pub fn next_finished_exchange(&self) -> crate::exchanges::FinishedNotice {
        self.finished_exchanges.notice()
    }

    pub(crate) fn peer_transfer_next(
        &self,
        peer: &AuthenticatedPeer,
        cursor: &PeerTransferCursor,
    ) -> Result<PeerTransferStep, PeerError> {
        cursor.authorize(self, peer)?;
        let (payload, phase) = match &cursor.phase {
            PeerTransferPhase::Current(current) => {
                match self.access()?.transfer_next(cursor.recipient, current)? {
                    TransferStep::Send { payload, next } => {
                        (*payload, PeerTransferPhase::Current(next))
                    }
                    TransferStep::Complete => return Ok(PeerTransferStep::Complete),
                    TransferStep::Compare(comparison) => {
                        return Ok(PeerTransferStep::Compare(PreparedInventory::new(
                            cursor.clone(),
                            comparison,
                        )));
                    }
                }
            }
            PeerTransferPhase::CatchUp { after } => {
                let Some(next) = after.next() else {
                    return Ok(PeerTransferStep::Retry);
                };
                match self.catch_up_commit(peer.device(), *after)? {
                    Some(commit) => (
                        Payload::MembershipCommit(commit),
                        PeerTransferPhase::CatchUp { after: next },
                    ),
                    None => return Ok(PeerTransferStep::Retry),
                }
            }
            PeerTransferPhase::Behind => return Ok(PeerTransferStep::Retry),
        };
        let next = PeerTransferCursor {
            source: cursor.source,
            group: cursor.group,
            recipient: cursor.recipient,
            phase,
        };
        if let PeerTransferPhase::Current(current) = &next.phase {
            if let Some(item) = current.inventory() {
                return Ok(PeerTransferStep::Offer(PreparedEntry::new(
                    item, payload, next,
                )));
            }
        }
        Ok(PeerTransferStep::Send { payload, next })
    }
    /// The commit after `after` for member `device`, when the committer's
    /// catch-up record allows it (`Committer::catch_up_commit`).
    fn catch_up_commit(
        &self,
        device: DeviceKey,
        after: vor_core::EpochId,
    ) -> Result<Option<vor_crypto::MembershipCommit>, PeerError> {
        match self
            .access()?
            .role()
            .committer(Refusal::Queued)?
            .catch_up_commit(device, after)?
        {
            None => Ok(None),
            Some(crate::authority::CatchUp::Commit(commit)) => Ok(Some(*commit)),
            Some(crate::authority::CatchUp::Missing(epoch)) => {
                Err(TransferError::MissingCommit(epoch).into())
            }
        }
    }

    pub(crate) fn receive_from(
        &mut self,
        peer: &AuthenticatedPeer,
        payload: &Payload,
    ) -> Result<(), PeerError> {
        self.authorize_peer_frame(peer, Frame::Data(payload))?;
        Ok(self.ingest(payload, peer.device())?)
    }
}

impl VaultAccess<'_> {
    /// When this device last completed an exchange with anyone in the vault.
    ///
    /// # Errors
    /// Propagates storage and saved exchange timestamp decoding errors.
    pub fn last_reached(&self) -> Result<Option<vor_core::time::UnixSeconds>, VaultError> {
        Ok(self.vault.store.last_reached()?)
    }

    /// Whether the invitation a joiner named is answered now, and how.
    fn invitation_standing(
        &self,
        admission: &JoinAdmission,
    ) -> Result<Option<InvitationStanding>, PeerError> {
        let vault = self.vault;
        let now = vault
            .session
            .provider()
            .unix_seconds()
            .map_err(VaultError::from)?;
        Ok(vault
            .store
            .invitation_standing(admission.invitation(), now)
            .map_err(VaultError::from)?)
    }
}
