//! Membership domain records shared by persistence and synchronization.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::MembershipCommit;
use borsh::{BorshDeserialize, BorshSerialize};
use std::io::{self, Read};
use vor_ids::DeviceKey;

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub enum MembershipAction {
    Add(crate::pairing::SignedAccessRequest),
    Remove(DeviceKey),
    /// The requester's own MLS leaf update, which the committer commits in
    /// its next refresh batch.
    Refresh(KeyRefresh),
}

/// The largest encoded refresh proposal: its leaf node carries the
/// credential, about 1.3 KB with the device's 1184-byte ML-KEM key, plus
/// the leaf's keys and signatures. A batch of one per member still fits one
/// sync frame beside its commit.
pub const MAX_REFRESH_BYTES: usize = 3 * 1024;
const _: () =
    assert!(MAX_REFRESH_BYTES * crate::MAX_MEMBERS + 24 * 1024 <= crate::noise::MAX_FRAME_BYTES);

/// A member's MLS update proposal for its own leaf, framed at `epoch` by
/// the member at `leaf`. It decodes only from a signed MLS `PublicMessage`
/// proposal from a member: a leaf update carries no secret, and its sender
/// is readable without decrypting anything or consuming any ratchet state.
/// The signature and membership tag are verified when it is processed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyRefresh {
    encoded: Vec<u8>,
    epoch: vor_core::EpochId,
    leaf: vor_core::LeafIndex,
}

impl KeyRefresh {
    pub(crate) fn decode(encoded: Vec<u8>) -> Result<Self, crate::CryptoError> {
        if encoded.is_empty() || encoded.len() > MAX_REFRESH_BYTES {
            return Err(crate::CryptoError::InvalidRefresh);
        }
        let openmls::prelude::ProtocolMessage::PublicMessage(message) = protocol_message(&encoded)?
        else {
            return Err(crate::CryptoError::InvalidRefresh);
        };
        let openmls::prelude::Sender::Member(leaf) = message.sender() else {
            return Err(crate::CryptoError::InvalidRefresh);
        };
        let (epoch, leaf) = (
            vor_core::EpochId::new(message.epoch().as_u64()),
            vor_core::LeafIndex::new(leaf.u32()),
        );
        Ok(Self {
            encoded,
            epoch,
            leaf,
        })
    }

    /// The epoch the proposal was framed at; it applies only there.
    #[must_use]
    pub fn epoch(&self) -> vor_core::EpochId {
        self.epoch
    }

    /// The leaf whose member framed the proposal.
    #[must_use]
    pub fn leaf(&self) -> vor_core::LeafIndex {
        self.leaf
    }

    pub(crate) fn protocol(&self) -> Result<openmls::prelude::ProtocolMessage, crate::CryptoError> {
        protocol_message(&self.encoded)
    }
}

/// The one MLS proposal message `encoded` holds, with nothing after it.
fn protocol_message(
    encoded: &[u8],
) -> Result<openmls::prelude::ProtocolMessage, crate::CryptoError> {
    use tls_codec::Deserialize;
    let mut input = encoded;
    let message = openmls::prelude::MlsMessageIn::tls_deserialize(&mut input)
        .map_err(|_| crate::CryptoError::InvalidRefresh)?;
    if !input.is_empty() {
        return Err(crate::CryptoError::InvalidRefresh);
    }
    let protocol = message
        .try_into_protocol_message()
        .map_err(|_| crate::CryptoError::InvalidRefresh)?;
    if protocol.content_type() != openmls::prelude::ContentType::Proposal {
        return Err(crate::CryptoError::InvalidRefresh);
    }
    Ok(protocol)
}

impl BorshSerialize for KeyRefresh {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.encoded.serialize(writer)
    }
}

impl BorshDeserialize for KeyRefresh {
    fn deserialize_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        Self::decode(BorshDeserialize::deserialize_reader(reader)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid key refresh"))
    }
}

/// Why the committer declined a key refresh.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum RefreshRefusal {
    /// The proposal was framed at an epoch the committer has left.
    Stale,
    /// The requester was removed before the committer reached its refresh.
    RequesterNotMember,
    /// The proposal is not an update of the requester's own leaf that keeps
    /// its identity, or the batch already holds one for that leaf.
    Invalid,
}

/// One member's request to change the membership. Its id follows from what
/// it asks, so no member can file a request under another's id.
#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct MembershipRequest {
    requester: DeviceKey,
    action: MembershipAction,
}

impl MembershipRequest {
    #[must_use]
    pub fn new(requester: DeviceKey, action: MembershipAction) -> Self {
        Self { requester, action }
    }
    /// An admission is named by the access request it admits, a removal by
    /// who asks to remove whom, and a refresh by its proposal.
    #[must_use]
    pub fn id(&self) -> MembershipRequestId {
        match &self.action {
            MembershipAction::Add(request) => MembershipRequestId::Admission(request.id()),
            MembershipAction::Remove(target) => {
                MembershipRequestId::Removal(Removal::new(self.requester, *target).id())
            }
            MembershipAction::Refresh(refresh) => {
                MembershipRequestId::Refresh(RefreshId::of(self.requester, refresh))
            }
        }
    }
    #[must_use]
    pub fn requester(&self) -> DeviceKey {
        self.requester
    }
    #[must_use]
    pub fn action(&self) -> &MembershipAction {
        &self.action
    }
    /// The removal this request asks for, when it is one.
    #[must_use]
    pub fn removal(&self) -> Option<Removal> {
        match &self.action {
            MembershipAction::Remove(target) => Some(Removal::new(self.requester, *target)),
            MembershipAction::Add(_) | MembershipAction::Refresh(_) => None,
        }
    }
    /// The key refresh this request asks for, when it is one.
    #[must_use]
    pub fn refresh(&self) -> Option<RefreshRequest> {
        match &self.action {
            MembershipAction::Refresh(proposal) => Some(RefreshRequest {
                requester: self.requester,
                proposal: proposal.clone(),
            }),
            MembershipAction::Add(_) | MembershipAction::Remove(_) => None,
        }
    }
}

/// A removal request by its digest of who asks to remove whom.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, BorshSerialize, BorshDeserialize,
)]
pub struct RemovalId([u8; 32]);

/// A key refresh request by its digest of the requester and its proposal.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, BorshSerialize, BorshDeserialize,
)]
pub struct RefreshId([u8; 32]);

impl RemovalId {
    /// The id a person or a store names by its digest.
    #[must_use]
    pub fn from_bytes(digest: [u8; 32]) -> Self {
        Self(digest)
    }
    #[must_use]
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl RefreshId {
    fn of(requester: DeviceKey, proposal: &KeyRefresh) -> Self {
        Self(
            vor_ids::sign::HashDomain::MembershipRefresh
                .digest(&[requester.as_bytes(), &proposal.encoded]),
        )
    }
    /// The id a store names by its digest.
    #[must_use]
    pub fn from_bytes(digest: [u8; 32]) -> Self {
        Self(digest)
    }
    #[must_use]
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// One member's request to remove another: the only source of a removal's
/// id and of the receipts that settle it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct Removal {
    requester: DeviceKey,
    target: DeviceKey,
}

impl Removal {
    #[must_use]
    pub fn new(requester: DeviceKey, target: DeviceKey) -> Self {
        Self { requester, target }
    }
    #[must_use]
    pub fn id(&self) -> RemovalId {
        RemovalId(
            vor_ids::sign::HashDomain::MembershipRemoval
                .digest(&[self.requester.as_bytes(), self.target.as_bytes()]),
        )
    }
    #[must_use]
    pub fn requester(&self) -> DeviceKey {
        self.requester
    }
    #[must_use]
    pub fn target(&self) -> DeviceKey {
        self.target
    }
    /// The membership request carrying this removal.
    #[must_use]
    pub fn request(&self) -> MembershipRequest {
        MembershipRequest::new(self.requester, MembershipAction::Remove(self.target))
    }
    /// The receipt of `commit` applying this removal.
    ///
    /// # Errors
    /// Returns `EpochExhausted` if the commit cannot enter a next epoch.
    pub fn applied(&self, commit: MembershipCommit) -> Result<MembershipReceipt, TransitionError> {
        Ok(MembershipReceipt {
            request_id: MembershipRequestId::Removal(self.id()),
            outcome: MembershipOutcome::Applied(MembershipTransition::changed(commit)?),
        })
    }
    /// The receipt declining this removal at `epoch` for `reason`.
    #[must_use]
    pub fn rejected(&self, epoch: vor_core::EpochId, reason: RejectionReason) -> MembershipReceipt {
        MembershipReceipt {
            request_id: MembershipRequestId::Removal(self.id()),
            outcome: MembershipOutcome::Rejected(MembershipRejection::Removal(RemovalRejection {
                removal: *self,
                epoch,
                reason,
            })),
        }
    }
}

/// One member's request to refresh its own leaf: the only source of a
/// refresh's id and of the receipts that settle it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefreshRequest {
    requester: DeviceKey,
    proposal: KeyRefresh,
}

impl RefreshRequest {
    #[must_use]
    pub fn id(&self) -> RefreshId {
        RefreshId::of(self.requester, &self.proposal)
    }
    #[must_use]
    pub fn requester(&self) -> DeviceKey {
        self.requester
    }
    #[must_use]
    pub fn proposal(&self) -> &KeyRefresh {
        &self.proposal
    }
    /// The receipt of `commit` applying this refresh.
    ///
    /// # Errors
    /// Returns `EpochExhausted` if the commit cannot enter a next epoch.
    pub fn applied(&self, commit: MembershipCommit) -> Result<MembershipReceipt, TransitionError> {
        Ok(MembershipReceipt {
            request_id: MembershipRequestId::Refresh(self.id()),
            outcome: MembershipOutcome::Applied(MembershipTransition::changed(commit)?),
        })
    }
    /// The receipt declining this refresh at `epoch` for `reason`.
    #[must_use]
    pub fn rejected(&self, epoch: vor_core::EpochId, reason: RefreshRefusal) -> MembershipReceipt {
        MembershipReceipt {
            request_id: MembershipRequestId::Refresh(self.id()),
            outcome: MembershipOutcome::Rejected(MembershipRejection::Refresh(RefreshRejection {
                requester: self.requester,
                epoch,
                reason,
            })),
        }
    }
}

/// The committer's durable, terminal answer to one membership request. It
/// travels only from the committer, inside a channel the receiver admitted it
/// on. Its id is derived from the request it answers, and it decodes only
/// when its outcome answers a request of that kind: an admission is added,
/// a removal or a refresh changes the members, and a rejection names the
/// request its id derives from.
#[derive(Clone, Debug, BorshSerialize)]
pub struct MembershipReceipt {
    request_id: MembershipRequestId,
    outcome: MembershipOutcome,
}

/// [`MembershipReceipt`] as it arrives, before its outcome is matched to
/// its id.
#[derive(BorshDeserialize)]
struct WireReceipt {
    request_id: MembershipRequestId,
    outcome: MembershipOutcome,
}

impl BorshDeserialize for MembershipReceipt {
    fn deserialize_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        let WireReceipt {
            request_id,
            outcome,
        } = WireReceipt::deserialize_reader(reader)?;
        let answers = match (&request_id, &outcome) {
            (
                MembershipRequestId::Admission(_),
                MembershipOutcome::Applied(MembershipTransition::Added { .. }),
            )
            | (
                MembershipRequestId::Removal(_) | MembershipRequestId::Refresh(_),
                MembershipOutcome::Applied(MembershipTransition::Changed { .. }),
            )
            | (
                MembershipRequestId::Refresh(_),
                MembershipOutcome::Rejected(MembershipRejection::Refresh(_)),
            ) => true,
            (
                MembershipRequestId::Removal(id),
                MembershipOutcome::Rejected(MembershipRejection::Removal(rejection)),
            ) => rejection.removal.id() == *id,
            _ => false,
        };
        if !answers {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "receipt outcome does not answer its request",
            ));
        }
        Ok(Self {
            request_id,
            outcome,
        })
    }
}

#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub enum MembershipOutcome {
    Applied(MembershipTransition),
    Rejected(MembershipRejection),
}

/// A membership commit advancing one epoch. MLS authenticates it under its
/// own signature, and accepts it only as the approval policy requires, when it is applied.
#[derive(Clone, Debug)]
pub struct CommitterCommit {
    commit: MembershipCommit,
    entered: vor_core::EpochId,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TransitionError {
    #[error("membership epoch exhausted")]
    EpochExhausted,
}
impl TryFrom<MembershipCommit> for CommitterCommit {
    type Error = TransitionError;
    fn try_from(commit: MembershipCommit) -> Result<Self, Self::Error> {
        let entered = commit
            .epoch()
            .next()
            .ok_or(TransitionError::EpochExhausted)?;
        Ok(Self { commit, entered })
    }
}
impl CommitterCommit {
    /// The epoch this commit enters.
    fn entered(&self) -> vor_core::EpochId {
        self.entered
    }
}
impl BorshSerialize for CommitterCommit {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.commit.serialize(writer)
    }
}
impl BorshDeserialize for CommitterCommit {
    fn deserialize_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        Self::try_from(MembershipCommit::deserialize_reader(reader)?)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}

/// An admission carries a Welcome and the address generation current at the
/// epoch it enters, sealed for the joiner; removal and refresh advance
/// existing members.
#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub enum MembershipTransition {
    Added {
        commit: Box<CommitterCommit>,
        welcome: crate::Welcome,
        carry: crate::addresses::CarriedGeneration,
    },
    Changed {
        commit: Box<CommitterCommit>,
    },
}

/// A request the committer settled without applying it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum MembershipRejection {
    Removal(RemovalRejection),
    Refresh(RefreshRejection),
}

/// A removal request that can no longer apply, decided at `epoch`. It names
/// the removal it declines, so a requester that no longer holds the request,
/// such as one restored from a backup, can still record its outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct RemovalRejection {
    removal: Removal,
    epoch: vor_core::EpochId,
    reason: RejectionReason,
}

/// A key refresh the committer declined at `epoch`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct RefreshRejection {
    requester: DeviceKey,
    epoch: vor_core::EpochId,
    reason: RefreshRefusal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum RejectionReason {
    /// Another request already removed the target.
    TargetNotMember,
    /// The requester was removed before the committer reached its request.
    RequesterNotMember,
    /// The target is the vault's committer, which no request removes.
    TargetIsCommitter,
}

impl MembershipReceipt {
    /// The receipt of `commit` admitting `request` with `welcome` and the
    /// address generation `carry` holds.
    ///
    /// # Errors
    /// Returns `EpochExhausted` if the commit cannot enter a next epoch.
    pub fn admitted(
        request: &crate::pairing::SignedAccessRequest,
        commit: MembershipCommit,
        welcome: crate::Welcome,
        carry: crate::addresses::CarriedGeneration,
    ) -> Result<Self, TransitionError> {
        Ok(Self {
            request_id: MembershipRequestId::Admission(request.id()),
            outcome: MembershipOutcome::Applied(MembershipTransition::added(
                commit, welcome, carry,
            )?),
        })
    }
    #[must_use]
    pub fn request_id(&self) -> MembershipRequestId {
        self.request_id
    }
    #[must_use]
    pub fn outcome(&self) -> &MembershipOutcome {
        &self.outcome
    }
    #[must_use]
    pub fn into_outcome(self) -> MembershipOutcome {
        self.outcome
    }
    #[must_use]
    pub fn transition(&self) -> Option<&MembershipTransition> {
        match &self.outcome {
            MembershipOutcome::Applied(transition) => Some(transition),
            MembershipOutcome::Rejected(_) => None,
        }
    }
}

impl MembershipTransition {
    /// An admission transition with the welcome and address-generation carry.
    ///
    /// # Errors
    /// Returns `EpochExhausted` if the commit cannot enter a next epoch.
    pub fn added(
        commit: MembershipCommit,
        welcome: crate::Welcome,
        carry: crate::addresses::CarriedGeneration,
    ) -> Result<Self, TransitionError> {
        Ok(Self::Added {
            commit: Box::new(commit.try_into()?),
            welcome,
            carry,
        })
    }
    /// A membership transition without an admission welcome.
    ///
    /// # Errors
    /// Returns `EpochExhausted` if the commit cannot enter a next epoch.
    pub fn changed(commit: MembershipCommit) -> Result<Self, TransitionError> {
        Ok(Self::Changed {
            commit: Box::new(commit.try_into()?),
        })
    }
    #[must_use]
    pub fn epoch(&self) -> vor_core::EpochId {
        match self {
            Self::Added { commit, .. } | Self::Changed { commit } => commit.entered(),
        }
    }
    #[must_use]
    pub fn commit(&self) -> &MembershipCommit {
        match self {
            Self::Added { commit, .. } | Self::Changed { commit } => &commit.commit,
        }
    }
    #[must_use]
    pub fn welcome(&self) -> Option<&crate::Welcome> {
        match self {
            Self::Added { welcome, .. } => Some(welcome),
            Self::Changed { .. } => None,
        }
    }
    /// The address generation an admission carries to its joiner.
    #[must_use]
    pub fn carry(&self) -> Option<&crate::addresses::CarriedGeneration> {
        match self {
            Self::Added { carry, .. } => Some(carry),
            Self::Changed { .. } => None,
        }
    }
}

impl MembershipRejection {
    #[must_use]
    pub fn requester(&self) -> DeviceKey {
        match self {
            Self::Removal(removal) => removal.removal.requester,
            Self::Refresh(refresh) => refresh.requester,
        }
    }
    #[must_use]
    pub fn epoch(&self) -> vor_core::EpochId {
        match self {
            Self::Removal(removal) => removal.epoch,
            Self::Refresh(refresh) => refresh.epoch,
        }
    }
}

impl RefreshRejection {
    #[must_use]
    pub fn reason(&self) -> RefreshRefusal {
        self.reason
    }
}

impl RemovalRejection {
    /// The declined removal.
    #[must_use]
    pub fn removal(&self) -> Removal {
        self.removal
    }
    #[must_use]
    pub fn reason(&self) -> RejectionReason {
        self.reason
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(seed: u8) -> DeviceKey {
        vor_test_fixtures::clock::fixture_device(seed)
    }

    #[test]
    fn membership_request_roundtrips_typed_action() {
        let request = MembershipRequest::new(device(2), MembershipAction::Remove(device(3)));
        let decoded: MembershipRequest =
            borsh::from_slice(&borsh::to_vec(&request).unwrap()).unwrap();
        assert_eq!(decoded.id(), request.id());
        assert_eq!(decoded.requester(), request.requester());
        assert!(matches!(decoded.action(), MembershipAction::Remove(key) if *key == device(3)));
    }

    #[test]
    fn a_request_naming_no_device_does_not_decode() {
        let valid = borsh::to_vec(&MembershipRequest::new(
            device(2),
            MembershipAction::Remove(device(3)),
        ))
        .unwrap();
        let mut target = valid.clone();
        target[33..65].fill(0);
        assert!(borsh::from_slice::<MembershipRequest>(&target).is_err());
        let mut requester = valid;
        requester[0..32].fill(0);
        assert!(borsh::from_slice::<MembershipRequest>(&requester).is_err());
    }

    #[test]
    fn rejection_roundtrips_its_removal_epoch_and_reason() {
        let removal = MembershipRequest::new(device(6), MembershipAction::Remove(device(8)));
        let receipt = removal
            .removal()
            .unwrap()
            .rejected(vor_core::EpochId::new(7), RejectionReason::TargetNotMember);
        let decoded: MembershipReceipt =
            borsh::from_slice(&borsh::to_vec(&receipt).unwrap()).unwrap();
        assert_eq!(decoded.request_id(), removal.id());
        assert!(decoded.transition().is_none());
        let MembershipOutcome::Rejected(rejection) = decoded.outcome() else {
            panic!("expected a rejection");
        };
        assert_eq!(rejection.epoch(), vor_core::EpochId::new(7));
        let MembershipRejection::Removal(rejection) = rejection else {
            panic!("expected a removal rejection");
        };
        assert_eq!(rejection.reason(), RejectionReason::TargetNotMember);
        let request = rejection.removal().request();
        assert_eq!(
            (request.id(), request.requester()),
            (removal.id(), device(6))
        );
        assert!(
            matches!(request.action(), MembershipAction::Remove(target) if *target == device(8))
        );
    }

    /// A rejection decodes only under the id of the request it names: no
    /// receipt declines an admission, or one removal under another's id.
    #[test]
    fn a_rejection_under_another_requests_id_does_not_decode() {
        let declined = Removal::new(device(6), device(8))
            .rejected(vor_core::EpochId::new(7), RejectionReason::TargetNotMember);
        let MembershipOutcome::Rejected(rejection) = declined.outcome() else {
            panic!("expected a rejection");
        };
        let other = Removal::new(device(6), device(9)).id();
        let admission = crate::pairing::AccessRequestId::from_bytes([4; 32]);
        for id in [
            MembershipRequestId::Removal(other),
            MembershipRequestId::Admission(admission),
            MembershipRequestId::Refresh(RefreshId::from_bytes(declined.request_id().parts().1)),
        ] {
            let forged = borsh::to_vec(&(id, MembershipOutcome::Rejected(*rejection))).unwrap();
            assert!(borsh::from_slice::<MembershipReceipt>(&forged).is_err());
        }
        let honest = borsh::to_vec(&declined).unwrap();
        assert!(borsh::from_slice::<MembershipReceipt>(&honest).is_ok());
    }
}

/// The stable identity of one membership request, keyed by its kind, as
/// [`MembershipRequest::id`] derives it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, BorshSerialize, BorshDeserialize)]
pub enum MembershipRequestId {
    Admission(crate::pairing::AccessRequestId),
    Removal(RemovalId),
    Refresh(RefreshId),
}

impl MembershipRequestId {
    /// The kind and digest a store keys this id by.
    #[must_use]
    pub fn parts(&self) -> (u8, [u8; 32]) {
        match self {
            Self::Admission(id) => (0, id.to_bytes()),
            Self::Removal(id) => (1, id.0),
            Self::Refresh(id) => (2, id.0),
        }
    }

    /// The id a store keyed by `kind` and `digest`; `None` for a kind no
    /// request has.
    #[must_use]
    pub fn from_parts(kind: u8, digest: [u8; 32]) -> Option<Self> {
        match kind {
            0 => Some(Self::Admission(
                crate::pairing::AccessRequestId::from_bytes(digest),
            )),
            1 => Some(Self::Removal(RemovalId(digest))),
            2 => Some(Self::Refresh(RefreshId(digest))),
            _ => None,
        }
    }
}
