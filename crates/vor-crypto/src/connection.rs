//! Member admission for one Noise channel. Each side's handshake payload is a
//! typed JSON hello; admission binds the Noise static key that authenticated
//! the channel to the MLS device through the roster, and decides from the two
//! epochs what the meeting may carry. The Noise handshake hash is the
//! connection context for every later binding.
use crate::{pairing::InvitationId, GroupSession};
use vor_core::EpochId;
use vor_ids::{DeviceKey, GroupId};

/// The membership fingerprint of one epoch. Two devices at the same epoch
/// via the same commit history compute the same one; a fork at the same
/// epoch computes a different one, which admission rejects. Its input, the
/// MLS epoch authenticator, agrees across well-formed members (RFC 9420
/// § 8.2), and the hash domain keeps it apart from every other digest.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ChainDigest([u8; 32]);

impl ChainDigest {
    fn of(group: GroupId, epoch: EpochId, epoch_authenticator: &[u8]) -> Self {
        Self(vor_ids::sign::HashDomain::CommitChain.digest(&[
            group.as_bytes(),
            &epoch.get().to_be_bytes(),
            epoch_authenticator,
        ]))
    }
}

impl std::fmt::Debug for ChainDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChainDigest([REDACTED])")
    }
}

mod hello;
use hello::HelloWire;
pub use hello::{Hello, HelloEvidence, JoinHello, MemberHello};

/// Which side of a meeting holds the older epoch. Only the committer
/// serves a member at another epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behind {
    /// The peer is behind this device, the committer.
    Peer,
    /// This device is behind the member it met.
    Local,
}

/// What an admitted connection may carry, fixed by the two epochs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meeting {
    /// Equal epochs and histories: the full bidirectional sweep.
    Peers,
    /// Membership commits from the committer to the member behind it.
    CatchUp(Behind),
}

/// A caller that passed admission, awaiting the end of its Noise handshake.
#[derive(Debug)]
pub struct Admission {
    local: DeviceKey,
    group: GroupId,
    device: DeviceKey,
    epoch: EpochId,
    meeting: Meeting,
    /// The membership fingerprint the hello carried for its epoch.
    chain: ChainDigest,
}

/// What the committer keeps of an epoch it left while a member
/// may still hold it: its membership fingerprint, which only a device that
/// holds the epoch can compute.
pub struct RetainedEpoch {
    chain: ChainDigest,
}

impl std::fmt::Debug for RetainedEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RetainedEpoch([REDACTED])")
    }
}

impl RetainedEpoch {
    /// A record read back from durable storage.
    #[must_use]
    pub fn from_chain(chain: [u8; 32]) -> Self {
        Self {
            chain: ChainDigest(chain),
        }
    }
    /// The fingerprint's bytes, as durable storage keeps them.
    #[must_use]
    pub fn chain(&self) -> [u8; 32] {
        self.chain.0
    }
}

impl Admission {
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.device
    }
    #[must_use]
    pub fn meeting(&self) -> Meeting {
        self.meeting
    }
    /// The epoch the admitted member's hello names.
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }
    /// Whether the hello carried the fingerprint of `retained`, which proves
    /// the member holds that epoch: a session advertises only an epoch it
    /// committed durably, and the fingerprint binds the epoch number.
    #[must_use]
    pub fn proves(&self, retained: &RetainedEpoch) -> bool {
        self.chain == retained.chain
    }
    /// Attach the finished handshake's hash; the only way to obtain a peer.
    #[must_use]
    pub fn bind(self, binding: [u8; 32]) -> AuthenticatedPeer {
        AuthenticatedPeer {
            local: self.local,
            group: self.group,
            device: self.device,
            epoch: self.epoch,
            meeting: self.meeting,
            context: binding,
        }
    }
}

/// A joiner the committer will answer, pending its invitation check.
#[derive(Debug)]
pub struct JoinAdmission {
    invitation: InvitationId,
}

impl JoinAdmission {
    #[must_use]
    pub fn invitation(&self) -> InvitationId {
        self.invitation
    }
}

/// Constructible only by admission over an authenticated Noise channel. This is
/// evidence of identity, not a permanent membership grant: recheck authorization
/// against the live session for each operation.
#[derive(Debug)]
pub struct AuthenticatedPeer {
    local: DeviceKey,
    group: GroupId,
    device: DeviceKey,
    epoch: EpochId,
    meeting: Meeting,
    context: [u8; 32],
}

fn encode_evidence(evidence: &HelloEvidence) -> (Option<String>, Option<String>) {
    (
        evidence
            .entered
            .as_ref()
            .map(|attestation| vor_ids::hex_id::encode_bytes(attestation.encode())),
        evidence
            .split
            .map(|split| vor_ids::hex_id::encode_bytes(split.encode())),
    )
}

pub(crate) fn join_hello(invitation: InvitationId) -> Vec<u8> {
    serde_json::to_vec(&HelloWire::Join {
        invitation: vor_ids::hex_id::encode_bytes(invitation.as_bytes()),
    })
    .expect("fixed hello encoding")
}

mod acknowledgement;
pub use acknowledgement::{
    AcknowledgementDigest, AcknowledgementPurpose, AvailabilityDigest, CompletionDigest,
    ConnectionAcknowledgement, EntryPresence, ExchangeOutcome, InventoryAgreementDigest,
    InventoryMatch, InventorySummary, ProgressDigest, SignedConnectionAcknowledgement,
    TransferTranscript,
};

impl AuthenticatedPeer {
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.device
    }
    /// The epoch the peer proved at admission.
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }
    #[must_use]
    pub fn meeting(&self) -> Meeting {
        self.meeting
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectionError {
    #[error(transparent)]
    Crypto(#[from] crate::CryptoError),
    #[error("invalid connection proof or member identity")]
    Unauthorized,
    #[error("membership changed during the connection; reconnect")]
    StateChanged,
    #[error("peer has a different membership history at the same epoch")]
    Fork,
}

impl GroupSession {
    fn connection_chain(&self) -> ChainDigest {
        ChainDigest::of(self.group_id(), self.epoch(), &self.epoch_authenticator())
    }

    /// What the committer keeps of the current epoch when it leaves it.
    #[must_use]
    pub fn retain_epoch(&self) -> RetainedEpoch {
        RetainedEpoch {
            chain: self.connection_chain(),
        }
    }

    /// Whether this device is the vault's committer: the one check behind
    /// [`GroupSession::as_committer`] and every meeting rule that depends
    /// on the role.
    pub(crate) fn is_committer(&self) -> bool {
        self.device_id()
            .is_ok_and(|device| device == self.roster().committer())
    }

    /// A peer is evidence only for the vault and the device it was admitted to.
    fn bound_here(&self, peer: &AuthenticatedPeer) -> Result<(), ConnectionError> {
        if peer.group != self.group_id() || peer.local != self.device_id()? {
            return Err(ConnectionError::Unauthorized);
        }
        Ok(())
    }

    /// This device's hello: its device, its epoch, its membership
    /// fingerprint, and `evidence`.
    ///
    /// # Errors
    /// Propagates failure to identify this session's local device.
    ///
    /// # Panics
    /// Panics only if serialization of the fixed hello schema fails; its
    /// fields contain only JSON-supported strings and unsigned integers.
    pub fn member_hello(&self, evidence: &HelloEvidence) -> Result<Vec<u8>, ConnectionError> {
        let (entered, split) = encode_evidence(evidence);
        Ok(serde_json::to_vec(&HelloWire::Member {
            device: vor_ids::hex_id::encode(&self.device_id()?),
            epoch: self.epoch().get(),
            chain: vor_ids::hex_id::encode_bytes(self.connection_chain().0),
            entered,
            split,
        })
        .expect("fixed hello encoding"))
    }

    /// Only the committer answers joiners. The caller checks the named
    /// invitation before replying.
    ///
    /// # Errors
    /// Returns [`ConnectionError::Unauthorized`] if this device is not the
    /// committer, or propagates failure to identify the local device.
    pub fn admit_join(&self, hello: &JoinHello) -> Result<JoinAdmission, ConnectionError> {
        self.device_id()?;
        if !self.is_committer() {
            return Err(ConnectionError::Unauthorized);
        }
        Ok(JoinAdmission {
            invitation: hello.invitation,
        })
    }

    /// The committer's reply to an admitted joiner.
    ///
    /// # Errors
    /// Returns a wrapped crypto error if this device is not the committer.
    pub fn join_reply(&self, admission: &JoinAdmission) -> Result<Vec<u8>, ConnectionError> {
        self.as_committer()?;
        Ok(join_hello(admission.invitation))
    }

    /// The meeting two epochs allow: equal epochs with one history meet as
    /// peers; the committer meets a member behind it, and a member behind
    /// meets any current member ahead of it, since only the committer there
    /// serves the commits it lacks and each one passes the vault's approval
    /// policy as it applies. A committer the authority named in place of
    /// another reaches every member this way. Nobody else meets across
    /// epochs.
    fn meeting(&self, hello: &MemberHello) -> Result<Meeting, ConnectionError> {
        match hello.epoch.cmp(&self.epoch()) {
            std::cmp::Ordering::Equal if hello.chain == self.connection_chain() => {
                Ok(Meeting::Peers)
            }
            std::cmp::Ordering::Equal => Err(ConnectionError::Fork),
            std::cmp::Ordering::Less if self.is_committer() => Ok(Meeting::CatchUp(Behind::Peer)),
            std::cmp::Ordering::Greater if self.contains_device(hello.device) => {
                Ok(Meeting::CatchUp(Behind::Local))
            }
            std::cmp::Ordering::Less | std::cmp::Ordering::Greater => {
                Err(ConnectionError::Unauthorized)
            }
        }
    }

    /// The single admission check for both directions. `remote` is the static
    /// key the Noise handshake authenticated; `expected` the device the caller
    /// dialed. A responder replies only after this succeeds; the channel
    /// binding is attached once the handshake ends.
    ///
    /// # Errors
    /// Returns [`ConnectionError::Unauthorized`] for a self-connection, an
    /// unexpected device, a mismatched Noise key, or an impermissible epoch
    /// pairing. Returns [`ConnectionError::Fork`] for differing histories at
    /// one epoch, and propagates local-device identification errors.
    pub fn admit(
        &self,
        hello: &MemberHello,
        remote: crate::noise::NoisePublic,
        expected: Option<DeviceKey>,
    ) -> Result<Admission, ConnectionError> {
        let local = self.device_id()?;
        if hello.device == local || expected.is_some_and(|expected| expected != hello.device) {
            return Err(ConnectionError::Unauthorized);
        }
        match self.transport_keys(hello.device) {
            Some(keys) if keys.noise() == remote => {}
            _ => return Err(ConnectionError::Unauthorized),
        }
        let meeting = self.meeting(hello)?;
        Ok(Admission {
            local,
            group: self.group_id(),
            device: hello.device,
            epoch: hello.epoch,
            meeting,
            chain: hello.chain,
        })
    }

    /// The per-operation recheck of an admitted connection against the live
    /// session. Peers stay peers only at the epoch they met; a catch-up stays
    /// between the committer and a current member. Every vault connection
    /// operation uses this one check.
    ///
    /// # Errors
    /// Returns [`ConnectionError::StateChanged`] if a peer meeting has moved
    /// to another epoch, [`ConnectionError::Unauthorized`] for wrong bindings
    /// or lost membership/role, or a local-device identification error.
    pub fn authorize_connection(&self, peer: &AuthenticatedPeer) -> Result<(), ConnectionError> {
        self.bound_here(peer)?;
        let allowed = match peer.meeting {
            Meeting::Peers => {
                if self.epoch() != peer.epoch {
                    return Err(ConnectionError::StateChanged);
                }
                self.contains_device(peer.device)
            }
            Meeting::CatchUp(Behind::Peer) => {
                self.is_committer() && self.contains_device(peer.device)
            }
            Meeting::CatchUp(Behind::Local) => self.contains_device(peer.device),
        };
        if allowed {
            Ok(())
        } else {
            Err(ConnectionError::Unauthorized)
        }
    }
}
