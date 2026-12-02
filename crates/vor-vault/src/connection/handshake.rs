//! The one Noise handshake of every peer connection, without I/O. The
//! caller always knows the device it dials, with its Noise and ML-KEM keys;
//! the responder admits the caller before it sends anything. Each side's admission goes through
//! `GroupSession::admit`, and a member connection keeps the membership
//! generation it was admitted at.
use super::{
    channel::{self, Inbound, Message, Outbound, Scope},
    Arrived, AuthenticatedPeer, ConnectionError, Contact, Hello, JoinAdmission, PeerError,
};
use crate::{generation::GenerationWatch, plan::Served, Vault};
use std::sync::Arc;
use vor_crypto::{
    noise::{self, NoiseKey},
    pairing::InvitationId,
};
use vor_ids::DeviceKey;

/// An admitted member connection: the peer it proved and its channel.
pub struct Connection {
    peer: AuthenticatedPeer,
    /// The membership generation the member was admitted at.
    watch: Arc<GenerationWatch>,
    outbound: Outbound,
    inbound: Inbound,
}

impl Connection {
    fn new(peer: AuthenticatedPeer, channel: noise::Channel, watch: Arc<GenerationWatch>) -> Self {
        let (outbound, inbound) = channel::split(channel, Scope::Member(watch.clone()));
        Self {
            peer,
            watch,
            outbound,
            inbound,
        }
    }

    #[must_use]
    pub fn peer(&self) -> &AuthenticatedPeer {
        &self.peer
    }

    pub(crate) fn into_parts(self) -> (AuthenticatedPeer, Arc<GenerationWatch>, Outbound, Inbound) {
        (self.peer, self.watch, self.outbound, self.inbound)
    }
}

/// A member's first message is out; the responder's reply completes it.
pub struct Dialing {
    initiation: noise::Initiation,
    contact: Contact,
    local: DeviceKey,
}

/// What an answered first message opened. Its reply goes out first.
pub enum Responded {
    Member {
        reply: Message,
        connection: Connection,
    },
    Join {
        reply: Message,
        admission: JoinAdmission,
        outbound: Outbound,
        inbound: Inbound,
    },
}

/// A joining device's first message to the owner its invitation names.
pub struct JoinDialing {
    initiation: noise::Initiation,
    invitation: InvitationId,
}

impl Vault {
    /// Dial `contact`: this device's hello in the first Noise message, under
    /// the Noise key and the pre-shared key source the contact names.
    ///
    /// # Errors
    /// Propagates access, identity, and entropy errors. Returns `Protocol` if
    /// the Noise first message cannot be constructed.
    pub fn initiate(&self, contact: Contact) -> Result<(Vec<u8>, Dialing), PeerError> {
        self.dialed()?;
        let (first, initiation) = noise::initiate(
            self.noise_key(),
            contact.noise(),
            contact.responder(),
            &self.member_hello()?,
            self.random_seed()?,
        )
        .map_err(|_| PeerError::Protocol)?;
        Ok((
            first,
            Dialing {
                initiation,
                contact,
                local: self.device_id()?,
            },
        ))
    }

    /// The single responder path, made before anything is sent: a fresh,
    /// unanswered first message from a member on an epoch service, or a
    /// joiner naming the invitation whose service it arrived on. A caller
    /// failing it receives no reply.
    ///
    /// # Errors
    /// Rejects invalid Noise messages and callers failing invitation, membership,
    /// service, or pacing admission. Propagates entropy, storage, and reply
    /// construction errors. No reply is returned on failure.
    pub fn respond(
        &mut self,
        first: &[u8],
        served: Served,
        now: std::time::Instant,
    ) -> Result<Responded, PeerError> {
        // The service the message arrived on fixes its pre-shared key: this
        // device's static ML-KEM key at a member address, the invitation's
        // key at an invitation address.
        let invitation;
        let answering = match served {
            Served::Generation(_) => noise::Answering::Member(self.kem_key()),
            Served::Invitation(id) => {
                invitation = self.invitation_psk(id)?;
                noise::Answering::Invitation(&invitation)
            }
        };
        let (payload, arrival) =
            noise::accept(self.noise_key(), answering, first, self.random_seed()?)
                .map_err(|_| PeerError::Protocol)?;
        let arrived = self.answer(&payload, &arrival, served, now)?;
        let reply = match &arrived {
            Arrived::Member(_) => self.member_hello()?,
            Arrived::Join(admission) => self.join_reply(admission)?,
        };
        let watch = Arc::new(self.membership_generation.watch());
        let (message, channel) = arrival.respond(&reply).map_err(|_| PeerError::Protocol)?;
        let binding = channel.binding();
        Ok(match arrived {
            Arrived::Member(admission) => Responded::Member {
                reply: Message::new(message, Scope::Member(watch.clone())),
                connection: Connection::new(admission.bind(binding), channel, watch),
            },
            Arrived::Join(admission) => {
                let (outbound, inbound) = channel::split(channel, Scope::Join);
                Responded::Join {
                    reply: Message::new(message, Scope::Join),
                    admission,
                    outbound,
                    inbound,
                }
            }
        })
    }
}

impl Dialing {
    /// Admit the responder: the reply must prove the contact's Noise key and
    /// carry the hello of the device the contact named.
    ///
    /// # Errors
    /// Rejects a different local device, an unauthenticated reply, a non-member
    /// hello, or a responder failing current admission. Propagates identity and
    /// admission storage errors.
    pub fn complete(self, vault: &mut Vault, reply: &[u8]) -> Result<Connection, PeerError> {
        if vault.device_id()? != self.local {
            return Err(ConnectionError::Unauthorized.into());
        }
        let (payload, channel) = self
            .initiation
            .complete(reply)
            .map_err(|_| ConnectionError::Unauthorized)?;
        let Hello::Member(hello) = Hello::decode(&payload)? else {
            return Err(PeerError::Protocol);
        };
        let admission = vault.admit(&hello, &self.contact)?;
        let watch = Arc::new(vault.membership_generation.watch());
        let peer = admission.bind(channel.binding());
        Ok(Connection::new(peer, channel, watch))
    }
}

/// Dial the owner named in an invitation. The joiner's Noise key is
/// single-use; `hello` names the invitation, which the owner's reply must
/// repeat.
///
/// # Errors
/// Returns a protocol error if `hello` is not a valid join hello or the Noise
/// first message cannot be constructed.
pub fn initiate_join(
    owner: &Contact,
    hello: &[u8],
    ephemeral: &[u8; 32],
    seed: [u8; 32],
) -> Result<(Vec<u8>, JoinDialing), PeerError> {
    let Hello::Join(sent) = Hello::decode(hello)? else {
        return Err(PeerError::Protocol);
    };
    let (first, initiation) = noise::initiate(
        &NoiseKey::from_secret(ephemeral),
        owner.noise(),
        owner.responder(),
        hello,
        seed,
    )
    .map_err(|_| PeerError::Protocol)?;
    Ok((
        first,
        JoinDialing {
            initiation,
            invitation: sent.invitation(),
        },
    ))
}

impl JoinDialing {
    /// The owner proved the invitation's Noise key and named the same
    /// invitation in its reply.
    ///
    /// # Errors
    /// Returns an authorization error if the Noise reply cannot be authenticated,
    /// or a protocol error if its hello does not name the original invitation.
    pub fn complete(self, reply: &[u8]) -> Result<(Outbound, Inbound), PeerError> {
        let (payload, channel) = self
            .initiation
            .complete(reply)
            .map_err(|_| ConnectionError::Unauthorized)?;
        match Hello::decode(&payload)? {
            Hello::Join(reply) if reply.invitation() == self.invitation => {
                Ok(channel::split(channel, Scope::Join))
            }
            _ => Err(PeerError::Protocol),
        }
    }
}
