//! The frame channel inside an established Noise session, without I/O.
//! Each frame travels sealed as one message of whole cells, and each
//! direction ends with [`Outbound::close`], which pads it to its bucket
//! before its last frame. An adapter writes exactly the messages these types
//! release and passes in each cell it reads.
use super::{
    frame::{FrameError, PeerFrame},
    PeerError,
};
use crate::generation::GenerationWatch;
use std::sync::Arc;
use vor_crypto::noise;

/// Who a connection was admitted as. A member connection carries the
/// membership generation it was admitted at.
#[derive(Clone)]
pub(crate) enum Scope {
    Join,
    Member(Arc<GenerationWatch>),
}

/// The sending direction of a channel.
pub struct Outbound {
    cipher: noise::Sender,
    scope: Scope,
}

/// The receiving direction of a channel.
pub struct Inbound {
    cipher: noise::Receiver,
    scope: Scope,
}

/// One sealed transport message, released once. On a member connection it
/// is not released once a membership commit took effect after admission:
/// the check is made as it is taken, immediately before the adapter writes
/// it, so only a message already being written can cross the change.
pub struct Message {
    bytes: Vec<u8>,
    scope: Scope,
}

impl Message {
    pub(crate) fn new(bytes: Vec<u8>, scope: Scope) -> Self {
        Self { bytes, scope }
    }

    ///
    /// # Errors
    /// Returns `MembershipChanged` if a member connection was invalidated after
    /// admission. No message bytes are released on failure.
    pub fn release(self) -> Result<Vec<u8>, PeerError> {
        if let Scope::Member(watch) = &self.scope {
            if !watch.unchanged() {
                return Err(PeerError::MembershipChanged);
            }
        }
        Ok(self.bytes)
    }
}

pub(crate) fn split(channel: noise::Channel, scope: Scope) -> (Outbound, Inbound) {
    let (_, sender, receiver) = channel.into_halves();
    (
        Outbound {
            cipher: sender,
            scope: scope.clone(),
        },
        Inbound {
            cipher: receiver,
            scope,
        },
    )
}

impl Outbound {
    /// Seal one frame as one transport message.
    ///
    /// # Errors
    /// Returns `Protocol` if the frame cannot be encoded or the Noise sender
    /// cannot seal it, including an exhausted or closed sender.
    pub fn seal(&mut self, frame: &PeerFrame) -> Result<Message, PeerError> {
        let bytes = frame.encode().map_err(|_| PeerError::Protocol)?;
        let message = self.cipher.seal(&bytes).map_err(|_| PeerError::Protocol)?;
        Ok(Message::new(message, self.scope.clone()))
    }

    /// End this direction with `frame`, its last: filler, so that the
    /// direction totals its bucket of cells, then the frame. Each message
    /// of it is released like any other.
    ///
    /// # Errors
    /// Returns `Protocol` if the final frame cannot be encoded or the Noise
    /// sender cannot construct its padded closing messages.
    pub fn close(self, frame: &PeerFrame) -> Result<Closing, PeerError> {
        let bytes = frame.encode().map_err(|_| PeerError::Protocol)?;
        let cells = self.cipher.close(&bytes).map_err(|_| PeerError::Protocol)?;
        Ok(Closing {
            cells,
            scope: self.scope,
        })
    }

    /// Seal `bytes` as one transport message, whatever they decode to, as a
    /// modified client may.
    #[cfg(feature = "test-utils")]
    ///
    /// # Errors
    /// Returns `Protocol` if the Noise sender rejects or cannot seal the bytes.
    pub fn seal_bytes(&mut self, bytes: &[u8]) -> Result<Message, PeerError> {
        let message = self.cipher.seal(bytes).map_err(|_| PeerError::Protocol)?;
        Ok(Message::new(message, self.scope.clone()))
    }
}

/// A direction's closing messages, in the order they are written.
pub struct Closing {
    cells: noise::Closing,
    scope: Scope,
}

impl Iterator for Closing {
    type Item = Result<Message, PeerError>;

    fn next(&mut self) -> Option<Self::Item> {
        let sealed = self.cells.next()?;
        Some(
            sealed
                .map(|bytes| Message::new(bytes, self.scope.clone()))
                .map_err(|_| PeerError::Protocol),
        )
    }
}

/// One frame the peer sealed, opened from its cells: exactly one frame, or
/// bytes that decode to no frame. A sweep takes either, counting the second
/// against its member (`Vault::authorize_peer_frame`); a join connection
/// reads only the frame.
pub struct Received {
    decoded: Result<PeerFrame, FrameError>,
    scope: Scope,
}

impl Received {
    /// The frame, or `PeerError::Protocol` for bytes that decode to none.
    ///
    /// # Errors
    /// Returns `Protocol` if the authenticated bytes do not decode to a peer frame.
    pub fn frame(self) -> Result<PeerFrame, PeerError> {
        self.decoded.map_err(|_| PeerError::Protocol)
    }

    /// Only the sweep that owns this channel may attribute its frame or
    /// malformed bytes to a peer. Even two channels at one vault epoch have
    /// distinct watches, so an adapter cannot swap them accidentally.
    pub(crate) fn decoded_for(
        self,
        watch: &Arc<GenerationWatch>,
    ) -> Result<Result<PeerFrame, FrameError>, PeerError> {
        match self.scope {
            Scope::Member(source) if Arc::ptr_eq(&source, watch) => Ok(self.decoded),
            Scope::Join | Scope::Member(_) => Err(PeerError::Protocol),
        }
    }
}

impl Inbound {
    /// Open one cell: the frame it completes, decoded by the one frame
    /// decoder, or nothing while the frame's cells, or the filler before the
    /// peer's last frame, are still arriving.
    ///
    /// # Errors
    /// Returns `Protocol` for invalid, unauthenticated, or out-of-sequence cells,
    /// or an exhausted or closed Noise receiver. Malformed frame contents are
    /// retained in `Received` for the sweep to attribute to the peer.
    pub fn open(&mut self, cell: &[u8]) -> Result<Option<Received>, PeerError> {
        let Some(bytes) = self.cipher.open(cell).map_err(|_| PeerError::Protocol)? else {
            return Ok(None);
        };
        let bytes = zeroize::Zeroizing::new(bytes);
        Ok(Some(Received {
            decoded: PeerFrame::decode(&bytes),
            scope: self.scope.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generation::MembershipGeneration;

    #[test]
    fn received_bytes_are_bound_to_one_channel_not_just_one_vault_epoch() {
        let generation = MembershipGeneration::new(vor_core::EpochId::FIRST);
        let first = Arc::new(generation.watch());
        let other = Arc::new(generation.watch());
        let received = || Received {
            decoded: Err(FrameError),
            scope: Scope::Member(first.clone()),
        };
        assert!(received()
            .decoded_for(&first)
            .expect("same channel")
            .is_err());
        assert!(matches!(
            received().decoded_for(&other),
            Err(PeerError::Protocol)
        ));
    }

    #[test]
    fn joining_bytes_cannot_be_attributed_to_a_member() {
        let generation = MembershipGeneration::new(vor_core::EpochId::FIRST);
        let member = Arc::new(generation.watch());
        let received = Received {
            decoded: Err(FrameError),
            scope: Scope::Join,
        };
        assert!(matches!(
            received.decoded_for(&member),
            Err(PeerError::Protocol)
        ));
    }
}
