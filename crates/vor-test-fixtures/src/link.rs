//! An in-memory peer connection driven through the production handshake,
//! frame channel and sweep. Each side's sweep output waits in its own
//! queue until the driver moves it, so a test or simulator decides when
//! each frame crosses, and can duplicate, drop, reorder or hold frames
//! inside the connection while other work happens.
use std::collections::VecDeque;
use vor_crypto::connection::{ConnectionError, ExchangeOutcome, Meeting};
use vor_vault::{
    connection::{
        channel::{Inbound, Outbound},
        Connection, PeerError, PeerFrame, Responded,
    },
    plan::Served,
    sweep::{Output, Sweep},
    Vault,
};

/// One side of a [`Link`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
    A,
    B,
}

impl End {
    #[must_use]
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

/// What one side's sweep asked to send next.
#[derive(Debug)]
pub enum Item {
    Frame(Box<PeerFrame>),
    /// The plaintext of one frame as a modified client writes it, whether
    /// or not it decodes.
    Bytes(Vec<u8>),
    /// The side's last frame, which closes its direction: filler to the
    /// direction's bucket, then the frame.
    Last(Box<PeerFrame>),
}

/// A side's sweep, until it finished.
enum Run {
    Sweeping(Box<Sweep>),
    Finished(ExchangeOutcome),
}

pub struct Side {
    run: Run,
    meeting: Meeting,
    outbound: Option<Outbound>,
    /// The inbound direction, until the peer's last frame arrived.
    inbound: Option<Inbound>,
    /// Sweep output not yet sealed onto the wire.
    pub queue: VecDeque<Item>,
    close_sent: bool,
}

impl Side {
    fn new(vault: &Vault, connection: Connection) -> Result<Self, PeerError> {
        let (sweep, outbound, inbound) = vault.sweep(connection)?;
        Ok(Self {
            meeting: sweep.peer().meeting(),
            run: Run::Sweeping(Box::new(sweep)),
            outbound: Some(outbound),
            inbound: Some(inbound),
            queue: VecDeque::new(),
            close_sent: false,
        })
    }

    /// The finished sweep's outcome.
    #[must_use]
    pub fn outcome(&self) -> Option<ExchangeOutcome> {
        match self.run {
            Run::Sweeping(_) => None,
            Run::Finished(outcome) => Some(outcome),
        }
    }

    /// The meeting this side's admission typed.
    #[must_use]
    pub fn meeting(&self) -> Meeting {
        self.meeting
    }

    /// Run the sweep until it waits, queueing what it sends.
    fn poll(&mut self, vault: &mut Vault) -> Result<(), PeerError> {
        loop {
            // This side closed and the peer's last frame arrived: the sweep
            // finishes.
            if self.close_sent && self.inbound.is_none() {
                self.run =
                    match std::mem::replace(&mut self.run, Run::Finished(ExchangeOutcome::Retry)) {
                        Run::Sweeping(sweep) => Run::Finished(sweep.closed(vault)?),
                        finished @ Run::Finished(_) => finished,
                    };
                return Ok(());
            }
            let Run::Sweeping(sweep) = &mut self.run else {
                return Ok(());
            };
            match sweep.poll(vault)? {
                None => return Ok(()),
                Some(Output::Frame(frame)) => self.queue.push_back(Item::Frame(frame)),
                Some(Output::Last(frame)) => self.queue.push_back(Item::Last(frame)),
                Some(Output::Finish) => {
                    self.inbound.take().ok_or(PeerError::Protocol)?;
                }
            }
        }
    }

    /// Seal `item` onto the wire, as the transport would carry it.
    fn seal(&mut self, item: &Item) -> Result<Vec<Vec<u8>>, PeerError> {
        match item {
            Item::Frame(frame) => Ok(vec![self
                .outbound
                .as_mut()
                .ok_or(PeerError::Protocol)?
                .seal(frame)?
                .release()?]),
            Item::Bytes(bytes) => Ok(vec![self
                .outbound
                .as_mut()
                .ok_or(PeerError::Protocol)?
                .seal_bytes(bytes)?
                .release()?]),
            Item::Last(frame) => {
                self.close_sent = true;
                self.outbound
                    .take()
                    .ok_or(PeerError::Protocol)?
                    .close(frame)?
                    .map(|message| message?.release())
                    .collect()
            }
        }
    }

    /// Read transport messages the peer sent, cell by cell, as the
    /// transport reads them. Nothing is read after the peer's last frame.
    fn open(&mut self, vault: &mut Vault, messages: &[Vec<u8>]) -> Result<(), PeerError> {
        for cell in messages
            .iter()
            .flat_map(|message| message.chunks(vor_crypto::noise::CELL_BYTES))
        {
            let Some(frame) = self
                .inbound
                .as_mut()
                .ok_or(PeerError::Protocol)?
                .open(cell)?
            else {
                continue;
            };
            let Run::Sweeping(sweep) = &mut self.run else {
                return Err(PeerError::Protocol);
            };
            sweep.receive(vault, frame)?;
        }
        Ok(())
    }
}

/// The plaintext of the `Data` frame carrying the encoded payload `payload`
/// (its tag, then its body), as a peer's own client could build it by hand.
/// The receiving channel decodes it as it decodes every frame, so bytes that
/// fail a check there, such as an entry's author signature, are refused.
#[must_use]
pub fn data_frame(payload: &[u8]) -> Vec<u8> {
    const DATA: u8 = 0;
    [&[DATA], payload].concat()
}

/// The tag of an entry payload inside a `Data` frame.
const ENTRY_PAYLOAD: u8 = 0;
/// The tag of a membership request payload inside a `Data` frame.
pub const REQUEST_PAYLOAD: u8 = 1;
/// The tag of a membership commit payload inside a `Data` frame.
pub const COMMIT_PAYLOAD: u8 = 2;

/// The encoded payload tagged `tag` whose body is `body`: the tag, the
/// body's length as four little-endian bytes, then the body.
fn payload(tag: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).expect("a payload body fits a frame");
    [&[tag][..], &length.to_le_bytes(), body].concat()
}

/// The entry payload carrying the entry version encoded as `encoded`,
/// exactly as given.
#[must_use]
pub fn entry_payload(encoded: &[u8]) -> Vec<u8> {
    payload(ENTRY_PAYLOAD, encoded)
}

/// The membership request payload carrying the encoded request `request`.
#[must_use]
pub fn request_payload(request: &[u8]) -> Vec<u8> {
    payload(REQUEST_PAYLOAD, request)
}

/// The request payload of a removal request whose target is `target`, sent
/// by `requester`: the request's requester, then its action.
#[must_use]
pub fn removal_payload(requester: [u8; 32], target: [u8; 32]) -> Vec<u8> {
    const REMOVE: u8 = 1;
    request_payload(&[&requester[..], &[REMOVE], &target].concat())
}

/// Re-encode a frame, as a peer resending it would.
#[must_use]
///
/// # Panics
/// Panics if the supplied frame cannot be encoded and decoded by the
/// production bounded frame codec.
pub fn copy(frame: &PeerFrame) -> PeerFrame {
    PeerFrame::decode(&frame.encode().expect("an encodable frame")).expect("a decodable frame")
}

/// An admitted connection with a sweep on each end.
pub struct Link {
    pub a: Side,
    pub b: Side,
}

/// The two vaults of a link in the order of its ends.
pub struct Ends<'a> {
    pub a: &'a mut Vault,
    pub b: &'a mut Vault,
}

impl Link {
    /// `a` dials `b` at `b`'s service `served` and both sweeps start.
    ///
    /// # Errors
    /// Propagates production handshake and sweep-authorization errors.
    pub fn dial(a: &mut Vault, b: &mut Vault, served: Served) -> Result<Self, PeerError> {
        let connections = handshake(a, b, served)?;
        Self::new(a, b, connections)
    }

    /// Whichever of `a` and `b` can reach the other dials it.
    ///
    /// # Errors
    /// Propagates connection establishment and sweep-authorization errors.
    pub fn open(a: &mut Vault, b: &mut Vault) -> Result<Self, PeerError> {
        let connections = crate::connect(a, b)?;
        Self::new(a, b, connections)
    }

    /// Start both sweeps over an admitted connection: `a`'s view of `b` and
    /// `b`'s view of `a`.
    ///
    /// # Errors
    /// Rejects either connection if its vault no longer authorizes the peer.
    pub fn new(
        a: &Vault,
        b: &Vault,
        (a_view, b_view): (Connection, Connection),
    ) -> Result<Self, PeerError> {
        Ok(Self {
            a: Side::new(a, a_view)?,
            b: Side::new(b, b_view)?,
        })
    }

    pub fn side(&mut self, end: End) -> &mut Side {
        match end {
            End::A => &mut self.a,
            End::B => &mut self.b,
        }
    }

    fn sides(&mut self, from: End) -> (&mut Side, &mut Side) {
        match from {
            End::A => (&mut self.a, &mut self.b),
            End::B => (&mut self.b, &mut self.a),
        }
    }

    /// Run both sweeps until they wait.
    ///
    /// # Errors
    /// Propagates sweep polling, acknowledgement, transfer, and protocol errors
    /// from either end.
    pub fn poll(&mut self, vaults: &mut Ends<'_>) -> Result<(), PeerError> {
        self.a.poll(vaults.a)?;
        self.b.poll(vaults.b)?;
        Ok(())
    }

    /// Carry `item` from `from` to the other end through the channel.
    ///
    /// # Errors
    /// Propagates channel sealing, membership revocation, delivery, and sweep
    /// processing errors.
    pub fn carry(
        &mut self,
        vaults: &mut Ends<'_>,
        from: End,
        item: &Item,
    ) -> Result<(), PeerError> {
        let messages = self.seal(from, item)?;
        self.deliver(vaults, from, &messages)
    }

    /// Seal `item` onto `from`'s side of the wire, as the transport would
    /// write it, without delivering it.
    ///
    /// # Errors
    /// Rejects a closed outbound direction. Propagates frame encoding, Noise
    /// sealing, and membership-revocation errors.
    pub fn seal(&mut self, from: End, item: &Item) -> Result<Vec<Vec<u8>>, PeerError> {
        self.side(from).seal(item)
    }

    /// Deliver transport messages written on `from`'s side to the other end,
    /// as the transport would read them.
    ///
    /// # Errors
    /// Rejects delivery after inbound closure. Propagates Noise authentication,
    /// frame processing, and subsequent sweep polling errors.
    pub fn deliver(
        &mut self,
        vaults: &mut Ends<'_>,
        from: End,
        messages: &[Vec<u8>],
    ) -> Result<(), PeerError> {
        let (_, receiver) = self.sides(from);
        let vault = match from {
            End::A => &mut *vaults.b,
            End::B => &mut *vaults.a,
        };
        receiver.open(vault, messages)?;
        self.poll(vaults)
    }

    /// Carry the next queued item from `from`, if any. Returns whether one
    /// moved.
    ///
    /// # Errors
    /// Propagates sweep polling and queued-item channel delivery errors.
    pub fn step(&mut self, vaults: &mut Ends<'_>, from: End) -> Result<bool, PeerError> {
        self.poll(vaults)?;
        let Some(item) = self.side(from).queue.pop_front() else {
            return Ok(false);
        };
        self.carry(vaults, from, &item)?;
        Ok(true)
    }

    /// Send `frame` from `from` through its channel, as a peer that chose to
    /// send it would.
    ///
    /// # Errors
    /// Returns the channel sealing and receiver processing errors of [`Self::carry`].
    pub fn inject(
        &mut self,
        vaults: &mut Ends<'_>,
        from: End,
        frame: PeerFrame,
    ) -> Result<(), PeerError> {
        self.carry(vaults, from, &Item::Frame(Box::new(frame)))
    }

    /// Send the frame plaintext `bytes` from `from` through its channel,
    /// as a modified client that wrote them would.
    ///
    /// # Errors
    /// Returns the channel sealing and receiver processing errors of [`Self::carry`],
    /// including rejection of malformed frame bytes.
    pub fn inject_bytes(
        &mut self,
        vaults: &mut Ends<'_>,
        from: End,
        bytes: Vec<u8>,
    ) -> Result<(), PeerError> {
        self.carry(vaults, from, &Item::Bytes(bytes))
    }

    /// Carry frames in order until the next frame `from` would send matches
    /// `wanted`; that frame is taken out of the queue unsent and returned.
    /// `None` once both sweeps finished without such a frame.
    ///
    /// # Errors
    /// Propagates polling and delivery errors; returns `Protocol` for an
    /// inconsistent queued frame.
    pub fn intercept(
        &mut self,
        vaults: &mut Ends<'_>,
        from: End,
        wanted: impl Fn(&PeerFrame) -> bool,
    ) -> Result<Option<PeerFrame>, PeerError> {
        loop {
            self.poll(vaults)?;
            if let Some(Item::Frame(frame) | Item::Last(frame)) = self.side(from).queue.front() {
                if wanted(frame) {
                    let Some(Item::Frame(frame) | Item::Last(frame)) =
                        self.side(from).queue.pop_front()
                    else {
                        return Err(PeerError::Protocol);
                    };
                    return Ok(Some(*frame));
                }
            }
            let moved = self.step(vaults, from)? | self.step(vaults, from.other())?;
            if !moved {
                return Ok(None);
            }
        }
    }

    /// Carry everything in order until both sweeps finish.
    ///
    /// # Errors
    /// Propagates polling and delivery errors. Returns `Protocol` if both ends
    /// disagree on the outcome or stop making progress before finishing.
    pub fn run(&mut self, vaults: &mut Ends<'_>) -> Result<ExchangeOutcome, PeerError> {
        loop {
            let moved = self.step(vaults, End::A)? | self.step(vaults, End::B)?;
            if let (Some(a), Some(b)) = (self.a.outcome(), self.b.outcome()) {
                if a != b {
                    return Err(PeerError::Protocol);
                }
                return Ok(a);
            }
            if !moved {
                return Err(PeerError::Protocol);
            }
        }
    }
}

/// `a` dials `b`, arriving on `b`'s service `served`: the production
/// initiation, response and completion, with the reply released through
/// `b`'s channel. Returns a's view of b and b's view of a.
///
/// # Errors
/// Rejects an unavailable peer contact or a non-member response. Propagates
/// production initiation, admission, reply release, and completion errors.
pub fn handshake(
    a: &mut Vault,
    b: &mut Vault,
    served: Served,
) -> Result<(Connection, Connection), PeerError> {
    let contact = a
        .access()
        .and_then(|grant| grant.dial_candidates(b.device_id()?))?
        .into_iter()
        .next()
        .ok_or(ConnectionError::Unauthorized)?;
    let (first, dialing) = a.initiate(contact)?;
    let Responded::Member {
        reply,
        connection: b_view,
    } = b.respond(&first, served, crate::unpaced_moment())?
    else {
        return Err(PeerError::Protocol);
    };
    let reply = reply.release()?;
    Ok((dialing.complete(a, &reply)?, b_view))
}
