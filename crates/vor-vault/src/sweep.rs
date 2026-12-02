//! One bidirectional sweep over an admitted connection, without I/O. The
//! sweep consumes the frames the peer sent and produces the frames to send;
//! an adapter only moves them through the channel. Each side exports its
//! snapshot and ingests the peer's:
//!
//! - membership queue items and entry bodies travel as `Data`, each
//!   acknowledged by a `Progress` proof over the durable prefix before the
//!   next leaves. Large payloads use bounded authenticated fragments; their
//!   intermediate receipts prove transport progress, never durable ingestion;
//! - after membership queue traffic, a signed inventory-summary comparison
//!   can skip matching entry/prune state. The answer binds the exact summary
//!   and connection; a changed local snapshot invalidates the shortcut;
//! - when inventories differ, every kept entry version and prune record is offered in
//!   windows of [`INVENTORY_WINDOW`] queries naming its identifier, and only
//!   bodies the peer lacks are sent;
//! - acknowledged progress is checkpointed, so a later sweep with the same
//!   peer resumes it while the snapshot is unchanged, and a local commit
//!   replaces the snapshot within the sweep;
//! - each direction ends with `End`, whose digest binds the ordered
//!   transcript, and the peer's signed `Acknowledgement` of it.
//!
//! Each side's last frame closes its direction ([`Output::Last`]), which
//! the channel pads to its bucket. Once the peer's last frame arrived too
//! ([`Output::Finish`]) and this
//! side's last frame is written, the adapter finishes the sweep with
//! [`Sweep::closed`], which verifies the peer's acknowledgement and records
//! the exchange.
use crate::{
    connection::{
        channel::{Inbound, Outbound, Received},
        frame::{
            fragment::{Assembly, Fragments},
            PeerFrame,
        },
        Connection, EntryAvailability, EntryDelivery, Frame, PeerError, PeerTransferCursor,
        PeerTransferStep, PreparedEntry, PreparedInventory,
    },
    generation::GenerationWatch,
    transfer::TransferError,
    Vault,
};
use std::{
    collections::{BTreeSet, VecDeque},
    sync::Arc,
};
use vor_crypto::connection::{
    AcknowledgementDigest, CompletionDigest, SignedConnectionAcknowledgement,
    TransferTranscript as Transcript,
};
use vor_crypto::connection::{AuthenticatedPeer, ExchangeOutcome};

/// Entry offers in flight at once. One window shares latency; data still
/// requires individual durable receipts. It also bounds the replies one side
/// may owe the other: a peer never has more frames awaiting an answer.
pub const INVENTORY_WINDOW: usize = 8;

/// A frame waiting to leave: this side's own export, or a reply the peer is
/// owed for a frame it sent.
enum Outgoing {
    Export(PeerFrame),
    Reply(PeerFrame),
}

/// The frames waiting to leave, in order. The replies in it are bounded by
/// [`INVENTORY_WINDOW`]: a peer that sends more without reading the answers
/// is refused.
#[derive(Default)]
struct Outbox(VecDeque<Outgoing>);

impl Outbox {
    fn export(&mut self, frame: PeerFrame) {
        self.0.push_back(Outgoing::Export(frame));
    }

    /// Whether another reply fits, checked before its frame is handled.
    fn room(&self) -> Result<(), PeerError> {
        let owed = self
            .0
            .iter()
            .filter(|frame| matches!(frame, Outgoing::Reply(_)))
            .count();
        if owed >= INVENTORY_WINDOW {
            return Err(PeerError::RepliesOwed);
        }
        Ok(())
    }

    fn reply(&mut self, frame: PeerFrame) {
        self.0.push_back(Outgoing::Reply(frame));
    }

    fn next(&mut self) -> Option<PeerFrame> {
        self.0.pop_front().map(|frame| match frame {
            Outgoing::Export(frame) | Outgoing::Reply(frame) => frame,
        })
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What the sweep asks of the adapter, in order.
#[derive(Debug)]
pub enum Output {
    Frame(Box<PeerFrame>),
    /// This side's last frame: close the outbound direction with it.
    Last(Box<PeerFrame>),
    /// The peer sent its last frame: read nothing more, and finish with
    /// [`Sweep::closed`] once this side's last frame is written.
    Finish,
}

/// How this side's export ended: the outcome and the digest binding its
/// transcript.
#[derive(Clone, Copy)]
struct Sent {
    outcome: ExchangeOutcome,
    digest: CompletionDigest,
}

/// Where this side's export stands.
enum Export {
    /// Take a fresh snapshot: resume acknowledged progress if it is still
    /// valid, or start over.
    Snapshot,
    Ready(PeerTransferCursor),
    Comparing(Box<PreparedInventory>),
    /// One `Data` frame is out; its `Progress` proof settles it.
    Delivered(Box<Pending>),
    /// A partial payload receipt cannot checkpoint any durable progress.
    Fragmenting {
        remaining: Fragments,
        pending: Box<Pending>,
    },
    /// A window of queries is out; their answers arrive in order.
    Querying(Box<Window>),
    /// `End` is out; the peer's signed acknowledgement of it, once it came.
    Ended {
        sent: Sent,
        acknowledgement: Option<SignedConnectionAcknowledgement>,
    },
}

/// One window of entry offers, answered in order: `awaiting` is the offer the
/// next answer is for, `queued` the ones after it. `last` is where export
/// continues once every offer settled.
struct Window {
    awaiting: PreparedEntry,
    queued: VecDeque<PreparedEntry>,
    answered: VecDeque<(PreparedEntry, EntryAvailability)>,
    last: PeerTransferCursor,
}

/// What a `Progress` proof settles: the frame that went out, checkpointed
/// at `next`; the answered offers after it, for a window's body; and where
/// export continues once all settled. A queue item has no offers after it
/// and continues from `next`.
struct Pending {
    next: PeerTransferCursor,
    rest: VecDeque<(PreparedEntry, EntryAvailability)>,
    last: PeerTransferCursor,
}

enum Ingest {
    Receiving {
        transcript: Transcript,
        assembly: Assembly,
    },
    Ended(ExchangeOutcome),
}

/// Both directions still carry frames.
struct Exchanging {
    export: Export,
    ingest: Ingest,
}

/// Both directions sent their last frame, and this side holds the peer's
/// acknowledgement of its `End`.
struct Ended {
    sent: Sent,
    received: ExchangeOutcome,
    acknowledgement: SignedConnectionAcknowledgement,
}

/// The sweep's phases, in the only order they can come. Each holds exactly
/// what the next step needs.
enum Phase {
    Exchanging(Box<Exchanging>),
    /// This side sent its last frame and closed; the peer's
    /// acknowledgement may still be on its way.
    Closed {
        sent: Sent,
        received: ExchangeOutcome,
        acknowledgement: Option<SignedConnectionAcknowledgement>,
    },
    /// The peer's last frame arrived too.
    Finishing(Ended),
}

/// Bounded work without advancing either transfer. Exhaustion yields the
/// connection; it is not an accusation against the peer. Crossed inventory
/// windows require up to two windows of queries/answers plus their summary,
/// agreement, body and receipt. Those control/progress frames must fit too:
/// checking only the windows rejects the very receipt that could checkpoint
/// them, especially when an incoming body replaces the local snapshot.
struct ProgressAllowance {
    left: Option<std::num::NonZeroUsize>,
    summary: Option<vor_crypto::connection::InventorySummary>,
}

impl Default for ProgressAllowance {
    fn default() -> Self {
        Self {
            left: std::num::NonZeroUsize::new(2 * INVENTORY_WINDOW + 4),
            summary: None,
        }
    }
}

impl ProgressAllowance {
    fn spend(&mut self) -> Result<(), PeerError> {
        let left = self.left.ok_or(PeerError::Yielded)?;
        self.left = std::num::NonZeroUsize::new(left.get() - 1);
        Ok(())
    }

    fn advanced(&mut self) {
        *self = Self::default();
    }
}

pub struct Sweep {
    peer: AuthenticatedPeer,
    watch: Arc<GenerationWatch>,
    /// What this side exported, in order.
    transcript: Transcript,
    outbox: Outbox,
    phase: Phase,
    allowance: ProgressAllowance,
    // At most one credit per locally held item per connection. Unknown IDs
    // consume work but never allocate here; replay cannot replenish credit.
    compared_items: BTreeSet<vor_core::prune::InventoryId>,
    /// What the peer proved it holds, or was sent, on this connection: a
    /// later walk of the inventory skips it rather than query it again,
    /// which the peer could not count as progress.
    held_by_peer: BTreeSet<vor_core::prune::InventoryId>,
}

impl Vault {
    /// Begin the sweep over an admitted connection. Returns the channel's
    /// two directions for the adapter to move bytes through.
    ///
    /// # Errors
    /// Rejects a connection whose authenticated peer is not authorized by the
    /// current MLS session.
    pub fn sweep(&self, connection: Connection) -> Result<(Sweep, Outbound, Inbound), PeerError> {
        let (peer, watch, outbound, inbound) = connection.into_parts();
        self.session.authorize_connection(&peer)?;
        Ok((
            Sweep {
                peer,
                watch,
                transcript: Transcript::new(),
                allowance: ProgressAllowance::default(),
                compared_items: BTreeSet::new(),
                held_by_peer: BTreeSet::new(),
                outbox: Outbox::default(),
                phase: Phase::Exchanging(Box::new(Exchanging {
                    export: Export::Snapshot,
                    ingest: Ingest::Receiving {
                        transcript: Transcript::new(),
                        assembly: Assembly::default(),
                    },
                })),
            },
            outbound,
            inbound,
        ))
    }
}

/// Whether a checkpoint held, or a local commit replaced the snapshot the
/// acknowledged progress came from.
enum Snapshot {
    Unchanged,
    Replaced,
}

impl Sweep {
    #[must_use]
    pub fn peer(&self) -> &AuthenticatedPeer {
        &self.peer
    }

    /// The next thing to do, or `None` while waiting for the peer.
    ///
    /// # Errors
    /// Propagates transfer authorization, snapshot storage, frame encoding, and
    /// protocol errors while advancing the export.
    pub fn poll(&mut self, vault: &mut Vault) -> Result<Option<Output>, PeerError> {
        if let Some(frame) = self.outbox.next() {
            return Ok(Some(self.leaving(frame)));
        }
        if let Ok(mut current) = self.take_export() {
            let advanced = self.advance(vault, &mut current);
            self.set_export(current);
            advanced?;
        }
        if let Some(frame) = self.outbox.next() {
            return Ok(Some(self.leaving(frame)));
        }
        // The peer acknowledges only an ended export, so this side has
        // always closed before the peer's last frame can have arrived.
        let Phase::Closed {
            sent,
            received,
            acknowledgement,
        } = &mut self.phase
        else {
            return Ok(None);
        };
        let Some(acknowledgement) = acknowledgement.take() else {
            return Ok(None);
        };
        let finishing = Phase::Finishing(Ended {
            sent: *sent,
            received: *received,
            acknowledgement,
        });
        self.phase = finishing;
        Ok(Some(Output::Finish))
    }

    /// `frame` on its way out: this side's last once both directions ended
    /// and nothing else waits to leave, since an ended export queues
    /// nothing more and the peer's `End` is the last frame owed a reply.
    fn leaving(&mut self, frame: PeerFrame) -> Output {
        let Phase::Exchanging(exchanging) = &mut self.phase else {
            return Output::Frame(Box::new(frame));
        };
        match (&mut exchanging.export, &exchanging.ingest) {
            (
                Export::Ended {
                    sent,
                    acknowledgement,
                },
                Ingest::Ended(received),
            ) if self.outbox.is_empty() => {
                let closed = Phase::Closed {
                    sent: *sent,
                    received: *received,
                    acknowledgement: acknowledgement.take(),
                };
                self.phase = closed;
                Output::Last(Box::new(frame))
            }
            _ => Output::Frame(Box::new(frame)),
        }
    }

    /// Both directions are through: the peer's last frame arrived before
    /// [`Output::Finish`], and this side's last frame is written. Verify the
    /// peer's acknowledgement of this side's transcript and record the
    /// finished exchange.
    ///
    /// # Errors
    /// Rejects a sweep not ready to finish or an invalid peer acknowledgement.
    /// Propagates authorization and transfer completion errors.
    pub fn closed(self, vault: &mut Vault) -> Result<ExchangeOutcome, PeerError> {
        let Phase::Finishing(ended) = self.phase else {
            return Err(PeerError::Protocol);
        };
        vault.verify_peer_acknowledgement(
            &self.peer,
            &ended.sent.digest,
            &ended.acknowledgement,
        )?;
        vault.finish_peer_transfer(&self.peer)?;
        if ended.sent.outcome == ExchangeOutcome::Retry || ended.received == ExchangeOutcome::Retry
        {
            return Ok(ExchangeOutcome::Retry);
        }
        vault.exchange_finished(self.peer.device());
        Ok(ExchangeOutcome::Finished)
    }

    /// Take one frame from the peer into a bare engine, for tests that hold
    /// one: an engine shown to be a copy ends in
    /// `Err(PeerError::Vault(VaultError::Copied))`, and its holder drops it.
    /// Every application engine takes frames through
    /// [`crate::local::EngineMut::receive`], which drops it there.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Rejects frames from another channel, malformed or out-of-order frames,
    /// invalid peer actions, and exhausted progress or reply windows. Propagates
    /// transfer and vault errors, including `Copied` when the holder must drop
    /// the obsolete engine.
    pub fn receive(&mut self, vault: &mut Vault, received: Received) -> Result<(), PeerError> {
        self.take(vault, received)
    }

    /// Take one frame from the peer. Bytes that decode to no frame are
    /// refused by the per-frame check, which counts them against the peer.
    /// A frame that needs a reply is refused while the peer already has a
    /// whole window of replies unread.
    pub(crate) fn take(&mut self, vault: &mut Vault, received: Received) -> Result<(), PeerError> {
        let Ok(frame) = received.decoded_for(&self.watch)? else {
            vault.authorize_peer_frame(&self.peer, Frame::Undecodable)?;
            return Err(PeerError::Protocol);
        };
        // A bounded fragmented payload spends one item when complete, not
        // one per fragment: useful large transfers must remain possible.
        if !matches!(frame, PeerFrame::Fragment(_)) {
            self.allowance.spend()?;
        }
        match frame {
            PeerFrame::InventorySummary(_)
            | PeerFrame::EntryQuery(_)
            | PeerFrame::Data(_)
            | PeerFrame::Fragment(_)
            | PeerFrame::End { .. } => self.ingest(vault, &frame),
            PeerFrame::Acknowledgement(proof) => self.acknowledged(proof),
            PeerFrame::Progress(proof) => self.progressed(vault, &proof),
            PeerFrame::EntryAvailability(answer) => self.answered(vault, answer),
            PeerFrame::InventoryAgreement(answer) => self.compared(vault, &answer),
            PeerFrame::AccessRequest(_) | PeerFrame::AccessReply(_) => Err(PeerError::Protocol),
        }
    }

    /// A frame of the peer's export.
    fn ingest(&mut self, vault: &mut Vault, frame: &PeerFrame) -> Result<(), PeerError> {
        let Phase::Exchanging(exchanging) = &mut self.phase else {
            return Err(PeerError::Protocol);
        };
        let Ingest::Receiving {
            transcript,
            assembly,
        } = &mut exchanging.ingest
        else {
            return Err(PeerError::Protocol);
        };
        self.outbox.room()?;
        if !matches!(frame, PeerFrame::Fragment(_)) {
            assembly.idle().map_err(|_| PeerError::Protocol)?;
        }
        match frame {
            PeerFrame::Fragment(piece) => {
                if !self.watch.unchanged() {
                    return Err(PeerError::MembershipChanged);
                }
                vault.session.authorize_connection(&self.peer)?;
                if let Some(payload) = assembly.push(piece).map_err(|_| PeerError::Protocol)? {
                    self.allowance.spend()?;
                    if receive_progress(&self.watch, vault, &self.peer, &payload)? {
                        self.allowance.advanced();
                    }
                }
                let progress = transcript.append(&encoded(frame)?);
                let proof = vault.acknowledge_peer(&self.peer, &progress)?;
                self.outbox.reply(PeerFrame::Progress(proof));
            }
            PeerFrame::InventorySummary(summary) => {
                // Repeating the same comparison without intervening transfer
                // progress cannot hold a circuit for an entire query window.
                // Real progress resets this memory with the work allowance.
                if self.allowance.summary == Some(*summary) {
                    return Err(PeerError::Yielded);
                }
                self.allowance.summary = Some(*summary);
                let answer = vault.answer_inventory_summary(&self.peer, *summary)?;
                transcript.append(&encoded(frame)?);
                self.outbox.reply(PeerFrame::InventoryAgreement(answer));
            }
            PeerFrame::EntryQuery(query) => {
                let answer = vault.answer_entry_query(&self.peer, *query)?;
                if answer.locally_present() && self.compared_items.insert(*query) {
                    self.allowance.advanced();
                }
                transcript.append(&encoded(frame)?);
                self.outbox.reply(PeerFrame::EntryAvailability(answer));
            }
            PeerFrame::Data(payload) => {
                if receive_progress(&self.watch, vault, &self.peer, payload)? {
                    self.allowance.advanced();
                }
                let progress = transcript.append(&encoded(frame)?);
                let proof = vault.acknowledge_peer(&self.peer, &progress)?;
                self.outbox.reply(PeerFrame::Progress(proof));
            }
            PeerFrame::End { outcome, digest } => {
                let completion = transcript.finish(*outcome);
                if completion.as_bytes() != digest {
                    return Err(PeerError::Protocol);
                }
                let proof = vault.acknowledge_peer(&self.peer, &completion)?;
                self.outbox.reply(PeerFrame::Acknowledgement(proof));
                exchanging.ingest = Ingest::Ended(*outcome);
            }
            _ => return Err(PeerError::Protocol),
        }
        Ok(())
    }

    fn compared(
        &mut self,
        vault: &mut Vault,
        answer: &crate::connection::InventoryAgreement,
    ) -> Result<(), PeerError> {
        let Export::Comparing(offered) = self.take_export()? else {
            return Err(PeerError::Protocol);
        };
        let next = match vault.finish_inventory_comparison(&self.peer, *offered, answer) {
            Ok(next) => {
                vault.checkpoint_peer_transfer(&self.peer, &next)?;
                self.allowance.advanced();
                Export::Ready(next)
            }
            Err(PeerError::Transfer(TransferError::RestartRequired)) => Export::Snapshot,
            Err(error) => return Err(error),
        };
        self.set_export(next);
        Ok(())
    }

    /// The peer's signed acknowledgement of this side's `End`, which may
    /// arrive before or after this side closed.
    fn acknowledged(&mut self, proof: SignedConnectionAcknowledgement) -> Result<(), PeerError> {
        let slot = match &mut self.phase {
            Phase::Exchanging(exchanging) => match &mut exchanging.export {
                Export::Ended {
                    acknowledgement: slot @ None,
                    ..
                } => slot,
                _ => return Err(PeerError::Protocol),
            },
            Phase::Closed {
                acknowledgement: slot @ None,
                ..
            } => slot,
            _ => return Err(PeerError::Protocol),
        };
        *slot = Some(proof);
        Ok(())
    }

    /// The export while exchanging, taken out for one step; `set_export`
    /// returns it.
    fn take_export(&mut self) -> Result<Export, PeerError> {
        match &mut self.phase {
            Phase::Exchanging(exchanging) => {
                Ok(std::mem::replace(&mut exchanging.export, Export::Snapshot))
            }
            _ => Err(PeerError::Protocol),
        }
    }

    /// A connection-bound receipt: partial fragments advance only transport;
    /// the last fragment or a whole Data frame may checkpoint durable progress.
    fn progressed(
        &mut self,
        vault: &mut Vault,
        proof: &SignedConnectionAcknowledgement,
    ) -> Result<(), PeerError> {
        let current = self.take_export()?;
        vault.verify_peer_acknowledgement(&self.peer, &self.transcript.progress(), proof)?;
        let settled = match current {
            Export::Fragmenting { remaining, pending } => {
                let next = self.send_fragment(remaining, pending)?;
                self.set_export(next);
                self.allowance.advanced();
                return Ok(());
            }
            Export::Delivered(settled) => settled,
            other => {
                self.set_export(other);
                return Err(PeerError::Protocol);
            }
        };
        let Pending { next, rest, last } = *settled;
        let next = match self.checkpoint(vault, &next)? {
            Snapshot::Unchanged => self.settle(vault, rest, last)?,
            Snapshot::Replaced => Export::Snapshot,
        };
        self.set_export(next);
        Ok(())
    }

    /// The peer's answer to the window's next unanswered query.
    fn answered(&mut self, vault: &mut Vault, answer: EntryAvailability) -> Result<(), PeerError> {
        let current = self.take_export()?;
        let Export::Querying(window) = current else {
            self.set_export(current);
            return Err(PeerError::Protocol);
        };
        let Window {
            awaiting,
            mut queued,
            mut answered,
            last,
        } = *window;
        answered.push_back((awaiting, answer));
        let next = if let Some(awaiting) = queued.pop_front() {
            Export::Querying(Box::new(Window {
                awaiting,
                queued,
                answered,
                last,
            }))
        } else {
            self.settle(vault, answered, last)?
        };
        self.set_export(next);
        Ok(())
    }

    fn set_export(&mut self, next: Export) {
        if let Phase::Exchanging(exchanging) = &mut self.phase {
            exchanging.export = next;
        }
    }

    /// Record acknowledged progress against the snapshot it was exported
    /// from.
    fn checkpoint(
        &mut self,
        vault: &mut Vault,
        next: &PeerTransferCursor,
    ) -> Result<Snapshot, PeerError> {
        match vault.checkpoint_peer_transfer(&self.peer, next) {
            Ok(()) => {
                self.allowance.advanced();
                Ok(Snapshot::Unchanged)
            }
            Err(PeerError::Transfer(TransferError::RestartRequired)) => Ok(Snapshot::Replaced),
            Err(error) => Err(error),
        }
    }

    /// Release the answered offers in order: a body the peer lacks goes out
    /// and waits for its proof; an entry it holds settles at once. Export
    /// continues from `last` once all settled.
    fn settle(
        &mut self,
        vault: &mut Vault,
        mut rest: VecDeque<(PreparedEntry, EntryAvailability)>,
        last: PeerTransferCursor,
    ) -> Result<Export, PeerError> {
        while let Some((offer, answer)) = rest.pop_front() {
            let query = offer.query();
            // Recheck the current epoch, generation, recipient and proof
            // immediately before releasing each body.
            match vault.finish_entry_offer(&self.peer, offer, &answer) {
                Ok(EntryDelivery::Missing { payload, next }) => {
                    self.held_by_peer.insert(query);
                    return self.deliver(*payload, Box::new(Pending { next, rest, last }));
                }
                Ok(EntryDelivery::Present { next }) => {
                    self.held_by_peer.insert(query);
                    if let Snapshot::Replaced = self.checkpoint(vault, &next)? {
                        return Ok(Export::Snapshot);
                    }
                }
                Err(PeerError::Transfer(TransferError::RestartRequired)) => {
                    return Ok(Export::Snapshot)
                }
                Err(error) => return Err(error),
            }
        }
        Ok(Export::Ready(last))
    }

    /// Move the export forward until it sends something or waits.
    fn advance(&mut self, vault: &mut Vault, export: &mut Export) -> Result<(), PeerError> {
        loop {
            let cursor = match export {
                Export::Snapshot => {
                    *export = Export::Ready(vault.resume_peer_transfer(&self.peer)?);
                    continue;
                }
                Export::Ready(cursor) => cursor,
                Export::Comparing(_)
                | Export::Delivered(_)
                | Export::Fragmenting { .. }
                | Export::Querying(_)
                | Export::Ended { .. } => return Ok(()),
            };
            *export = match vault.peer_transfer_next(&self.peer, cursor) {
                Ok(PeerTransferStep::Send { payload, next }) => self.deliver(
                    payload,
                    Box::new(Pending {
                        last: next.clone(),
                        next,
                        rest: VecDeque::new(),
                    }),
                )?,
                Ok(PeerTransferStep::Offer(offer))
                    if self.held_by_peer.contains(&offer.query()) =>
                {
                    Export::Ready(offer.next_cursor().clone())
                }
                Ok(PeerTransferStep::Offer(offer)) => self.offer(vault, offer)?,
                Ok(PeerTransferStep::Compare(offered)) => {
                    self.send_recorded(PeerFrame::InventorySummary(offered.summary()))?;
                    Export::Comparing(Box::new(offered))
                }
                Ok(PeerTransferStep::Retry) => self.end(ExchangeOutcome::Retry),
                Ok(PeerTransferStep::Complete) => self.end(ExchangeOutcome::Finished),
                Err(PeerError::Transfer(TransferError::RestartRequired)) => Export::Snapshot,
                Err(error) => return Err(error),
            };
        }
    }

    /// Offer up to one window of entries starting with `first`.
    fn offer(&mut self, vault: &Vault, first: PreparedEntry) -> Result<Export, PeerError> {
        let mut last = first.next_cursor().clone();
        let mut queued = VecDeque::new();
        while queued.len() + 1 < INVENTORY_WINDOW {
            match vault.peer_transfer_next(&self.peer, &last) {
                Ok(PeerTransferStep::Offer(offer)) => {
                    last = offer.next_cursor().clone();
                    if !self.held_by_peer.contains(&offer.query()) {
                        queued.push_back(offer);
                    }
                }
                Ok(PeerTransferStep::Complete) => break,
                Err(PeerError::Transfer(TransferError::RestartRequired)) => {
                    return Ok(Export::Snapshot)
                }
                Err(error) => return Err(error),
                // Entry inventory is the final phase of current-state export.
                Ok(_) => return Err(PeerError::Protocol),
            }
        }
        let queries: Vec<_> = std::iter::once(&first)
            .chain(&queued)
            .map(PreparedEntry::query)
            .collect();
        for query in queries {
            self.send_recorded(PeerFrame::EntryQuery(query))?;
        }
        Ok(Export::Querying(Box::new(Window {
            awaiting: first,
            queued,
            answered: VecDeque::new(),
            last,
        })))
    }

    fn deliver(
        &mut self,
        payload: crate::connection::Payload,
        pending: Box<Pending>,
    ) -> Result<Export, PeerError> {
        let frame = PeerFrame::Data(payload);
        if let Some(parts) = Fragments::large(frame.encode().map_err(|_| PeerError::Protocol)?) {
            self.send_fragment(parts, pending)
        } else {
            self.send_recorded(frame)?;
            Ok(Export::Delivered(pending))
        }
    }

    fn send_fragment(
        &mut self,
        parts: Fragments,
        pending: Box<Pending>,
    ) -> Result<Export, PeerError> {
        let (piece, rest) = parts.next();
        self.send_recorded(PeerFrame::Fragment(piece))?;
        Ok(match rest {
            Some(remaining) => Export::Fragmenting { remaining, pending },
            None => Export::Delivered(pending),
        })
    }

    /// Send `frame` as part of this side's transcript.
    fn send_recorded(&mut self, frame: PeerFrame) -> Result<(), PeerError> {
        self.transcript.append(&encoded(&frame)?);
        self.outbox.export(frame);
        Ok(())
    }

    fn end(&mut self, outcome: ExchangeOutcome) -> Export {
        let digest = self.transcript.finish(outcome);
        self.outbox.export(PeerFrame::End {
            outcome,
            digest: *digest.as_bytes(),
        });
        Export::Ended {
            sent: Sent { outcome, digest },
            acknowledgement: None,
        }
    }
}

/// Only durable state changes replenish receive work. Replaying an already
/// held payload is valid but cannot keep a selected round occupied forever.
fn receive_progress(
    watch: &GenerationWatch,
    vault: &mut Vault,
    peer: &AuthenticatedPeer,
    payload: &crate::connection::Payload,
) -> Result<bool, PeerError> {
    let before = vault
        .store
        .state_generation()
        .map_err(crate::VaultError::from)?;
    watch.receive(vault, peer, payload)?;
    let after = vault
        .store
        .state_generation()
        .map_err(crate::VaultError::from)?;
    if before == after {
        Ok(false)
    } else {
        vault.finished_exchanges.received(peer.device());
        Ok(true)
    }
}

/// The exact bytes `frame` crosses the channel as, which both transcripts
/// bind.
fn encoded(frame: &PeerFrame) -> Result<zeroize::Zeroizing<Vec<u8>>, PeerError> {
    frame.encode().map_err(|_| PeerError::Protocol)
}

impl std::fmt::Debug for Sweep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sweep")
            .field("peer", &self.peer.device())
            .finish_non_exhaustive()
    }
}
