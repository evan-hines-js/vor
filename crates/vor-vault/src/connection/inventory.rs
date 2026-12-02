//! Bounded missing-revision negotiation. Queries name a revision inside the
//! Noise channel, and answers are bound to this authenticated connection.
use super::{
    AuthenticatedPeer, ConnectionError, Frame, PeerError, PeerTransferCursor, PeerTransferPhase,
};
use crate::{protocol::Payload, Vault, VaultError};
use borsh::{BorshDeserialize, BorshSerialize};
use vor_core::prune::InventoryId;
use vor_crypto::connection::{AvailabilityDigest, EntryPresence, SignedConnectionAcknowledgement};

#[derive(Debug)]
pub(crate) struct PreparedEntry {
    query: InventoryId,
    body: Payload,
    next: PeerTransferCursor,
}

impl PreparedEntry {
    pub(super) fn new(item: InventoryId, body: Payload, next: PeerTransferCursor) -> Self {
        Self {
            query: item,
            body,
            next,
        }
    }
    #[must_use]
    pub(crate) fn query(&self) -> InventoryId {
        self.query
    }
    /// Local lookahead only, never proof of delivery. Every prepared offer must
    /// still pass `finish_entry_offer` before its body can leave the engine.
    #[must_use]
    pub(crate) fn next_cursor(&self) -> &PeerTransferCursor {
        &self.next
    }
}

/// A decoded answer remains untrusted until `finish_entry_offer` verifies its
/// connection proof against the queried revision and the claimed presence.
#[derive(Debug, BorshSerialize, BorshDeserialize)]
pub struct EntryAvailability {
    presence: EntryPresence,
    proof: SignedConnectionAcknowledgement,
}

impl EntryAvailability {
    /// Used only on the locally generated answer, never as peer evidence.
    pub(crate) fn locally_present(&self) -> bool {
        matches!(self.presence, EntryPresence::Present)
    }
}

pub(crate) enum EntryDelivery {
    Missing {
        payload: Box<Payload>,
        next: PeerTransferCursor,
    },
    Present {
        next: PeerTransferCursor,
    },
}

impl Vault {
    pub(crate) fn answer_entry_query(
        &mut self,
        peer: &AuthenticatedPeer,
        item: InventoryId,
    ) -> Result<EntryAvailability, PeerError> {
        self.authorize_peer_frame(peer, Frame::EntryQuery)?;
        let presence = if self.store.contains(item).map_err(VaultError::from)? {
            EntryPresence::Present
        } else {
            EntryPresence::Missing
        };
        let proof = self.acknowledge_peer(peer, &AvailabilityDigest::for_query(item, presence))?;
        Ok(EntryAvailability { presence, proof })
    }

    pub(crate) fn finish_entry_offer(
        &self,
        peer: &AuthenticatedPeer,
        offered: PreparedEntry,
        answer: &EntryAvailability,
    ) -> Result<EntryDelivery, PeerError> {
        offered.next.authorize(self, peer)?;
        let PeerTransferPhase::Current(current) = &offered.next.phase else {
            return Err(ConnectionError::Unauthorized.into());
        };
        self.access()?.validate_transfer_cursor(current)?;
        self.verify_peer_acknowledgement(
            peer,
            &AvailabilityDigest::for_query(offered.query, answer.presence),
            &answer.proof,
        )?;
        Ok(match answer.presence {
            EntryPresence::Missing => EntryDelivery::Missing {
                payload: Box::new(offered.body),
                next: offered.next,
            },
            EntryPresence::Present => EntryDelivery::Present { next: offered.next },
        })
    }
}

/// A single-use comparison tied to the exact local export snapshot.
#[derive(Debug)]
pub(crate) struct PreparedInventory {
    scope: PeerTransferCursor,
    comparison: crate::transfer::InventoryComparison,
}
impl PreparedInventory {
    pub(super) fn new(
        scope: PeerTransferCursor,
        comparison: crate::transfer::InventoryComparison,
    ) -> Self {
        Self { scope, comparison }
    }
    pub(crate) fn summary(&self) -> vor_crypto::connection::InventorySummary {
        self.comparison.summary()
    }
}

/// A peer's claim, never a capability to skip export until verified.
#[derive(Debug, BorshSerialize, BorshDeserialize)]
pub struct InventoryAgreement {
    matched: vor_crypto::connection::InventoryMatch,
    proof: SignedConnectionAcknowledgement,
}

impl Vault {
    pub(crate) fn answer_inventory_summary(
        &mut self,
        peer: &AuthenticatedPeer,
        summary: vor_crypto::connection::InventorySummary,
    ) -> Result<InventoryAgreement, PeerError> {
        use vor_crypto::connection::{InventoryAgreementDigest, InventoryMatch};
        self.authorize_peer_frame(peer, Frame::EntryQuery)?;
        let matched = if self.store.inventory_summary().map_err(VaultError::from)? == summary {
            InventoryMatch::Equal
        } else {
            InventoryMatch::Different
        };
        let proof = self.acknowledge_peer(
            peer,
            &InventoryAgreementDigest::for_summary(summary, matched),
        )?;
        Ok(InventoryAgreement { matched, proof })
    }

    pub(crate) fn finish_inventory_comparison(
        &self,
        peer: &AuthenticatedPeer,
        offered: PreparedInventory,
        answer: &InventoryAgreement,
    ) -> Result<PeerTransferCursor, PeerError> {
        use vor_crypto::connection::InventoryAgreementDigest;
        offered.scope.authorize(self, peer)?;
        offered.comparison.validate(&self.access()?)?;
        self.verify_peer_acknowledgement(
            peer,
            &InventoryAgreementDigest::for_summary(offered.summary(), answer.matched),
            &answer.proof,
        )?;
        Ok(PeerTransferCursor {
            phase: PeerTransferPhase::Current(offered.comparison.finish(answer.matched)),
            ..offered.scope
        })
    }
}
