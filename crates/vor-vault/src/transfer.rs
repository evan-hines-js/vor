//! Bounded export of everything a vault keeps for one peer at this epoch:
//! membership queue items, the authority records it carries, the
//! authority's key grants and prune records, and every kept entry version,
//! each after every version it names that this device keeps
//! (`EntryPosition`), driven only by the sweep. A cursor is local connection state, never an authorization
//! credential or a delivery acknowledgement. A sweep resumes acknowledged
//! progress in an unchanged snapshot and otherwise starts over. Which vault,
//! device and recipient a cursor belongs to is the enclosing connection
//! cursor's to check; this one names only its snapshot and progress.
use crate::{protocol::Payload, store::vault::EntryPosition, VaultAccess, VaultError};
use vor_core::keys::GrantId;
use vor_core::prune::{InventoryId, PruneId};
use vor_core::EpochId;
use vor_ids::DeviceKey;

#[derive(Clone, Debug)]
pub(crate) struct TransferCursor {
    epoch: EpochId,
    generation: crate::directory::StateGeneration,
    phase: Phase,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Phase {
    Queue {
        after: Option<vor_crypto::membership::MembershipRequestId>,
    },
    Records {
        after: Option<crate::store::vault::RecordKey>,
    },
    Grants {
        after: Option<GrantId>,
    },
    Prunes {
        after: Option<PruneId>,
    },
    Entries {
        after: Option<EntryPosition>,
    },
    Complete,
}

impl TransferCursor {
    pub(crate) fn precedes(&self, next: &Self) -> bool {
        self.epoch == next.epoch && self.generation == next.generation && self.phase <= next.phase
    }
    /// The inventory item this cursor last exported, which the peer is
    /// asked about before its body leaves.
    pub(crate) fn inventory(&self) -> Option<InventoryId> {
        match self.phase {
            Phase::Entries { after } => after.map(|after| InventoryId::Version(after.revision())),
            Phase::Prunes { after } => after.map(InventoryId::Prune),
            Phase::Grants { after } => after.map(InventoryId::Grant),
            Phase::Queue { .. } | Phase::Records { .. } | Phase::Complete => None,
        }
    }
}

#[derive(Debug)]
pub(crate) enum TransferStep {
    Compare(InventoryComparison),
    Send {
        payload: Box<Payload>,
        next: TransferCursor,
    },
    /// Export was exhausted, not proof that the recipient durably received it.
    Complete,
}

/// Owns one export snapshot. Both possible continuations are derived from it,
/// so an agreement cannot accidentally skip into a different snapshot.
#[derive(Debug)]
pub(crate) struct InventoryComparison {
    summary: vor_crypto::connection::InventorySummary,
    snapshot: TransferCursor,
}

impl InventoryComparison {
    pub(crate) fn summary(&self) -> vor_crypto::connection::InventorySummary {
        self.summary
    }

    pub(crate) fn validate(&self, access: &VaultAccess<'_>) -> Result<(), TransferError> {
        access.validate_transfer_cursor(&self.snapshot)
    }

    pub(crate) fn finish(self, matched: vor_crypto::connection::InventoryMatch) -> TransferCursor {
        use vor_crypto::connection::InventoryMatch;
        TransferCursor {
            phase: match matched {
                InventoryMatch::Different => Phase::Grants { after: None },
                InventoryMatch::Equal => Phase::Complete,
            },
            ..self.snapshot
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("vault changed during export; restart with a fresh cursor")]
    RestartRequired,
    #[error("required membership commit for epoch {} is unavailable", .0.get())]
    MissingCommit(vor_core::EpochId),
}

impl VaultAccess<'_> {
    /// Export to a peer at this device's epoch.
    pub(crate) fn begin_transfer(&self) -> Result<TransferCursor, TransferError> {
        let vault = self.vault;
        Ok(TransferCursor {
            epoch: vault.epoch(),
            generation: vault.store.state_generation().map_err(VaultError::from)?,
            phase: Phase::Queue { after: None },
        })
    }
    /// Produces one payload for `recipient` without mutating the cursor. A
    /// failed send can retry it. Call only for a peer admitted on a Noise
    /// channel, the payload's only protection on the wire.
    pub(crate) fn transfer_next(
        &self,
        recipient: DeviceKey,
        cursor: &TransferCursor,
    ) -> Result<TransferStep, TransferError> {
        self.validate_transfer_cursor(cursor)?;
        self.transfer_next_validated(recipient, cursor)
    }

    pub(crate) fn validate_transfer_cursor(
        &self,
        cursor: &TransferCursor,
    ) -> Result<(), TransferError> {
        let vault = self.vault;
        if cursor.epoch != vault.epoch()
            || cursor.generation != vault.store.state_generation().map_err(VaultError::from)?
        {
            return Err(TransferError::RestartRequired);
        }
        Ok(())
    }

    /// The next membership request or receipt `recipient` is owed in the
    /// queue phase: the committer sends receipts, a member its requests to
    /// the committer.
    fn queue_step(
        &self,
        recipient: DeviceKey,
        cursor: &TransferCursor,
    ) -> Result<Option<TransferStep>, TransferError> {
        let Phase::Queue { after } = cursor.phase else {
            return Ok(None);
        };
        let vault = self.vault;
        let committer = vault.session.roster().committer();
        let payload = if self.device == committer {
            vault
                .store
                .next_membership_receipt(recipient, after)
                .map_err(VaultError::from)?
                .map(|receipt| (receipt.request_id(), Payload::MembershipReceipt(receipt)))
        } else if recipient == committer {
            vault
                .store
                .next_pending_membership(self.device, after)
                .map_err(VaultError::from)?
                .map(|request| (request.id(), Payload::MembershipRequest(request)))
        } else {
            None
        };
        Ok(payload.map(|(id, payload)| TransferStep::Send {
            payload: Box::new(payload),
            next: TransferCursor {
                phase: Phase::Queue { after: Some(id) },
                ..cursor.clone()
            },
        }))
    }

    fn transfer_next_validated(
        &self,
        recipient: DeviceKey,
        cursor: &TransferCursor,
    ) -> Result<TransferStep, TransferError> {
        let vault = self.vault;
        if let Some(step) = self.queue_step(recipient, cursor)? {
            return Ok(step);
        }
        // Every member relays every authority record it carries: each one
        // is checked by its own signature wherever it arrives.
        if let Phase::Queue { .. } | Phase::Records { .. } = &cursor.phase {
            let after = match &cursor.phase {
                Phase::Records { after } => after.as_ref(),
                _ => None,
            };
            if let Some((key, record)) = vault.store.next_record(after).map_err(VaultError::from)? {
                return Ok(TransferStep::Send {
                    payload: Box::new(Payload::Authority(Box::new(record))),
                    next: TransferCursor {
                        phase: Phase::Records { after: Some(key) },
                        ..cursor.clone()
                    },
                });
            }
        }
        // Every member sends its own membership requests; only members that
        // relay (every writer, and the mailbox) send entry state.
        if !vault.session.relays(self.device) {
            return Ok(TransferStep::Complete);
        }
        if matches!(cursor.phase, Phase::Queue { .. } | Phase::Records { .. }) {
            return Ok(TransferStep::Compare(InventoryComparison {
                summary: vault.store.inventory_summary().map_err(VaultError::from)?,
                snapshot: cursor.clone(),
            }));
        }
        // Key grants go first, so a reader holds the keys that open the
        // versions after them; then prune records, so the recipient knows
        // what each pruned version named before a version naming it
        // arrives.
        if let Phase::Grants { after } = &cursor.phase {
            if let Some(grant) = vault.store.next_grant(*after).map_err(VaultError::from)? {
                let id = grant.id();
                return Ok(TransferStep::Send {
                    payload: Box::new(Payload::Grant(Box::new(grant))),
                    next: TransferCursor {
                        phase: Phase::Grants { after: Some(id) },
                        ..cursor.clone()
                    },
                });
            }
        }
        let entries_after = match &cursor.phase {
            Phase::Queue { .. }
            | Phase::Records { .. }
            | Phase::Grants { .. }
            | Phase::Prunes { .. } => {
                let after = match &cursor.phase {
                    Phase::Prunes { after } => *after,
                    Phase::Queue { .. }
                    | Phase::Records { .. }
                    | Phase::Grants { .. }
                    | Phase::Entries { .. } => None,
                    Phase::Complete => return Ok(TransferStep::Complete),
                };
                if let Some(record) = vault.store.next_prune(after).map_err(VaultError::from)? {
                    let id = record.id();
                    return Ok(TransferStep::Send {
                        payload: Box::new(Payload::Prune(Box::new(record))),
                        next: TransferCursor {
                            phase: Phase::Prunes { after: Some(id) },
                            ..cursor.clone()
                        },
                    });
                }
                None
            }
            Phase::Entries { after } => *after,
            Phase::Complete => return Ok(TransferStep::Complete),
        };
        let Some((entry, position)) = vault
            .store
            .next_entry(entries_after)
            .map_err(VaultError::from)?
        else {
            return Ok(TransferStep::Complete);
        };
        Ok(TransferStep::Send {
            payload: Box::new(Payload::Entry(Box::new(entry))),
            next: TransferCursor {
                phase: Phase::Entries {
                    after: Some(position),
                },
                ..cursor.clone()
            },
        })
    }
}
