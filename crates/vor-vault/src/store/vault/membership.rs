//! This device's MLS membership state, the commits and requests the
//! committer orders, key refreshes, the address generations each removal
//! starts, and the meeting records that follow the roster.
use super::{
    advance_generation, evidence, invitations, join_codes, unanswered, EntryStore, JoinerContact,
};
use crate::store::{Sql, StoreError};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::collections::BTreeSet;
use vor_core::{time::UnixSeconds, vault::MemberAccess, EpochId};
use vor_crypto::membership::{
    MembershipAction, MembershipOutcome, MembershipReceipt, MembershipRequest, MembershipRequestId,
};
use vor_crypto::{MembershipCommit, SealedState};
use vor_ids::{DeviceKey, GroupId};
use zeroize::Zeroizing;

/// One persisted cryptographic state: a pending identity, an MLS member, or
/// a member whose state the committer showed to be a copy. The
/// nullable epoch and copy mark are decoded into this enum at the SQL
/// boundary.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CryptoState {
    Joining {
        checkpoint: JoiningCheckpoint,
    },
    Member {
        epoch: EpochId,
        sealed: SealedState,
        origin: MemberOrigin,
    },
    /// This device's state stopped at `epoch` once the committer showed it
    /// to be an older copy of a device that ran on elsewhere.
    Copied {
        epoch: EpochId,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MemberOrigin {
    Founded,
    Joined(vor_crypto::pairing::AccessGrantId),
}

/// A stored joining state used for compare-and-swap installation.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct JoiningCheckpoint {
    sealed: SealedState,
}
impl JoiningCheckpoint {
    #[must_use]
    pub(crate) fn sealed(&self) -> &SealedState {
        &self.sealed
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CommitSource<'a> {
    Received(&'a MembershipCommit),
    /// The committer's own commit changing the vault's settings or naming
    /// its committer.
    Governance {
        commit: &'a MembershipCommit,
        prunes: &'a [vor_core::prune::PruneRecord],
        now: UnixSeconds,
    },
    Coordinated(CoordinatedCommit<'a>),
    Refresh {
        commit: &'a MembershipCommit,
        receipts: &'a [MembershipReceipt],
        now: UnixSeconds,
    },
}

#[derive(Clone, Copy)]
pub(crate) enum CoordinatedCommit<'a> {
    Add(AddCommit<'a>),
    Remove(RemoveCommit<'a>),
}
#[derive(Clone, Copy)]
pub(crate) struct AddCommit<'a> {
    receipt: &'a MembershipReceipt,
    access: MemberAccess,
}
#[derive(Clone, Copy)]
pub(crate) struct RemoveCommit<'a> {
    receipt: &'a MembershipReceipt,
}
impl<'a> CoordinatedCommit<'a> {
    pub(crate) fn add(
        request: &MembershipRequest,
        receipt: &'a MembershipReceipt,
        access: MemberAccess,
    ) -> Result<Self, StoreError> {
        Self::check(request, receipt)?;
        if !matches!(request.action(), MembershipAction::Add(_)) {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::AdmissionAction,
            ));
        }
        Ok(Self::Add(AddCommit { receipt, access }))
    }
    pub(crate) fn remove(
        request: &MembershipRequest,
        receipt: &'a MembershipReceipt,
    ) -> Result<Self, StoreError> {
        Self::check(request, receipt)?;
        if !matches!(request.action(), MembershipAction::Remove(_)) {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::AdmissionAction,
            ));
        }
        Ok(Self::Remove(RemoveCommit { receipt }))
    }
    pub(super) fn check(
        request: &MembershipRequest,
        receipt: &MembershipReceipt,
    ) -> Result<(), StoreError> {
        if receipt.request_id() != request.id() || receipt.transition().is_none() {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::MembershipTransition,
            ));
        }
        Ok(())
    }
    pub(super) fn receipt(self) -> &'a MembershipReceipt {
        match self {
            Self::Add(value) => value.receipt,
            Self::Remove(value) => value.receipt,
        }
    }
    pub(super) fn admission(self) -> Option<MemberAccess> {
        match self {
            Self::Add(value) => Some(value.access),
            Self::Remove(_) => None,
        }
    }
}
impl<'a> CommitSource<'a> {
    #[must_use]
    pub(crate) fn commit(self) -> &'a MembershipCommit {
        match self {
            Self::Received(commit)
            | Self::Governance { commit, .. }
            | Self::Refresh { commit, .. } => commit,
            Self::Coordinated(value) => value
                .receipt()
                .transition()
                .expect("coordinated receipt has an applied transition")
                .commit(),
        }
    }
}

/// This device's last key refresh, decoded at the SQL boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LastRefresh {
    /// This device's leaf keys are fresh as of `at`: it created or joined
    /// the vault then, or, as the committer, committed a refresh batch.
    Fresh { at: UnixSeconds },
    /// This member queued refresh `request` at `at`.
    Queued {
        at: UnixSeconds,
        request: MembershipRequestId,
    },
}

/// The store's work when applying a membership transition.
#[derive(Clone, Copy)]
pub(crate) enum Membership<'a> {
    Member {
        roster: &'a [DeviceKey],
        commit: &'a MembershipCommit,
    },
    Committer {
        committer: DeviceKey,
        roster: &'a [DeviceKey],
        previous: &'a vor_crypto::connection::RetainedEpoch,
        previous_roster: &'a [DeviceKey],
        source: CommitSource<'a>,
    },
}
impl Membership<'_> {
    pub(super) fn roster(&self) -> &[DeviceKey] {
        match self {
            Self::Member { roster, .. } | Self::Committer { roster, .. } => roster,
        }
    }
}

/// What a commit does to this device's addresses.
#[derive(Clone, Copy)]
pub enum AddressMove<'a> {
    /// A commit that removes no device: the generation and every address
    /// stay. `others` are the new roster's members other than this device;
    /// one the commit adds is recorded as met in the current generation.
    Keep { others: &'a BTreeSet<DeviceKey> },
    /// A removal starts `generation`, whose address the device hosts at
    /// once. Earlier generations stay while a current member last met this
    /// device in one of them.
    Start(&'a GenerationStart),
}

/// An address generation this device enters or receives at its join, and
/// the other members of the roster there. A member new to this device is
/// recorded as met there in both directions, so until the two meet again
/// each keeps every address the other may still dial or host.
pub(crate) struct GenerationStart {
    generation: vor_crypto::addresses::AddressGeneration,
    others: BTreeSet<DeviceKey>,
    at: UnixSeconds,
}

impl GenerationStart {
    pub(crate) fn new(
        generation: vor_crypto::addresses::AddressGeneration,
        others: BTreeSet<DeviceKey>,
        at: UnixSeconds,
    ) -> Self {
        Self {
            generation,
            others,
            at,
        }
    }

    pub(crate) fn generation(&self) -> &vor_crypto::addresses::AddressGeneration {
        &self.generation
    }

    /// The epoch that started the generation.
    pub(crate) fn epoch(&self) -> EpochId {
        self.generation.epoch()
    }
}

/// Which side of a meeting with a member a record notes: this device dialed
/// the member's address, or the member was admitted at this device's own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Met {
    Dialed,
    Admitted,
}

/// A lagging member and its catch-up floor, whose epoch the committer
/// retains.
pub(crate) struct LaggingMember {
    device: DeviceKey,
    floor: EpochId,
}
impl LaggingMember {
    #[must_use]
    pub(crate) fn device(&self) -> DeviceKey {
        self.device
    }
    #[must_use]
    pub(crate) fn floor(&self) -> EpochId {
        self.floor
    }
}

impl EntryStore {
    /// The first MLS state of a device still joining, with the join code
    /// it shows for the `owner` device it asks.
    pub(crate) fn initialize_joining(
        &mut self,
        sealed: &SealedState,
        owner: DeviceKey,
        code: &vor_crypto::pairing::JoinCode,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO membership (singleton, epoch, sealed) VALUES (1, NULL, ?)",
            params![sealed.as_bytes()],
        )?;
        join_codes::record_code(&tx, owner, code)?;
        tx.commit()?;
        Ok(())
    }

    /// The owner answered this joining device's hello: from now on it may
    /// hold the device's request.
    pub(crate) fn record_join_answered(
        &mut self,
        checkpoint: &JoiningCheckpoint,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        require_joining(&tx, checkpoint)?;
        tx.execute("INSERT OR IGNORE INTO join_answered VALUES (1)", [])?;
        tx.commit()?;
        Ok(())
    }

    /// How far this joining device's request may have come at the owner.
    pub(crate) fn join_contact(
        &self,
        checkpoint: &JoiningCheckpoint,
    ) -> Result<JoinerContact, StoreError> {
        require_joining(&self.conn, checkpoint)?;
        let answered: bool =
            self.conn
                .query_row("SELECT EXISTS(SELECT 1 FROM join_answered)", [], |row| {
                    row.get(0)
                })?;
        Ok(if answered {
            JoinerContact::Answered
        } else {
            JoinerContact::Unanswered
        })
    }

    /// The first MLS state of a member at `epoch`, whose leaf keys are fresh
    /// as of `now` and which starts address `generation`.
    pub(crate) fn initialize_member(
        &mut self,
        epoch: EpochId,
        sealed: &SealedState,
        now: UnixSeconds,
        start: &GenerationStart,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO membership (singleton, epoch, sealed) VALUES (1, ?, ?)",
            params![Sql(epoch), sealed.as_bytes()],
        )?;
        record_refresh(&tx, LastRefresh::Fresh { at: now })?;
        if start.epoch() > epoch {
            return Err(StoreError::Argument(crate::store::InvalidArgument::Epoch));
        }
        start_generation(&tx, start)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn crypto_state(&self) -> Result<Option<CryptoState>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT epoch, sealed, join_grant, copied FROM membership WHERE singleton = 1",
                [],
                |row| {
                    Ok((
                        crate::store::column::<Option<Sql<EpochId>>>(
                            row,
                            0,
                            crate::store::Table::Membership,
                            crate::store::Column::Epoch,
                        )?
                        .map(|epoch| epoch.0),
                        crate::store::column::<Vec<u8>>(
                            row,
                            1,
                            crate::store::Table::Membership,
                            crate::store::Column::Sealed,
                        )?,
                        crate::store::column::<Option<Vec<u8>>>(
                            row,
                            2,
                            crate::store::Table::Membership,
                            crate::store::Column::JoinGrant,
                        )?,
                        crate::store::column::<bool>(
                            row,
                            3,
                            crate::store::Table::Membership,
                            crate::store::Column::Copied,
                        )?,
                    ))
                },
            )
            .optional()?;
        row.map(|(epoch, sealed, grant, copied)| {
            match (epoch, copied) {
                (Some(epoch), true) => return Ok(CryptoState::Copied { epoch }),
                (None, true) => {
                    return Err(StoreError::Corrupt {
                        table: crate::store::Table::Membership,
                        column: crate::store::Column::Copied,
                    })
                }
                (_, false) => {}
            }
            let sealed = SealedState::from_bytes(sealed).map_err(|_| StoreError::Corrupt {
                table: crate::store::Table::Membership,
                column: crate::store::Column::Sealed,
            })?;
            let corrupt_grant = || StoreError::Corrupt {
                table: crate::store::Table::Membership,
                column: crate::store::Column::JoinGrant,
            };
            match (epoch, grant) {
                (None, None) => Ok(CryptoState::Joining {
                    checkpoint: JoiningCheckpoint { sealed },
                }),
                (None, Some(_)) => Err(corrupt_grant()),
                (Some(epoch), grant) => {
                    let origin = match grant {
                        None => MemberOrigin::Founded,
                        Some(bytes) => {
                            MemberOrigin::Joined(vor_crypto::pairing::AccessGrantId::from_bytes(
                                bytes.try_into().map_err(|_| corrupt_grant())?,
                            ))
                        }
                    };
                    Ok(CryptoState::Member {
                        epoch,
                        sealed,
                        origin,
                    })
                }
            }
        })
        .transpose()
    }

    /// Mark this member's state, at `epoch`, an older copy of a device that
    /// ran on elsewhere. The mark is final: the state never loads as a member
    /// again, and its MLS state is erased with it.
    pub(crate) fn record_copied(&self, epoch: EpochId) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE membership SET copied = 1, sealed = zeroblob(length(sealed)) WHERE singleton = 1 AND epoch = ? AND copied = 0",
            params![epoch.get()],
        )?;
        if changed != 1 {
            return Err(StoreError::Stale(crate::store::StaleState::Membership));
        }
        Ok(())
    }

    /// One durable replacement removes the pending private key package and
    /// installs membership at join `epoch`, whose leaf keys are fresh as of
    /// `now`, in the generation `start` the owner carried, current at that
    /// epoch. A failed transaction retains the exact retry.
    pub(crate) fn install_membership(
        &mut self,
        pending: &JoiningCheckpoint,
        grant: vor_crypto::pairing::AccessGrantId,
        epoch: EpochId,
        sealed: &SealedState,
        now: UnixSeconds,
        start: &GenerationStart,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE membership SET epoch = ?, sealed = ?, join_grant = ? WHERE singleton = 1 AND epoch IS NULL AND sealed = ?",
            params![Sql(epoch), sealed.as_bytes(), grant.as_bytes().as_slice(), pending.sealed().as_bytes()],
        )?;
        if changed != 1 {
            return Err(StoreError::Stale(crate::store::StaleState::Joining));
        }
        record_refresh(&tx, LastRefresh::Fresh { at: now })?;
        if start.epoch() > epoch {
            return Err(StoreError::Argument(crate::store::InvalidArgument::Epoch));
        }
        start_generation(&tx, start)?;
        tx.commit()?;
        Ok(())
    }

    /// Membership and the commit needed by offline peers become durable
    /// together. Every kept version stays, a removed device's included: an
    /// honest member received it while that device was still a member. The
    /// evidence against devices outside the new `roster` leaves with them,
    /// and their invitations end.
    pub(crate) fn commit_membership(
        &mut self,
        sealed: &SealedState,
        membership: Membership<'_>,
        addresses: AddressMove<'_>,
    ) -> Result<(), StoreError> {
        let source = match membership {
            Membership::Member { commit, .. } => CommitSource::Received(commit),
            Membership::Committer { source, .. } => source,
        };
        let commit = source.commit();
        let roster = membership.roster();
        let epoch = commit
            .epoch()
            .next()
            .ok_or(StoreError::Argument(crate::store::InvalidArgument::Epoch))?;
        let receipts: &[MembershipReceipt] = match &source {
            CommitSource::Received(_) | CommitSource::Governance { .. } => &[],
            CommitSource::Coordinated(value) => std::slice::from_ref(value.receipt()),
            CommitSource::Refresh { receipts, .. } => receipts,
        };
        let previous_epoch = commit.epoch();
        if commit.group_id() != self.group_id {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::ForeignVault,
            ));
        }
        let disagrees = |receipt: &MembershipReceipt| match receipt.outcome() {
            MembershipOutcome::Applied(applied) => {
                applied.epoch() != epoch || applied.commit() != commit
            }
            MembershipOutcome::Rejected(rejection) => !matches!(
                (rejection, source),
                (
                    vor_crypto::membership::MembershipRejection::Refresh(_),
                    CommitSource::Refresh { .. }
                )
            ),
        };
        if receipts.iter().any(disagrees) {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::MembershipTransition,
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        match source {
            CommitSource::Received(_) => {}
            CommitSource::Governance { prunes, now, .. } => {
                for record in prunes {
                    super::history::insert_prune(&tx, record, now)?;
                }
            }
            CommitSource::Coordinated(value) => {
                let (request, _) = read_membership_request(&tx, &value.receipt().request_id())?;
                authorize_admission(&tx, &request, value.admission())?;
            }
            CommitSource::Refresh { receipts, now, .. } => {
                for receipt in receipts {
                    let (request, _) = read_membership_request(&tx, &receipt.request_id())?;
                    if !matches!(request.action(), MembershipAction::Refresh(_)) {
                        return Err(StoreError::Refused(
                            crate::store::AdmissionRefusal::RefreshAction,
                        ));
                    }
                }
                record_refresh(&tx, LastRefresh::Fresh { at: now })?;
            }
        }
        let updated = tx.execute(
            "UPDATE membership SET epoch = ?, sealed = ? WHERE singleton = 1 AND epoch = ?",
            params![Sql(epoch), sealed.as_bytes(), Sql(previous_epoch)],
        )?;
        if updated != 1 {
            return Err(StoreError::Stale(crate::store::StaleState::Membership));
        }
        let encoded_commit = encode_membership(commit)?;
        tx.execute(
            "INSERT INTO membership_commits (epoch, encoded) VALUES (?, ?)",
            params![Sql(epoch), encoded_commit],
        )?;
        evidence::prune_evidence(&tx, roster)?;
        invitations::finish_departed_invitations(&tx, roster)?;
        join_codes::prune_codes(&tx, roster)?;
        record_rotation(&tx, previous_epoch, membership)?;
        if let Membership::Member { .. } = membership {
            hold_no_committer_state(&tx)?;
        }
        move_addresses(&tx, addresses, epoch)?;
        prune(&tx)?;
        complete_requests(&tx, receipts)?;
        advance_generation(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Members the committer has not seen on its current epoch, with the
    /// highest epoch each has proved.
    pub(crate) fn lagging_members(&self) -> Result<Vec<LaggingMember>, StoreError> {
        read_lagging(&self.conn)?
            .into_iter()
            .map(|(device, floor)| self.lagging_at(device, floor))
            .collect()
    }

    pub(crate) fn lagging_member(
        &self,
        device: DeviceKey,
    ) -> Result<Option<LaggingMember>, StoreError> {
        let floor: Option<EpochId> = self
            .conn
            .query_row(
                "SELECT floor FROM lagging_members WHERE device = ?",
                params![device.as_bytes().as_slice()],
                |row| {
                    crate::store::column::<Sql<EpochId>>(
                        row,
                        0,
                        crate::store::Table::LaggingMembers,
                        crate::store::Column::Floor,
                    )
                    .map(|Sql(floor)| floor)
                },
            )
            .optional()?;
        floor
            .map(|floor| self.lagging_at(device, floor))
            .transpose()
    }

    pub(super) fn lagging_at(
        &self,
        device: DeviceKey,
        floor: EpochId,
    ) -> Result<LaggingMember, StoreError> {
        self.retained_epoch(floor)?.ok_or(StoreError::Corrupt {
            table: crate::store::Table::RetainedEpochs,
            column: crate::store::Column::Epoch,
        })?;
        Ok(LaggingMember { device, floor })
    }

    /// What the committer keeps of a retained epoch: its fingerprint.
    pub(crate) fn retained_epoch(
        &self,
        epoch: EpochId,
    ) -> Result<Option<vor_crypto::connection::RetainedEpoch>, StoreError> {
        let chain: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT chain FROM retained_epochs WHERE epoch = ?",
                params![Sql(epoch)],
                |row| {
                    crate::store::column(
                        row,
                        0,
                        crate::store::Table::RetainedEpochs,
                        crate::store::Column::Chain,
                    )
                },
            )
            .optional()?;
        chain
            .map(|chain| {
                <[u8; 32]>::try_from(chain.as_slice())
                    .map(vor_crypto::connection::RetainedEpoch::from_chain)
                    .map_err(|_| StoreError::Corrupt {
                        table: crate::store::Table::RetainedEpochs,
                        column: crate::store::Column::Chain,
                    })
            })
            .transpose()
    }

    /// The address generation in effect at `epoch`: the current one from its
    /// first epoch on, and before that the one the committer retained the
    /// epoch with. `None` for an epoch this device keeps nothing of.
    pub(crate) fn generation_at(
        &self,
        epoch: EpochId,
    ) -> Result<vor_crypto::addresses::AddressGeneration, StoreError> {
        let current = self.current_generation()?;
        if epoch >= current.epoch() {
            return Ok(current);
        }
        read_generation(
            &self.conn,
            "SELECT g.generation, g.secret FROM retained_epochs r
             JOIN address_generations g ON g.generation = r.generation WHERE r.epoch = ?",
            params![Sql(epoch)],
        )?
        .ok_or(StoreError::Corrupt {
            table: crate::store::Table::RetainedEpochs,
            column: crate::store::Column::Generation,
        })
    }

    /// This device's current address generation.
    pub(crate) fn current_generation(
        &self,
    ) -> Result<vor_crypto::addresses::AddressGeneration, StoreError> {
        read_generation(
            &self.conn,
            "SELECT generation, secret FROM address_generations ORDER BY generation DESC LIMIT 1",
            [],
        )?
        .ok_or(StoreError::Corrupt {
            table: crate::store::Table::AddressGenerations,
            column: crate::store::Column::Generation,
        })
    }

    /// Every address generation this device keeps, oldest first: the
    /// current one last.
    pub(crate) fn generations(
        &self,
    ) -> Result<Vec<vor_crypto::addresses::AddressGeneration>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT generation, secret FROM address_generations ORDER BY generation")?;
        let rows = statement.query_map([], |row| {
            let field = |index, column| (index, crate::store::Table::AddressGenerations, column);
            let (g, k) = (
                field(0, crate::store::Column::Generation),
                field(1, crate::store::Column::Secret),
            );
            Ok((
                crate::store::column::<Sql<EpochId>>(row, g.0, g.1, g.2)?.0,
                Zeroizing::new(crate::store::column::<Vec<u8>>(row, k.0, k.1, k.2)?),
            ))
        })?;
        rows.map(|row| decode_generation(row?)).collect()
    }

    /// The meeting records match `others`, the roster's members other than
    /// this device, as the commit that started the current generation wrote
    /// them; anything else is a damaged store.
    pub(crate) fn require_meeting_records(
        &self,
        others: &BTreeSet<DeviceKey>,
    ) -> Result<(), StoreError> {
        if read_met_devices(&self.conn)? == *others {
            Ok(())
        } else {
            Err(StoreError::Corrupt {
                table: crate::store::Table::MembersMet,
                column: crate::store::Column::Device,
            })
        }
    }

    /// The latest address generation this device met each current member
    /// in, either side dialing.
    pub(crate) fn met_generations(&self) -> Result<Vec<(DeviceKey, EpochId)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT device, MAX(dialed, admitted) FROM members_met ORDER BY device")?;
        let rows = statement.query_map([], |row| {
            Ok((
                crate::store::column::<Sql<DeviceKey>>(
                    row,
                    0,
                    crate::store::Table::MembersMet,
                    crate::store::Column::Device,
                )?
                .0,
                crate::store::column::<Sql<EpochId>>(
                    row,
                    1,
                    crate::store::Table::MembersMet,
                    crate::store::Column::Generation,
                )?
                .0,
            ))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// The generations current members last reached this device's own
    /// address in, one per member.
    pub(crate) fn admitted_generations(&self) -> Result<Vec<(DeviceKey, EpochId)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT device, admitted FROM members_met ORDER BY device")?;
        let rows = statement.query_map([], |row| {
            Ok((
                crate::store::column::<Sql<DeviceKey>>(
                    row,
                    0,
                    crate::store::Table::MembersMet,
                    crate::store::Column::Device,
                )?
                .0,
                crate::store::column::<Sql<EpochId>>(
                    row,
                    1,
                    crate::store::Table::MembersMet,
                    crate::store::Column::Generation,
                )?
                .0,
            ))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// One admission of member `device`, in one transaction: where the two
    /// devices met, when the admission was over a generation address, and
    /// the epoch a lagging member proved to the committer (`proof`, with
    /// the committer's current epoch). Whether anything changed.
    pub(crate) fn admitted(
        &mut self,
        device: DeviceKey,
        meeting: Option<(Met, EpochId)>,
        proof: Option<(EpochId, EpochId)>,
    ) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut changed = false;
        if let Some((met, epoch)) = meeting {
            changed |= record_meeting(&tx, device, met, epoch)?;
        }
        if let Some((epoch, current)) = proof {
            changed |= raise_floor(&tx, device, epoch, current)?;
        }
        if changed {
            prune(&tx)?;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// The device invitation `id` admitted and the epoch it joined at, once
    /// its admission committed.
    pub(crate) fn invitation_member(
        &self,
        id: vor_crypto::pairing::InvitationId,
    ) -> Result<Option<(DeviceKey, EpochId)>, StoreError> {
        let row: Option<(DeviceKey, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT i.device, m.receipt FROM invitations i
                 JOIN membership_requests m ON m.kind = 0 AND m.id = i.request
                 WHERE i.id = ? AND m.receipt IS NOT NULL",
                params![id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        crate::store::column::<Sql<DeviceKey>>(
                            row,
                            0,
                            crate::store::Table::Invitations,
                            crate::store::Column::Device,
                        )?
                        .0,
                        crate::store::column(
                            row,
                            1,
                            crate::store::Table::MembershipRequests,
                            crate::store::Column::Receipt,
                        )?,
                    ))
                },
            )
            .optional()?;
        let Some((device, receipt)) = row else {
            return Ok(None);
        };
        let receipt: MembershipReceipt = decode_membership(
            &receipt,
            crate::store::Table::MembershipRequests,
            crate::store::Column::Receipt,
        )?;
        Ok(receipt
            .transition()
            .map(|applied| (device, applied.epoch())))
    }

    /// This device's last key refresh, if it ever refreshed.
    pub(crate) fn last_refresh(&self) -> Result<LastRefresh, StoreError> {
        let row: Option<(Sql<UnixSeconds>, Option<[u8; 32]>)> = self
            .conn
            .query_row("SELECT seconds, request FROM key_refresh", [], |row| {
                Ok((
                    crate::store::column(
                        row,
                        0,
                        crate::store::Table::KeyRefresh,
                        crate::store::Column::Seconds,
                    )?,
                    crate::store::column(
                        row,
                        1,
                        crate::store::Table::KeyRefresh,
                        crate::store::Column::Request,
                    )?,
                ))
            })
            .optional()?;
        let corrupt = StoreError::Corrupt {
            table: crate::store::Table::KeyRefresh,
            column: crate::store::Column::Seconds,
        };
        let (Sql(at), request) = row.ok_or(corrupt)?;
        Ok(match request {
            None => LastRefresh::Fresh { at },
            Some(request) => LastRefresh::Queued {
                at,
                request: MembershipRequestId::Refresh(
                    vor_crypto::membership::RefreshId::from_bytes(request),
                ),
            },
        })
    }

    /// Decline queued refreshes outside a commit, all in one transaction.
    pub(crate) fn decline_refreshes(
        &mut self,
        receipts: &[MembershipReceipt],
    ) -> Result<(), StoreError> {
        if receipts.is_empty() {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        for receipt in receipts {
            let (request, _) = read_membership_request(&tx, &receipt.request_id())?;
            let declines_refresh = matches!(request.action(), MembershipAction::Refresh(_))
                && matches!(
                    receipt.outcome(),
                    MembershipOutcome::Rejected(
                        vor_crypto::membership::MembershipRejection::Refresh(_)
                    )
                );
            if !declines_refresh {
                return Err(StoreError::Refused(
                    crate::store::AdmissionRefusal::RefreshAction,
                ));
            }
            settle_request(&tx, receipt)?;
        }
        advance_generation(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// A member's refresh: the MLS state holding its proposal at `epoch`,
    /// the request carrying it, and the time it was queued become durable
    /// together.
    pub(crate) fn queue_refresh(
        &mut self,
        epoch: EpochId,
        sealed: &SealedState,
        request: &MembershipRequest,
        committer: DeviceKey,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        if !matches!(request.action(), MembershipAction::Refresh(_)) {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::RefreshAction,
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE membership SET sealed = ? WHERE singleton = 1 AND epoch = ?",
            params![sealed.as_bytes(), Sql(epoch)],
        )?;
        if updated != 1 {
            return Err(StoreError::Stale(crate::store::StaleState::Refresh));
        }
        enqueue_membership(&tx, request, committer)?;
        record_refresh(
            &tx,
            LastRefresh::Queued {
                at: now,
                request: request.id(),
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Record that this device completed an exchange with another at
    /// `seconds` on the vault's clock.
    pub(crate) fn record_reached(&mut self, seconds: UnixSeconds) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO last_reached VALUES (1, ?)",
            params![Sql(seconds)],
        )?;
        tx.execute(unanswered::CLEAR, [])?;
        tx.commit()?;
        Ok(())
    }

    /// When this device last completed an exchange with another, if ever.
    pub(crate) fn last_reached(&self) -> Result<Option<UnixSeconds>, StoreError> {
        read_last_reached(&self.conn)
    }

    /// Lagging member `device` proved it holds `epoch`; `current` is the
    /// committer's epoch. Raises its floor or, at `current`, ends its row,
    /// then prunes what no floor needs. Whether anything changed.
    pub(crate) fn member_reached(
        &mut self,
        device: DeviceKey,
        epoch: EpochId,
        current: EpochId,
    ) -> Result<bool, StoreError> {
        self.admitted(device, None, Some((epoch, current)))
    }

    pub(crate) fn access_request(
        &self,
        id: vor_crypto::pairing::AccessRequestId,
        committer: DeviceKey,
    ) -> Result<Option<vor_crypto::pairing::AccessRequestState>, StoreError> {
        use vor_crypto::pairing::{AccessRequestState, SignedAccessRequest};
        let encoded: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT encoded FROM access_requests WHERE id = ?",
                params![id.as_bytes().as_slice()],
                |row| {
                    crate::store::column(
                        row,
                        0,
                        crate::store::Table::AccessRequests,
                        crate::store::Column::Encoded,
                    )
                },
            )
            .optional()?;
        let Some(encoded) = encoded else {
            return Ok(None);
        };
        let request = SignedAccessRequest::decode(&encoded).map_err(|_| StoreError::Corrupt {
            table: crate::store::Table::AccessRequests,
            column: crate::store::Column::Encoded,
        })?;
        if request.id() != id {
            return Err(StoreError::Corrupt {
                table: crate::store::Table::AccessRequests,
                column: crate::store::Column::Id,
            });
        }
        let queued: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM membership_requests WHERE kind = 0 AND id = ?)",
            params![id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        // Only a request its invitation holds for its join code is recorded
        // without its admission queued.
        if !queued {
            return Ok(Some(AccessRequestState::AwaitingVerification(request)));
        }
        let (membership, receipt) = self.membership_request(&MembershipRequestId::Admission(id))?;
        if !matches!(membership.action(), MembershipAction::Add(approved) if approved.encode() == encoded)
        {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::AccessApproval,
            ));
        }
        Ok(Some(match receipt.map(MembershipReceipt::into_outcome) {
            Some(MembershipOutcome::Applied(transition)) => AccessRequestState::Granted {
                request,
                transition: Box::new(transition),
            },
            Some(MembershipOutcome::Rejected(_)) => {
                return Err(StoreError::Refused(
                    crate::store::AdmissionRefusal::AccessApproval,
                ))
            }
            None if membership.requester() == committer => {
                AccessRequestState::ApprovedQueued(request)
            }
            None => AccessRequestState::AwaitingVerification(request),
        }))
    }

    pub(crate) fn access_requests(
        &self,
        committer: DeviceKey,
    ) -> Result<Vec<vor_crypto::pairing::AccessRequestState>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT id FROM access_requests ORDER BY id")?;
        let ids = statement.query_map([], |row| {
            crate::store::column::<Vec<u8>>(
                row,
                0,
                crate::store::Table::AccessRequests,
                crate::store::Column::Id,
            )
        })?;
        ids.map(|id| {
            let id = id?.try_into().map_err(|_| StoreError::Corrupt {
                table: crate::store::Table::AccessRequests,
                column: crate::store::Column::Id,
            })?;
            self.access_request(
                vor_crypto::pairing::AccessRequestId::from_bytes(id),
                committer,
            )?
            .ok_or(StoreError::Corrupt {
                table: crate::store::Table::AccessRequests,
                column: crate::store::Column::Encoded,
            })
        })
        .collect()
    }

    /// Queue the committer's admission `request` of a recorded access
    /// request, which an approval of it settles; an admission queued before
    /// stays as it is.
    pub(crate) fn queue_admission(
        &mut self,
        request: &MembershipRequest,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        approve_membership(&tx, request)?;
        tx.commit()?;
        Ok(())
    }

    /// Whether a durable receipt settles membership request `id`.
    pub(crate) fn has_receipt(&self, id: &MembershipRequestId) -> Result<bool, StoreError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM membership_requests WHERE kind = ? AND id = ? AND receipt IS NOT NULL)",
            params![id.parts().0, id.parts().1.as_slice()],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn enqueue_membership(
        &mut self,
        request: &MembershipRequest,
        committer: DeviceKey,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        enqueue_membership(&tx, request, committer)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn pending_membership(&self) -> Result<Vec<MembershipRequest>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT kind, id, encoded FROM membership_requests WHERE receipt IS NULL ORDER BY kind, id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                membership_key(row)?,
                crate::store::column::<Vec<u8>>(
                    row,
                    2,
                    crate::store::Table::MembershipRequests,
                    crate::store::Column::Encoded,
                )?,
            ))
        })?;
        rows.map(|row| {
            let (id, encoded) = row?;
            let id = id?;
            let request: MembershipRequest = decode_membership(
                &encoded,
                crate::store::Table::MembershipRequests,
                crate::store::Column::Encoded,
            )?;
            if id != request.id() {
                return Err(StoreError::Corrupt {
                    table: crate::store::Table::MembershipRequests,
                    column: crate::store::Column::Id,
                });
            }
            Ok(request)
        })
        .collect()
    }

    /// Removal requests the committer declined, in request-id order. Only
    /// the declined removals' rows are read.
    pub(crate) fn declined_removals(
        &self,
    ) -> Result<Vec<(MembershipRequest, vor_crypto::membership::RemovalRejection)>, StoreError>
    {
        let mut statement = declined_removals_statement(&self.conn)?;
        let mut declined = Vec::new();
        for id in statement.raw_query().mapped(membership_key) {
            let (request, receipt) = self.membership_request(&id??)?;
            let Some(MembershipOutcome::Rejected(
                vor_crypto::membership::MembershipRejection::Removal(rejection),
            )) = receipt.map(MembershipReceipt::into_outcome)
            else {
                return Err(StoreError::Corrupt {
                    table: crate::store::Table::MembershipRequests,
                    column: crate::store::Column::Outcome,
                });
            };
            declined.push((request, rejection));
        }
        Ok(declined)
    }

    pub(crate) fn membership_request(
        &self,
        id: &MembershipRequestId,
    ) -> Result<(MembershipRequest, Option<MembershipReceipt>), StoreError> {
        read_membership_request(&self.conn, id)
    }

    pub(crate) fn next_pending_membership(
        &self,
        requester: DeviceKey,
        after: Option<MembershipRequestId>,
    ) -> Result<Option<MembershipRequest>, StoreError> {
        let id: Option<MembershipRequestId> =
            membership_page_statement(&self.conn, MembershipQueue::Pending, requester, after)?
                .raw_query()
                .next()?
                .map(membership_key)
                .transpose()?
                .transpose()?;
        id.map(|id| self.membership_request(&id).map(|(request, _)| request))
            .transpose()
    }

    pub(crate) fn next_membership_receipt(
        &self,
        requester: DeviceKey,
        after: Option<MembershipRequestId>,
    ) -> Result<Option<MembershipReceipt>, StoreError> {
        let id: Option<MembershipRequestId> =
            membership_page_statement(&self.conn, MembershipQueue::Completed, requester, after)?
                .raw_query()
                .next()?
                .map(membership_key)
                .transpose()?
                .transpose()?;
        id.map(|id| {
            self.membership_request(&id)?.1.ok_or(StoreError::Corrupt {
                table: crate::store::Table::MembershipRequests,
                column: crate::store::Column::Receipt,
            })
        })
        .transpose()
    }

    pub(crate) fn membership_commit(
        &self,
        epoch: EpochId,
    ) -> Result<Option<MembershipCommit>, StoreError> {
        let encoded: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT encoded FROM membership_commits WHERE epoch = ?",
                params![Sql(epoch)],
                |row| {
                    crate::store::column(
                        row,
                        0,
                        crate::store::Table::MembershipCommits,
                        crate::store::Column::Encoded,
                    )
                },
            )
            .optional()?;
        encoded
            .map(|bytes| decode_commit(self.group_id, epoch, &bytes))
            .transpose()
    }

    /// Persist an authenticated result. A lost acknowledgement can be retried,
    /// but a request can never acquire two different results. A rejection
    /// declines exactly the removal it names; an approved addition always
    /// applies or stays queued. A request missing here, as after a restore
    /// from backup, gains its rejection with the removal it names; an applied
    /// result for it is already part of the membership state.
    pub(crate) fn complete_membership(
        &mut self,
        receipt: &MembershipReceipt,
    ) -> Result<(), StoreError> {
        let id = receipt.request_id();
        let declined = match receipt.outcome() {
            MembershipOutcome::Rejected(
                rejection @ vor_crypto::membership::MembershipRejection::Removal(removal),
            ) => Some((
                rejection.requester(),
                encode_membership(&removal.removal().request())?,
            )),
            MembershipOutcome::Rejected(vor_crypto::membership::MembershipRejection::Refresh(
                _,
            ))
            | MembershipOutcome::Applied(_) => None,
        };
        let encoded = encode_membership(receipt)?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let saved: Option<(Vec<u8>, Option<Vec<u8>>)> = tx
            .query_row(
                "SELECT encoded, receipt FROM membership_requests WHERE kind = ? AND id = ?",
                params![id.parts().0, id.parts().1.as_slice()],
                |row| {
                    Ok((
                        crate::store::column(
                            row,
                            0,
                            crate::store::Table::MembershipRequests,
                            crate::store::Column::Encoded,
                        )?,
                        crate::store::column(
                            row,
                            1,
                            crate::store::Table::MembershipRequests,
                            crate::store::Column::Receipt,
                        )?,
                    ))
                },
            )
            .optional()?;
        match (saved, declined) {
            (None, None) => return Ok(()),
            (None, Some((requester, request))) => {
                tx.execute(
                    "INSERT INTO membership_requests (kind, id, requester, encoded, receipt, outcome) VALUES (?, ?, ?, ?, ?, ?)",
                    params![id.parts().0, id.parts().1.as_slice(), requester.as_bytes().as_slice(), request, encoded, Settled::of(receipt).code()],
                )?;
            }
            (Some((request, existing)), declined) => {
                if declined.is_some_and(|(_, declined)| declined != request) {
                    return Err(StoreError::Refused(
                        crate::store::AdmissionRefusal::MembershipReceipt,
                    ));
                }
                if let Some(existing) = existing {
                    if existing != encoded {
                        return Err(StoreError::Conflict(
                            crate::store::ConflictKind::MembershipReceipt,
                        ));
                    }
                    return Ok(());
                }
                settle_request(&tx, receipt)?;
            }
        }
        advance_generation(&tx)?;
        tx.commit()?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum MembershipQueue {
    Pending,
    Completed,
}

/// When this device last completed an exchange with another, if ever, as
/// `conn` reads it.
pub(super) fn read_last_reached(conn: &Connection) -> Result<Option<UnixSeconds>, StoreError> {
    conn.query_row("SELECT seconds FROM last_reached", [], |row| {
        crate::store::column::<Sql<UnixSeconds>>(
            row,
            0,
            crate::store::Table::LastReached,
            crate::store::Column::Seconds,
        )
        .map(|seconds| seconds.0)
    })
    .optional()
    .map_err(Into::into)
}

pub(super) fn membership_page_statement(
    conn: &Connection,
    queue: MembershipQueue,
    requester: DeviceKey,
    after: Option<MembershipRequestId>,
) -> Result<rusqlite::Statement<'_>, rusqlite::Error> {
    let sql = match (queue, after) {
        (MembershipQueue::Pending, None) => "SELECT kind, id FROM membership_requests WHERE requester=?1 AND receipt IS NULL ORDER BY kind, id LIMIT 1",
        (MembershipQueue::Pending, Some(_)) => "SELECT kind, id FROM membership_requests WHERE requester=?1 AND receipt IS NULL AND (kind, id)>(?2, ?3) ORDER BY kind, id LIMIT 1",
        (MembershipQueue::Completed, None) => "SELECT kind, id FROM membership_requests WHERE requester=?1 AND receipt IS NOT NULL ORDER BY kind, id LIMIT 1",
        (MembershipQueue::Completed, Some(_)) => "SELECT kind, id FROM membership_requests WHERE requester=?1 AND receipt IS NOT NULL AND (kind, id)>(?2, ?3) ORDER BY kind, id LIMIT 1",
    };
    let mut statement = conn.prepare(sql)?;
    statement.raw_bind_parameter(1, requester.as_bytes().as_slice())?;
    if let Some(after) = after {
        let (kind, id) = after.parts();
        statement.raw_bind_parameter(2, kind)?;
        statement.raw_bind_parameter(3, id.as_slice())?;
    }
    Ok(statement)
}

/// Settle each still-pending request with its receipt.
pub(super) fn complete_requests(
    tx: &Transaction<'_>,
    receipts: &[MembershipReceipt],
) -> Result<(), StoreError> {
    for receipt in receipts {
        settle_request(tx, receipt)?;
    }
    Ok(())
}

/// What a settled request's receipt decided, stored beside the receipt so a
/// reader selects requests by outcome without decoding their receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Settled {
    Applied,
    Rejected,
}

impl Settled {
    pub(super) fn of(receipt: &MembershipReceipt) -> Self {
        match receipt.outcome() {
            MembershipOutcome::Applied(_) => Self::Applied,
            MembershipOutcome::Rejected(_) => Self::Rejected,
        }
    }

    pub(super) fn code(self) -> u8 {
        match self {
            Self::Applied => 0,
            Self::Rejected => 1,
        }
    }
}

/// Settle a still-pending request with its receipt and that receipt's
/// outcome, together.
pub(super) fn settle_request(
    tx: &Transaction<'_>,
    receipt: &MembershipReceipt,
) -> Result<(), StoreError> {
    let (kind, id) = receipt.request_id().parts();
    let changed = tx.execute(
        "UPDATE membership_requests SET receipt = ?, outcome = ? WHERE kind = ? AND id = ? AND receipt IS NULL",
        params![
            encode_membership(receipt)?,
            Settled::of(receipt).code(),
            kind,
            id.as_slice()
        ],
    )?;
    if changed != 1 {
        return Err(StoreError::Stale(
            crate::store::StaleState::MembershipRequest,
        ));
    }
    Ok(())
}

pub(super) fn encode_membership<T: borsh::BorshSerialize>(
    value: &T,
) -> Result<Vec<u8>, StoreError> {
    borsh::to_vec(value).map_err(|_| StoreError::Argument(crate::store::InvalidArgument::Encoding))
}

pub(super) fn decode_membership<T: borsh::BorshDeserialize>(
    encoded: &[u8],
    table: crate::store::Table,
    column: crate::store::Column,
) -> Result<T, StoreError> {
    borsh::from_slice(encoded).map_err(|_| StoreError::Corrupt { table, column })
}

pub(super) fn decode_commit(
    group_id: GroupId,
    epoch: EpochId,
    encoded: &[u8],
) -> Result<MembershipCommit, StoreError> {
    let commit =
        borsh::from_slice::<MembershipCommit>(encoded).map_err(|_| StoreError::Corrupt {
            table: crate::store::Table::MembershipCommits,
            column: crate::store::Column::Encoded,
        })?;
    if commit.group_id() != group_id || commit.epoch().next() != Some(epoch) {
        return Err(StoreError::Corrupt {
            table: crate::store::Table::MembershipCommits,
            column: crate::store::Column::Epoch,
        });
    }
    Ok(commit)
}

/// The request id a row keys by its `kind` and `id` columns, the first two
/// selected.
pub(super) fn membership_key(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<Result<MembershipRequestId, StoreError>> {
    let kind: u8 = crate::store::column(
        row,
        0,
        crate::store::Table::MembershipRequests,
        crate::store::Column::Id,
    )?;
    let id: [u8; 32] = crate::store::column(
        row,
        1,
        crate::store::Table::MembershipRequests,
        crate::store::Column::Id,
    )?;
    Ok(
        MembershipRequestId::from_parts(kind, id).ok_or(StoreError::Corrupt {
            table: crate::store::Table::MembershipRequests,
            column: crate::store::Column::Id,
        }),
    )
}

/// Removals (kind 1) whose outcome is `Settled::Rejected` (1), literal so
/// the planner can use the `membership_rejected` partial index.
pub(super) fn declined_removals_statement(
    conn: &Connection,
) -> Result<rusqlite::Statement<'_>, StoreError> {
    Ok(conn.prepare(
        "SELECT kind, id FROM membership_requests WHERE kind = 1 AND outcome = 1 ORDER BY kind, id",
    )?)
}

pub(super) fn read_membership_request(
    conn: &rusqlite::Connection,
    id: &MembershipRequestId,
) -> Result<(MembershipRequest, Option<MembershipReceipt>), StoreError> {
    let (requester, encoded, receipt, outcome): ([u8; 32], Vec<u8>, Option<Vec<u8>>, Option<u8>) = conn.query_row(
        "SELECT requester, encoded, receipt, outcome FROM membership_requests WHERE kind = ? AND id = ?",
        params![id.parts().0, id.parts().1.as_slice()],
        |row| {
            Ok((
                crate::store::column(
                    row,
                    0,
                    crate::store::Table::MembershipRequests,
                    crate::store::Column::Requester,
                )?,
                crate::store::column(
                    row,
                    1,
                    crate::store::Table::MembershipRequests,
                    crate::store::Column::Encoded,
                )?,
                crate::store::column(
                    row,
                    2,
                    crate::store::Table::MembershipRequests,
                    crate::store::Column::Receipt,
                )?,
                crate::store::column(
                    row,
                    3,
                    crate::store::Table::MembershipRequests,
                    crate::store::Column::Outcome,
                )?,
            ))
        },
    )?;
    let request: MembershipRequest = decode_membership(
        &encoded,
        crate::store::Table::MembershipRequests,
        crate::store::Column::Encoded,
    )?;
    if request.id() != *id || request.requester().to_bytes() != requester {
        return Err(StoreError::Corrupt {
            table: crate::store::Table::MembershipRequests,
            column: crate::store::Column::Id,
        });
    }
    let receipt = receipt
        .map(|bytes| {
            decode_membership::<MembershipReceipt>(
                &bytes,
                crate::store::Table::MembershipRequests,
                crate::store::Column::Receipt,
            )
        })
        .transpose()?;
    if receipt
        .as_ref()
        .is_some_and(|receipt| receipt.request_id() != *id)
    {
        return Err(StoreError::Corrupt {
            table: crate::store::Table::MembershipRequests,
            column: crate::store::Column::Receipt,
        });
    }
    if receipt.as_ref().map(|receipt| Settled::of(receipt).code()) != outcome {
        return Err(StoreError::Corrupt {
            table: crate::store::Table::MembershipRequests,
            column: crate::store::Column::Outcome,
        });
    }
    Ok((request, receipt))
}

pub(super) fn approve_membership(
    tx: &Transaction<'_>,
    approval: &MembershipRequest,
) -> Result<(), StoreError> {
    let vor_crypto::membership::MembershipAction::Add(access) = approval.action() else {
        return Err(StoreError::Refused(
            crate::store::AdmissionRefusal::AccessApproval,
        ));
    };
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM membership_requests WHERE kind = ? AND id = ?)",
        params![approval.id().parts().0, approval.id().parts().1.as_slice()],
        |row| row.get(0),
    )?;
    if exists {
        let (proposal, receipt) = read_membership_request(tx, &approval.id())?;
        if !matches!(proposal.action(), vor_crypto::membership::MembershipAction::Add(saved) if saved.encode() == access.encode())
        {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::AccessApproval,
            ));
        }
        if receipt.is_some() || proposal.requester() == approval.requester() {
            return Ok(());
        }
        tx.execute("UPDATE membership_requests SET requester = ?, encoded = ? WHERE kind = ? AND id = ? AND receipt IS NULL",
            params![approval.requester().as_bytes().as_slice(), encode_membership(approval)?, approval.id().parts().0, approval.id().parts().1.as_slice()])?;
        advance_generation(tx)?;
        return Ok(());
    }
    enqueue_membership(tx, approval, approval.requester())
}

pub(super) fn enqueue_membership(
    tx: &Transaction<'_>,
    request: &MembershipRequest,
    committer: DeviceKey,
) -> Result<(), StoreError> {
    let (kind, id) = request.id().parts();
    let encoded = encode_membership(request)?;
    let existing: Option<Vec<u8>> = tx
        .query_row(
            "SELECT encoded FROM membership_requests WHERE kind = ? AND id = ?",
            params![kind, id.as_slice()],
            |row| {
                crate::store::column(
                    row,
                    0,
                    crate::store::Table::MembershipRequests,
                    crate::store::Column::Encoded,
                )
            },
        )
        .optional()?;
    if let Some(existing) = existing {
        if existing != encoded {
            return Err(StoreError::Conflict(
                crate::store::ConflictKind::MembershipRequest,
            ));
        }
        return Ok(());
    }
    // Member proposals cannot consume the committer's reserved approval slots.
    // Completed receipts are durable recovery data, not pending work.
    let own_pending: u64 = tx.query_row(
        "SELECT count(*) FROM membership_requests WHERE receipt IS NULL AND requester = ?",
        params![request.requester().as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    let is_committer = request.requester() == committer;
    let limit = if is_committer { 256 } else { 32 };
    if own_pending >= limit {
        return Err(StoreError::Full(crate::store::Queue::RequesterMembership));
    }
    if !is_committer {
        let proposals: u64 = tx.query_row(
            "SELECT count(*) FROM membership_requests WHERE receipt IS NULL AND requester != ?",
            params![committer.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        if proposals >= 768 {
            return Err(StoreError::Full(crate::store::Queue::MembershipProposals));
        }
    }
    if matches!(request.action(), MembershipAction::Refresh(_)) {
        prune_refreshes(tx, request.requester())?;
    }
    tx.execute(
        "INSERT INTO membership_requests (kind, id, requester, encoded) VALUES (?, ?, ?, ?)",
        params![
            kind,
            id.as_slice(),
            request.requester().as_bytes().as_slice(),
            encoded
        ],
    )?;
    advance_generation(tx)?;
    Ok(())
}

/// A requester queues a refresh only once its last one is settled, so its
/// settled refreshes have reached it: they are dropped on both sides.
pub(super) fn prune_refreshes(
    tx: &Transaction<'_>,
    requester: DeviceKey,
) -> Result<(), StoreError> {
    let settled = {
        let mut statement = tx.prepare(
            "SELECT kind, id, encoded FROM membership_requests WHERE requester = ? AND receipt IS NOT NULL",
        )?;
        let rows = statement.query_map(params![requester.as_bytes().as_slice()], |row| {
            Ok((
                membership_key(row)?,
                crate::store::column::<Vec<u8>>(
                    row,
                    2,
                    crate::store::Table::MembershipRequests,
                    crate::store::Column::Encoded,
                )?,
            ))
        })?;
        let mut settled = Vec::new();
        for row in rows {
            let (id, encoded) = row?;
            let id = id?;
            let request: MembershipRequest = decode_membership(
                &encoded,
                crate::store::Table::MembershipRequests,
                crate::store::Column::Encoded,
            )?;
            if matches!(request.action(), MembershipAction::Refresh(_)) {
                settled.push(id);
            }
        }
        settled
    };
    for id in settled {
        let (kind, id) = id.parts();
        tx.execute(
            "DELETE FROM membership_requests WHERE kind = ? AND id = ?",
            params![kind, id.as_slice()],
        )?;
    }
    Ok(())
}

pub(super) fn record_refresh(tx: &Transaction<'_>, refresh: LastRefresh) -> Result<(), StoreError> {
    let (at, request) = match refresh {
        LastRefresh::Fresh { at } => (at, None),
        LastRefresh::Queued { at, request } => (at, Some(request)),
    };
    tx.execute(
        "INSERT OR REPLACE INTO key_refresh VALUES (1, ?, ?)",
        params![Sql(at), request.map(|id| id.parts().1)],
    )?;
    Ok(())
}

/// Note that this device met `device` in the generation that started at
/// `epoch`, on side `met`, keeping the later of two meetings. Whether the
/// record changed.
pub(super) fn record_meeting(
    tx: &Transaction<'_>,
    device: DeviceKey,
    met: Met,
    epoch: EpochId,
) -> Result<bool, StoreError> {
    let statement = match met {
        Met::Dialed => "UPDATE members_met SET dialed = ?2 WHERE device = ?1 AND dialed < ?2",
        Met::Admitted => "UPDATE members_met SET admitted = ?2 WHERE device = ?1 AND admitted < ?2",
    };
    Ok(tx.execute(statement, params![device.as_bytes().as_slice(), Sql(epoch)])? > 0)
}

/// Lagging member `device` proved `epoch` against the committer's
/// `current`: raise its floor, or end its row at `current`. Whether the
/// record changed.
pub(super) fn raise_floor(
    tx: &Transaction<'_>,
    device: DeviceKey,
    epoch: EpochId,
    current: EpochId,
) -> Result<bool, StoreError> {
    let floor = tx
        .query_row(
            "SELECT floor FROM lagging_members WHERE device = ?",
            params![device.as_bytes().as_slice()],
            |row| {
                crate::store::column::<Sql<EpochId>>(
                    row,
                    0,
                    crate::store::Table::LaggingMembers,
                    crate::store::Column::Floor,
                )
            },
        )
        .optional()?;
    let Some(Sql(floor)) = floor else {
        return Ok(false);
    };
    if epoch >= current {
        tx.execute(
            "DELETE FROM lagging_members WHERE device = ?",
            params![device.as_bytes().as_slice()],
        )?;
    } else if epoch > floor {
        tx.execute(
            "UPDATE lagging_members SET floor = ? WHERE device = ?",
            params![Sql(epoch), device.as_bytes().as_slice()],
        )?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// The committer's catch-up record across one commit leaving `previous`:
/// rows of departed devices go, every continuing device keeps its floor or
/// starts lagging at `previous`, and exactly the epochs from the lowest floor
/// up to `previous` stay retained.
pub(super) fn record_rotation(
    tx: &Transaction<'_>,
    previous: EpochId,
    membership: Membership<'_>,
) -> Result<(), StoreError> {
    let Membership::Committer {
        committer,
        previous: secret,
        previous_roster,
        roster,
        ..
    } = membership
    else {
        return Ok(());
    };
    let lagging = read_lagging(tx)?;
    for (device, _) in &lagging {
        if !roster.contains(device) {
            tx.execute(
                "DELETE FROM lagging_members WHERE device = ?",
                params![device.as_bytes().as_slice()],
            )?;
        }
    }
    let previous_sql = Sql(previous);
    for device in roster
        .iter()
        .filter(|device| **device != committer && previous_roster.contains(device))
    {
        tx.execute(
            "INSERT OR IGNORE INTO lagging_members (device, floor) VALUES (?, ?)",
            params![device.as_bytes().as_slice(), previous_sql],
        )?;
    }
    let any: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM lagging_members)", [], |row| {
        row.get(0)
    })?;
    if any {
        // The epoch left belongs to the generation current before this
        // commit records the next one.
        tx.execute(
            "INSERT INTO retained_epochs (epoch, chain, generation)
             VALUES (?, ?, (SELECT MAX(generation) FROM address_generations))",
            params![previous_sql, secret.chain().as_slice()],
        )?;
    }
    Ok(())
}

/// A member keeps none of the committer's state: no catch-up record and no
/// open invitation. A committer the authority replaced drops what it held
/// as its replacement's commit applies; on every other member there is
/// nothing to drop.
fn hold_no_committer_state(tx: &Transaction<'_>) -> Result<(), StoreError> {
    tx.execute("DELETE FROM lagging_members", [])?;
    tx.execute("DELETE FROM invitations", [])?;
    Ok(())
}

/// Enter `start`'s generation: the one before it is superseded, and the
/// meeting records follow its roster.
pub(super) fn start_generation(
    tx: &Transaction<'_>,
    start: &GenerationStart,
) -> Result<(), StoreError> {
    let epoch = start.epoch();
    tx.execute(
        "UPDATE address_generations SET superseded_at = ?
         WHERE generation = (SELECT MAX(generation) FROM address_generations)
         AND superseded_at IS NULL",
        params![Sql(start.at)],
    )?;
    tx.execute(
        "INSERT INTO address_generations (generation, secret) VALUES (?, ?)",
        params![Sql(epoch), start.generation.secret().to_bytes().as_slice()],
    )?;
    follow_roster(tx, &start.others, epoch)
}

/// The meeting records follow the roster exactly: a member new to this
/// device is recorded as met in `generation`, the one current when it
/// arrived, and a departed device's record goes.
fn follow_roster(
    tx: &Transaction<'_>,
    others: &BTreeSet<DeviceKey>,
    generation: EpochId,
) -> Result<(), StoreError> {
    let recorded = read_met_devices(tx)?;
    for device in recorded.difference(others) {
        tx.execute(
            "DELETE FROM members_met WHERE device = ?",
            params![device.as_bytes().as_slice()],
        )?;
    }
    for device in others.difference(&recorded) {
        tx.execute(
            "INSERT INTO members_met (device, dialed, admitted) VALUES (?1, ?2, ?2)",
            params![device.as_bytes().as_slice(), Sql(generation)],
        )?;
    }
    Ok(())
}

/// The devices this device keeps a meeting record for.
pub(super) fn read_met_devices(conn: &Connection) -> Result<BTreeSet<DeviceKey>, StoreError> {
    let mut query = conn.prepare("SELECT device FROM members_met")?;
    let rows = query.query_map([], |row| {
        crate::store::column::<Sql<DeviceKey>>(
            row,
            0,
            crate::store::Table::MembersMet,
            crate::store::Column::Device,
        )
        .map(|device| device.0)
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Keep exactly the retained epochs at or above the lowest floor, and the
/// address generations still in use: the current one; every one since the
/// oldest in which this device last met a current member, dialing it or
/// admitting it, where both devices keep finding each other; and every one
/// a retained epoch belongs to.
pub(super) fn prune(tx: &Transaction<'_>) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM retained_epochs WHERE NOT EXISTS (SELECT 1 FROM lagging_members)
         OR epoch < (SELECT MIN(floor) FROM lagging_members)",
        [],
    )?;
    tx.execute(
        "DELETE FROM address_generations
         WHERE generation NOT IN (SELECT generation FROM retained_epochs)
         AND generation < (
             SELECT MIN(current, COALESCE(dialed, current), COALESCE(admitted, current))
             FROM (SELECT (SELECT MAX(generation) FROM address_generations) AS current,
                          (SELECT MIN(dialed) FROM members_met) AS dialed,
                          (SELECT MIN(admitted) FROM members_met) AS admitted))",
        [],
    )?;
    Ok(())
}

pub(super) fn read_generation(
    conn: &Connection,
    query: &str,
    params: impl rusqlite::Params,
) -> Result<Option<vor_crypto::addresses::AddressGeneration>, StoreError> {
    let row: Option<(Sql<EpochId>, Zeroizing<Vec<u8>>)> = conn
        .query_row(query, params, |row| {
            Ok((row.get(0)?, Zeroizing::new(row.get::<_, Vec<u8>>(1)?)))
        })
        .optional()?;
    row.map(|(Sql(epoch), secret)| decode_generation((epoch, secret)))
        .transpose()
}

pub(super) fn decode_generation(
    (epoch, secret): (EpochId, Zeroizing<Vec<u8>>),
) -> Result<vor_crypto::addresses::AddressGeneration, StoreError> {
    let secret = <&[u8; 32]>::try_from(secret.as_slice()).map_err(|_| StoreError::Corrupt {
        table: crate::store::Table::AddressGenerations,
        column: crate::store::Column::Secret,
    })?;
    Ok(vor_crypto::addresses::AddressGeneration::from_parts(
        epoch,
        vor_crypto::onion::EpochAddressSecret::from_bytes(secret),
    ))
}

pub(super) fn read_lagging(conn: &Connection) -> Result<Vec<(DeviceKey, EpochId)>, StoreError> {
    let mut statement =
        conn.prepare("SELECT device, floor FROM lagging_members ORDER BY device")?;
    let rows = statement.query_map([], |row| {
        Ok((
            crate::store::column::<Sql<DeviceKey>>(
                row,
                0,
                crate::store::Table::LaggingMembers,
                crate::store::Column::Device,
            )?
            .0,
            crate::store::column::<Sql<EpochId>>(
                row,
                1,
                crate::store::Table::LaggingMembers,
                crate::store::Column::Floor,
            )?
            .0,
        ))
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The one admission rule, checked in the membership commit transaction after
/// cryptographic staging. An Add applies only for the exact access request
/// whose invitation proof `record_access_request` verified, with exactly the
/// access its invitation grants. The authority's approval of the exact
/// request, join code and access is the commit's own check
/// (`ApprovalPolicy::accepts`).
pub(super) fn authorize_admission(
    conn: &rusqlite::Connection,
    request: &MembershipRequest,
    admission: Option<MemberAccess>,
) -> Result<(), StoreError> {
    let vor_crypto::membership::MembershipAction::Add(access) = request.action() else {
        return match admission {
            None => Ok(()),
            Some(_) => Err(StoreError::Refused(
                crate::store::AdmissionRefusal::AdmissionAction,
            )),
        };
    };
    let recorded: Option<Vec<u8>> = conn
        .query_row(
            "SELECT encoded FROM access_requests WHERE id = ?",
            params![access.id().as_bytes().as_slice()],
            |row| {
                crate::store::column(
                    row,
                    0,
                    crate::store::Table::AccessRequests,
                    crate::store::Column::Encoded,
                )
            },
        )
        .optional()?;
    let unproven = StoreError::Refused(crate::store::AdmissionRefusal::InvitationProof);
    if recorded.as_deref() != Some(access.encode().as_slice()) {
        return Err(unproven);
    }
    let policy = invitations::read_invitation_policy(conn, access.id())?.ok_or(unproven)?;
    if admission != Some(policy.access) {
        return Err(StoreError::Refused(
            crate::store::AdmissionRefusal::AccessPolicy,
        ));
    }
    Ok(())
}

/// Refuse unless the vault still holds the pending join `checkpoint` names.
pub(super) fn require_joining(
    conn: &Connection,
    checkpoint: &JoiningCheckpoint,
) -> Result<(), StoreError> {
    let current: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM membership WHERE singleton=1 AND epoch IS NULL AND sealed=?)",
        params![checkpoint.sealed().as_bytes()],
        |row| row.get(0),
    )?;
    if !current {
        return Err(StoreError::Stale(crate::store::StaleState::Joining));
    }
    Ok(())
}

/// What a commit entering `epoch` does to addresses: a removal starts the
/// generation `start` names at that epoch; any other commit keeps the
/// current generation and opens meeting rows for the devices it added.
fn move_addresses(
    tx: &Transaction<'_>,
    addresses: AddressMove<'_>,
    epoch: EpochId,
) -> Result<(), StoreError> {
    match addresses {
        AddressMove::Start(start) => {
            if start.epoch() != epoch {
                return Err(StoreError::Argument(crate::store::InvalidArgument::Epoch));
            }
            start_generation(tx, start)
        }
        AddressMove::Keep { others } => {
            let Sql(current) = tx.query_row(
                "SELECT MAX(generation) FROM address_generations",
                [],
                |row| row.get::<_, Sql<EpochId>>(0),
            )?;
            follow_roster(tx, others, current)
        }
    }
}
