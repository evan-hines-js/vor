//! Every key's history: its kept versions, tombstones and superseded
//! versions included, the versions pruned from it, and the prune
//! records that removed them; the one write path, the one ingest path,
//! and the reads of both. Every version is kept sealed under its vault's
//! data key and indexed by its entry's opaque identifier, so a device that
//! holds no data key (the vault's mailbox) keeps and serves the same
//! history as every reader. A reader also keeps each version's name and
//! whether it holds a value, from the version it opened as it arrived.
use super::{advance_generation, evidence, rooted, EntryPosition, EntryStore};
use crate::store::{column, Column, Sql, StoreError, Table};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use vor_core::{
    keys::{GrantId, Keyring},
    prune::{InventoryId, PruneId, PruneRecord},
    time::UnixSeconds,
    vault::{
        Arrival, Ending, EntryContent, EntryId, EntryKey, EntryPath, EntryVersion, NewVersion,
        Objects, Pruned, PrunedVersion, RevisionId, SealedVersion, VaultView,
    },
    version::{VersionClock, WriteSequence, WriteSigner},
};
use vor_ids::{DeviceKey, GroupId};

/// Proof that an arriving version is this vault's under its authority
/// key, which only [`EntryStore::this_vaults`] gives.
pub(crate) struct ThisVaults(());

/// What one local save does to a key: writes new content carrying the files
/// `objects` names, or keeps one reviewed version.
pub(crate) enum EntryChange {
    Write(EntryContent, Objects),
    Select(RevisionId),
}

/// A version arriving at the store: one a reader opened, or one a device
/// with no data key keeps as it is.
#[derive(Clone, Copy)]
pub(crate) enum Ingest<'a> {
    Read(&'a EntryVersion),
    Blind(&'a SealedVersion),
}

impl<'a> Ingest<'a> {
    fn sealed(self) -> &'a SealedVersion {
        match self {
            Self::Read(version) => version.sealed(),
            Self::Blind(version) => version,
        }
    }
    /// What a reader keeps beside the version: its name and whether it
    /// holds a value.
    fn read(self) -> Option<(&'a EntryPath, bool)> {
        match self {
            Self::Read(version) => Some((version.name(), holds_value(version.content()))),
            Self::Blind(_) => None,
        }
    }
}

/// A version this device signed inside its write's transaction, which
/// stores it only once vault policy authorizes it. Dropping it stores
/// nothing.
pub(crate) struct StagedEntry<'a> {
    tx: Transaction<'a>,
    seal: &'a EntryKey,
    keyring: &'a Keyring,
    entry: EntryVersion,
    /// This device's clock as it saved the version.
    now: UnixSeconds,
}

impl<'a> StagedEntry<'a> {
    pub(crate) fn entry(&self) -> &EntryVersion {
        &self.entry
    }

    /// The version stored in its key's history, inside the still open
    /// transaction.
    pub(crate) fn store(self) -> Result<(EntryVersion, HistoryChange<'a>), StoreError> {
        // A local version replaces every current version of its key, so
        // its author never passes the bound with it.
        if merge_one(
            &self.tx,
            self.seal,
            Ingest::Read(&self.entry),
            Arrival::WhileMember,
            self.now,
        )? != Merged::Stored
        {
            return Err(StoreError::Refused(
                crate::store::AdmissionRefusal::AuthorVersions,
            ));
        }
        let change = HistoryChange {
            tx: self.tx,
            seal: self.seal,
            keyring: Some(self.keyring),
            entry: self.entry.entry(),
            now: self.now,
        };
        Ok((self.entry, change))
    }

    /// The version stored and committed with no prune, as on a device the
    /// version limit leaves alone.
    #[cfg(test)]
    pub(crate) fn commit(self) -> Result<EntryVersion, StoreError> {
        let (entry, change) = self.store()?;
        change.commit()?;
        Ok(entry)
    }
}

/// An open transaction that changed one key's history, at `now` on this
/// device's clock: the time every change of standing it makes records. It
/// becomes durable only through `commit`, together with every prune added
/// to it; dropping it changes nothing.
pub(crate) struct HistoryChange<'a> {
    tx: Transaction<'a>,
    seal: &'a EntryKey,
    keyring: Option<&'a Keyring>,
    entry: EntryId,
    now: UnixSeconds,
}

impl HistoryChange<'_> {
    /// This device's clock as the change opened.
    pub(crate) fn now(&self) -> UnixSeconds {
        self.now
    }

    /// Whether this device opens the key's versions: every reader holding
    /// a data key, and never the mailbox.
    pub(crate) fn reads(&self) -> bool {
        self.keyring.is_some()
    }

    /// Every version of the key this transaction keeps, with where it
    /// stands, what it holds and since when, read without opening any.
    pub(crate) fn rows(&self) -> Result<Vec<StandingRow>, StoreError> {
        standing_rows(&self.tx, self.entry)
    }

    /// When this device last completed an exchange with another, if ever.
    pub(crate) fn last_reached(&self) -> Result<Option<UnixSeconds>, StoreError> {
        super::membership::read_last_reached(&self.tx)
    }

    pub(crate) fn extension(
        &self,
        enabled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> crate::extension::ExtensionWrite<'_> {
        crate::extension::ExtensionWrite {
            conn: &self.tx,
            enabled,
        }
    }

    /// The key's kept versions, opened, and the versions pruned from it, as
    /// this transaction leaves them.
    pub(crate) fn history(&self) -> Result<(Vec<EntryVersion>, Pruned), StoreError> {
        let keyring = self.keyring.ok_or(missing_key())?;
        Ok((
            read_entries(&self.tx, self.seal, keyring, Some(self.entry))?,
            read_pruned(&self.tx, self.entry)?,
        ))
    }

    /// Every version of the key this transaction keeps, and where each
    /// stands, read without opening any.
    pub(crate) fn standing(&self) -> Result<BTreeMap<RevisionId, Standing>, StoreError> {
        let mut statement = self
            .tx
            .prepare("SELECT revision, current FROM entries WHERE entry = ?1")?;
        statement.raw_bind_parameter(1, self.entry.as_bytes().as_slice())?;
        let mut rows = statement.raw_query();
        let mut standing = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let revision = column::<Sql<RevisionId>>(row, 0, Table::Entries, Column::Revision)?.0;
            let current: bool = column(row, 1, Table::Entries, Column::Current)?;
            standing.insert(
                revision,
                if current {
                    Standing::Current
                } else {
                    Standing::Past
                },
            );
        }
        Ok(standing)
    }

    /// The key's current versions as this transaction leaves them, read
    /// from their rows alone.
    pub(crate) fn current_rows(&self) -> Result<Vec<CurrentRow>, StoreError> {
        self.keyring.ok_or(missing_key())?;
        let mut statement = self.tx.prepare(
            "SELECT name, revision, author, present, history_kept FROM entries INDEXED BY entries_current
             WHERE entry = ?1 AND current = 1 ORDER BY revision",
        )?;
        statement.raw_bind_parameter(1, self.entry.as_bytes().as_slice())?;
        Ok(statement
            .raw_query()
            .mapped(current_row)
            .collect::<Result<_, _>>()?)
    }

    /// Erase `revisions`, kept versions of the key, from this device
    /// inside this transaction (`erase_kept`).
    pub(crate) fn erase(&self, revisions: &BTreeSet<RevisionId>) -> Result<(), StoreError> {
        for revision in revisions {
            erase_kept(&self.tx, self.entry, *revision, self.now)?;
        }
        advance_generation(&self.tx)
    }

    /// Keep the history of the key's current deletions: they no longer
    /// show as a notice.
    pub(crate) fn keep_history(&self) -> Result<(), StoreError> {
        self.tx.execute(
            "UPDATE entries SET history_kept = 1 WHERE entry = ?1 AND current = 1 AND present = 0",
            params![self.entry.as_bytes().as_slice()],
        )?;
        advance_generation(&self.tx)
    }

    pub(crate) fn commit(self) -> Result<(), StoreError> {
        self.tx.commit()?;
        Ok(())
    }
}

/// What a device that holds no data key answers to a read.
fn missing_key() -> StoreError {
    StoreError::Vault(vor_core::vault::VaultError::MissingKey)
}

impl EntryStore {
    pub(crate) fn extension_scope(
        &mut self,
        namespace: crate::extension::ExtensionNamespace,
    ) -> Result<std::sync::Arc<std::sync::atomic::AtomicBool>, StoreError> {
        Ok(super::extension_tables::prepare_entry(
            &mut self.conn,
            namespace,
        )?)
    }

    /// The keyring this device reads the vault with: none on the vault's
    /// mailbox, and none on a reader until the authority's first grant to
    /// it arrives.
    pub(crate) fn keyring(&self) -> Result<&Keyring, StoreError> {
        self.keyring.as_ref().ok_or(missing_key())
    }

    /// Read the vault with `keyring` from now on.
    pub(crate) fn read_with(&mut self, keyring: Keyring) {
        self.keyring = Some(keyring);
    }

    /// The identifier of the entry `name` names.
    fn entry_id(&self, name: &EntryPath) -> Result<EntryId, StoreError> {
        Ok(self.keyring()?.entry_id(name))
    }

    /// Every kept version of every key, opened.
    #[cfg(test)]
    pub(crate) fn entries(&self) -> Result<Vec<EntryVersion>, StoreError> {
        read_entries(&self.conn, &self.seal, self.keyring()?, None)
    }

    /// Every key's current versions, read from their rows alone, without
    /// opening any or reading its history.
    pub(crate) fn current_rows(&self) -> Result<Vec<CurrentRow>, StoreError> {
        self.keyring()?;
        Ok(current_statement(&self.conn)?
            .raw_query()
            .mapped(current_row)
            .collect::<Result<_, _>>()?)
    }

    /// The current versions of `name`, opened.
    pub(crate) fn current_versions(
        &self,
        name: &EntryPath,
    ) -> Result<Vec<EntryVersion>, StoreError> {
        read_current(
            &self.conn,
            &self.seal,
            self.keyring()?,
            self.entry_id(name)?,
        )
    }

    /// How many versions left `name`'s history, and how.
    pub(crate) fn removals(&self, name: &EntryPath) -> Result<Removals, StoreError> {
        let (by_owner, erased): (i64, i64) = self.conn.query_row(
            "SELECT COALESCE(SUM(authority), 0), COALESCE(SUM(erased AND NOT authority), 0)
             FROM pruned WHERE entry = ?1",
            params![self.entry_id(name)?.as_bytes().as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let count = |value: i64| {
            usize::try_from(value).map_err(|_| StoreError::Corrupt {
                table: Table::Pruned,
                column: Column::Entry,
            })
        };
        Ok(Removals {
            by_owner: count(by_owner)?,
            erased: count(erased)?,
        })
    }

    /// The kept versions of `name`, opened, and the versions pruned from
    /// its history.
    pub(crate) fn history(
        &self,
        name: &EntryPath,
    ) -> Result<(Vec<EntryVersion>, Pruned), StoreError> {
        let entry = self.entry_id(name)?;
        Ok((
            read_entries(&self.conn, &self.seal, self.keyring()?, Some(entry))?,
            read_pruned(&self.conn, entry)?,
        ))
    }

    /// The kept versions of `name` the store holds as current.
    #[cfg(test)]
    pub(crate) fn current_revisions(
        &self,
        name: &EntryPath,
    ) -> Result<BTreeSet<RevisionId>, StoreError> {
        Ok(self
            .current_versions(name)?
            .iter()
            .map(EntryVersion::revision)
            .collect())
    }

    /// Every rooted version, kept or pruned (`rooted`).
    #[cfg(test)]
    pub(crate) fn rooted_revisions(&self) -> Result<BTreeSet<RevisionId>, StoreError> {
        let mut statement = self.conn.prepare("SELECT revision FROM rooted")?;
        let rows = statement
            .query_map([], |row| {
                column::<Sql<RevisionId>>(row, 0, Table::Rooted, Column::Revision)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows.into_iter().map(|revision| revision.0).collect())
    }

    /// The kept versions of `name` this device first received after its
    /// author's removal.
    pub(crate) fn after_removal(
        &self,
        name: &EntryPath,
    ) -> Result<BTreeSet<RevisionId>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT revision FROM entries WHERE entry = ?1 AND arrival = ?2")?;
        statement.raw_bind_parameter(1, self.entry_id(name)?.as_bytes().as_slice())?;
        statement.raw_bind_parameter(2, arrival_code(Arrival::AfterRemoval))?;
        let mut rows = statement.raw_query();
        let mut revisions = BTreeSet::new();
        while let Some(row) = rows.next()? {
            revisions
                .insert(column::<Sql<RevisionId>>(row, 0, Table::Entries, Column::Revision)?.0);
        }
        Ok(revisions)
    }

    /// Every set of facts a current version names for the file `object`,
    /// from the versions' signed metadata: what the one current-entry check
    /// every holder makes before it serves a file reads, the mailbox's
    /// included.
    pub(crate) fn current_facts(
        &self,
        object: &[u8; 32],
    ) -> Result<BTreeSet<vor_core::vault::ObjectFacts>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT entry_objects.facts
             FROM entry_objects JOIN entries ON entries.revision = entry_objects.revision
             WHERE entry_objects.object = ?1 AND entries.current = 1",
        )?;
        let rows =
            statement.query_map(params![object.as_slice()], |row| row.get::<_, Vec<u8>>(0))?;
        let mut facts = BTreeSet::new();
        for row in rows {
            facts.insert(object_facts(row?)?);
        }
        Ok(facts)
    }

    /// Every file a current version carries, from the versions' signed
    /// metadata: what the vault's mailbox holds and serves.
    pub(crate) fn current_objects(
        &self,
    ) -> Result<BTreeSet<vor_core::vault::ObjectRef>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT DISTINCT entry_objects.object, entry_objects.facts
             FROM entry_objects JOIN entries ON entries.revision = entry_objects.revision
             WHERE entries.current = 1",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut objects = BTreeSet::new();
        for row in rows {
            let (object, facts) = row?;
            objects.insert(vor_core::vault::ObjectRef::new(
                object.try_into().map_err(|_| corrupt_object())?,
                object_facts(facts)?,
            ));
        }
        Ok(objects)
    }

    /// Monotonic, transactional snapshot marker for bounded state transfer.
    pub(crate) fn state_generation(&self) -> Result<crate::directory::StateGeneration, StoreError> {
        Ok(crate::directory::StateGeneration::new(
            self.conn.query_row(
                "SELECT value FROM state_generation WHERE singleton = 1",
                [],
                |row| {
                    crate::store::column(
                        row,
                        0,
                        crate::store::Table::StateGeneration,
                        crate::store::Column::Value,
                    )
                },
            )?,
        ))
    }

    /// Whether this device holds `item`: a kept version, a version pruned
    /// from history, a prune record, or a key grant. Reads no value bytes.
    pub(crate) fn contains(&self, item: InventoryId) -> Result<bool, StoreError> {
        Ok(match item {
            InventoryId::Version(revision) => self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM entries WHERE revision = ?1)
                 OR EXISTS(SELECT 1 FROM pruned WHERE revision = ?1)",
                params![revision.as_bytes().as_slice()],
                |row| row.get(0),
            )?,
            InventoryId::Prune(id) => self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM prune_records WHERE id = ?)",
                params![id.as_bytes().as_slice()],
                |row| row.get(0),
            )?,
            InventoryId::Grant(id) => self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM key_grants WHERE id = ?)",
                params![id.as_bytes().as_slice()],
                |row| row.get(0),
            )?,
        })
    }

    /// A commitment to everything this device holds, as [`Self::contains`]
    /// answers for each item: kept versions, versions pruned or erased
    /// here, prune records and key grants. Read without opening any entry
    /// values; the summary commits to an erased version as held, and the
    /// record of its erasure stays on this device.
    pub(crate) fn inventory_summary(
        &self,
    ) -> Result<vor_crypto::connection::InventorySummary, StoreError> {
        let mut items = BTreeSet::new();
        let mut statement = self
            .conn
            .prepare("SELECT revision FROM entries UNION SELECT revision FROM pruned")?;
        for row in statement.query_map([], |row| {
            column::<Sql<RevisionId>>(row, 0, Table::Entries, Column::Revision)
        })? {
            items.insert(InventoryId::Version(row?.0));
        }
        let mut statement = self.conn.prepare("SELECT id FROM prune_records")?;
        for row in statement.query_map([], |row| {
            column::<Vec<u8>>(row, 0, Table::PruneRecords, Column::Id)
        })? {
            let bytes = row?.try_into().map_err(|_| StoreError::Corrupt {
                table: Table::PruneRecords,
                column: Column::Id,
            })?;
            items.insert(InventoryId::Prune(PruneId::from_bytes(bytes)));
        }
        let mut statement = self.conn.prepare("SELECT id FROM key_grants")?;
        for row in statement.query_map([], |row| {
            column::<Vec<u8>>(row, 0, Table::KeyGrants, Column::Id)
        })? {
            let bytes = row?.try_into().map_err(|_| StoreError::Corrupt {
                table: Table::KeyGrants,
                column: Column::Id,
            })?;
            items.insert(InventoryId::Grant(GrantId::from_bytes(bytes)));
        }
        Ok(vor_crypto::connection::InventorySummary::of(&items))
    }

    /// One kept version of any key, current or not, opened.
    pub(crate) fn entry(&self, revision: RevisionId) -> Result<Option<EntryVersion>, StoreError> {
        let keyring = self.keyring()?;
        self.conn
            .query_row(
                &format!("{ENTRY_COLUMNS} FROM entries WHERE revision = ?"),
                params![revision.as_bytes().as_slice()],
                entry_row,
            )
            .optional()?
            .map(|row| open_row(&self.seal, keyring, &row))
            .transpose()
    }

    /// The kept version after `after` in export order (`EntryPosition`),
    /// with its position, as every device holds it. At most one bounded
    /// entry is materialized, using the depth and revision indexes.
    pub(crate) fn next_entry(
        &self,
        after: Option<EntryPosition>,
    ) -> Result<Option<(SealedVersion, EntryPosition)>, StoreError> {
        const ROOTED: &str = "SELECT entries.entry, entries.revision, entries.sealed, entries.author, entries.sequence, entries.name, entries.present, rooted.depth
             FROM rooted JOIN entries ON entries.revision = rooted.revision";
        const UNROOTED: &str =
            "SELECT entry, revision, sealed, author, sequence, name, present FROM entries
             WHERE NOT EXISTS(SELECT 1 FROM rooted WHERE rooted.revision = entries.revision)";
        let rooted_row = |row: &rusqlite::Row<'_>| {
            let depth: u64 = crate::store::column(
                row,
                7,
                crate::store::Table::Rooted,
                crate::store::Column::Depth,
            )?;
            Ok((entry_row(row)?, Some(depth)))
        };
        let unrooted_row = |row: &rusqlite::Row<'_>| Ok((entry_row(row)?, None));
        let rooted = match after {
            None => self
                .conn
                .query_row(
                    &format!("{ROOTED} ORDER BY rooted.depth, rooted.revision LIMIT 1"),
                    [],
                    rooted_row,
                )
                .optional()?,
            Some(EntryPosition::Rooted { depth, revision }) => self
                .conn
                .query_row(
                    &format!("{ROOTED} WHERE (rooted.depth, rooted.revision) > (?1, ?2) ORDER BY rooted.depth, rooted.revision LIMIT 1"),
                    params![depth, revision.as_bytes().as_slice()],
                    rooted_row,
                )
                .optional()?,
            Some(EntryPosition::Unrooted(_)) => None,
        };
        let row = match (rooted, after) {
            (Some(row), _) => Some(row),
            (None, Some(EntryPosition::Unrooted(revision))) => self
                .conn
                .query_row(
                    &format!("{UNROOTED} AND revision > ? ORDER BY revision LIMIT 1"),
                    params![revision.as_bytes().as_slice()],
                    unrooted_row,
                )
                .optional()?,
            (None, _) => self
                .conn
                .query_row(
                    &format!("{UNROOTED} ORDER BY revision LIMIT 1"),
                    [],
                    unrooted_row,
                )
                .optional()?,
        };
        row.map(|(row, depth)| {
            let entry = decode_sealed(&self.seal, &row)?;
            let revision = entry.revision();
            let position = match depth {
                Some(depth) => EntryPosition::Rooted { depth, revision },
                None => EntryPosition::Unrooted(revision),
            };
            Ok((entry, position))
        })
        .transpose()
    }

    /// One kept ciphertext for an entry, without requiring its data key.
    pub(crate) fn next_entry_of(
        &self,
        entry: EntryId,
        after: Option<RevisionId>,
    ) -> Result<Option<SealedVersion>, StoreError> {
        let row = match after {
            Some(after) => self.conn.query_row(
                &format!("{ENTRY_COLUMNS} FROM entries WHERE entry = ?1 AND revision > ?2 ORDER BY revision LIMIT 1"),
                params![entry.as_bytes().as_slice(), after.as_bytes().as_slice()],
                entry_row,
            ),
            None => self.conn.query_row(
                &format!("{ENTRY_COLUMNS} FROM entries WHERE entry = ?1 ORDER BY revision LIMIT 1"),
                params![entry.as_bytes().as_slice()],
                entry_row,
            ),
        }
        .optional()?;
        row.map(|row| decode_sealed(&self.seal, &row)).transpose()
    }

    /// The prune record after `after`, in identifier order.
    pub(crate) fn next_prune(
        &self,
        after: Option<PruneId>,
    ) -> Result<Option<PruneRecord>, StoreError> {
        let bytes: Option<Vec<u8>> = match after {
            Some(after) => self.conn.query_row(
                "SELECT encoded FROM prune_records WHERE id > ? ORDER BY id LIMIT 1",
                params![after.as_bytes().as_slice()],
                |row| row.get(0),
            ),
            None => self.conn.query_row(
                "SELECT encoded FROM prune_records ORDER BY id LIMIT 1",
                [],
                |row| row.get(0),
            ),
        }
        .optional()?;
        bytes
            .map(|bytes| {
                PruneRecord::decode(&bytes).map_err(|_| StoreError::Corrupt {
                    table: crate::store::Table::PruneRecords,
                    column: crate::store::Column::Encoded,
                })
            })
            .transpose()
    }

    /// Record a received prune `record` in its own transaction, when it is
    /// this vault's and signed by its `authority` key. Returns whether the
    /// record is new.
    pub(crate) fn apply_prune(
        &mut self,
        record: &PruneRecord,
        authority: vor_ids::AuthorityKey,
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        self.require_scope(record.group(), record.authority(), authority)?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let added = insert_prune(&tx, record, now)?;
        tx.commit()?;
        Ok(added)
    }

    /// An open transaction over `name`'s history at `now`, for the
    /// authority key's prune of chosen versions, this device's erasure, or
    /// keeping a deletion's history.
    pub(crate) fn change_history(
        &mut self,
        name: &EntryPath,
        now: UnixSeconds,
    ) -> Result<HistoryChange<'_>, StoreError> {
        let entry = self.entry_id(name)?;
        self.change_entry(entry, now)
    }

    /// An open transaction over the history of the entry `entry` names, at
    /// `now`: the way a device that reads nothing changes a history too.
    pub(crate) fn change_entry(
        &mut self,
        entry: EntryId,
        now: UnixSeconds,
    ) -> Result<HistoryChange<'_>, StoreError> {
        Ok(HistoryChange {
            tx: self
                .conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?,
            seal: &self.seal,
            keyring: self.keyring.as_ref(),
            entry,
            now,
        })
    }

    /// Every entry with a version the vault's history rules may call due:
    /// one replaced, or a current deletion, at or before `cutoff`, or more
    /// kept versions than `limit`. A superset of what `history::due`
    /// names, read from the rows alone.
    pub(crate) fn due_entries(
        &self,
        cutoff: Option<UnixSeconds>,
        limit: Option<u16>,
    ) -> Result<BTreeSet<EntryId>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT entry FROM entries GROUP BY entry
             HAVING (?1 IS NOT NULL AND SUM(since <= ?1 AND (current = 0 OR present = 0)) > 0)
                 OR (?2 IS NOT NULL AND COUNT(*) > ?2)",
        )?;
        let rows = statement.query_map(params![cutoff.map(Sql), limit], |row| {
            column::<Sql<EntryId>>(row, 0, Table::Entries, Column::Entry)
        })?;
        let mut entries = BTreeSet::new();
        for row in rows {
            entries.insert(row?.0);
        }
        Ok(entries)
    }

    /// Every version this device keeps of the entry `entry` names, as
    /// [`HistoryChange::rows`] reads them.
    pub(crate) fn rows_of(&self, entry: EntryId) -> Result<Vec<StandingRow>, StoreError> {
        standing_rows(&self.conn, entry)
    }

    /// Every version of `entry` this device erased from itself that no
    /// prune record of the authority names.
    pub(crate) fn erased_only(&self, entry: EntryId) -> Result<BTreeSet<RevisionId>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT revision FROM pruned WHERE entry = ?1 AND authority = 0")?;
        let rows = statement.query_map(params![entry.as_bytes().as_slice()], |row| {
            column::<Sql<RevisionId>>(row, 0, Table::Pruned, Column::Revision)
        })?;
        let mut erased = BTreeSet::new();
        for row in rows {
            erased.insert(row?.0);
        }
        Ok(erased)
    }

    /// The kept versions of the entry `entry` names, opened, and the
    /// versions pruned from its history.
    pub(crate) fn history_of(
        &self,
        entry: EntryId,
    ) -> Result<(Vec<EntryVersion>, Pruned), StoreError> {
        Ok((
            read_entries(&self.conn, &self.seal, self.keyring()?, Some(entry))?,
            read_pruned(&self.conn, entry)?,
        ))
    }

    #[cfg(test)]
    pub(crate) fn write(
        &mut self,
        writer: &dyn WriteSigner,
        name: &EntryPath,
        content: EntryContent,
        expected: &BTreeSet<RevisionId>,
        saved: UnixSeconds,
    ) -> Result<StagedEntry<'_>, StoreError> {
        let value: &[u8] = content.value().map_or(&[], |value| value.as_bytes());
        let mut reviewed = Vec::new();
        for revision in expected {
            reviewed.extend_from_slice(revision.as_bytes());
        }
        let seed = vor_ids::sign::HashDomain::SimStream.digest(&[
            name.as_str().as_bytes(),
            &saved.as_secs().to_le_bytes(),
            writer.device().as_bytes(),
            &[u8::from(content.value().is_some())],
            value,
            &reviewed,
        ]);
        self.change(
            writer,
            name,
            EntryChange::Write(content, Objects::none()),
            expected,
            (saved, seed),
        )
    }

    /// The one write path: `writer`'s version of `name` replaces exactly
    /// the current versions the person reviewed, `expected`, checked in the
    /// same transaction, saved at the time `stamp` names and sealed from its
    /// fresh seed.
    pub(crate) fn change(
        &mut self,
        writer: &dyn WriteSigner,
        name: &EntryPath,
        change: EntryChange,
        expected: &BTreeSet<RevisionId>,
        (saved, seed): (UnixSeconds, [u8; 32]),
    ) -> Result<StagedEntry<'_>, StoreError> {
        let keyring = self.keyring.as_ref().ok_or(missing_key())?;
        let entry = keyring.entry_id(name);
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let held = read_current(&tx, &self.seal, keyring, entry)?;
        let view = VaultView::project(&held, &Pruned::new());
        view.check_revisions(name, expected)?;
        let current = view.versions(name);
        let (content, objects) = match change {
            EntryChange::Write(content, objects) => (content, objects),
            EntryChange::Select(selected) => current
                .iter()
                .find(|version| version.revision() == selected)
                .map(|version| {
                    (
                        version.version().content().clone(),
                        version.version().objects().clone(),
                    )
                })
                .ok_or(vor_core::vault::VaultError::InvalidSelection)?,
        };
        let written = last_written(&tx, writer.device())?;
        let clock = VersionClock::next(
            writer,
            entry,
            current.iter().map(|version| version.version().sealed()),
            written,
        )
        .map_err(vor_core::vault::VaultError::from)?;
        let entry = EntryVersion::new(
            clock,
            NewVersion {
                name,
                content,
                saved,
                objects,
            },
            keyring,
            seed,
        )?;
        Ok(StagedEntry {
            tx,
            seal: &self.seal,
            keyring,
            entry,
            now: saved,
        })
    }

    /// The one check that a received version, prune record or key grant
    /// belongs to this vault: it names this vault and its `authority` key.
    pub(super) fn require_scope(
        &self,
        group: GroupId,
        claimed: vor_ids::AuthorityKey,
        authority: vor_ids::AuthorityKey,
    ) -> Result<(), StoreError> {
        if group == self.group_id && claimed == authority {
            Ok(())
        } else {
            Err(StoreError::Refused(
                crate::store::AdmissionRefusal::ForeignVault,
            ))
        }
    }

    /// Whether `sealed` is this vault's under its `authority` key: the
    /// first check on every version that arrives, before any other, since a
    /// version no honest member accepts is refused against its sender.
    pub(crate) fn this_vaults(
        &self,
        sealed: &SealedVersion,
        authority: vor_ids::AuthorityKey,
    ) -> Result<ThisVaults, StoreError> {
        self.require_scope(
            sealed.clock().group(),
            sealed.clock().authority(),
            authority,
        )?;
        Ok(ThisVaults(()))
    }

    /// Ingest one verified version into its key's history, inside the
    /// returned open transaction, once it is this vault's (`this_vaults`):
    /// on a reader the version it opened, on the mailbox the version as it
    /// arrived.
    pub(crate) fn merge(
        &mut self,
        version: Ingest<'_>,
        arrival: Arrival,
        _scoped: ThisVaults,
        now: UnixSeconds,
    ) -> Result<(Merged, HistoryChange<'_>), StoreError> {
        let sealed = version.sealed();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let merged = merge_one(&tx, &self.seal, version, arrival, now)?;
        Ok((
            merged,
            HistoryChange {
                tx,
                seal: &self.seal,
                keyring: self.keyring.as_ref(),
                entry: sealed.entry(),
                now,
            },
        ))
    }

    /// The newest key grant this store keeps that is wrapped to `reader`
    /// and carries only generations before `current`: what a reader reads
    /// with until its grant of `current` arrives.
    pub(crate) fn earlier_grant_to(
        &self,
        reader: DeviceKey,
        current: vor_core::keys::Generation,
    ) -> Result<Option<vor_crypto::keys::KeyGrant>, StoreError> {
        let encoded: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT encoded FROM key_grants WHERE reader = ?1 AND latest < ?2
                 ORDER BY latest DESC, id LIMIT 1",
                params![reader.as_bytes().as_slice(), current.get()],
                |row| column(row, 0, Table::KeyGrants, Column::Encoded),
            )
            .optional()?;
        encoded
            .map(|bytes| {
                vor_crypto::keys::KeyGrant::decode(&bytes).map_err(|_| StoreError::Corrupt {
                    table: Table::KeyGrants,
                    column: Column::Encoded,
                })
            })
            .transpose()
    }

    /// The key grant this store keeps that is wrapped to `reader` and
    /// carries the keys `chain` commits to, the one governance names.
    pub(crate) fn grant_to(
        &self,
        reader: DeviceKey,
        chain: vor_core::keys::KeyChain,
    ) -> Result<Option<vor_crypto::keys::KeyGrant>, StoreError> {
        let encoded: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT encoded FROM key_grants WHERE reader = ?1 AND chain = ?2
                 ORDER BY id LIMIT 1",
                params![reader.as_bytes().as_slice(), chain.as_bytes().as_slice()],
                |row| column(row, 0, Table::KeyGrants, Column::Encoded),
            )
            .optional()?;
        encoded
            .map(|bytes| {
                vor_crypto::keys::KeyGrant::decode(&bytes).map_err(|_| StoreError::Corrupt {
                    table: Table::KeyGrants,
                    column: Column::Encoded,
                })
            })
            .transpose()
    }

    /// Keep `grant`, when it is this vault's under its `authority` key and
    /// can still name the vault's keys: one of a later generation than
    /// `current`, the vault's generation now, or of `current` itself under
    /// `chain`, the chain governance names. Returns whether it is new.
    pub(crate) fn apply_grant(
        &mut self,
        grant: &vor_crypto::keys::KeyGrant,
        authority: vor_ids::AuthorityKey,
        (current, chain): (vor_core::keys::Generation, vor_core::keys::KeyChain),
    ) -> Result<bool, StoreError> {
        self.require_scope(grant.group(), grant.authority(), authority)?;
        if !grant_names(grant.latest(), grant.chain(), (current, chain)) {
            return Ok(false);
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let added = tx.execute(
            "INSERT OR IGNORE INTO key_grants (id, reader, latest, chain, encoded)
             VALUES (?, ?, ?, ?, ?)",
            params![
                grant.id().as_bytes().as_slice(),
                grant.reader().as_bytes().as_slice(),
                grant.latest().get(),
                grant.chain().as_bytes().as_slice(),
                grant.encode()
            ],
        )?;
        if added == 1 {
            advance_generation(&tx)?;
        }
        tx.commit()?;
        Ok(added == 1)
    }

    /// Let go of every grant that can no longer name the vault's keys now
    /// its generation is `current` under `chain` and its members are
    /// `members`: one of `current` under another chain, from a removal
    /// approved and never committed, and one of an earlier generation once
    /// its reader holds a grant of `current`, which carries every key the
    /// earlier one did, or once its reader is no longer a member. A
    /// member's earlier grant stays until its grant of `current` arrives,
    /// so it reads what it read meanwhile. The same on every device holding
    /// the same grants at that state, so grant inventories agree.
    pub(crate) fn settle_grants(
        &mut self,
        (current, chain): (vor_core::keys::Generation, vor_core::keys::KeyChain),
        members: &std::collections::BTreeSet<DeviceKey>,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut dropped = tx.execute(
            "DELETE FROM key_grants WHERE (latest = ?1 AND chain != ?2)
             OR (latest < ?1 AND reader IN
                 (SELECT reader FROM key_grants WHERE latest = ?1 AND chain = ?2))",
            params![current.get(), chain.as_bytes().as_slice()],
        )?;
        let earlier: Vec<(Vec<u8>, DeviceKey)> = {
            let mut statement =
                tx.prepare("SELECT id, reader FROM key_grants WHERE latest < ?1")?;
            let mut rows = statement.query(params![current.get()])?;
            let mut earlier = Vec::new();
            while let Some(row) = rows.next()? {
                earlier.push((
                    column::<Vec<u8>>(row, 0, Table::KeyGrants, Column::Id)?,
                    column::<Sql<DeviceKey>>(row, 1, Table::KeyGrants, Column::Device)?.0,
                ));
            }
            earlier
        };
        for (id, reader) in earlier {
            if !members.contains(&reader) {
                dropped += tx.execute("DELETE FROM key_grants WHERE id = ?1", params![id])?;
            }
        }
        if dropped > 0 {
            advance_generation(&tx)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Note that this device's authority started a generation: the one
    /// whose keys `start` commits to, after the keys its parent commits
    /// to, by the removal of `start`'s device from the stay it began at.
    pub(crate) fn record_start(&mut self, start: &crate::custody::Start) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO generation_starts (chain, parent, device, admitted)
             VALUES (?, ?, ?, ?)",
            params![
                start.chain.as_bytes().as_slice(),
                start.parent.as_bytes().as_slice(),
                start.device.as_bytes().as_slice(),
                Sql(start.admitted)
            ],
        )?;
        Ok(())
    }

    /// Every generation this device's authority started.
    pub(crate) fn starts(&self) -> Result<crate::custody::Custody, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT chain, parent, device, admitted FROM generation_starts")?;
        let mut rows = statement.query([])?;
        let mut starts = Vec::new();
        let corrupt = |column| StoreError::Corrupt {
            table: Table::GenerationStarts,
            column,
        };
        while let Some(row) = rows.next()? {
            let chain: Vec<u8> = column(row, 0, Table::GenerationStarts, Column::Chain)?;
            let parent: Vec<u8> = column(row, 1, Table::GenerationStarts, Column::Parents)?;
            let device =
                column::<Sql<DeviceKey>>(row, 2, Table::GenerationStarts, Column::Device)?.0;
            let admitted =
                column::<Sql<vor_core::EpochId>>(row, 3, Table::GenerationStarts, Column::Epoch)?.0;
            starts.push(crate::custody::Start {
                chain: vor_core::keys::KeyChain::from_bytes(
                    chain.try_into().map_err(|_| corrupt(Column::Chain))?,
                ),
                parent: vor_core::keys::KeyChain::from_bytes(
                    parent.try_into().map_err(|_| corrupt(Column::Parents))?,
                ),
                device,
                admitted,
            });
        }
        Ok(crate::custody::Custody::of(starts))
    }

    /// The key grant after `after`, in identifier order.
    pub(crate) fn next_grant(
        &self,
        after: Option<GrantId>,
    ) -> Result<Option<vor_crypto::keys::KeyGrant>, StoreError> {
        let bytes: Option<Vec<u8>> = match after {
            Some(after) => self.conn.query_row(
                "SELECT encoded FROM key_grants WHERE id > ? ORDER BY id LIMIT 1",
                params![after.as_bytes().as_slice()],
                |row| row.get(0),
            ),
            None => self.conn.query_row(
                "SELECT encoded FROM key_grants ORDER BY id LIMIT 1",
                [],
                |row| row.get(0),
            ),
        }
        .optional()?;
        bytes
            .map(|bytes| {
                vor_crypto::keys::KeyGrant::decode(&bytes).map_err(|_| StoreError::Corrupt {
                    table: Table::KeyGrants,
                    column: Column::Encoded,
                })
            })
            .transpose()
    }
}

/// Whether a grant of generation `latest` under `chain` can still name the
/// vault's keys at generation `current` under `now`: the one rule of which
/// grants a store keeps.
fn grant_names(
    latest: vor_core::keys::Generation,
    chain: vor_core::keys::KeyChain,
    (current, now): (vor_core::keys::Generation, vor_core::keys::KeyChain),
) -> bool {
    latest > current || (latest == current && chain == now)
}

/// The columns of one kept version's row, in `entry_row`'s order.
const ENTRY_COLUMNS: &str = "SELECT entry, revision, sealed, author, sequence, name, present";

pub(super) fn read_entries(
    conn: &Connection,
    seal: &EntryKey,
    keyring: &Keyring,
    entry: Option<EntryId>,
) -> Result<Vec<EntryVersion>, StoreError> {
    let mut statement = entry_statement(conn, entry)?;
    statement
        .raw_query()
        .mapped(entry_row)
        .map(|row| open_row(seal, keyring, &row?))
        .collect()
}

/// The current versions of every key, through their own index, as rows
/// for `current_row`.
pub(super) fn current_statement(conn: &Connection) -> Result<rusqlite::Statement<'_>, StoreError> {
    Ok(conn.prepare(
        "SELECT name, revision, author, present, history_kept FROM entries
         WHERE current = 1 ORDER BY name, revision",
    )?)
}

/// The current kept versions of `entry`, opened: every one nothing kept or
/// pruned supersedes.
pub(super) fn read_current(
    conn: &Connection,
    seal: &EntryKey,
    keyring: &Keyring,
    entry: EntryId,
) -> Result<Vec<EntryVersion>, StoreError> {
    // The primary key already orders revisions, but using it would visit the
    // whole history. Sort just the current revisions from their partial index.
    let mut statement = conn.prepare(&format!(
        "{ENTRY_COLUMNS} FROM entries INDEXED BY entries_current
         WHERE entry = ?1 AND current = 1 ORDER BY revision"
    ))?;
    statement.raw_bind_parameter(1, entry.as_bytes().as_slice())?;
    statement
        .raw_query()
        .mapped(entry_row)
        .map(|row| open_row(seal, keyring, &row?))
        .collect()
}

/// The versions pruned from `entry`'s history.
pub(super) fn read_pruned(conn: &Connection, entry: EntryId) -> Result<Pruned, StoreError> {
    let mut statement = conn.prepare(
        "SELECT pruned.revision, pruned.writer, entry_parents.parent, entry_parents.writer,
             pruned.ending
         FROM pruned LEFT JOIN entry_parents
         ON entry_parents.child = pruned.revision AND entry_parents.pruned = 1
         WHERE pruned.entry = ?1",
    )?;
    statement.raw_bind_parameter(1, entry.as_bytes().as_slice())?;
    let table = Table::Pruned;
    let mut versions: BTreeMap<RevisionId, (DeviceKey, BTreeMap<RevisionId, DeviceKey>, Ending)> =
        BTreeMap::new();
    let mut rows = statement.raw_query();
    while let Some(row) = rows.next()? {
        let pruned = column::<Sql<RevisionId>>(row, 0, table, Column::Revision)?.0;
        let writer = column::<Sql<DeviceKey>>(row, 1, table, Column::Writer)?.0;
        let ending = Ending::from_byte(column(row, 4, table, Column::Ending)?).ok_or(
            StoreError::Corrupt {
                table,
                column: Column::Ending,
            },
        )?;
        let (_, parents, _) = versions
            .entry(pruned)
            .or_insert_with(|| (writer, BTreeMap::new(), ending));
        let parent = column::<Option<Sql<RevisionId>>>(row, 2, table, Column::Parents)?;
        let parent_writer = column::<Option<Sql<DeviceKey>>>(row, 3, table, Column::Parents)?;
        match (parent, parent_writer) {
            (Some(parent), Some(parent_writer)) => {
                parents.insert(parent.0, parent_writer.0);
            }
            (None, None) => {}
            _ => {
                return Err(StoreError::Corrupt {
                    table,
                    column: Column::Parents,
                })
            }
        }
    }
    versions
        .into_iter()
        .map(|(revision, (writer, parents, ending))| {
            PrunedVersion::new(writer, parents, ending)
                .map(|version| (revision, version))
                .map_err(|_| StoreError::Corrupt {
                    table,
                    column: Column::Parents,
                })
        })
        .collect()
}

pub(super) fn entry_statement(
    conn: &Connection,
    entry: Option<EntryId>,
) -> Result<rusqlite::Statement<'_>, StoreError> {
    let mut statement = conn.prepare(&match entry {
        Some(_) => {
            format!("{ENTRY_COLUMNS} FROM entries WHERE entry = ?1 ORDER BY entry, revision")
        }
        None => format!("{ENTRY_COLUMNS} FROM entries ORDER BY entry, revision"),
    })?;
    if let Some(entry) = entry {
        statement.raw_bind_parameter(1, entry.as_bytes().as_slice())?;
    }
    Ok(statement)
}

/// One kept version's row as stored: its sealed encoding, the metadata the
/// store indexes it by, and on a reader the name and kind of content it
/// opened to. Reading a row decrypts nothing.
pub(super) struct EntryRow {
    entry: EntryId,
    revision: RevisionId,
    sealed: Vec<u8>,
    author: DeviceKey,
    sequence: u64,
    read: Option<(EntryPath, bool)>,
}

pub(super) fn entry_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EntryRow> {
    let table = crate::store::Table::Entries;
    let name = column::<Option<Sql<EntryPath>>>(row, 5, table, Column::Name)?;
    let present = column::<Option<bool>>(row, 6, table, Column::Present)?;
    let read = match (name, present) {
        (Some(name), Some(present)) => Some((name.0, present)),
        (None, None) => None,
        _ => {
            return Err(rusqlite::Error::InvalidColumnType(
                5,
                "name".to_owned(),
                rusqlite::types::Type::Null,
            ))
        }
    };
    Ok(EntryRow {
        entry: column::<Sql<EntryId>>(row, 0, table, Column::Entry)?.0,
        revision: column::<Sql<RevisionId>>(row, 1, table, Column::Revision)?.0,
        sealed: column(row, 2, table, Column::Sealed)?,
        author: column::<Sql<DeviceKey>>(row, 3, table, Column::Author)?.0,
        sequence: crate::store::column(row, 4, table, crate::store::Column::Sequence)?,
        read,
    })
}

/// The one reading of a version's stored `present` column: whether it
/// holds a value rather than a deletion. It is written only from the
/// verified version a reader opened as the version is stored.
pub(super) fn holds_value(content: &EntryContent) -> bool {
    matches!(content, EntryContent::Value(_))
}

/// What a current version holds, as its row says without opening it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Held {
    Value,
    Deletion(Kept),
}

/// Whether this device's person chose to keep a deletion's history, so it
/// no longer shows as a notice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kept {
    Undecided,
    History,
}

/// One current version, read from its row's metadata alone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CurrentRow {
    pub(crate) name: EntryPath,
    pub(crate) revision: RevisionId,
    pub(crate) author: DeviceKey,
    pub(crate) held: Held,
}

pub(super) fn current_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CurrentRow> {
    let table = Table::Entries;
    let present: bool = column(row, 3, table, Column::Present)?;
    let kept: bool = column(row, 4, table, Column::HistoryKept)?;
    Ok(CurrentRow {
        name: column::<Sql<EntryPath>>(row, 0, table, Column::Name)?.0,
        revision: column::<Sql<RevisionId>>(row, 1, table, Column::Revision)?.0,
        author: column::<Sql<DeviceKey>>(row, 2, table, Column::Author)?.0,
        held: match (present, kept) {
            (true, _) => Held::Value,
            (false, false) => Held::Deletion(Kept::Undecided),
            (false, true) => Held::Deletion(Kept::History),
        },
    })
}

/// Where a kept version stands in its key's history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Standing {
    Current,
    Past,
}

/// What a kept version holds, as a reader recorded it: a value or a
/// deletion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Holds {
    Value,
    Deletion,
}

/// One kept version as its row says, without opening it: where it stands,
/// what it holds (unknown on a device that reads nothing), and `since`,
/// this device's time when its standing last changed: when it arrived,
/// was replaced, or became current again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StandingRow {
    pub(crate) revision: RevisionId,
    pub(crate) standing: Standing,
    pub(crate) holds: Option<Holds>,
    pub(crate) since: UnixSeconds,
}

/// Every kept version of `entry`, as [`StandingRow`]s, earliest `since`
/// first.
fn standing_rows(conn: &Connection, entry: EntryId) -> Result<Vec<StandingRow>, StoreError> {
    let mut statement = conn.prepare(
        "SELECT revision, current, present, since FROM entries WHERE entry = ?1
         ORDER BY since, revision",
    )?;
    statement.raw_bind_parameter(1, entry.as_bytes().as_slice())?;
    let mut rows = statement.raw_query();
    let mut standing = Vec::new();
    let table = Table::Entries;
    while let Some(row) = rows.next()? {
        let current: bool = column(row, 1, table, Column::Current)?;
        let present: Option<bool> = column(row, 2, table, Column::Present)?;
        standing.push(StandingRow {
            revision: column::<Sql<RevisionId>>(row, 0, table, Column::Revision)?.0,
            standing: if current {
                Standing::Current
            } else {
                Standing::Past
            },
            holds: present.map(|present| {
                if present {
                    Holds::Value
                } else {
                    Holds::Deletion
                }
            }),
            since: column::<Sql<UnixSeconds>>(row, 3, table, Column::Since)?.0,
        });
    }
    Ok(standing)
}

/// How many of a key's versions left its history: by the owner's prune
/// records, and by this device's own erasures of versions the owner kept.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Removals {
    pub(crate) by_owner: usize,
    pub(crate) erased: usize,
}

#[cfg(test)]
thread_local! {
    /// How many stored versions this thread decoded.
    pub(crate) static DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The sealed version a row holds: its encoding opened from the store's
/// seal for this request alone, then decoded, and checked against the
/// columns beside it.
pub(super) fn decode_sealed(seal: &EntryKey, row: &EntryRow) -> Result<SealedVersion, StoreError> {
    #[cfg(test)]
    DECODED.with(|decoded| decoded.set(decoded.get() + 1));
    let corrupt = |column| StoreError::Corrupt {
        table: crate::store::Table::Entries,
        column,
    };
    let version = seal
        .open(row.revision, &row.sealed)
        .and_then(|opened| SealedVersion::reload(&opened))
        .map_err(|_| corrupt(crate::store::Column::Sealed))?;
    if row.author != version.author() {
        return Err(corrupt(crate::store::Column::Author));
    }
    if row.sequence != version.clock().sequence().get() {
        return Err(corrupt(crate::store::Column::Sequence));
    }
    if row.entry != version.entry() {
        return Err(corrupt(crate::store::Column::Entry));
    }
    if row.revision != version.revision() {
        return Err(corrupt(crate::store::Column::Revision));
    }
    Ok(version)
}

/// The version a reader's row holds, opened with its `keyring` for this
/// request alone, and checked against the name and kind of content the
/// reader recorded as it stored it. Its plaintext is wiped with it.
pub(super) fn open_row(
    seal: &EntryKey,
    keyring: &Keyring,
    row: &EntryRow,
) -> Result<EntryVersion, StoreError> {
    let corrupt = |column| StoreError::Corrupt {
        table: crate::store::Table::Entries,
        column,
    };
    let (name, present) = row.read.as_ref().ok_or(corrupt(Column::Name))?;
    let version = EntryVersion::open(decode_sealed(seal, row)?, keyring)
        .map_err(|_| corrupt(crate::store::Column::Sealed))?;
    if name != version.name() {
        return Err(corrupt(crate::store::Column::Name));
    }
    if *present != holds_value(version.content()) {
        return Err(corrupt(crate::store::Column::Present));
    }
    Ok(version)
}

/// What ingesting one version did to its key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Merged {
    /// Stored or already held; its author holds no more than
    /// `MAX_AUTHOR_VERSIONS` of the key's current versions.
    Stored,
    /// Stored; its author's versions ranked past the bound left the key.
    Displacing,
    /// Not stored: its author holds the bound with versions ranked above it.
    Refused,
    /// Not stored: the authority key pruned it from history, and a
    /// version this device holds or pruned replaced it; or this device
    /// erased it, or every version that names it (`erased_above`).
    Pruned,
}

/// The stored `arrival` column of a version.
pub(super) fn arrival_code(arrival: Arrival) -> u8 {
    match arrival {
        Arrival::WhileMember => 0,
        Arrival::AfterRemoval => 1,
    }
}

/// Record the authority's verified prune `record` of this vault: its
/// versions leave every device's history, each as soon as this device holds
/// what supersedes it, and no device takes them back. Returns whether the
/// record is new.
pub(super) fn insert_prune(
    tx: &Transaction<'_>,
    record: &PruneRecord,
    now: UnixSeconds,
) -> Result<bool, StoreError> {
    let id = record.id();
    let added = tx.execute(
        "INSERT OR IGNORE INTO prune_records (id, encoded) VALUES (?, ?)",
        params![id.as_bytes().as_slice(), record.encode()],
    )?;
    if added == 0 {
        return Ok(false);
    }
    let entry = record.entry();
    let mut candidates = BTreeSet::new();
    for (revision, version) in record.pruned() {
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO pruned (revision, entry, writer, authority, erased, ending) VALUES (?, ?, ?, 1, 0, ?)",
            params![
                revision.as_bytes().as_slice(),
                entry.as_bytes().as_slice(),
                version.writer().as_bytes().as_slice(),
                version.ending().to_byte(),
            ],
        )?;
        // A version already in the graph, as one this device erased, keeps
        // the edges it has.
        if inserted == 0 {
            tx.execute(
                "UPDATE pruned SET authority = 1, ending = max(ending, ?2) WHERE revision = ?1",
                params![revision.as_bytes().as_slice(), version.ending().to_byte()],
            )?;
            candidates.insert(*revision);
        } else {
            name_parents(tx, entry, *revision, version.parents(), Naming::Pruned, now)?;
            rooted::root(tx, entry, *revision, version.writer())?;
            candidates.insert(*revision);
            candidates.extend(version.parents().map(|(parent, _)| parent));
        }
    }
    drop_pruned(tx, entry, candidates, now)?;
    advance_generation(tx)?;
    Ok(true)
}

/// Ingest one verified version into its key's history. A pruned version
/// that something held or pruned here replaced is never taken back, nor is
/// a version this device erased. A version that only versions this device
/// erased name is behind its erasure: it is recorded as erased too, so it
/// never shows here and no sync offers it again. An
/// author holds at most `MAX_AUTHOR_VERSIONS` current versions of a key,
/// rooted ones (`rooted`) first and each kind by lowest revision
/// (`vor_core::vault::displaced`); the rest are not stored, and a later
/// sync offers them again. Only rooted versions alone past the bound, which
/// an honest author never reaches, count as a refusal against the author.
/// Every other version is stored, with how it first reached this device. A
/// version already held keeps its arrival.
pub(super) fn merge_one(
    tx: &Transaction<'_>,
    seal: &EntryKey,
    version: Ingest<'_>,
    arrival: Arrival,
    now: UnixSeconds,
) -> Result<Merged, StoreError> {
    let sealed = version.sealed();
    let entry = sealed.entry();
    let revision = sealed.revision();
    let author = sealed.author();
    let known = |table| -> Result<bool, StoreError> {
        Ok(tx.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE entry = ?1 AND revision = ?2)"),
            params![entry.as_bytes().as_slice(), revision.as_bytes().as_slice()],
            |row| row.get(0),
        )?)
    };
    let superseded = superseded(tx, entry, revision, author)?;
    if erased(tx, revision)? || (superseded && known("pruned")?) {
        return Ok(Merged::Pruned);
    }
    if known("entries")? {
        return Ok(Merged::Stored);
    }
    if closed(tx, revision)? {
        return Ok(Merged::Pruned);
    }
    if superseded && erased_above(tx, entry, revision, author)? {
        advance_frontier(tx, sealed)?;
        mark_erased(tx, entry, revision, author, sealed.clock().parents(), now)?;
        advance_generation(tx)?;
        return Ok(Merged::Pruned);
    }
    let standing = if superseded {
        vor_core::vault::Incoming::Superseded
    } else {
        vor_core::vault::Incoming::Current(vor_core::vault::Rooting::from_rooted(
            rooted::names_rooted(tx, sealed.clock().parents())?,
        ))
    };
    let displaced =
        vor_core::vault::displaced(author_current(tx, entry, author)?, sealed, standing);
    let merged = match (
        displaced.past().is_empty(),
        displaced.past().contains(&revision),
    ) {
        (true, _) => Merged::Stored,
        (false, false) => Merged::Displacing,
        (false, true) => Merged::Refused,
    };
    if displaced.flooding() {
        evidence::refuse(tx, author, crate::evidence::Refusal::PastCap)?;
    }
    if merged != Merged::Stored {
        for displaced in displaced.past() {
            release(tx, entry, *displaced, now)?;
        }
        advance_generation(tx)?;
    }
    if merged != Merged::Refused {
        advance_frontier(tx, sealed)?;
        let (name, present) = version.read().unzip();
        tx.execute(
            "INSERT INTO entries (entry, revision, sealed, author, sequence, arrival, current, name, present, since) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                entry.as_bytes().as_slice(),
                revision.as_bytes().as_slice(),
                seal.seal(sealed),
                author.as_bytes().as_slice(),
                sealed.clock().sequence().get(),
                arrival_code(arrival),
                !superseded,
                name.map(Sql),
                present,
                Sql(now),
            ],
        )?;
        for object in sealed.objects().iter() {
            tx.execute(
                "INSERT INTO entry_objects (object, revision, facts) VALUES (?, ?, ?)",
                params![
                    object.id().as_slice(),
                    revision.as_bytes().as_slice(),
                    object.facts().as_bytes().as_slice(),
                ],
            )?;
        }
        name_parents(
            tx,
            entry,
            revision,
            sealed.clock().parents(),
            Naming::Kept,
            now,
        )?;
        rooted::root(tx, entry, revision, author)?;
        drop_pruned(
            tx,
            entry,
            sealed.clock().parents().map(|(parent, _)| parent),
            now,
        )?;
        advance_generation(tx)?;
    }
    Ok(merged)
}

/// A stored file reference that is not one: its identifier or facts of the
/// wrong length.
fn corrupt_object() -> StoreError {
    StoreError::Corrupt {
        table: Table::EntryObjects,
        column: Column::Object,
    }
}

/// The facts a stored file reference names, as its version carried them.
fn object_facts(bytes: Vec<u8>) -> Result<vor_core::vault::ObjectFacts, StoreError> {
    Ok(vor_core::vault::ObjectFacts::new(
        bytes.try_into().map_err(|_| corrupt_object())?,
    ))
}

/// Whether the authority's prune records closed `revision`: a current
/// deletion that left with its entry, which no device takes back.
fn closed(tx: &Transaction<'_>, revision: RevisionId) -> Result<bool, StoreError> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pruned WHERE revision = ?1 AND ending = ?2)",
        params![revision.as_bytes().as_slice(), Ending::Closed.to_byte()],
        |row| row.get(0),
    )?)
}

/// Whether this device erased `revision`.
fn erased(tx: &Transaction<'_>, revision: RevisionId) -> Result<bool, StoreError> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pruned WHERE revision = ?1 AND erased = 1)",
        params![revision.as_bytes().as_slice()],
        |row| row.get(0),
    )?)
}

/// Whether every version of `entry` that names `revision` by `writer` is
/// one this device erased.
fn erased_above(
    tx: &Transaction<'_>,
    entry: EntryId,
    revision: RevisionId,
    writer: DeviceKey,
) -> Result<bool, StoreError> {
    Ok(tx.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM entry_parents
             WHERE entry = ?1 AND parent = ?2 AND writer = ?3
             AND NOT EXISTS(SELECT 1 FROM pruned
                 WHERE pruned.revision = entry_parents.child AND pruned.erased = 1))",
        params![
            entry.as_bytes().as_slice(),
            revision.as_bytes().as_slice(),
            writer.as_bytes().as_slice()
        ],
        |row| row.get(0),
    )?)
}

/// Record that this device accepted `version`'s write sequence of its
/// author.
fn advance_frontier(tx: &Transaction<'_>, version: &SealedVersion) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO author_frontier (author, sequence) VALUES (?1, ?2)
         ON CONFLICT(author) DO UPDATE SET sequence = max(sequence, ?2)",
        params![
            version.author().as_bytes().as_slice(),
            version.clock().sequence().get()
        ],
    )?;
    Ok(())
}

/// Record that this device erased `revision`, a version of `entry` by
/// `writer` that named `parents`: like a pruned version it keeps
/// superseding what it named, and this device never takes it back. The
/// record stays on this device; only the owner's prune records sync.
fn mark_erased(
    tx: &Transaction<'_>,
    entry: EntryId,
    revision: RevisionId,
    writer: DeviceKey,
    parents: impl IntoIterator<Item = (RevisionId, DeviceKey)>,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO pruned (revision, entry, writer, authority, erased, ending) VALUES (?, ?, ?, 0, 1, 0)",
        params![
            revision.as_bytes().as_slice(),
            entry.as_bytes().as_slice(),
            writer.as_bytes().as_slice(),
        ],
    )?;
    if inserted == 0 {
        tx.execute(
            "UPDATE pruned SET erased = 1 WHERE revision = ?",
            params![revision.as_bytes().as_slice()],
        )?;
        return Ok(());
    }
    name_parents(tx, entry, revision, parents, Naming::Pruned, now)?;
    rooted::root(tx, entry, revision, writer)
}

/// Erase the kept version `revision` of `entry` from this device: its row,
/// and with it its only copy (`secure_delete`), leaves, and the record of
/// its erasure takes its place in the graph.
fn erase_kept(
    tx: &Transaction<'_>,
    entry: EntryId,
    revision: RevisionId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let author: Sql<DeviceKey> = tx.query_row(
        "SELECT author FROM entries WHERE entry = ?1 AND revision = ?2",
        params![entry.as_bytes().as_slice(), revision.as_bytes().as_slice()],
        |row| column(row, 0, Table::Entries, Column::Author),
    )?;
    let mut statement =
        tx.prepare("SELECT parent, writer FROM entry_parents WHERE child = ?1 AND pruned = 0")?;
    let parents = statement
        .query_map(params![revision.as_bytes().as_slice()], |row| {
            Ok((
                column::<Sql<RevisionId>>(row, 0, Table::Entries, Column::Parents)?.0,
                column::<Sql<DeviceKey>>(row, 1, Table::Entries, Column::Parents)?.0,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    mark_erased(tx, entry, revision, author.0, parents, now)?;
    release(tx, entry, revision, now)
}

/// Which kind of version names its parents in `entry_parents`.
#[derive(Clone, Copy)]
pub(super) enum Naming {
    Kept,
    Pruned,
}

/// Whether a kept or pruned version of `entry` names `revision` by
/// `writer` as its parent: the one rule that supersedes a version
/// (`VaultView::project`), which the stored `current` column of every kept
/// version follows.
pub(super) fn superseded(
    tx: &Transaction<'_>,
    entry: EntryId,
    revision: RevisionId,
    writer: DeviceKey,
) -> Result<bool, StoreError> {
    Ok(tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM entry_parents WHERE entry = ?1 AND parent = ?2 AND writer = ?3)",
        params![
            entry.as_bytes().as_slice(),
            revision.as_bytes().as_slice(),
            writer.as_bytes().as_slice()
        ],
        |row| row.get(0),
    )?)
}

/// `author`'s current kept versions of `entry`, each with whether it is
/// rooted (`rooted`).
pub(super) fn author_current(
    tx: &Transaction<'_>,
    entry: EntryId,
    author: DeviceKey,
) -> Result<Vec<(RevisionId, vor_core::vault::Rooting)>, StoreError> {
    let mut statement = tx.prepare(
        "SELECT revision, EXISTS(SELECT 1 FROM rooted WHERE rooted.revision = entries.revision)
         FROM entries WHERE entry = ?1 AND author = ?2 AND current = 1",
    )?;
    statement.raw_bind_parameter(1, entry.as_bytes().as_slice())?;
    statement.raw_bind_parameter(2, author.as_bytes().as_slice())?;
    let mut rows = statement.raw_query();
    let mut current = Vec::new();
    while let Some(row) = rows.next()? {
        current.push((
            column::<Sql<RevisionId>>(row, 0, Table::Entries, Column::Revision)?.0,
            vor_core::vault::Rooting::from_rooted(row.get(1)?),
        ));
    }
    Ok(current)
}

/// Record that `child`, a kept or pruned version of `entry`, names each of
/// `parents`: every kept version it names is superseded, replaced at `now`
/// unless something replaced it already.
pub(super) fn name_parents(
    tx: &Transaction<'_>,
    entry: EntryId,
    child: RevisionId,
    parents: impl IntoIterator<Item = (RevisionId, DeviceKey)>,
    naming: Naming,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let pruned = match naming {
        Naming::Kept => 0,
        Naming::Pruned => 1,
    };
    for (parent, writer) in parents {
        tx.execute(
            "INSERT OR IGNORE INTO entry_parents (entry, parent, writer, child, pruned) VALUES (?, ?, ?, ?, ?)",
            params![
                entry.as_bytes().as_slice(),
                parent.as_bytes().as_slice(),
                writer.as_bytes().as_slice(),
                child.as_bytes().as_slice(),
                pruned
            ],
        )?;
        tx.execute(
            "UPDATE entries SET current = 0, since = CASE WHEN current = 1 THEN ?4 ELSE since END
             WHERE entry = ?1 AND revision = ?2 AND author = ?3",
            params![
                entry.as_bytes().as_slice(),
                parent.as_bytes().as_slice(),
                writer.as_bytes().as_slice(),
                Sql(now),
            ],
        )?;
    }
    Ok(())
}

/// Delete the kept version `revision` of `entry`, if held. A kept version
/// that only it superseded is current again from `now`. Unless it stays in
/// history as pruned, nothing rooted through it stays rooted.
pub(super) fn release(
    tx: &Transaction<'_>,
    entry: EntryId,
    revision: RevisionId,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    let child = revision.as_bytes().as_slice();
    if tx.execute(
        "DELETE FROM entries WHERE entry = ?1 AND revision = ?2",
        params![entry.as_bytes().as_slice(), child],
    )? == 0
    {
        return Ok(());
    }
    tx.execute(
        "DELETE FROM entry_objects WHERE revision = ?1",
        params![child],
    )?;
    let pruned: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pruned WHERE revision = ?)",
        params![child],
        |row| row.get(0),
    )?;
    if !pruned {
        rooted::unroot(tx, entry, revision)?;
    }
    let mut statement = tx.prepare(
        "DELETE FROM entry_parents WHERE child = ?1 AND pruned = 0 RETURNING parent, writer",
    )?;
    let named = statement
        .query_map(params![child], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (parent, writer) in named {
        tx.execute(
            "UPDATE entries SET current = 1, since = ?4
             WHERE entry = ?1 AND revision = ?2 AND author = ?3 AND current = 0
             AND NOT EXISTS(SELECT 1 FROM entry_parents
                 WHERE entry = ?1 AND parent = ?2 AND writer = ?3)",
            params![entry.as_bytes().as_slice(), parent, writer, Sql(now)],
        )?;
    }
    Ok(())
}

/// Delete each of `candidates`, kept versions of `entry` that may have just
/// become pruned and superseded, that is both: the authority pruned it and
/// this device can prove it superseded. A pruned version still current here
/// stays until what supersedes it arrives, so no device shows less than it
/// can prove. A current deletion the authority closed leaves with its
/// entry, since it shows no value; a closed version this device holds as
/// a value stays. Every other kept version already passed this check.
pub(super) fn drop_pruned(
    tx: &Transaction<'_>,
    entry: EntryId,
    candidates: impl IntoIterator<Item = RevisionId>,
    now: UnixSeconds,
) -> Result<(), StoreError> {
    for revision in candidates {
        let prunable: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM entries JOIN pruned ON pruned.revision = entries.revision
             WHERE entries.entry = ?1 AND entries.revision = ?2 AND pruned.entry = ?1
             AND (entries.current = 0
                 OR (pruned.ending = ?3 AND (entries.present IS NULL OR entries.present = 0))))",
            params![
                entry.as_bytes().as_slice(),
                revision.as_bytes().as_slice(),
                Ending::Closed.to_byte()
            ],
            |row| row.get(0),
        )?;
        if prunable {
            release(tx, entry, revision, now)?;
        }
    }
    Ok(())
}

/// The highest write sequence `writer` has used, as far as this device has
/// accepted, including its own versions synchronized back.
pub(super) fn last_written(
    tx: &Transaction<'_>,
    writer: DeviceKey,
) -> Result<Option<WriteSequence>, StoreError> {
    read_author_frontier(tx, writer)
}

pub(super) fn read_author_frontier(
    conn: &Connection,
    author: DeviceKey,
) -> Result<Option<WriteSequence>, StoreError> {
    let sequence: Option<u64> = conn
        .query_row(
            "SELECT sequence FROM author_frontier WHERE author = ?",
            params![author.as_bytes().as_slice()],
            |row| {
                crate::store::column(
                    row,
                    0,
                    crate::store::Table::AuthorFrontier,
                    crate::store::Column::Sequence,
                )
            },
        )
        .optional()?;
    sequence
        .map(|sequence| {
            WriteSequence::new(sequence).ok_or(StoreError::Corrupt {
                table: crate::store::Table::AuthorFrontier,
                column: crate::store::Column::Sequence,
            })
        })
        .transpose()
}
