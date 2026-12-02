//! The one record that this device's membership froze, and its evidence.
//! The first evidence stays; it never leaves.
use super::EntryStore;
use crate::frozen::Frozen;
use crate::store::{Column, StoreError, Table};
use rusqlite::{params, OptionalExtension};
use vor_crypto::split::{CommitAttestation, CommitterSplit};
use vor_ids::{DeviceKey, GroupId};

pub(super) const SCHEMA: &str = "CREATE TABLE membership_frozen (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    kind INTEGER NOT NULL CHECK(kind IN (0, 1)),
    encoded BLOB NOT NULL CHECK(typeof(encoded) = 'blob' AND length(encoded) BETWEEN 1 AND 512));";

impl EntryStore {
    /// Freeze membership with `frozen` as its evidence, unless it already
    /// froze. Whether this froze it.
    pub(crate) fn record_frozen(&self, frozen: &Frozen) -> Result<bool, StoreError> {
        let (kind, encoded) = match frozen {
            Frozen::Split(split) => (0, split.encode()),
            Frozen::Overtaken(attestation) => (1, attestation.encode()),
        };
        Ok(self.conn.execute(
            "INSERT OR IGNORE INTO membership_frozen (singleton, kind, encoded) VALUES (1, ?, ?)",
            params![kind, encoded],
        )? == 1)
    }

    /// Why this device's membership froze, checked again under the vault's
    /// committer, or `None` while it is not frozen.
    pub(crate) fn frozen(
        &self,
        group: GroupId,
        committer: DeviceKey,
    ) -> Result<Option<Frozen>, StoreError> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT kind, encoded FROM membership_frozen WHERE singleton = 1",
                [],
                |row| {
                    Ok((
                        crate::store::column(row, 0, Table::MembershipFrozen, Column::Kind)?,
                        crate::store::column(row, 1, Table::MembershipFrozen, Column::Encoded)?,
                    ))
                },
            )
            .optional()?;
        let corrupt = || StoreError::Corrupt {
            table: Table::MembershipFrozen,
            column: Column::Encoded,
        };
        row.map(|(kind, encoded)| match kind {
            0 => CommitterSplit::decode(&encoded, group, committer)
                .map(Frozen::Split)
                .map_err(|_| corrupt()),
            1 => CommitAttestation::decode(&encoded)
                .ok()
                .filter(|attestation| attestation.verify(group, committer).is_ok())
                .map(Frozen::Overtaken)
                .ok_or_else(corrupt),
            _ => Err(StoreError::Corrupt {
                table: Table::MembershipFrozen,
                column: Column::Kind,
            }),
        })
        .transpose()
    }
}
