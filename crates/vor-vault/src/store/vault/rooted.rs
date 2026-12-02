//! Which versions of a key are rooted here: held or pruned together with
//! every version they name, transitively. A version that arrived before
//! something it names stays unrooted until that arrives, whatever order its
//! versions travel in. Within the rooted versions every version an author
//! wrote names, directly or through what it replaced, the one it wrote
//! before, so an honest device holds at most one rooted current version of
//! a key: only rooted versions prove flooding. Each rooted version has a
//! depth above everything it names, the order export follows.
use crate::store::{column, Column, Sql, StoreError, Table};
use rusqlite::{params, OptionalExtension, Transaction};
use vor_core::vault::{EntryId, RevisionId};
use vor_ids::DeviceKey;

pub(super) const SCHEMA: &str = "CREATE TABLE rooted (
    revision BLOB PRIMARY KEY CHECK(typeof(revision) = 'blob' AND length(revision) = 32),
    writer BLOB NOT NULL CHECK(typeof(writer) = 'blob' AND length(writer) = 32),
    depth INTEGER NOT NULL CHECK(typeof(depth) = 'integer' AND depth >= 0)) WITHOUT ROWID;
    CREATE INDEX rooted_depth ON rooted(depth, revision);";

/// Where a kept version stands in export order: every rooted version by
/// depth, then every unrooted one by revision. A version's parents that
/// are kept here always stand before it while both are rooted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum EntryPosition {
    Rooted { depth: u64, revision: RevisionId },
    Unrooted(RevisionId),
}

impl EntryPosition {
    pub(crate) fn revision(self) -> RevisionId {
        match self {
            Self::Rooted { revision, .. } | Self::Unrooted(revision) => revision,
        }
    }
}

/// Whether every one of `parents` is rooted here under the writer named.
pub(super) fn names_rooted(
    tx: &Transaction<'_>,
    parents: impl IntoIterator<Item = (RevisionId, DeviceKey)>,
) -> Result<bool, StoreError> {
    for (parent, writer) in parents {
        let rooted: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM rooted WHERE revision = ?1 AND writer = ?2)",
            params![parent.as_bytes().as_slice(), writer.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        if !rooted {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Root `revision`, a kept or pruned version of `entry` by `writer` whose
/// parents `entry_parents` already names, if everything it names is rooted,
/// and then every version this roots in turn.
pub(super) fn root(
    tx: &Transaction<'_>,
    entry: EntryId,
    revision: RevisionId,
    writer: DeviceKey,
) -> Result<(), StoreError> {
    if !try_root(tx, revision, writer)? {
        return Ok(());
    }
    let mut waiting = vec![(revision, writer)];
    while let Some((parent, parent_writer)) = waiting.pop() {
        for (child, child_writer) in children(tx, entry, parent, parent_writer)? {
            if try_root(tx, child, child_writer)? {
                waiting.push((child, child_writer));
            }
        }
    }
    Ok(())
}

/// `revision` of `entry` and every version rooted through it are no longer
/// rooted, once it left this device's history.
pub(super) fn unroot(
    tx: &Transaction<'_>,
    entry: EntryId,
    revision: RevisionId,
) -> Result<(), StoreError> {
    let mut waiting = vec![revision];
    while let Some(next) = waiting.pop() {
        if tx.execute(
            "DELETE FROM rooted WHERE revision = ?",
            params![next.as_bytes().as_slice()],
        )? == 0
        {
            continue;
        }
        let mut statement =
            tx.prepare("SELECT child FROM entry_parents WHERE entry = ?1 AND parent = ?2")?;
        let children = statement
            .query_map(
                params![entry.as_bytes().as_slice(), next.as_bytes().as_slice()],
                |row| revision_column(row, 0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        waiting.extend(children);
    }
    Ok(())
}

/// Root `revision` by `writer` when it is not rooted yet and everything it
/// names is. Returns whether it was rooted now.
fn try_root(
    tx: &Transaction<'_>,
    revision: RevisionId,
    writer: DeviceKey,
) -> Result<bool, StoreError> {
    let held: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM rooted WHERE revision = ?)",
        params![revision.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    if held || !names_rooted(tx, parents(tx, revision)?)? {
        return Ok(false);
    }
    let depth: i64 = tx.query_row(
        "SELECT COALESCE(MAX(rooted.depth) + 1, 0) FROM entry_parents
         JOIN rooted ON rooted.revision = entry_parents.parent AND rooted.writer = entry_parents.writer
         WHERE entry_parents.child = ?",
        params![revision.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    tx.execute(
        "INSERT INTO rooted (revision, writer, depth) VALUES (?, ?, ?)",
        params![
            revision.as_bytes().as_slice(),
            writer.as_bytes().as_slice(),
            depth
        ],
    )?;
    Ok(true)
}

/// Every parent the kept or pruned version `revision` names.
fn parents(
    tx: &Transaction<'_>,
    revision: RevisionId,
) -> Result<Vec<(RevisionId, DeviceKey)>, StoreError> {
    let mut statement =
        tx.prepare("SELECT DISTINCT parent, writer FROM entry_parents WHERE child = ?")?;
    let rows = statement
        .query_map(params![revision.as_bytes().as_slice()], |row| {
            Ok((revision_column(row, 0)?, writer_column(row, 1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// The kept or pruned versions of `entry` that name `parent` by `writer`,
/// each with the device that signed it.
fn children(
    tx: &Transaction<'_>,
    entry: EntryId,
    parent: RevisionId,
    writer: DeviceKey,
) -> Result<Vec<(RevisionId, DeviceKey)>, StoreError> {
    let mut statement = tx.prepare(
        "SELECT DISTINCT child FROM entry_parents WHERE entry = ?1 AND parent = ?2 AND writer = ?3",
    )?;
    let rows = statement
        .query_map(
            params![
                entry.as_bytes().as_slice(),
                parent.as_bytes().as_slice(),
                writer.as_bytes().as_slice()
            ],
            |row| revision_column(row, 0),
        )?
        .collect::<Result<Vec<_>, _>>()?;
    let mut children = Vec::with_capacity(rows.len());
    for child in rows {
        let author = tx
            .query_row(
                "SELECT author FROM entries WHERE revision = ?1
                 UNION ALL SELECT writer FROM pruned WHERE revision = ?1 LIMIT 1",
                params![child.as_bytes().as_slice()],
                |row| writer_column(row, 0),
            )
            .optional()?;
        let Some(author) = author else {
            return Err(StoreError::Corrupt {
                table: crate::store::Table::Entries,
                column: crate::store::Column::Revision,
            });
        };
        children.push((child, author));
    }
    Ok(children)
}

fn revision_column(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<RevisionId> {
    column::<Sql<RevisionId>>(row, index, Table::Entries, Column::Revision).map(|id| id.0)
}

fn writer_column(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<DeviceKey> {
    column::<Sql<DeviceKey>>(row, index, Table::Entries, Column::Author).map(|key| key.0)
}
