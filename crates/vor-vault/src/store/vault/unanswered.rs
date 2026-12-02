//! When this device first and last dialed a member since it last reached
//! anyone. A finished exchange clears it.
use super::EntryStore;
use crate::store::{Column, Sql, StoreError, Table};
use rusqlite::{params, OptionalExtension};
use vor_core::time::UnixSeconds;

pub(super) const SCHEMA: &str = "CREATE TABLE unanswered_dials (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    first INTEGER NOT NULL CHECK(typeof(first) = 'integer' AND first >= 0),
    latest INTEGER NOT NULL CHECK(typeof(latest) = 'integer' AND latest >= first));";

/// Clear the record inside a finished exchange's write.
pub(super) const CLEAR: &str = "DELETE FROM unanswered_dials";

impl EntryStore {
    /// Record a dial at `now`. A clock set back starts the span again.
    pub(crate) fn record_dial(&self, now: UnixSeconds) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO unanswered_dials (singleton, first, latest) VALUES (1, ?1, ?1)
             ON CONFLICT(singleton) DO UPDATE SET
                 first = CASE WHEN ?1 < first THEN ?1 ELSE first END,
                 latest = CASE WHEN ?1 < first THEN ?1 ELSE MAX(latest, ?1) END",
            params![Sql(now)],
        )?;
        Ok(())
    }

    /// The first and latest dial since this device last reached anyone.
    pub(crate) fn unanswered_dials(
        &self,
    ) -> Result<Option<(UnixSeconds, UnixSeconds)>, StoreError> {
        let row: Option<(Sql<UnixSeconds>, Sql<UnixSeconds>)> = self
            .conn
            .query_row(
                "SELECT first, latest FROM unanswered_dials WHERE singleton = 1",
                [],
                |row| {
                    Ok((
                        crate::store::column(row, 0, Table::UnansweredDials, Column::Seconds)?,
                        crate::store::column(row, 1, Table::UnansweredDials, Column::Seconds)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.map(|(first, latest)| (first.0, latest.0)))
    }
}
