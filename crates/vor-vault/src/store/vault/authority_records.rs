//! The authority records this device carries: the committer's signed
//! approval requests and the authority's approvals, each checked as it
//! arrived (`Vault::keep_record`). They travel through the vault like its
//! other data, between any two members, and each one leaves this device
//! once the vault's state settles it or `APPROVAL_RECORD_LIFETIME` after it
//! arrived. One row holds each action of each kind.
use super::{advance_generation, EntryStore};
use crate::store::{column, Column, Sql, StoreError, Table};
use rusqlite::{params, OptionalExtension};
use std::time::Duration;
use vor_core::time::UnixSeconds;
use vor_crypto::approvals::{Approval, SignedApprovalRequest};

pub(super) const SCHEMA: &str = "CREATE TABLE authority_records (
    kind INTEGER NOT NULL CHECK(kind IN (0, 1, 2, 3)),
    action BLOB NOT NULL CHECK(typeof(action) = 'blob' AND length(action) > 0),
    encoded BLOB NOT NULL CHECK(typeof(encoded) = 'blob' AND length(encoded) > 0),
    received INTEGER NOT NULL CHECK(typeof(received) = 'integer' AND received >= 0),
    PRIMARY KEY(kind, action)) WITHOUT ROWID;";

/// The most prune asks a device carries: one per entry, for this many
/// entries at once; the committer asks for the rest as these leave.
pub const MAX_PRUNE_ASKS: u64 = 256;

/// The most authority records a device carries: a request and an approval
/// for each open invitation and each member, the committer's lag notice,
/// and its prune asks.
pub const MAX_AUTHORITY_RECORDS: u64 =
    2 * (super::MAX_OPEN_INVITATIONS + vor_crypto::MAX_MEMBERS as u64) + 1 + MAX_PRUNE_ASKS;

/// How long a device carries a record no state settled: past the bound
/// lifetime of any invitation an admission's record answers.
pub const APPROVAL_RECORD_LIFETIME: Duration =
    Duration::from_secs(super::BOUND_INVITATION_LIFETIME.as_secs() + 86_400);

/// One record the vault carries to the authority or the committer.
#[derive(Clone, Debug)]
pub enum AuthorityRecord {
    /// The committer asks the authority to approve one action.
    Request(SignedApprovalRequest),
    /// The authority approves one action.
    Approval(Approval),
    /// The committer names the devices that have not seen the vault's
    /// latest removal. A device carries one, its newest.
    Lag(vor_crypto::lag::SignedLagNotice),
    /// The committer asks the authority to prune what the vault's history
    /// rules call due in one entry. A device carries one per entry.
    PruneAsk(vor_crypto::prune_ask::SignedPruneAsk),
}

const REQUEST: u8 = 0;
const APPROVAL: u8 = 1;
const LAG: u8 = 2;
const PRUNE_ASK: u8 = 3;
/// The one place a device keeps its lag notice.
const LAG_ACTION: &[u8] = b"lag";

/// Where a record sits in the store: its kind and the action it names.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct RecordKey {
    kind: u8,
    action: Vec<u8>,
}

impl AuthorityRecord {
    fn kind(&self) -> u8 {
        match self {
            Self::Request(_) => REQUEST,
            Self::Approval(_) => APPROVAL,
            Self::Lag(_) => LAG,
            Self::PruneAsk(_) => PRUNE_ASK,
        }
    }

    /// The action it asks for or approves; none for a lag notice or a
    /// prune ask.
    pub(crate) fn action(&self) -> Option<vor_crypto::approvals::Action> {
        match self {
            Self::Request(signed) => Some(signed.request().action()),
            Self::Approval(approval) => Some(approval.action()),
            Self::Lag(_) | Self::PruneAsk(_) => None,
        }
    }

    pub(crate) fn key(&self) -> RecordKey {
        let action = match self {
            Self::Request(signed) => signed.request().encode(),
            Self::Approval(approval) => approval.request().encode(),
            Self::Lag(_) => LAG_ACTION.to_vec(),
            Self::PruneAsk(signed) => signed.unchecked().entry().as_bytes().to_vec(),
        };
        RecordKey {
            kind: self.kind(),
            action,
        }
    }

    fn body(&self) -> Vec<u8> {
        match self {
            Self::Request(signed) => signed.encode(),
            Self::Approval(approval) => approval.encode(),
            Self::Lag(notice) => notice.encode(),
            Self::PruneAsk(signed) => signed.encode(),
        }
    }

    /// Its one wire form: its kind, then its own encoding.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![self.kind()];
        bytes.extend(self.body());
        bytes
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, vor_crypto::CryptoError> {
        match bytes.split_first() {
            Some((&REQUEST, body)) => SignedApprovalRequest::decode(body).map(Self::Request),
            Some((&APPROVAL, body)) => Approval::decode(body).map(Self::Approval),
            Some((&LAG, body)) => vor_crypto::lag::SignedLagNotice::decode(body).map(Self::Lag),
            Some((&PRUNE_ASK, body)) => {
                vor_crypto::prune_ask::SignedPruneAsk::decode(body).map(Self::PruneAsk)
            }
            _ => Err(vor_crypto::CryptoError::InvalidApproval),
        }
    }
}

fn corrupt(column: Column) -> StoreError {
    StoreError::Corrupt {
        table: Table::AuthorityRecords,
        column,
    }
}

fn decode_row(
    kind: i64,
    action: &[u8],
    encoded: &[u8],
) -> Result<(RecordKey, AuthorityRecord), StoreError> {
    let kind = u8::try_from(kind).map_err(|_| corrupt(Column::Kind))?;
    let mut bytes = vec![kind];
    bytes.extend_from_slice(encoded);
    let record = AuthorityRecord::decode(&bytes).map_err(|_| corrupt(Column::Encoded))?;
    let key = record.key();
    if key.action != action {
        return Err(corrupt(Column::Encoded));
    }
    Ok((key, record))
}

impl EntryStore {
    /// Keep `record`, checked by the caller, received at `now`. Whether it
    /// is new: a record of an action this device already carries, or one
    /// past `MAX_AUTHORITY_RECORDS`, is not kept.
    pub(crate) fn keep_record(
        &mut self,
        record: &AuthorityRecord,
        now: UnixSeconds,
    ) -> Result<bool, StoreError> {
        let key = record.key();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let held: u64 = tx.query_row("SELECT count(*) FROM authority_records", [], |row| {
            row.get(0)
        })?;
        if held >= MAX_AUTHORITY_RECORDS {
            return Ok(false);
        }
        let added = tx.execute(
            "INSERT OR IGNORE INTO authority_records (kind, action, encoded, received)
             VALUES (?, ?, ?, ?)",
            params![key.kind, key.action, record.body(), Sql(now)],
        )?;
        if added == 1 {
            advance_generation(&tx)?;
        }
        tx.commit()?;
        Ok(added == 1)
    }

    /// Keep `record`, a lag notice or a prune ask, in place of the one of
    /// its kind and key this device carries, received at `now`; the caller
    /// checked it should.
    pub(crate) fn replace_record(
        &mut self,
        record: &AuthorityRecord,
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let key = record.key();
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO authority_records (kind, action, encoded, received)
             VALUES (?, ?, ?, ?)",
            params![key.kind, key.action, record.body(), Sql(now)],
        )?;
        advance_generation(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// The lag notice this device carries.
    pub(crate) fn lag_notice(
        &self,
    ) -> Result<Option<vor_crypto::lag::SignedLagNotice>, StoreError> {
        Ok(self
            .authority_records()?
            .into_iter()
            .find_map(|(_, record)| match record {
                AuthorityRecord::Lag(notice) => Some(notice),
                AuthorityRecord::Request(_)
                | AuthorityRecord::Approval(_)
                | AuthorityRecord::PruneAsk(_) => None,
            }))
    }

    /// Every prune ask this device carries, by its key.
    pub(crate) fn prune_asks(
        &self,
    ) -> Result<Vec<(RecordKey, vor_crypto::prune_ask::SignedPruneAsk)>, StoreError> {
        Ok(self
            .authority_records()?
            .into_iter()
            .filter_map(|(key, record)| match record {
                AuthorityRecord::PruneAsk(ask) => Some((key, ask)),
                AuthorityRecord::Request(_)
                | AuthorityRecord::Approval(_)
                | AuthorityRecord::Lag(_) => None,
            })
            .collect())
    }

    /// Whether this device carries an approval request for `request`'s
    /// action.
    pub(crate) fn holds_request(
        &self,
        request: &vor_crypto::approvals::ApprovalRequest,
    ) -> Result<bool, StoreError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM authority_records WHERE kind = ? AND action = ?)",
            params![REQUEST, request.encode()],
            |row| row.get(0),
        )?)
    }

    /// The record after `after`, in key order, for a peer's transfer.
    pub(crate) fn next_record(
        &self,
        after: Option<&RecordKey>,
    ) -> Result<Option<(RecordKey, AuthorityRecord)>, StoreError> {
        let read = |row: &rusqlite::Row<'_>| {
            Ok((
                column::<i64>(row, 0, Table::AuthorityRecords, Column::Kind)?,
                column::<Vec<u8>>(row, 1, Table::AuthorityRecords, Column::Action)?,
                column::<Vec<u8>>(row, 2, Table::AuthorityRecords, Column::Encoded)?,
            ))
        };
        let row = match after {
            Some(after) => self
                .conn
                .query_row(
                    "SELECT kind, action, encoded FROM authority_records
                     WHERE (kind, action) > (?, ?) ORDER BY kind, action LIMIT 1",
                    params![after.kind, after.action],
                    read,
                )
                .optional()?,
            None => self
                .conn
                .query_row(
                    "SELECT kind, action, encoded FROM authority_records
                     ORDER BY kind, action LIMIT 1",
                    [],
                    read,
                )
                .optional()?,
        };
        row.map(|(kind, action, encoded)| decode_row(kind, &action, &encoded))
            .transpose()
    }

    /// Every record this device carries.
    pub(crate) fn authority_records(
        &self,
    ) -> Result<Vec<(RecordKey, AuthorityRecord)>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT kind, action, encoded FROM authority_records ORDER BY kind, action")?;
        let rows = statement.query_map([], |row| {
            Ok((
                column::<i64>(row, 0, Table::AuthorityRecords, Column::Kind)?,
                column::<Vec<u8>>(row, 1, Table::AuthorityRecords, Column::Action)?,
                column::<Vec<u8>>(row, 2, Table::AuthorityRecords, Column::Encoded)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (kind, action, encoded) = row?;
            records.push(decode_row(kind, &action, &encoded)?);
        }
        Ok(records)
    }

    /// Forget the records `settled` names and every record that arrived
    /// `APPROVAL_RECORD_LIFETIME` before `now`.
    pub(crate) fn forget_records(
        &mut self,
        settled: &[RecordKey],
        now: UnixSeconds,
    ) -> Result<(), StoreError> {
        let cutoff = now
            .checked_sub(APPROVAL_RECORD_LIFETIME)
            .unwrap_or(UnixSeconds::EPOCH);
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut forgotten = tx.execute(
            "DELETE FROM authority_records WHERE received < ?",
            params![Sql(cutoff)],
        )?;
        for key in settled {
            forgotten += tx.execute(
                "DELETE FROM authority_records WHERE kind = ? AND action = ?",
                params![key.kind, key.action],
            )?;
        }
        if forgotten > 0 {
            advance_generation(&tx)?;
        }
        tx.commit()?;
        Ok(())
    }
}
