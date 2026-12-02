//! Evidence rows: refusal counts per current member.
//! Rows of a device leave in the membership transaction that removes it.
use super::EntryStore;
use crate::evidence::{Evidence, Refusal};
use crate::store::{Column, StoreError, Table};
use rusqlite::{params, Connection, Transaction};
use std::collections::BTreeMap;
use vor_ids::DeviceKey;

pub(super) const SCHEMA: &str = "CREATE TABLE refusals (
    device BLOB NOT NULL CHECK(typeof(device) = 'blob' AND length(device) = 32),
    kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 3),
    count INTEGER NOT NULL CHECK(typeof(count) = 'integer' AND count > 0),
    PRIMARY KEY(device, kind)) WITHOUT ROWID;";

fn kind(refusal: Refusal) -> i64 {
    match refusal {
        Refusal::Forged => 0,
        Refusal::MembershipChange => 1,
        Refusal::ForeignRequest => 2,
        Refusal::PastCap => 3,
    }
}

fn corrupt(table: Table, column: Column) -> StoreError {
    StoreError::Corrupt { table, column }
}

impl EntryStore {
    /// Count one more `refusal` from `device`.
    pub(crate) fn record_refusal(
        &mut self,
        device: DeviceKey,
        refusal: Refusal,
    ) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        refuse(&tx, device, refusal)?;
        tx.commit()?;
        Ok(())
    }

    /// The evidence this device holds against `device`.
    pub(crate) fn evidence(&self, device: DeviceKey) -> Result<Evidence, StoreError> {
        Ok(Evidence::new(refusals(&self.conn, device)?))
    }
}

/// Count one more `refusal` from `device` inside `tx`.
pub(super) fn refuse(
    tx: &Transaction<'_>,
    device: DeviceKey,
    refusal: Refusal,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO refusals (device, kind, count) VALUES (?1, ?2, 1)
         ON CONFLICT(device, kind) DO UPDATE SET count = count + 1",
        params![device.as_bytes().as_slice(), kind(refusal)],
    )?;
    Ok(())
}

/// Drop the evidence of every device outside `roster`.
pub(super) fn prune_evidence(tx: &Transaction<'_>, roster: &[DeviceKey]) -> Result<(), StoreError> {
    let devices = {
        let mut statement = tx.prepare("SELECT DISTINCT device FROM refusals")?;
        let rows = statement.query_map([], |row| {
            crate::store::column::<Vec<u8>>(row, 0, Table::Refusals, Column::Device)
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    for device in devices {
        if !roster
            .iter()
            .any(|member| member.as_bytes().as_slice() == device.as_slice())
        {
            tx.execute("DELETE FROM refusals WHERE device = ?", params![device])?;
        }
    }
    Ok(())
}

fn refusals(
    conn: &Connection,
    device: DeviceKey,
) -> Result<BTreeMap<Refusal, std::num::NonZeroU64>, StoreError> {
    let mut statement = conn.prepare("SELECT kind, count FROM refusals WHERE device = ?")?;
    let rows = statement.query_map(params![device.as_bytes().as_slice()], |row| {
        Ok((
            crate::store::column::<i64>(row, 0, Table::Refusals, Column::Kind)?,
            crate::store::column::<u64>(row, 1, Table::Refusals, Column::Count)?,
        ))
    })?;
    rows.map(|row| {
        let (stored, count) = row?;
        let refusal = Refusal::ALL
            .into_iter()
            .find(|refusal| kind(*refusal) == stored)
            .ok_or(corrupt(Table::Refusals, Column::Kind))?;
        let count =
            std::num::NonZeroU64::new(count).ok_or(corrupt(Table::Refusals, Column::Count))?;
        Ok((refusal, count))
    })
    .collect()
}
