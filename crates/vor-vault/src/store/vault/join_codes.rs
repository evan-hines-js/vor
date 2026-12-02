//! Join codes: the code this device keeps for each device it joined with,
//! and whether this device marked it verified. The committer keeps one per
//! joiner from the moment its request is recorded, the authority's device
//! one per joiner it approved, and a joining device one for the committer
//! from the moment it asks. Each device marks its own.
use super::EntryStore;
use crate::members::{JoinVerification, VerificationStatus};
use crate::store::{column, Column, StoreError, Table};
use rusqlite::{params, OptionalExtension, Transaction};
use vor_crypto::pairing::JoinCode;
use vor_ids::DeviceKey;

pub(super) const SCHEMA: &str = "CREATE TABLE join_codes (
    device BLOB PRIMARY KEY CHECK(typeof(device) = 'blob' AND length(device) = 32),
    code BLOB NOT NULL CHECK(typeof(code) = 'blob' AND length(code) = 32),
    verified INTEGER NOT NULL CHECK(verified IN (0, 1))) WITHOUT ROWID;";

fn corrupt(column: Column) -> StoreError {
    StoreError::Corrupt {
        table: Table::JoinCodes,
        column,
    }
}

/// Keep `code` for `device`, not yet verified, inside `tx`.
pub(super) fn record_code(
    tx: &Transaction<'_>,
    device: DeviceKey,
    code: &JoinCode,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO join_codes (device, code, verified) VALUES (?, ?, 0)
         ON CONFLICT(device) DO UPDATE SET code = excluded.code, verified = 0",
        params![device.as_bytes().as_slice(), code.as_bytes().as_slice()],
    )?;
    Ok(())
}

/// Forget the code of the device whose unadmitted `request` is refused.
pub(super) fn forget_refused(tx: &Transaction<'_>, request: &[u8]) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM join_codes WHERE device IN (SELECT device FROM invitations WHERE request = ?)",
        params![request],
    )?;
    Ok(())
}

/// Forget the codes of devices outside `roster` that no invitation holds
/// on their way in.
pub(super) fn prune_codes(tx: &Transaction<'_>, roster: &[DeviceKey]) -> Result<(), StoreError> {
    let devices = {
        let mut statement = tx.prepare(
            "SELECT device FROM join_codes WHERE device NOT IN
             (SELECT device FROM invitations WHERE device IS NOT NULL)",
        )?;
        let rows = statement.query_map([], |row| {
            column::<Vec<u8>>(row, 0, Table::JoinCodes, Column::Device)
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };
    for device in devices {
        if !roster
            .iter()
            .any(|member| member.as_bytes().as_slice() == device.as_slice())
        {
            tx.execute("DELETE FROM join_codes WHERE device = ?", params![device])?;
        }
    }
    Ok(())
}

impl EntryStore {
    /// The code this device keeps for `device`, with its own check of it.
    pub(crate) fn join_verification(
        &self,
        device: DeviceKey,
    ) -> Result<Option<JoinVerification>, StoreError> {
        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT code, verified FROM join_codes WHERE device = ?",
                params![device.as_bytes().as_slice()],
                |row| {
                    Ok((
                        column(row, 0, Table::JoinCodes, Column::Code)?,
                        column(row, 1, Table::JoinCodes, Column::Verified)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(code, verified)| {
            let code: [u8; 32] = code.try_into().map_err(|_| corrupt(Column::Code))?;
            let status = match verified {
                0 => VerificationStatus::Unverified,
                1 => VerificationStatus::Verified,
                _ => return Err(corrupt(Column::Verified)),
            };
            Ok(JoinVerification {
                code: JoinCode::from_bytes(code),
                status,
            })
        })
        .transpose()
    }

    /// Mark `device`'s code verified; whether this device keeps one.
    pub(crate) fn mark_verified(&mut self, device: DeviceKey) -> Result<bool, StoreError> {
        let marked = self.conn.execute(
            "UPDATE join_codes SET verified = 1 WHERE device = ?",
            params![device.as_bytes().as_slice()],
        )?;
        Ok(marked == 1)
    }

    /// Keep `code` for `device`, verified: the code the authority's person
    /// compared as they approved its admission.
    pub(crate) fn record_verified_code(
        &mut self,
        device: DeviceKey,
        code: &JoinCode,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO join_codes (device, code, verified) VALUES (?, ?, 1)
             ON CONFLICT(device) DO UPDATE SET code = excluded.code, verified = 1",
            params![device.as_bytes().as_slice(), code.as_bytes().as_slice()],
        )?;
        Ok(())
    }
}
