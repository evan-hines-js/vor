//! Durable retirement of superseded routes. Secrets can remain for catch-up
//! authentication without authorizing another publication of the old address.
use super::EntryStore;
use crate::store::{Column, Sql, StoreError, Table};
use rusqlite::params;
use std::collections::BTreeMap;
use vor_core::{EpochId, UnixSeconds};
use vor_crypto::OnionRetention;

enum Lifetime {
    Current,
    Superseded(UnixSeconds),
    Retired,
}

impl EntryStore {
    /// Persist elapsed retirements before returning the generations this
    /// device may host. Once retired, a clock rollback or a longer policy
    /// cannot make the route publishable again.
    pub(crate) fn hosting_lifetimes(
        &self,
        now: UnixSeconds,
        retention: OnionRetention,
    ) -> Result<BTreeMap<EpochId, Option<UnixSeconds>>, StoreError> {
        let mut query = self
            .conn
            .prepare("SELECT generation, superseded_at, retired FROM address_generations")?;
        let rows = query
            .query_map([], |row| {
                Ok((
                    row.get::<_, Sql<EpochId>>(0)?.0,
                    row.get::<_, Option<Sql<UnixSeconds>>>(1)?.map(|at| at.0),
                    row.get::<_, bool>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut hosted = BTreeMap::new();
        for (generation, superseded, retired) in rows {
            let lifetime = match (superseded, retired) {
                (None, false) => Lifetime::Current,
                (Some(at), false) => Lifetime::Superseded(at),
                (Some(_), true) => Lifetime::Retired,
                (None, true) => {
                    return Err(StoreError::Corrupt {
                        table: Table::AddressGenerations,
                        column: Column::Generation,
                    })
                }
            };
            match lifetime {
                Lifetime::Current => {
                    hosted.insert(generation, None);
                }
                Lifetime::Retired => {}
                Lifetime::Superseded(at) => {
                    let deadline = retention
                        .deadline(at)
                        .map_err(|_| StoreError::Argument(crate::store::InvalidArgument::Time))?;
                    match deadline {
                        Some(end) if now >= end => {
                            self.conn.execute(
                                "UPDATE address_generations SET retired = 1 WHERE generation = ?",
                                params![Sql(generation)],
                            )?;
                        }
                        deadline => {
                            hosted.insert(generation, deadline);
                        }
                    }
                }
            }
        }
        Ok(hosted)
    }
}
