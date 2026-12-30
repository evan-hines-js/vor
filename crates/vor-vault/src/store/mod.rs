//! Encrypted vault persistence: the vault's one database, which holds the
//! vault's own tables and every extension's.
pub(crate) mod database;
pub mod vault;
pub use database::StoreFormat;

/// The vault store's one format. Any change to its schema bumps it: a store
/// made by another build is refused at open.
pub const VAULT_STORE_FORMAT: StoreFormat = database::store_format!(16);

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[source] rusqlite::Error),
    /// The store was made by another build of Vor, in another format.
    #[error("the vault store is in format {found}, not {expected}")]
    StaleFormat { found: u32, expected: StoreFormat },
    #[error("filesystem: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupt store: {table:?}.{column:?}")]
    Corrupt { table: Table, column: Column },
    #[error("stale state: {0:?}")]
    Stale(StaleState),
    #[error("capacity reached: {0:?}")]
    Full(Queue),
    #[error("refused: {0:?}")]
    Refused(AdmissionRefusal),
    #[error("conflict: {0:?}")]
    Conflict(ConflictKind),
    #[error("invalid argument: {0:?}")]
    Argument(InvalidArgument),
    #[error("invalid device setting: {name:?}")]
    Setting {
        name: vault::device_settings::SettingName,
    },
    #[error("vault operation: {0}")]
    Vault(#[from] vor_core::vault::VaultError),
    /// An extension's schema gives a table of its namespace a foreign key
    /// to a table outside it.
    #[error("an extension's schema references a table outside its namespace")]
    ForeignReference,
    /// The store's entry seal key could not be pinned in RAM.
    #[error("entry seal key: {0}")]
    Key(#[from] vor_keys::KeyError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Table {
    AddressGenerations,
    AuthorityRecords,
    KeyRefresh,
    LastReached,
    AccessRequests,
    AuthorFrontier,
    DeviceSettings,
    Entries,
    EntryObjects,
    KeyGrants,
    GenerationStarts,
    Pruned,
    PruneRecords,
    Refusals,
    EndedInvitations,
    Invitations,
    JoinCodes,
    LaggingMembers,
    MembersMet,
    Membership,
    MembershipCommits,
    MembershipFrozen,
    MembershipRequests,
    RetainedEpochs,
    Rooted,
    StateGeneration,
    UnansweredDials,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Column {
    Action,
    Requester,
    Entry,
    Name,
    Object,
    Revision,
    Seconds,
    Sealed,
    Policy,
    Code,
    Verified,
    Author,
    Chain,
    Count,
    Copied,
    Current,
    Depth,
    Device,
    Encoded,
    Ending,
    Epoch,
    Expires,
    Floor,
    Generation,
    HistoryKept,
    Id,
    JoinGrant,
    Kind,
    Outcome,
    Parents,
    Present,
    Receipt,
    Request,
    Secret,
    Seed,
    Psk,
    Sequence,
    Since,
    Until,
    Value,
    Writer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StaleState {
    Invitation,
    Joining,
    Membership,
    MembershipRequest,
    Refresh,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Queue {
    Invitations,
    MembershipProposals,
    RequesterMembership,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConflictKind {
    AccessRequest,
    MembershipReceipt,
    MembershipRequest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionRefusal {
    AccessApproval,
    AccessPolicy,
    AdmissionAction,
    AuthorVersions,
    ExpiredInvitation,
    ForeignVault,
    InvitationProof,
    MembershipReceipt,
    MembershipTransition,
    RefreshAction,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidArgument {
    Encoding,
    Epoch,
    Time,
}

/// A domain value at the store's SQL boundary: an epoch and a time bind as
/// the integers the store keeps, an entry path as its canonical text, a
/// device key and a revision as their bytes, and each decodes only through
/// its own validation.
pub(crate) struct Sql<T>(pub(crate) T);

impl rusqlite::ToSql for Sql<vor_core::EpochId> {
    fn to_sql(&self, to: rusqlite::types::Assign<'_>) -> rusqlite::Result<()> {
        i64::try_from(self.0.get())
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?
            .to_sql(to)
    }
}

impl rusqlite::types::FromSql for Sql<vor_core::EpochId> {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        let epoch = i64::column_result(value)?;
        u64::try_from(epoch)
            .map(|epoch| Self(vor_core::EpochId::new(epoch)))
            .map_err(|_| rusqlite::types::FromSqlError::OutOfRange(epoch))
    }
}

impl rusqlite::ToSql for Sql<vor_core::UnixSeconds> {
    fn to_sql(&self, to: rusqlite::types::Assign<'_>) -> rusqlite::Result<()> {
        i64::from(self.0).to_sql(to)
    }
}

impl rusqlite::types::FromSql for Sql<vor_core::UnixSeconds> {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        let seconds = i64::column_result(value)?;
        vor_core::UnixSeconds::try_from(seconds)
            .map(Self)
            .map_err(|_| rusqlite::types::FromSqlError::OutOfRange(seconds))
    }
}

impl rusqlite::ToSql for Sql<&vor_core::vault::EntryPath> {
    fn to_sql(&self, to: rusqlite::types::Assign<'_>) -> rusqlite::Result<()> {
        self.0.as_str().to_sql(to)
    }
}

impl rusqlite::types::FromSql for Sql<vor_core::vault::EntryPath> {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        vor_core::vault::EntryPath::canonical(String::column_result(value)?)
            .map(Self)
            .map_err(|error| rusqlite::types::FromSqlError::Other(Box::new(error)))
    }
}

impl rusqlite::types::FromSql for Sql<vor_core::vault::EntryId> {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        let blob = value.as_blob()?;
        <[u8; 32]>::try_from(blob)
            .map(|bytes| Self(vor_core::vault::EntryId::from_bytes(bytes)))
            .map_err(|_| rusqlite::types::FromSqlError::InvalidBlobSize {
                expected_size: 32,
                blob_size: blob.len(),
            })
    }
}

impl rusqlite::types::FromSql for Sql<vor_ids::DeviceKey> {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        vor_ids::DeviceKey::try_from(value.as_blob()?)
            .map(Self)
            .map_err(|error| rusqlite::types::FromSqlError::Other(Box::new(error)))
    }
}

impl rusqlite::types::FromSql for Sql<vor_core::vault::RevisionId> {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        let blob = value.as_blob()?;
        <[u8; 32]>::try_from(blob)
            .map(|bytes| Self(vor_core::vault::RevisionId::from_bytes(bytes)))
            .map_err(|_| rusqlite::types::FromSqlError::InvalidBlobSize {
                expected_size: 32,
                blob_size: blob.len(),
            })
    }
}

/// Column identity carried through rusqlite's row callbacks to the store boundary.
#[derive(Debug, thiserror::Error)]
#[error("invalid persisted column: {table:?}.{column:?}")]
struct StoredColumn {
    table: Table,
    column: Column,
}
impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        if let rusqlite::Error::FromSqlConversionFailure(_, _, source) = &error {
            if let Some(stored) = source.downcast_ref::<StoredColumn>() {
                return Self::Corrupt {
                    table: stored.table,
                    column: stored.column,
                };
            }
        }
        Self::Sqlite(error)
    }
}

fn column<T: rusqlite::types::FromSql>(
    row: &rusqlite::Row<'_>,
    index: usize,
    table: Table,
    column: Column,
) -> rusqlite::Result<T> {
    row.get(index).map_err(|error| {
        let kind = match error {
            rusqlite::Error::InvalidColumnType(_, _, kind)
            | rusqlite::Error::FromSqlConversionFailure(_, kind, _) => kind,
            rusqlite::Error::IntegralValueOutOfRange(..) => rusqlite::types::Type::Integer,
            other => return other,
        };
        rusqlite::Error::FromSqlConversionFailure(
            index,
            kind,
            Box::new(StoredColumn { table, column }),
        )
    })
}

#[cfg(test)]
mod tests {
    mod device_settings;
    mod encrypted;
    mod entry_store;
    mod ingest_reads;
    mod local_erase;
    mod sealed_entries;
    mod sql_boundary;
    mod sqlite_engine;
    mod version_bounds;
}
