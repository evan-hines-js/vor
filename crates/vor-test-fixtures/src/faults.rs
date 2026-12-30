//! The one SQL fault injector: `SQLCipher` triggers that fail a named
//! statement inside a durable transaction.
use std::path::Path;

use serde::{Deserialize, Serialize};
use vor_ids::GroupId;
use vor_keys::MasterKey;

/// Every injected failure's error text carries this marker.
pub const FAULT_MARKER: &str = "injected-fault";

/// A raw connection to the vault store at `path`, keyed for `group`
/// through the one store opener.
///
/// # Errors
/// Propagates encrypted-store opening, format, and padding errors.
pub fn raw_store(
    path: impl AsRef<Path>,
    key: &MasterKey,
    group: GroupId,
) -> Result<rusqlite::Connection, vor_vault::StoreError> {
    vor_vault::raw_store_for_test(path.as_ref(), key, group)
}

/// Why the MLS session a vault store holds could not be read back.
#[derive(Debug)]
pub enum StoredSessionError {
    Store(vor_vault::StoreError),
    Read(rusqlite::Error),
    Sealed(vor_keys::KeyError),
    Session(vor_crypto::CryptoError),
}

/// The sealed MLS session the vault store at `path` holds.
///
/// # Errors
/// Propagates store opening, membership-row reading, and sealed-envelope
/// validation errors.
pub fn stored_sealed(
    path: impl AsRef<Path>,
    key: &MasterKey,
    group: GroupId,
) -> Result<vor_crypto::SealedState, StoredSessionError> {
    let sealed: Vec<u8> = raw_store(path, key, group)
        .map_err(StoredSessionError::Store)?
        .query_row(
            "SELECT sealed FROM membership WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .map_err(StoredSessionError::Read)?;
    vor_crypto::SealedState::from_bytes(sealed).map_err(StoredSessionError::Sealed)
}

/// The MLS session the vault store at `path` holds, loaded with `provider`
/// as its device loads it.
///
/// # Errors
/// Propagates stored-envelope read errors and production checkpoint
/// authentication or restoration errors.
pub fn stored_session(
    path: impl AsRef<Path>,
    key: &MasterKey,
    group: GroupId,
    provider: vor_crypto::Provider,
) -> Result<vor_crypto::GroupSession, StoredSessionError> {
    let sealed = stored_sealed(path, key, group)?;
    member_session(key, &sealed, provider).map_err(StoredSessionError::Session)
}

/// Mark the vault that `password` opens in the vault home `root` as made
/// by an older build: its store carries the next format.
///
/// # Panics
/// Panics if the password does not find a shared vault, scanning or opening
/// fails, or the format pragma cannot be written.
pub fn stale_vault(root: &Path, password: &vor_keys::Password) {
    let (path, key, group) = vor_vault::location::Homes::for_test(root.to_owned())
        .find_shared_for_test(password)
        .expect("scan the vault home")
        .expect("a shared vault in the home the password opens");
    raw_store(&path, &key, group)
        .expect("open the vault store")
        .pragma_update(
            None,
            "user_version",
            vor_vault::VAULT_STORE_FORMAT.get() + 1,
        )
        .expect("set the store format");
}

/// Damage the file layer's state in the vault that `password` opens in the
/// vault home `root`: a journaled temporary path that is not one Vor ever
/// writes, so file state refuses to open while the vault's own tables stay
/// whole. Damaging state that is already damaged changes nothing. `false`
/// when no vault there opens with `password`, so nothing was damaged.
#[must_use]
///
/// # Panics
/// Panics if scanning the home, opening local file bookkeeping, or injecting
/// the damaged record fails.
pub fn damage_file_state(root: &Path, password: &vor_keys::Password) -> bool {
    let Some((path, key, group)) = vor_vault::location::Homes::for_test(root.to_owned())
        .find_shared_for_test(password)
        .expect("scan the vault home")
    else {
        return false;
    };
    vor_vault::extension::ExtensionHome::at_for_test(&path, &key, group)
        .raw_local_for_test()
        .expect("open local file bookkeeping")
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS ext_files_writing (path TEXT PRIMARY KEY) WITHOUT ROWID;
             INSERT OR IGNORE INTO ext_files_writing(path) VALUES ('damaged file state');",
        )
        .expect("damage the file state");
    true
}

/// Every object whose encrypted records the file layer keeps in the
/// database of the vault that `password` opens in the vault home `root`:
/// the copies it shared, received and holds, and any stage in progress.
#[must_use]
///
/// # Panics
/// Panics if the password does not find a shared vault, opening fails, or
/// the file-layer object records cannot be read.
pub fn stored_objects(root: &Path, password: &vor_keys::Password) -> Vec<Vec<u8>> {
    let (path, key, group) = vor_vault::location::Homes::for_test(root.to_owned())
        .find_shared_for_test(password)
        .expect("scan the vault home")
        .expect("a shared vault in the home the password opens");
    objects_in(&raw_store(&path, &key, group).expect("open the vault store"))
}

/// How many copies, published, the file layer keeps the records of in
/// both vaults of the home that `password` opens in the vault home `root`:
/// the private vault's and the shared vault's.
#[must_use]
///
/// # Panics
/// Panics if the password does not find the private and shared vaults,
/// their stores cannot be opened, or object records cannot be read.
pub fn stored_copy_count(root: &Path, password: &vor_keys::Password) -> usize {
    let homes = vor_vault::location::Homes::for_test(root.to_owned());
    let (shared, key, group) = homes
        .find_shared_for_test(password)
        .expect("scan the vault home")
        .expect("a shared vault in the home the password opens");
    let (private_key, private_group) = homes
        .find_private_key_for_test(password)
        .expect("scan the vault home")
        .expect("the private vault the password opens");
    let private = shared
        .parent()
        .expect("a home folder")
        .join(vor_vault::layout::PRIVATE_DATABASE);
    [
        raw_store(&shared, &key, group).expect("open the shared store"),
        raw_store(&private, &private_key, private_group).expect("open the private store"),
    ]
    .iter()
    .flat_map(objects_in)
    .filter(|object| object.len() == 32)
    .count()
}

/// Every object with records in the file layer's tables of `conn`.
fn objects_in(conn: &rusqlite::Connection) -> Vec<Vec<u8>> {
    let present: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'ext_files_records')",
            [],
            |row| row.get(0),
        )
        .expect("read the schema");
    if !present {
        return Vec::new();
    }
    let mut statement = conn
        .prepare("SELECT DISTINCT object FROM ext_files_records ORDER BY object")
        .expect("read the records");
    let objects = statement
        .query_map([], |row| row.get(0))
        .expect("the stored objects")
        .collect::<Result<_, _>>()
        .expect("each object");
    objects
}

/// Whether `error` came from an armed [`FaultPoint`].
pub fn injected(error: &impl std::fmt::Display) -> bool {
    error.to_string().contains(FAULT_MARKER)
}

/// A statement that fails while its fault is armed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultPoint {
    InvitationInsert,
    InvitationDelete,
    /// Before an invitation that ended before admission leaves its marker.
    EndedInsert,
    AccessRequestInsert,
    ReachedRecord,
    /// After a pruned version's record is stored.
    PrunedInsert,
    /// Before an authority prune record is stored.
    PruneRecordInsert,
    AuthorFrontier,
    AuthorFrontierUpdate,
    /// Before old versions of an entry are replaced.
    EntryDelete,
    /// After old versions were deleted and a replacement row was inserted.
    EntryInsert,
    /// After entry rows changed, before the state generation advances.
    Generation,
    /// Before the MLS state row advances.
    MembershipState,
    /// After the MLS state advanced, before its commit is archived.
    CommitArchive,
    /// Before a queued membership request is stored.
    RequestInsert,
    /// After the commit is archived, before the request receipt is stored.
    RequestReceipt,
    /// Before the committer records a member lagging behind its commit.
    LaggingRow,
    /// Before the committer retains the address secret of the epoch it left.
    RetainedEpoch,
    /// Before the committer raises a lagging member's floor.
    LaggingFloor,
    /// Before the committer ends a lagging member's record.
    LaggingEnd,
    /// Before the committer forgets an epoch no floor needs any more.
    RetainedPrune,
    /// Before a device records its last key refresh.
    RefreshRecord,
    /// Before an invitation's use is recorded.
    InvitationUpdate,
    /// Before a device setting is saved.
    DeviceSetting,
    /// Before a key grant is stored.
    GrantInsert,
    /// Before the file layer commits a published copy, in its own
    /// transaction on the vault's database.
    FileCommit,
}

impl FaultPoint {
    fn statement(self) -> (&'static str, &'static str) {
        match self {
            Self::InvitationInsert => ("invitation_insert", "BEFORE INSERT ON invitations"),
            Self::InvitationDelete => ("invitation_delete", "BEFORE DELETE ON invitations"),
            Self::EndedInsert => ("ended_insert", "BEFORE INSERT ON ended_invitations"),
            Self::AccessRequestInsert => {
                ("access_request_insert", "BEFORE INSERT ON access_requests")
            }
            Self::ReachedRecord => ("reached_record", "AFTER INSERT ON last_reached"),
            Self::PrunedInsert => ("pruned_insert", "AFTER INSERT ON pruned"),
            Self::PruneRecordInsert => ("prune_record_insert", "BEFORE INSERT ON prune_records"),
            Self::AuthorFrontierUpdate => {
                ("author_frontier_update", "AFTER UPDATE ON author_frontier")
            }
            Self::AuthorFrontier => ("author_frontier", "AFTER INSERT ON author_frontier"),

            Self::EntryDelete => ("entry_delete", "BEFORE DELETE ON entries"),
            Self::EntryInsert => ("entry_insert", "AFTER INSERT ON entries"),
            Self::Generation => ("generation", "BEFORE UPDATE ON state_generation"),
            Self::MembershipState => ("membership_state", "BEFORE UPDATE ON membership"),
            Self::CommitArchive => ("commit_archive", "BEFORE INSERT ON membership_commits"),
            Self::RequestInsert => ("request_insert", "BEFORE INSERT ON membership_requests"),
            Self::RequestReceipt => ("request_receipt", "BEFORE UPDATE ON membership_requests"),
            Self::LaggingRow => ("lagging_row", "BEFORE INSERT ON lagging_members"),
            Self::RetainedEpoch => ("retained_epoch", "BEFORE INSERT ON retained_epochs"),
            Self::LaggingFloor => ("lagging_floor", "BEFORE UPDATE ON lagging_members"),
            Self::LaggingEnd => ("lagging_end", "BEFORE DELETE ON lagging_members"),
            Self::RetainedPrune => ("retained_prune", "BEFORE DELETE ON retained_epochs"),
            Self::RefreshRecord => ("refresh_record", "BEFORE INSERT ON key_refresh"),
            Self::InvitationUpdate => ("invitation_update", "BEFORE UPDATE ON invitations"),
            Self::DeviceSetting => ("device_setting", "BEFORE INSERT ON device_settings"),
            Self::GrantInsert => ("grant_insert", "BEFORE INSERT ON key_grants"),
            Self::FileCommit => ("file_commit", "BEFORE INSERT ON ext_files_shared_files"),
        }
    }

    /// Fail this statement in `store` until [`Self::disarm`]. Arming an
    /// armed point keeps it armed.
    ///
    /// # Errors
    /// Propagates SQL errors creating the fault trigger, including a missing
    /// target table.
    pub fn arm(self, store: &rusqlite::Connection) -> rusqlite::Result<()> {
        let (name, timing) = self.statement();
        store.execute_batch(&format!(
            "CREATE TRIGGER IF NOT EXISTS fault_{name} {timing} \
             BEGIN SELECT RAISE(ABORT, '{FAULT_MARKER}: {name}'); END;"
        ))
    }

    /// Let this statement succeed again. Disarming a disarmed point does
    /// nothing.
    ///
    /// # Errors
    /// Propagates SQL errors removing the fault trigger.
    pub fn disarm(self, store: &rusqlite::Connection) -> rusqlite::Result<()> {
        let (name, _) = self.statement();
        store.execute_batch(&format!("DROP TRIGGER IF EXISTS fault_{name};"))
    }
}

/// Every store's shipped connection settings, as SQLite reports them on an
/// open connection.
pub const STORE_SETTINGS: [(&str, &str); 7] = [
    // SQLCipher wipes memory it frees; set before the key.
    ("cipher_memory_security", "1"),
    // DELETE: an encrypted rollback journal exists only during a transaction.
    ("journal_mode", "delete"),
    // EXTRA: a commit, including its journal's removal, is durable once it
    // returns.
    ("synchronous", "3"),
    ("secure_delete", "1"),
    ("foreign_keys", "1"),
    // MEMORY: sorts, indexes and temporary tables never reach a file.
    ("temp_store", "2"),
    // NONE: the file never shrinks, so a settled database keeps its bucket.
    ("auto_vacuum", "0"),
];

/// The values of [`STORE_SETTINGS`]' pragmas on `conn`: core pragmas
/// answer with an integer or a word, `SQLCipher`'s with text.
///
/// # Errors
/// Propagates pragma query and result-type conversion errors.
pub fn store_settings(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Vec<(&'static str, String)>> {
    STORE_SETTINGS
        .iter()
        .map(|&(name, _)| {
            conn.query_row(&format!("PRAGMA {name}"), [], |row| {
                Ok(match row.get_ref(0)? {
                    rusqlite::types::ValueRef::Integer(value) => value.to_string(),
                    other => other.as_str()?.to_owned(),
                })
            })
            .map(|value| (name, value))
        })
        .collect()
}

/// [`STORE_SETTINGS`] as [`store_settings`] returns them.
#[must_use]
pub fn shipped_store_settings() -> Vec<(&'static str, String)> {
    STORE_SETTINGS
        .iter()
        .map(|&(name, value)| (name, value.to_owned()))
        .collect()
}

/// Decode stored member material through the production recovery validator.
///
/// # Errors
/// Propagates checkpoint decoding, authentication, and MLS restoration errors.
pub fn member_session(
    key: &MasterKey,
    sealed: &vor_crypto::SealedState,
    provider: vor_crypto::Provider,
) -> Result<vor_crypto::GroupSession, vor_crypto::CryptoError> {
    Ok(
        vor_crypto::recovery::MemberCheckpoint::from_bytes(sealed.as_bytes().to_vec())?
            .restore(key, provider)?
            .into_parts()
            .0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_injected_statement_failure_rolls_back_the_statement() {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE last_reached(singleton INTEGER PRIMARY KEY, seconds INTEGER);",
            )
            .unwrap();
        FaultPoint::ReachedRecord.arm(&connection).unwrap();
        let error = connection
            .execute("INSERT INTO last_reached VALUES (1, 42)", [])
            .unwrap_err();
        assert!(
            matches!(error, rusqlite::Error::SqliteFailure(code, _) if code.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER)
        );
        let rows: usize = connection
            .query_row("SELECT count(*) FROM last_reached", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            rows, 0,
            "a failed autocommit statement must not persist its inserted row"
        );
    }
}
