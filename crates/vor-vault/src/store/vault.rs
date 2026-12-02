//! The vault's own tables in its one database, by responsibility: entry
//! history and prune records (`history`), MLS membership state and the
//! requests the committer orders (`membership`), invitations and joins
//! (`invitations`, `join_codes`), evidence against members (`evidence`),
//! device settings (`device_settings`), and each extension's namespace
//! (`extension_tables`). Every kept version of every key is stored,
//! tombstones and superseded versions included, until a prune record of the
//! authority key prunes it or this device erases it. `EntryStore` owns the connection; each
//! responsibility adds its own methods to it.
use crate::store::StoreError;
use rusqlite::{Connection, Transaction};
use std::path::Path;
use vor_core::{keys::Keyring, vault::EntryKey};
use vor_ids::GroupId;
use vor_keys::MasterKey;

mod authority_records;
pub mod device_settings;
mod evidence;
mod frozen;
mod invitations;
mod join_codes;
mod rooted;
mod route_lifetimes;
mod unanswered;
pub use authority_records::AuthorityRecord;
pub(crate) use authority_records::{RecordKey, MAX_PRUNE_ASKS};
pub use invitations::{
    invitation_answers_until, JoinerContact, BOUND_INVITATION_LIFETIME, MAX_OPEN_INVITATIONS,
};
pub(crate) use invitations::{InvitationRow, InvitationStanding};
pub mod extension_tables;
pub(crate) use rooted::EntryPosition;
mod history;
mod membership;
pub(crate) use history::*;
pub(crate) use membership::*;

pub(crate) struct EntryStore {
    conn: Connection,
    group_id: GroupId,
    seal: EntryKey,
    /// The data keys this device reads the vault with, opened from the
    /// authority's grants to it: none on the vault's mailbox.
    keyring: Option<Keyring>,
}

/// The store settles its database as it closes, so a locked home shows the
/// file at its bucket; a close that cannot settle leaves it to the next
/// open, which settles it first.
impl Drop for EntryStore {
    fn drop(&mut self) {
        let _ = crate::store::database::settle(&self.conn);
    }
}

/// Every key's kept and pruned versions, by entry identifier. A kept
/// version's encoding, its body already sealed under the vault's data key,
/// is `sealed` again under the store's entry seal key (`EntryKey`); its
/// entry, revision, author and sequence stay beside it as the metadata the
/// store indexes. A reader also keeps its `name` and `present`, whether it
/// holds a value rather than a deletion, written once from the version it
/// opened as it is stored and checked against it whenever it opens it
/// again; the mailbox keeps neither. `entry_objects` names the files each
/// kept version carries, from the version's signed metadata, for the one
/// current-entry check every holder makes before serving a file, the
/// mailbox included; `key_grants` keeps the authority's grants of data
/// keys, which sync like prune records.
/// `history_kept` marks a deletion whose history this device's person
/// chose to keep, so it no longer shows as a deletion notice. `current`
/// marks a kept version no kept or pruned version names, and
/// `entry_parents` holds every parent a kept (`pruned` 0) or pruned
/// (`pruned` 1) version names, so ingest decides by these indexes without
/// opening a stored version. `since` is this device's time when a kept
/// version's standing last changed (it arrived, was replaced, or became
/// current again), from which the vault's retention ages it. A pruned
/// version left this device's history because the owner's prune record
/// named it (`authority`), because this device erased it (`erased`), or
/// both; `ending` 1 marks a current deletion the owner closed with its
/// entry. Only the owner's records ever leave this device.
const HISTORY_SCHEMA: &str = "CREATE TABLE entries (
    entry BLOB NOT NULL CHECK(typeof(entry) = 'blob' AND length(entry) = 32),
    revision BLOB NOT NULL,
    sealed BLOB NOT NULL CHECK(typeof(sealed) = 'blob' AND length(sealed) > 16),
    author BLOB NOT NULL CHECK(length(author) = 32),
    sequence INTEGER NOT NULL CHECK(sequence > 0),
    arrival INTEGER NOT NULL CHECK(typeof(arrival) = 'integer' AND arrival IN (0, 1)),
    current INTEGER NOT NULL CHECK(typeof(current) = 'integer' AND current IN (0, 1)),
    name TEXT CHECK(name IS NULL OR typeof(name) = 'text'),
    present INTEGER CHECK(present IS NULL OR (typeof(present) = 'integer' AND present IN (0, 1))),
    history_kept INTEGER NOT NULL DEFAULT 0
        CHECK(typeof(history_kept) = 'integer' AND history_kept IN (0, 1)
            AND (history_kept = 0 OR present = 0)),
    since INTEGER NOT NULL CHECK(typeof(since) = 'integer' AND since >= 0),
    CHECK((name IS NULL) = (present IS NULL)),
    PRIMARY KEY(entry, revision)) WITHOUT ROWID;
    CREATE UNIQUE INDEX entries_revision ON entries(revision);
    CREATE INDEX entries_author ON entries(author, sequence);
    CREATE INDEX entries_current ON entries(entry, author, revision, present, history_kept)
        WHERE current = 1;
    CREATE INDEX entries_named ON entries(name, revision, author, present, history_kept)
        WHERE current = 1;
    CREATE INDEX entries_since ON entries(entry, since);
    CREATE TABLE pruned (
    revision BLOB PRIMARY KEY CHECK(typeof(revision) = 'blob' AND length(revision) = 32),
    entry BLOB NOT NULL CHECK(typeof(entry) = 'blob' AND length(entry) = 32),
    writer BLOB NOT NULL CHECK(typeof(writer) = 'blob' AND length(writer) = 32),
    authority INTEGER NOT NULL CHECK(typeof(authority) = 'integer' AND authority IN (0, 1)),
    erased INTEGER NOT NULL CHECK(typeof(erased) = 'integer' AND erased IN (0, 1)),
    ending INTEGER NOT NULL CHECK(typeof(ending) = 'integer' AND ending IN (0, 1)),
    CHECK(authority = 1 OR erased = 1),
    CHECK(ending = 0 OR authority = 1)) WITHOUT ROWID;
    CREATE INDEX pruned_entry ON pruned(entry);
    CREATE TABLE entry_parents (
    entry BLOB NOT NULL CHECK(typeof(entry) = 'blob' AND length(entry) = 32),
    parent BLOB NOT NULL CHECK(typeof(parent) = 'blob' AND length(parent) = 32),
    writer BLOB NOT NULL CHECK(typeof(writer) = 'blob' AND length(writer) = 32),
    child BLOB NOT NULL CHECK(typeof(child) = 'blob' AND length(child) = 32),
    pruned INTEGER NOT NULL CHECK(typeof(pruned) = 'integer' AND pruned IN (0, 1)),
    PRIMARY KEY(entry, parent, writer, child, pruned)) WITHOUT ROWID;
    CREATE INDEX entry_parents_child ON entry_parents(child, pruned);
    CREATE TABLE entry_objects (
    object BLOB NOT NULL CHECK(typeof(object) = 'blob' AND length(object) = 32),
    revision BLOB NOT NULL CHECK(typeof(revision) = 'blob' AND length(revision) = 32),
    facts BLOB NOT NULL CHECK(typeof(facts) = 'blob' AND length(facts) = 168),
    PRIMARY KEY(object, revision)) WITHOUT ROWID;
    CREATE INDEX entry_objects_revision ON entry_objects(revision);
    CREATE TABLE key_grants (
    id BLOB PRIMARY KEY CHECK(typeof(id) = 'blob' AND length(id) = 32),
    reader BLOB NOT NULL CHECK(typeof(reader) = 'blob' AND length(reader) = 32),
    latest INTEGER NOT NULL CHECK(typeof(latest) = 'integer' AND latest >= 0),
    chain BLOB NOT NULL CHECK(typeof(chain) = 'blob' AND length(chain) = 32),
    encoded BLOB NOT NULL CHECK(typeof(encoded) = 'blob' AND length(encoded) > 0)) WITHOUT ROWID;
    CREATE INDEX key_grants_reader ON key_grants(reader, chain);
    CREATE INDEX key_grants_latest ON key_grants(latest);
    CREATE TABLE generation_starts (
    chain BLOB PRIMARY KEY CHECK(typeof(chain) = 'blob' AND length(chain) = 32),
    parent BLOB NOT NULL CHECK(typeof(parent) = 'blob' AND length(parent) = 32),
    device BLOB NOT NULL CHECK(typeof(device) = 'blob' AND length(device) = 32),
    admitted INTEGER NOT NULL CHECK(typeof(admitted) = 'integer' AND admitted >= 0)) WITHOUT ROWID;";

impl EntryStore {
    pub(crate) fn shares_database(&self, extension: &crate::extension::ExtensionStore) -> bool {
        self.conn
            .path()
            .is_some_and(|path| extension.path() == Some(path))
    }

    pub(crate) fn snapshot(
        &self,
        directory: &vor_fs::StorageDir,
        name: vor_fs::FileName<'_>,
        key: &MasterKey,
    ) -> Result<(), StoreError> {
        crate::store::database::snapshot(
            &self.conn,
            directory,
            name.as_str(),
            &key.store_key(self.group_id),
            crate::store::VAULT_STORE_FORMAT,
        )
    }

    pub(crate) fn open(
        path: &Path,
        group_id: GroupId,
        key: &MasterKey,
    ) -> Result<Self, StoreError> {
        let conn = crate::store::database::open(
            path,
            &key.store_key(group_id),
            crate::store::VAULT_STORE_FORMAT,
        )?;
        Ok(Self {
            conn,
            group_id,
            seal: EntryKey::derive(key, group_id)?,
            #[cfg(not(test))]
            keyring: None,
            #[cfg(test)]
            keyring: Some(vor_test_fixtures::clock::keyring(group_id)),
        })
    }

    pub(crate) fn create(
        path: &Path,
        group_id: GroupId,
        key: &MasterKey,
    ) -> Result<Self, StoreError> {
        let (Some(directory), Some(name)) = (
            path.parent(),
            path.file_name().and_then(std::ffi::OsStr::to_str),
        ) else {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput).into());
        };
        let conn = crate::store::database::create(
            &vor_fs::create_storage_dir_all(directory)?,
            name,
            &key.store_key(group_id),
            crate::store::VAULT_STORE_FORMAT,
        )?;
        conn.execute_batch(HISTORY_SCHEMA)?;
        conn.execute_batch(rooted::SCHEMA)?;
        conn.execute_batch("CREATE TABLE prune_records (
            id BLOB PRIMARY KEY CHECK(typeof(id) = 'blob' AND length(id) = 32),
            encoded BLOB NOT NULL CHECK(typeof(encoded) = 'blob' AND length(encoded) > 0)) WITHOUT ROWID;
            CREATE TABLE author_frontier (
            author BLOB PRIMARY KEY CHECK(length(author) = 32),
            sequence INTEGER NOT NULL CHECK(sequence > 0)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS state_generation (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            value INTEGER NOT NULL CHECK(typeof(value) = 'integer' AND value >= 0));
            INSERT OR IGNORE INTO state_generation VALUES (1, 0);
            CREATE TABLE IF NOT EXISTS membership (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1), epoch INTEGER CHECK(epoch IS NULL OR (typeof(epoch) = 'integer' AND epoch >= 0)), sealed BLOB NOT NULL CHECK(typeof(sealed) = 'blob' AND length(sealed) >= 28),
            join_grant BLOB CHECK(join_grant IS NULL OR (epoch IS NOT NULL AND typeof(join_grant) = 'blob' AND length(join_grant) = 32)),
            copied INTEGER NOT NULL DEFAULT 0 CHECK(copied IN (0, 1) AND (copied = 0 OR epoch IS NOT NULL)));
            CREATE TABLE join_answered (
            singleton INTEGER PRIMARY KEY CHECK(singleton=1));
            CREATE TABLE lagging_members (
            device BLOB PRIMARY KEY CHECK(typeof(device) = 'blob' AND length(device) = 32),
            floor INTEGER NOT NULL CHECK(typeof(floor) = 'integer' AND floor >= 0)) WITHOUT ROWID;
            CREATE TABLE address_generations (
            generation INTEGER PRIMARY KEY CHECK(typeof(generation) = 'integer' AND generation >= 0),
            secret BLOB NOT NULL CHECK(typeof(secret) = 'blob' AND length(secret) = 32),
            superseded_at INTEGER CHECK(superseded_at IS NULL OR (typeof(superseded_at) = 'integer' AND superseded_at >= 0)),
            retired INTEGER NOT NULL DEFAULT 0 CHECK(typeof(retired) = 'integer' AND retired IN (0, 1)),
            CHECK(retired = 0 OR superseded_at IS NOT NULL));
            CREATE TABLE members_met (
            device BLOB PRIMARY KEY CHECK(typeof(device) = 'blob' AND length(device) = 32),
            dialed INTEGER NOT NULL CHECK(typeof(dialed) = 'integer' AND dialed >= 0),
            admitted INTEGER NOT NULL CHECK(typeof(admitted) = 'integer' AND admitted >= 0)) WITHOUT ROWID;
            CREATE TABLE retained_epochs (
            epoch INTEGER PRIMARY KEY CHECK(typeof(epoch) = 'integer' AND epoch >= 0),
            chain BLOB NOT NULL CHECK(typeof(chain) = 'blob' AND length(chain) = 32),
            generation INTEGER NOT NULL REFERENCES address_generations(generation));
            CREATE TABLE key_refresh (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            seconds INTEGER NOT NULL CHECK(typeof(seconds) = 'integer' AND seconds >= 0),
            request BLOB CHECK(request IS NULL OR (typeof(request) = 'blob' AND length(request) = 32)));
            CREATE TABLE last_reached (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            seconds INTEGER NOT NULL CHECK(typeof(seconds) = 'integer' AND seconds >= 0));
            CREATE TABLE IF NOT EXISTS membership_commits (
            epoch INTEGER PRIMARY KEY CHECK(typeof(epoch)='integer' AND epoch>=0), encoded BLOB NOT NULL CHECK(typeof(encoded)='blob' AND length(encoded)>0));
            CREATE TABLE IF NOT EXISTS membership_requests (
            kind INTEGER NOT NULL CHECK(typeof(kind)='integer' AND kind BETWEEN 0 AND 2), id BLOB NOT NULL CHECK(typeof(id)='blob' AND length(id)=32), requester BLOB NOT NULL CHECK(typeof(requester)='blob' AND length(requester)=32), encoded BLOB NOT NULL CHECK(typeof(encoded)='blob' AND length(encoded)>0), receipt BLOB CHECK(receipt IS NULL OR (typeof(receipt)='blob' AND length(receipt)>0)), outcome INTEGER CHECK(outcome IS NULL OR (typeof(outcome)='integer' AND outcome IN (0,1))), CHECK((receipt IS NULL) = (outcome IS NULL)), PRIMARY KEY(kind, id)) WITHOUT ROWID;
            CREATE INDEX membership_pending_requester ON membership_requests(requester, kind, id) WHERE receipt IS NULL;
            CREATE INDEX membership_completed_requester ON membership_requests(requester, kind, id) WHERE receipt IS NOT NULL;
            CREATE INDEX membership_rejected ON membership_requests(kind, id) WHERE outcome = 1;
            CREATE TABLE access_requests (id BLOB PRIMARY KEY CHECK(typeof(id)='blob' AND length(id)=32), encoded BLOB NOT NULL CHECK(typeof(encoded)='blob' AND length(encoded)>0)) WITHOUT ROWID;
            CREATE TABLE invitations (
            id BLOB PRIMARY KEY CHECK(typeof(id) = 'blob' AND length(id) = 32),
            secret TEXT NOT NULL,
            policy BLOB NOT NULL CHECK(typeof(policy)='blob' AND length(policy)<=256),
            seed BLOB NOT NULL CHECK(typeof(seed) = 'blob' AND length(seed) = 32),
            psk BLOB NOT NULL CHECK(typeof(psk) = 'blob' AND length(psk) = 32),
            expires INTEGER NOT NULL CHECK(typeof(expires) = 'integer' AND expires >= 0),
            request BLOB UNIQUE REFERENCES access_requests(id),
            device BLOB CHECK(device IS NULL OR (typeof(device) = 'blob' AND length(device) = 32)),
            bound_until INTEGER CHECK(bound_until IS NULL OR (typeof(bound_until) = 'integer' AND bound_until >= 0)),
            CHECK((request IS NULL AND device IS NULL AND bound_until IS NULL) OR (request IS NOT NULL AND device IS NOT NULL AND bound_until IS NOT NULL))) WITHOUT ROWID;
            CREATE INDEX invitation_device ON invitations(device) WHERE device IS NOT NULL;
            CREATE TABLE ended_invitations (
            id BLOB PRIMARY KEY CHECK(typeof(id) = 'blob' AND length(id) = 32),
            seed BLOB NOT NULL CHECK(typeof(seed) = 'blob' AND length(seed) = 32),
            psk BLOB NOT NULL CHECK(typeof(psk) = 'blob' AND length(psk) = 32),
            request BLOB NOT NULL UNIQUE CHECK(typeof(request) = 'blob' AND length(request) = 32),
            until INTEGER NOT NULL CHECK(typeof(until) = 'integer' AND until >= 0)) WITHOUT ROWID;")?;
        conn.execute_batch(evidence::SCHEMA)?;
        conn.execute_batch(frozen::SCHEMA)?;
        conn.execute_batch(unanswered::SCHEMA)?;
        conn.execute_batch(join_codes::SCHEMA)?;
        conn.execute_batch(authority_records::SCHEMA)?;
        conn.execute_batch(device_settings::SCHEMA)?;
        Ok(Self {
            conn,
            group_id,
            seal: EntryKey::derive(key, group_id)?,
            #[cfg(not(test))]
            keyring: None,
            #[cfg(test)]
            keyring: Some(vor_test_fixtures::clock::keyring(group_id)),
        })
    }
}

fn advance_generation(tx: &Transaction<'_>) -> Result<(), StoreError> {
    let changed = tx.execute(
        "UPDATE state_generation SET value = value + 1 WHERE singleton = 1",
        [],
    )?;
    if changed != 1 {
        return Err(StoreError::Corrupt {
            table: crate::store::Table::StateGeneration,
            column: crate::store::Column::Value,
        });
    }
    Ok(())
}

#[cfg(test)]
mod query_plan_tests;
