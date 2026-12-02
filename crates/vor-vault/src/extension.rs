//! The narrow interface for components layered on the KV store: entry reads
//! through `VaultAccess`, the local identity, domain-separated device
//! signatures, and the vault's controlled clock and entropy. Extensions decode
//! their own payloads at their own boundary.
//!
//! An extension keeps its state in the vault's one encrypted database, in
//! tables of its own namespace ([`ExtensionTables`]), the encrypted records
//! of the files it stores included, and what stays on this device alone in
//! the vault's local database, in the same namespace ([`ExtensionHome`]). It
//! reaches its tables one way: through a connection of its own
//! ([`ExtensionStore`]), in its own transactions, under the one confinement
//! of `store::vault::extension_tables`. What it keeps beyond one step it
//! keeps through its home ([`ExtensionHome::keep`]), for as long as the
//! unlocked engine that issued the home.
use crate::{VaultAccess, VaultError};
use std::path::{Path, PathBuf};
use vor_crypto::addresses::{GenerationId, MemberTag};
use vor_ids::{DeviceKey, GroupId};
use vor_keys::ExtensionPurpose;

/// What an unlocked vault tells the extension layered on it, as it happens,
/// while the vault is borrowed. Implementations do short local bookkeeping
/// and never call back into the vault.
pub trait VaultObserver: Send + Sync {
    /// `entry` is stored: written on this device, or received from a member.
    fn stored(&self, entry: &vor_core::vault::EntryVersion);
    /// The files `content`, the content of the entry `name`, carries, which
    /// a version holding it signs beside its seal for every holder to read.
    ///
    /// # Errors
    /// Returns an error when the extension cannot validate the content or construct
    /// its bounded set of signed object facts.
    fn objects(
        &self,
        name: &vor_core::vault::EntryPath,
        content: &vor_core::vault::EntryContent,
    ) -> Result<vor_core::vault::Objects, vor_core::vault::VaultError>;
    /// A membership commit took effect.
    fn membership_changed(&self);
}

use vor_ids::Signature;

/// The name an extension's tables carry in this vault's store: each of its
/// tables and indexes is named `ext_<namespace>_…`, a prefix no vault-owned
/// table has and no other namespace shares. A namespace is 1 to
/// [`MAX_NAMESPACE_BYTES`] lowercase ASCII letters and digits, starting with
/// a letter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtensionNamespace(&'static str);

/// The longest namespace, in bytes.
pub const MAX_NAMESPACE_BYTES: usize = 32;

/// The prefix of every extension table and index, which no vault-owned
/// table or index has.
pub(crate) const EXTENSION_PREFIX: &str = "ext_";

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("an extension namespace is 1 to 32 lowercase letters and digits, starting with a letter")]
pub struct InvalidNamespace;

impl ExtensionNamespace {
    ///
    /// # Errors
    /// Returns `InvalidNamespace` unless the name is 1–32 lowercase ASCII letters
    /// and digits, starting with a letter.
    pub const fn new(name: &'static str) -> Result<Self, InvalidNamespace> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_NAMESPACE_BYTES || !bytes[0].is_ascii_lowercase() {
            return Err(InvalidNamespace);
        }
        let mut at = 1;
        while at < bytes.len() {
            if !(bytes[at].is_ascii_lowercase() || bytes[at].is_ascii_digit()) {
                return Err(InvalidNamespace);
            }
            at += 1;
        }
        Ok(Self(name))
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }

    /// The prefix every table and index of this namespace is named with.
    #[must_use]
    pub fn table_prefix(self) -> String {
        format!("{EXTENSION_PREFIX}{}_", self.0)
    }
}

/// Tables an extension keeps in an encrypted database. The
/// extension owns their schema, written as `CREATE … IF NOT EXISTS`
/// statements on tables of its namespace, which its own connection runs as
/// it opens; every statement there reaches only the tables, indexes and
/// triggers of its namespace.
#[derive(Clone, Copy, Debug)]
pub struct ExtensionTables {
    namespace: ExtensionNamespace,
    schema: &'static str,
}

impl ExtensionTables {
    #[must_use]
    pub const fn new(namespace: ExtensionNamespace, schema: &'static str) -> Self {
        Self { namespace, schema }
    }

    #[must_use]
    pub const fn namespace(self) -> ExtensionNamespace {
        self.namespace
    }

    pub(crate) const fn schema(self) -> &'static str {
        self.schema
    }
}

/// Where one extension keeps its state in an unlocked vault: its tables in
/// the vault's encrypted database, under the vault's key, and its tables in
/// the vault's local database on this device, under the vault's local key.
/// Only an unlocked vault issues
/// one ([`crate::local::LocalVault::extension_home`]). Its keys, and every
/// state an extension keeps from it ([`Self::keep`]), last only while the
/// engine that issued it does: locking the vault, forgetting it, or its
/// engine ending as a copy drops and wipes them, whoever still holds the
/// home, and the home opens nothing after that.
pub struct ExtensionHome {
    database: PathBuf,
    keys: Kept<HomeKeys>,
    issuer: Issuer,
}

/// The keys a home opens its extension's state with, derived from the
/// vault's master key. Each wipes itself as it drops.
struct HomeKeys {
    store: vor_keys::StoreKey,
    local_key: vor_keys::StoreKey,
}

impl HomeKeys {
    fn derive(master: &vor_keys::MasterKey, group: GroupId) -> Self {
        Self {
            store: master.store_key(group),
            local_key: master.local_store_key(group),
        }
    }
}

impl ExtensionHome {
    /// The home of an extension in the vault whose database is at
    /// `database` and whose master key is `master`, issued by `issuer`.
    pub(crate) fn new(
        database: &Path,
        master: &vor_keys::MasterKey,
        group: GroupId,
        issuer: Issuer,
    ) -> Result<Self, VaultError> {
        Ok(Self {
            database: database.to_owned(),
            keys: issuer.keep(HomeKeys::derive(master, group))?,
            issuer,
        })
    }

    /// A home of the vault whose database is at `database`, issued by no
    /// engine, for a test of an extension without an unlocked vault.
    #[cfg(any(test, feature = "test-utils"))]
    fn standalone(database: &Path, master: &vor_keys::MasterKey, group: GroupId) -> Self {
        Self {
            database: database.to_owned(),
            keys: Kept::new(HomeKeys::derive(master, group)),
            issuer: Issuer::Standalone,
        }
    }

    /// A home in `directory` that holds only an extension's tables, in a
    /// database of the vault's format created there when missing, for a
    /// test of an extension without a vault.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Propagates private-directory and encrypted-database creation errors.
    pub fn standalone_for_test(
        directory: &Path,
        master: &vor_keys::MasterKey,
        group: GroupId,
    ) -> Result<Self, VaultError> {
        let storage =
            vor_fs::create_storage_dir_all(directory).map_err(crate::store::StoreError::from)?;
        let name = crate::layout::shared_database(crate::home::SharedSlot::FIRST);
        let database = directory.join(&name);
        if !database.exists() {
            drop(crate::store::database::create(
                &storage,
                &name,
                &master.store_key(group),
                crate::VAULT_STORE_FORMAT,
            )?);
        }
        Ok(Self::standalone(&database, master, group))
    }

    /// An unconfined connection to the vault's database, for a test that
    /// reads or damages what an extension keeps.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Fails if the home was revoked or poisoned, or the database cannot be opened.
    pub fn raw_for_test(&self) -> Result<rusqlite::Connection, VaultError> {
        Ok(self.keys.with(|keys| {
            crate::store::database::open(&self.database, &keys.store, crate::VAULT_STORE_FORMAT)
        })??)
    }

    /// A connection of the extension's own to the vault's database, its
    /// `tables` created when missing. Every statement on it, from its first
    /// to its last, reaches only the tables, indexes and triggers of the
    /// namespace of `tables`, and transactions on them.
    ///
    /// # Errors
    /// Fails if the home was revoked or poisoned, the database cannot be opened,
    /// or the schema is invalid or violates namespace confinement.
    pub fn open(&self, tables: ExtensionTables) -> Result<ExtensionStore, VaultError> {
        let conn = self.keys.with(|keys| {
            crate::store::database::open(&self.database, &keys.store, crate::VAULT_STORE_FORMAT)
        })??;
        ExtensionStore::confined(conn, tables)
    }

    /// A connection of the extension's own to the vault's local database
    /// on this device, confined as [`Self::open`]'s is: what it keeps there
    /// is never part of a portable copy of the vault.
    ///
    /// # Errors
    /// Propagates directory and database errors, revoked or poisoned home state,
    /// and invalid or unconfined schema errors.
    pub fn open_local(&self, tables: ExtensionTables) -> Result<ExtensionStore, VaultError> {
        ExtensionStore::confined(self.local_connection()?, tables)
    }

    fn local_connection(&self) -> Result<rusqlite::Connection, VaultError> {
        let directory = vor_fs::create_storage_dir_all(&crate::layout::state_dir(&self.database))
            .map_err(crate::store::StoreError::from)?;
        let path = directory.path().join(crate::layout::LOCAL_DATABASE);
        let format = crate::store::database::store_format!(1);
        Ok(self.keys.with(|keys| {
            if path.exists() {
                crate::store::database::open(&path, &keys.local_key, format)
            } else {
                crate::store::database::create(
                    &directory,
                    crate::layout::LOCAL_DATABASE,
                    &keys.local_key,
                    format,
                )
            }
        })??)
    }

    /// The folder holding the vault's database, whose file system's free
    /// space bounds what the extension stores.
    #[must_use]
    pub fn directory(&self) -> &Path {
        self.database.parent().unwrap_or(Path::new("."))
    }

    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn at_for_test(database: &Path, master: &vor_keys::MasterKey, group: GroupId) -> Self {
        Self::standalone(database, master, group)
    }

    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Propagates directory and database errors and revoked or poisoned home state.
    pub fn raw_local_for_test(&self) -> Result<rusqlite::Connection, VaultError> {
        self.local_connection()
    }

    /// Keep `state`, the extension's state opened from this home, its
    /// connections and keys included, for as long as the engine that
    /// issued the home: locking the vault drops it, whoever still holds the
    /// returned [`Kept`].
    ///
    /// # Errors
    /// Returns `Locked` if the issuing engine has ended. The supplied state is
    /// dropped on failure.
    pub fn keep<S: Send + 'static>(&self, state: S) -> Result<Kept<S>, VaultError> {
        self.issuer.keep(state)
    }
}

/// What an unlocked engine issued its extensions: the keys of their homes
/// and the state they keep. The engine holds it, so when the engine drops,
/// as its vault locks, is forgotten or ends as a copy, every one of them
/// drops too.
pub(crate) struct Extensions(std::sync::Arc<Issued>);

#[derive(Default)]
pub(crate) struct Issued(std::sync::Mutex<Issuing>);

#[derive(Default)]
struct Issuing {
    ended: bool,
    kept: Vec<std::sync::Weak<dyn Revoke>>,
}

impl Issued {
    /// What was issued so far. Every change to it is one assignment or one
    /// push, whole even after a panic elsewhere.
    fn issuing(&self) -> std::sync::MutexGuard<'_, Issuing> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Extensions {
    pub(crate) fn new() -> Self {
        Self(std::sync::Arc::default())
    }

    /// The issuer of this engine's extension homes.
    pub(crate) fn issuer(&self) -> Issuer {
        Issuer::Engine(std::sync::Arc::downgrade(&self.0))
    }
}

impl Drop for Extensions {
    fn drop(&mut self) {
        let kept = {
            let mut issuing = self.0.issuing();
            issuing.ended = true;
            std::mem::take(&mut issuing.kept)
        };
        for kept in kept.iter().filter_map(std::sync::Weak::upgrade) {
            kept.revoke();
        }
    }
}

/// Who issued an extension home, and so how long what it keeps lasts.
pub(crate) enum Issuer {
    /// An unlocked engine, while it lasts.
    Engine(std::sync::Weak<Issued>),
    /// No engine, for a test of an extension without a vault.
    #[cfg(any(test, feature = "test-utils"))]
    Standalone,
}

impl Issuer {
    fn keep<S: Send + 'static>(&self, state: S) -> Result<Kept<S>, VaultError> {
        let kept = Kept::new(state);
        match self {
            Self::Engine(issued) => {
                let issued = issued.upgrade().ok_or(VaultError::Locked)?;
                let mut issuing = issued.issuing();
                if issuing.ended {
                    return Err(VaultError::Locked);
                }
                issuing.kept.retain(|kept| kept.strong_count() > 0);
                let revoke: std::sync::Arc<dyn Revoke> = kept.cell.clone();
                issuing.kept.push(std::sync::Arc::downgrade(&revoke));
            }
            #[cfg(any(test, feature = "test-utils"))]
            Self::Standalone => {}
        }
        Ok(kept)
    }
}

/// State an extension keeps from its home ([`ExtensionHome::keep`]), until
/// the engine that issued the home drops, or [`Self::revoke`] drops it
/// sooner. Each use runs under its one lock, so a revocation waits for the
/// use in progress, and the state is gone once it returns.
pub struct Kept<S> {
    cell: std::sync::Arc<Cell<S>>,
}

struct Cell<S>(std::sync::Mutex<Option<S>>);

/// What drops a kept state.
trait Revoke: Send + Sync {
    fn revoke(&self);
}

impl<S: Send> Revoke for Cell<S> {
    /// Take the state under the lock and drop it once the lock is
    /// released, so what its drop does runs outside the lock.
    fn revoke(&self) {
        let taken = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        drop(taken);
    }
}

/// Why kept state is not there to use.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KeptError {
    #[error("the vault locked, and what its extension kept is gone")]
    Revoked,
    #[error("an earlier use of the extension's state panicked")]
    Poisoned,
}

impl From<KeptError> for VaultError {
    fn from(error: KeptError) -> Self {
        match error {
            KeptError::Revoked => Self::Locked,
            KeptError::Poisoned => Self::Invalid,
        }
    }
}

impl<S: Send + 'static> Kept<S> {
    fn new(state: S) -> Self {
        Self {
            cell: std::sync::Arc::new(Cell(std::sync::Mutex::new(Some(state)))),
        }
    }

    /// Run `operate` on the state while it is kept.
    ///
    /// # Errors
    /// Returns `Revoked` if the state was dropped, or `Poisoned` if a previous
    /// operation panicked while holding it. Neither error calls `operate`.
    pub fn with<T>(&self, operate: impl FnOnce(&mut S) -> T) -> Result<T, KeptError> {
        let mut state = self.cell.0.lock().map_err(|_| KeptError::Poisoned)?;
        state.as_mut().map(operate).ok_or(KeptError::Revoked)
    }

    /// Drop the state now, whoever still holds this: every later use
    /// answers [`KeptError::Revoked`].
    pub fn revoke(&self) {
        self.cell.revoke();
    }
}

/// One extension's own connection to the vault's encrypted database. Its
/// confinement, installed as it opens, stays for its whole life: every
/// statement reaches only the tables, indexes and triggers of the
/// extension's namespace, and transactions on them. Statements and
/// transactions are all it offers; the connection itself, and with it its
/// authorizer, functions and hooks, stays the vault's. It holds the vault's
/// database key, so an extension that holds it beyond one step keeps it
/// through [`ExtensionHome::keep`], which drops it as the vault locks.
///
/// ```compile_fail
/// fn escape(store: &mut vor_vault::extension::ExtensionStore) {
///     let open = None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>;
///     store.authorizer(open).unwrap();
/// }
/// ```
///
/// ```compile_fail
/// fn connection(store: &vor_vault::extension::ExtensionStore) -> &rusqlite::Connection {
///     store
/// }
/// ```
///
/// ```compile_fail
/// fn connection<'a>(tx: &'a vor_vault::extension::ExtensionTransaction<'_>) -> &'a rusqlite::Connection {
///     tx
/// }
/// ```
pub struct ExtensionStore {
    conn: rusqlite::Connection,
}

impl ExtensionStore {
    /// Snapshot only the vault whose database this extension actually opened.
    /// Matching device identities alone cannot distinguish two restored copies.
    ///
    /// # Errors
    /// Returns `Invalid` if the vault uses another database. Otherwise propagates
    /// snapshot storage errors.
    pub fn snapshot_vault(
        &self,
        vault: &crate::Vault,
        directory: &vor_fs::StorageDir,
        name: vor_fs::FileName<'_>,
    ) -> Result<(), VaultError> {
        if !vault.store.shares_database(self) {
            return Err(VaultError::Invalid);
        }
        vault.snapshot_storage(directory, name)
    }

    fn confined(
        mut conn: rusqlite::Connection,
        tables: ExtensionTables,
    ) -> Result<Self, VaultError> {
        crate::store::vault::extension_tables::confine_for_life(
            &mut conn,
            tables.namespace(),
            tables.schema(),
        )?;
        Ok(Self { conn })
    }
}

impl ExtensionStore {
    /// Run one statement, as [`rusqlite::Connection::execute`].
    ///
    /// # Errors
    /// Propagates SQL preparation, parameter, execution, and confinement errors.
    pub fn execute(&self, sql: &str, params: impl rusqlite::Params) -> rusqlite::Result<usize> {
        self.conn.execute(sql, params)
    }

    /// Run one statement for its first row, as
    /// [`rusqlite::Connection::query_row`].
    ///
    /// # Errors
    /// Propagates SQL, parameter, confinement, and row-conversion errors, including
    /// `QueryReturnedNoRows` when there is no result.
    pub fn query_row<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        row: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<T> {
        self.conn.query_row(sql, params, row)
    }

    /// Prepare one statement, as [`rusqlite::Connection::prepare`].
    ///
    /// # Errors
    /// Propagates SQL preparation and namespace-confinement errors.
    pub fn prepare(&self, sql: &str) -> rusqlite::Result<rusqlite::Statement<'_>> {
        self.conn.prepare(sql)
    }

    /// Begin a transaction, rolled back unless it is committed. It takes
    /// the database's write lock as it begins, waiting for another
    /// connection's transaction to end, so a transaction that reads before
    /// it writes never fails at its first write while another writes.
    ///
    /// # Errors
    /// Propagates database errors when beginning the immediate transaction,
    /// including failure to acquire its write lock.
    pub fn transaction(&mut self) -> rusqlite::Result<ExtensionTransaction<'_>> {
        Ok(ExtensionTransaction {
            tx: self
                .conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?,
        })
    }

    pub(crate) fn path(&self) -> Option<&str> {
        self.conn.path()
    }
}

/// A transaction on an extension's own connection, under the same
/// confinement: statements, then a commit, or a rollback when it is
/// dropped uncommitted.
pub struct ExtensionTransaction<'a> {
    tx: rusqlite::Transaction<'a>,
}

impl ExtensionTransaction<'_> {
    /// Run one statement, as [`rusqlite::Connection::execute`].
    ///
    /// # Errors
    /// Propagates SQL preparation, parameter, execution, and confinement errors.
    pub fn execute(&self, sql: &str, params: impl rusqlite::Params) -> rusqlite::Result<usize> {
        self.tx.execute(sql, params)
    }

    /// Run one statement for its first row, as
    /// [`rusqlite::Connection::query_row`].
    ///
    /// # Errors
    /// Propagates SQL, parameter, confinement, and row-conversion errors, including
    /// `QueryReturnedNoRows` when there is no result.
    pub fn query_row<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        row: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<T> {
        self.tx.query_row(sql, params, row)
    }

    /// Prepare one statement, as [`rusqlite::Connection::prepare`].
    ///
    /// # Errors
    /// Propagates SQL preparation and namespace-confinement errors.
    pub fn prepare(&self, sql: &str) -> rusqlite::Result<rusqlite::Statement<'_>> {
        self.tx.prepare(sql)
    }

    /// Commit the transaction.
    ///
    /// # Errors
    /// Propagates database commit errors; an uncommitted transaction is rolled back
    /// when dropped.
    pub fn commit(self) -> rusqlite::Result<()> {
        self.tx.commit()
    }
}

/// Why another device's extension statement does not count.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ExtensionRefusal {
    #[error("the signing device is not a current member of this vault")]
    NotMember,
    #[error("the signature is not the device's for this statement, purpose and vault")]
    BadSignature,
}

/// Why a member tag does not count.
#[derive(Debug, thiserror::Error)]
pub enum MemberTagRefusal {
    #[error("the tag names another address generation than this device's current one")]
    OtherGeneration,
    #[error("the tag is not a current member's for this message, purpose and vault")]
    BadTag,
    #[error(transparent)]
    Vault(#[from] VaultError),
}

impl VaultAccess<'_> {
    /// This device's member tag over `message` for `purpose`, under its
    /// current address generation, and that generation: what shows a
    /// holder that some current member made the message, without naming
    /// this device.
    ///
    /// # Errors
    /// Propagates errors reading or decoding the current address generation.
    pub fn member_tag(
        &self,
        purpose: ExtensionPurpose,
        message: &[u8],
    ) -> Result<(GenerationId, MemberTag), VaultError> {
        let generation = self.vault.store.current_generation()?;
        Ok((
            generation.id(),
            generation.member_tag(self.group(), purpose, message),
        ))
    }

    /// The one check of a member tag: it names this device's current
    /// address generation and verifies under it for `message` and
    /// `purpose`. Only a current member derives the current generation,
    /// since a removal starts a new one. The membership generation is
    /// taken in the same read, for a stream to check before each write.
    ///
    /// # Errors
    /// Returns `OtherGeneration` for a stale generation or `BadTag` for a tag that
    /// does not authenticate this message and purpose. Propagates storage errors.
    pub fn verify_member_tag(
        &self,
        purpose: ExtensionPurpose,
        generation: GenerationId,
        message: &[u8],
        tag: &MemberTag,
    ) -> Result<crate::generation::GenerationWatch, MemberTagRefusal> {
        let current = self
            .vault
            .store
            .current_generation()
            .map_err(VaultError::from)?;
        if current.id() != generation {
            return Err(MemberTagRefusal::OtherGeneration);
        }
        if !current.verifies_member_tag(self.group(), purpose, message, tag) {
            return Err(MemberTagRefusal::BadTag);
        }
        Ok(self.membership_watch())
    }

    /// The one check of another device's extension statement: `device` is in
    /// the current roster and signed `message` for `purpose` in this vault.
    ///
    /// # Errors
    /// Returns `NotMember` for a device outside the current roster or `BadSignature`
    /// when the signature does not bind this message, purpose, device, and vault.
    pub fn verify_member_extension(
        &self,
        purpose: ExtensionPurpose,
        device: DeviceKey,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), ExtensionRefusal> {
        if !self.is_member(device) {
            return Err(ExtensionRefusal::NotMember);
        }
        vor_crypto::extension::verify_extension_signature(
            self.group(),
            purpose,
            device,
            message,
            signature,
        )
        .map_err(|_| ExtensionRefusal::BadSignature)?;
        Ok(())
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.vault.session.group_id()
    }

    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.device
    }

    /// The membership generation as of this read grant, for a stream to
    /// check immediately before each write.
    #[must_use]
    pub fn membership_watch(&self) -> crate::generation::GenerationWatch {
        self.vault.membership_generation.watch()
    }

    /// Whether `device` is in the current roster.
    #[must_use]
    pub fn is_member(&self, device: DeviceKey) -> bool {
        self.vault.session.contains_device(device)
    }

    /// Where current member `device` serves its files: its address in this
    /// device's address generation. `None` for a device outside the roster.
    ///
    /// # Errors
    /// Propagates contact and address-generation errors. A device outside the roster
    /// is represented by `None`.
    pub fn address_of(
        &self,
        device: DeviceKey,
    ) -> Result<Option<vor_ids::OnionAddress>, VaultError> {
        Ok(self
            .vault
            .contact_in_current(device)?
            .map(|contact| contact.address()))
    }

    /// This device's discovery secret, which a member's restricted service
    /// admits.
    #[must_use]
    pub fn discovery(&self) -> &vor_crypto::onion::DiscoverySecret {
        self.vault.discovery_secret()
    }

    /// Every set of facts a current version names for the file `object`,
    /// from the versions' signed metadata: what the one current-entry check
    /// every holder of a file makes before it serves it reads, the
    /// mailbox's included.
    ///
    /// # Errors
    /// Propagates storage and stored object-metadata decoding errors.
    pub fn current_facts(
        &self,
        object: &[u8; 32],
    ) -> Result<std::collections::BTreeSet<vor_core::vault::ObjectFacts>, VaultError> {
        Ok(self.vault.store.current_facts(object)?)
    }

    /// Every file a current version carries, from the versions' signed
    /// metadata, which the mailbox reads without a data key.
    ///
    /// # Errors
    /// Propagates storage and stored object-metadata decoding errors.
    pub fn current_objects(
        &self,
    ) -> Result<std::collections::BTreeSet<vor_core::vault::ObjectRef>, VaultError> {
        Ok(self.vault.store.current_objects()?)
    }

    /// This device's level in the vault.
    ///
    /// # Errors
    /// Propagates membership lookup errors for this device.
    pub fn level(&self) -> Result<vor_core::vault::AccessLevel, VaultError> {
        Ok(self.vault.session.member_level(self.device)?)
    }

    /// Whether `device` is a current member whose level writes.
    #[must_use]
    pub fn writes(&self, device: DeviceKey) -> bool {
        self.vault.session.writer(device).is_ok()
    }

    /// The vault's mailbox, when its roster names one.
    #[must_use]
    pub fn mailbox(&self) -> Option<DeviceKey> {
        self.vault.session.mailbox()
    }

    /// Sign `message` for `purpose` with this device's MLS signature key.
    ///
    /// # Errors
    /// Propagates errors loading the local MLS signing credential or signing
    /// the domain-separated statement.
    pub fn sign_extension(
        &self,
        purpose: ExtensionPurpose,
        message: &[u8],
    ) -> Result<Signature, VaultError> {
        Ok(self.vault.session.sign_extension(purpose, message)?)
    }

    /// The vault's controlled clock, shared with simulations.
    ///
    /// # Errors
    /// Propagates provider clock errors for unsupported timestamps.
    pub fn unix_seconds(&self) -> Result<vor_core::time::UnixSeconds, VaultError> {
        Ok(self.vault.session.provider().unix_seconds()?)
    }

    /// The vault's controlled entropy, shared with simulations.
    ///
    /// # Errors
    /// Propagates provider entropy errors.
    pub fn random_array<const N: usize>(&self) -> Result<[u8; N], VaultError> {
        Ok(self.vault.session.provider().random_array()?)
    }
}

/// Restricted statements participating in an entry's transaction. This
/// handle cannot read vault tables or control the enclosing transaction.
pub struct ExtensionWrite<'a> {
    pub(crate) conn: &'a rusqlite::Connection,
    pub(crate) enabled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl ExtensionWrite<'_> {
    ///
    /// # Errors
    /// Propagates SQL preparation, parameter, execution, and confinement errors.
    pub fn execute(&self, sql: &str, params: impl rusqlite::Params) -> rusqlite::Result<usize> {
        use std::sync::atomic::Ordering;
        self.enabled.store(true, Ordering::SeqCst);
        let _scope = scopeguard::guard(&self.enabled, |enabled| {
            enabled.store(false, Ordering::SeqCst);
        });
        self.conn.execute(sql, params)
    }
}
