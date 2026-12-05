//! This device's file state: encrypted copies of the files it shared, the
//! files it received, kept as the same records every holder serves, the
//! copies it holds to serve for others, and which stored vault versions are
//! files. Its tables live in the vault's one encrypted database, in the
//! files namespace, on the file layer's own connection, and so do its
//! encrypted copies, record by record ([`crate::objects::VaultObjects`]).
//! None of it is replicated. File plaintext is never stored here; saving a copy is
//! the one way out.
//!
//! The vault is the one record of which file an entry holds. A copy is
//! imported pending and becomes committed once an entry write naming it has
//! committed; only a committed copy is served or saved. A copy an
//! interrupted share left pending is settled against the vault when file
//! state next opens.
//!
//! A held copy is a file this device serves without having shared it: the
//! mailbox holds every file a current version carries, and a member that
//! helps share holds what it downloaded. A held copy holds no key: it is
//! the sharer's records as they arrived.
//!
//! Imports use unpublished objects, downloads have a row before their first
//! byte, and explicit plaintext exports have a journaled temporary path.
//! Opening file state removes abandoned stages and objects no row owns,
//! together with interrupted exports from their journal.
use crate::{
    cancel::Cancel,
    objects::{ObjectId, ObjectStore, StageId, VaultObjects},
    payload::{
        DownloadId, FileDigest, FileFacts, FileName, FileObject, OwnDescriptor, SharedFileId,
        SignedDescriptor, UnboundDescriptor, VersionContent,
    },
    progress::{Progress, Report},
    record::{
        FileKey, FileSize, Layout, RecordCount, RecordLeaves, RecordsRoot, StoredRecords,
        CHUNK_BYTES,
    },
    transfer::{
        Admission, Authorized, Disk, Durability, EntryKind, Gatekeeper, ServedCopy, Tagged,
        UnverifiedRequest,
    },
    writing::JournalPath,
};
use rusqlite::{params, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io::Read, path::Path};
use vor_core::vault::{EntryVersion, RevisionId};
use vor_crypto::addresses::{GenerationId, MemberTag};
use vor_ids::DeviceKey;
use vor_ids::OnionAddress;
use vor_vault::{
    extension::{ExtensionHome, ExtensionNamespace, ExtensionTables},
    generation::GenerationWatch,
};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Backup(#[from] vor_vault::backup::BackupError),
    #[error("file store: {0}")]
    Sql(#[from] rusqlite::Error),
    /// The vault's database did not open for the file layer.
    #[error("file store: {0}")]
    Vault(#[from] vor_vault::VaultError),
    #[error("file store I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid received-copy stage")]
    Receipt,
    #[error("stored key or identifier has the wrong length")]
    KeyLength,
    #[error("shared copy is absent")]
    UnknownCopy,
    #[error("stored file descriptor is invalid")]
    Descriptor,
    #[error("this file store uses an unsupported schema; open it with its original Vor version")]
    Schema,
    #[error("file store lock is poisoned")]
    Poisoned,
    #[error("the file store is closed")]
    Closed,
    #[error("invalid temporary-file journal path")]
    JournalPath,
    #[error("file identity already exists")]
    Collision,
    #[error(transparent)]
    Payload(#[from] crate::payload::PayloadError),
    #[error(transparent)]
    Record(#[from] crate::record::RecordError),
    #[error("file exceeds the supported size")]
    TooLarge,
    #[error("the import was canceled")]
    Canceled,
    #[error("this entry names a file this device holds under different details")]
    Conflicting,
    #[error("the folder holding this file could not be flushed to disk")]
    Unflushed,
    #[error("Vor cannot write into a folder whose path is not valid text")]
    Path,
}

/// A file this peer can serve.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedFile {
    pub(crate) id: SharedFileId,
    pub(crate) key: FileKey,
    pub(crate) facts: FileFacts,
}

impl SharedFile {
    #[must_use]
    pub fn id(&self) -> SharedFileId {
        self.id
    }
    #[must_use]
    pub fn facts(&self) -> &FileFacts {
        &self.facts
    }
}

/// How far a download into this device's storage has come.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Receipt {
    /// Records are arriving into its encrypted copy.
    Partial,
    /// The whole file is durably stored and matches its descriptor.
    Stored,
}

const PARTIAL: u8 = 0;
const STORED: u8 = 1;

impl Receipt {
    fn decode(stage: u8) -> Result<Self, StoreError> {
        match stage {
            PARTIAL => Ok(Self::Partial),
            STORED => Ok(Self::Stored),
            _ => Err(StoreError::Receipt),
        }
    }
    const fn encode(self) -> u8 {
        match self {
            Self::Partial => PARTIAL,
            Self::Stored => STORED,
        }
    }
}

/// One encrypted file in this device's storage, a file it shared or one it
/// received: fixed-size records under the file's own key, with the facts it
/// is verified against. Only the store hands one out.
pub struct CopyData {
    pub(crate) blob: ObjectId,
    pub(crate) objects: std::sync::Arc<dyn ObjectStore>,
    pub(crate) key: FileKey,
    pub(crate) facts: FileFacts,
}
/// A complete encrypted copy, issued only by the store.
pub struct CompleteCopy(pub(crate) CopyData);
/// A received copy that may still be extended.
pub struct PartialCopy(pub(crate) CopyData);

/// A download's private copy as the store holds it: still filling, or
/// stored once its entry committed, which is never written again.
pub enum Received {
    Filling(PartialCopy),
    Stored(CompleteCopy),
}
impl std::ops::Deref for CompleteCopy {
    type Target = CopyData;
    fn deref(&self) -> &CopyData {
        &self.0
    }
}
impl std::ops::Deref for PartialCopy {
    type Target = CopyData;
    fn deref(&self) -> &CopyData {
        &self.0
    }
}

/// A held copy being filled: the stored records of a file this device
/// serves without having shared it, the facts its sharer signed for them,
/// with no key. Only the store hands one out.
pub struct HeldCopy {
    pub(crate) object: FileObject,
    pub(crate) blob: ObjectId,
    pub(crate) objects: std::sync::Arc<dyn ObjectStore>,
}

/// The files a stored vault version holds, as the file layer recorded them
/// when the version was stored, each sharer's signature not yet checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Indexed(Vec<SignedDescriptor>);

impl Indexed {
    /// Every descriptor the version holds, in its own order.
    #[must_use]
    pub fn descriptors(&self) -> &[SignedDescriptor] {
        &self.0
    }

    /// The descriptors, to keep.
    #[must_use]
    pub fn into_descriptors(self) -> Vec<SignedDescriptor> {
        self.0
    }
}

/// Whether a stored copy's entry write has committed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    Pending,
    Committed,
}

/// Whether this member serves the files it downloaded: the per-vault
/// setting "Help share files I've downloaded", off by default.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelpShare {
    Off,
    On,
}

/// What this device serves, decided by its level in the vault and its own
/// setting: the one table every serving decision reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// A member that only reads publishes nothing and serves nothing.
    Reader,
    /// A member that writes serves the files it shared, and the files it
    /// downloaded only while it helps share.
    Writer(HelpShare),
    /// The vault's mailbox serves every file it holds, reading none.
    Mailbox,
}

impl Role {
    /// Whether this device serves the copies of the files it shared.
    #[must_use]
    pub const fn serves_own(self) -> bool {
        matches!(self, Self::Writer(_))
    }

    /// Whether this device holds and serves files it did not share.
    #[must_use]
    pub const fn serves_held(self) -> bool {
        matches!(self, Self::Mailbox | Self::Writer(HelpShare::On))
    }
}

pub(crate) struct ShareStore {
    conn: vor_vault::extension::ExtensionStore,
    journal: vor_vault::extension::ExtensionStore,
    objects: std::sync::Arc<dyn ObjectStore>,
    disk: std::sync::Arc<dyn Disk>,
}

/// The identity and file key of a copy about to be imported, and the
/// temporary names its import tries, drawn from the vault's entropy.
pub struct NewCopy {
    id: SharedFileId,
    key: FileKey,
    names: JournalNames,
}

impl NewCopy {
    /// # Errors
    /// Returns an error if the vault access grant cannot supply fresh entropy.
    pub fn draw(access: &vor_vault::VaultAccess<'_>) -> Result<Self, vor_vault::VaultError> {
        Self::draw_with(|| access.random_array())
    }
    pub(crate) fn draw_with(
        mut draw: impl FnMut() -> Result<[u8; 32], vor_vault::VaultError>,
    ) -> Result<Self, vor_vault::VaultError> {
        Ok(Self {
            id: SharedFileId::new(draw()?),
            key: FileKey::from_bytes(draw()?),
            names: JournalNames::draw_with(draw)?,
        })
    }
}

/// How many temporary names one written file tries before giving up.
const NAMES: usize = 8;

/// The temporary names one written file tries in turn, drawn from the
/// vault's entropy, so a seed replays them.
pub struct JournalNames([[u8; 16]; NAMES]);

impl JournalNames {
    /// # Errors
    /// Returns an error if the vault access grant cannot supply fresh entropy.
    pub fn draw(access: &vor_vault::VaultAccess<'_>) -> Result<Self, vor_vault::VaultError> {
        Self::draw_with(|| access.random_array())
    }
    pub(crate) fn draw_with(
        mut draw: impl FnMut() -> Result<[u8; 32], vor_vault::VaultError>,
    ) -> Result<Self, vor_vault::VaultError> {
        let mut names = [[0; 16]; NAMES];
        for [first, second] in names.as_chunks_mut::<2>().0 {
            let drawn = draw()?;
            let (left, right) = drawn.split_at(16);
            first.copy_from_slice(left);
            second.copy_from_slice(right);
        }
        Ok(Self(names))
    }
    pub(crate) fn tokens(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        self.0.iter().copied()
    }
}

/// A file to encrypt into a new pending copy: its name, its exact size, and
/// the new copy's identity and key.
pub struct Import {
    pub name: FileName,
    pub size: FileSize,
    pub copy: NewCopy,
}

fn key32(bytes: &[u8]) -> Result<[u8; 32], StoreError> {
    bytes.try_into().map_err(|_| StoreError::KeyLength)
}

/// Stored facts, decoded into validated types.
fn decode_facts(
    name: String,
    size: u64,
    sha256: &[u8],
    records: &[u8],
) -> Result<FileFacts, StoreError> {
    Ok(FileFacts::new(
        FileName::new(name)?,
        FileSize::new(size).map_err(|_| StoreError::TooLarge)?,
        FileDigest::new(key32(sha256)?),
        RecordsRoot::from_bytes(key32(records)?),
    ))
}

/// The file layer's namespace of tables in the vault's database.
pub(crate) const NAMESPACE: ExtensionNamespace = match ExtensionNamespace::new("files") {
    Ok(namespace) => namespace,
    Err(_) => panic!("files is a namespace"),
};

/// The file layer's tables. A stored copy, pending or committed, has the
/// same columns, its file key among them. Every change to the copies this
/// device stores, its own committed shares and its downloads, moves the
/// stored generation in the same transaction. `ext_files_held` names each
/// copy this device holds to serve without having shared it, the facts its
/// sharer signed for it, and whether all its records are in.
/// `ext_files_leaves` keeps the digest of every record of each copy this
/// device serves, by the copy's object, which a holder sends before the
/// records.
const TABLES: ExtensionTables = ExtensionTables::new(
    NAMESPACE,
    "CREATE TABLE IF NOT EXISTS ext_files_imports (
        id BLOB PRIMARY KEY CHECK(typeof(id)='blob' AND length(id)=32),
        name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 255),
        size INTEGER NOT NULL CHECK(size BETWEEN 0 AND 281474976710656),
        sha256 BLOB NOT NULL CHECK(typeof(sha256)='blob' AND length(sha256)=32),
        records BLOB NOT NULL CHECK(typeof(records)='blob' AND length(records)=32),
        file_key BLOB NOT NULL CHECK(typeof(file_key)='blob' AND length(file_key)=32)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ext_files_shared_files (
        id BLOB PRIMARY KEY CHECK(typeof(id)='blob' AND length(id)=32),
        name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 255),
        size INTEGER NOT NULL CHECK(size BETWEEN 0 AND 281474976710656),
        sha256 BLOB NOT NULL CHECK(typeof(sha256)='blob' AND length(sha256)=32),
        records BLOB NOT NULL CHECK(typeof(records)='blob' AND length(records)=32),
        file_key BLOB NOT NULL CHECK(typeof(file_key)='blob' AND length(file_key)=32)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ext_files_incoming (
        download BLOB PRIMARY KEY CHECK(typeof(download)='blob' AND length(download)=32),
        id BLOB NOT NULL UNIQUE CHECK(typeof(id)='blob' AND length(id)=32)
    ) WITHOUT ROWID;
    CREATE TRIGGER IF NOT EXISTS ext_files_incoming_removed AFTER DELETE ON ext_files_shared_files
    BEGIN DELETE FROM ext_files_incoming WHERE id = old.id; END;
    CREATE TABLE IF NOT EXISTS ext_files_held (
        id BLOB PRIMARY KEY CHECK(typeof(id)='blob' AND length(id)=32),
        sharer BLOB NOT NULL CHECK(typeof(sharer)='blob' AND length(sharer)=32),
        stored_records INTEGER NOT NULL CHECK(stored_records BETWEEN 16 AND 4294967296),
        records BLOB NOT NULL CHECK(typeof(records)='blob' AND length(records)=32),
        sealed BLOB NOT NULL CHECK(typeof(sealed)='blob' AND length(sealed)=32),
        stored INTEGER NOT NULL CHECK(stored IN (0, 1))
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ext_files_leaves (
        blob BLOB PRIMARY KEY CHECK(typeof(blob)='blob' AND length(blob)=32),
        leaves BLOB NOT NULL CHECK(typeof(leaves)='blob' AND length(leaves) % 32 = 0)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ext_files_download_receipts (
        download BLOB PRIMARY KEY CHECK(typeof(download)='blob' AND length(download)=32),
        statement BLOB NOT NULL CHECK(typeof(statement)='blob'),
        stage INTEGER NOT NULL CHECK(stage IN (0,1))
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ext_files_versions (
        revision BLOB PRIMARY KEY CHECK(typeof(revision)='blob' AND length(revision)=32)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ext_files_carried (
        revision BLOB NOT NULL REFERENCES ext_files_versions(revision) ON DELETE CASCADE,
        position INTEGER NOT NULL CHECK(typeof(position)='integer' AND position >= 0),
        descriptor BLOB NOT NULL CHECK(typeof(descriptor)='blob'),
        PRIMARY KEY (revision, position)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ext_files_requested (
        download BLOB PRIMARY KEY CHECK(typeof(download)='blob' AND length(download)=32)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS ext_files_stored_generation (
        singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
        value INTEGER NOT NULL CHECK(typeof(value)='integer' AND value >= 0)
    );
    INSERT OR IGNORE INTO ext_files_stored_generation VALUES (1, 0);
    CREATE TRIGGER IF NOT EXISTS ext_files_shared_files_added AFTER INSERT ON ext_files_shared_files
        BEGIN UPDATE ext_files_stored_generation SET value = value + 1; END;
    CREATE TRIGGER IF NOT EXISTS ext_files_shared_files_changed AFTER UPDATE ON ext_files_shared_files
        BEGIN UPDATE ext_files_stored_generation SET value = value + 1; END;
    CREATE TRIGGER IF NOT EXISTS ext_files_shared_files_removed AFTER DELETE ON ext_files_shared_files
        BEGIN UPDATE ext_files_stored_generation SET value = value + 1; END;
    CREATE TRIGGER IF NOT EXISTS ext_files_download_receipts_added AFTER INSERT ON ext_files_download_receipts
        BEGIN UPDATE ext_files_stored_generation SET value = value + 1; END;
    CREATE TRIGGER IF NOT EXISTS ext_files_download_receipts_changed AFTER UPDATE ON ext_files_download_receipts
        BEGIN UPDATE ext_files_stored_generation SET value = value + 1; END;
    CREATE TRIGGER IF NOT EXISTS ext_files_download_receipts_removed AFTER DELETE ON ext_files_download_receipts
        BEGIN UPDATE ext_files_stored_generation SET value = value + 1; END;",
);

/// Export temporary paths belong to the local adapter, never the portable vault.
const LOCAL_TABLES: ExtensionTables = ExtensionTables::new(
    NAMESPACE,
    "CREATE TABLE IF NOT EXISTS ext_files_writing (
        path TEXT PRIMARY KEY CHECK(typeof(path)='text')
    ) WITHOUT ROWID;",
);

/// The generation of the copies this device stores: the same generation
/// means the same stored copies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoredGeneration(u64);

impl StoredGeneration {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl ShareStore {
    /// Open the file layer's state in the vault's `home`, its tables
    /// created when missing, its files on `disk`.
    pub(crate) fn open(
        home: &ExtensionHome,
        disk: std::sync::Arc<dyn Disk>,
    ) -> Result<Self, StoreError> {
        let objects = std::sync::Arc::new(VaultObjects::open(home, disk.clone())?);
        Self::open_with_objects(home, disk, objects)
    }

    pub(crate) fn open_with_objects(
        home: &ExtensionHome,
        disk: std::sync::Arc<dyn Disk>,
        objects: std::sync::Arc<dyn ObjectStore>,
    ) -> Result<Self, StoreError> {
        let mut store = Self {
            conn: home.open(TABLES)?,
            journal: home.open_local(LOCAL_TABLES)?,
            objects,
            disk,
        };
        for table in ["ext_files_imports", "ext_files_shared_files"] {
            if store
                .conn
                .prepare(&format!(
                    "SELECT id, name, size, sha256, records, file_key FROM {table} LIMIT 0"
                ))
                .is_err()
            {
                return Err(StoreError::Schema);
            }
        }
        store.recover()?;
        Ok(store)
    }

    pub(crate) fn object_metadata(
        &self,
    ) -> Result<std::collections::BTreeMap<ObjectId, crate::backup::ObjectMetadata>, StoreError>
    {
        use crate::backup::{CaptureKind, ObjectMetadata};
        let mut metadata = std::collections::BTreeMap::new();
        for table in ["ext_files_shared_files", "ext_files_imports"] {
            for id in self.ids(&format!("SELECT id FROM {table}"))? {
                let (facts, key) = self.copy_row(table, id)?.ok_or(StoreError::UnknownCopy)?;
                let incoming = table == "ext_files_imports"
                    && self.conn.query_row(
                        "SELECT EXISTS(SELECT 1 FROM ext_files_incoming WHERE id = ?1)",
                        params![id.as_bytes().as_slice()],
                        |row| row.get::<_, bool>(0),
                    )?;
                let kind = if incoming {
                    CaptureKind::Incoming
                } else {
                    CaptureKind::Complete
                };
                if metadata
                    .insert(Self::blob_id(id), ObjectMetadata { facts, key, kind })
                    .is_some()
                {
                    return Err(StoreError::Conflicting);
                }
            }
        }
        Ok(metadata)
    }

    /// Check every stored copy as `check` asks
    /// ([`crate::backup::verify`]): a complete copy that does not
    /// authenticate in full and match its digest fails the check, and on a
    /// restore an incoming copy is cut to its authenticated prefix.
    pub(crate) fn check_copies(
        &self,
        check: crate::backup::Check,
        cancel: &Cancel,
    ) -> Result<(), StoreError> {
        use crate::backup::{CaptureKind, Check};
        for (blob, metadata) in self.object_metadata()? {
            let incoming = matches!(metadata.kind, CaptureKind::Incoming);
            if incoming && check == Check::Capture {
                continue;
            }
            let authenticated = match self.objects.read(blob, crate::objects::ObjectOffset::ZERO) {
                Ok(mut source) => crate::backup::verify(&mut source, &metadata, cancel)?,
                Err(error) if incoming && error.kind() == std::io::ErrorKind::NotFound => {
                    crate::objects::ObjectLength::ZERO
                }
                Err(error) => return Err(error.into()),
            };
            if incoming {
                self.objects.resume(blob)?.truncate(authenticated)?;
            }
        }
        Ok(())
    }

    /// Every journaled temporary path, as it is stored.
    pub(crate) fn journaled(&self) -> Result<Vec<String>, StoreError> {
        let mut statement = self.journal.prepare("SELECT path FROM ext_files_writing")?;
        let rows = statement.query_map([], |row| row.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Delete what a crash left: each journaled temporary file, then every
    /// file in the store's folders that no row owns. A journaled file whose
    /// folder is missing or unreadable, such as one on a drive that is not
    /// attached, stays journaled until its folder returns. A disk failure on
    /// the way fails the opening and leaves every remaining path journaled,
    /// so the next opening deletes it. A held copy whose records are gone,
    /// as after restoring a backup, which carries none, is forgotten, so
    /// it is fetched again.
    fn recover(&mut self) -> Result<(), StoreError> {
        for encoded in self.journaled()? {
            let journal = JournalPath::decode(&encoded)?;
            let path = journal.as_path();
            let folder = path.parent().map(|parent| self.disk.entry(parent));
            if !matches!(folder, Some(Ok(Some(EntryKind::Directory)))) {
                continue;
            }
            // Vor only ever created a file there.
            if matches!(
                self.disk.entry(path)?,
                Some(EntryKind::File | EntryKind::Other)
            ) {
                remove_blob(self.disk.as_ref(), path)?;
            }
            self.journal.execute(
                "DELETE FROM ext_files_writing WHERE path = ?1",
                params![encoded],
            )?;
        }
        let present: BTreeSet<ObjectId> = self.objects.list()?.into_iter().collect();
        for id in self.ids("SELECT id FROM ext_files_held")? {
            if !present.contains(&Self::held_blob(id)) {
                self.forget_leaves(Self::held_blob(id))?;
                self.conn.execute(
                    "DELETE FROM ext_files_held WHERE id = ?1",
                    params![id.as_bytes().as_slice()],
                )?;
            }
        }
        let mut owned: BTreeSet<ObjectId> = self
            .ids(
                "SELECT id FROM ext_files_imports UNION ALL SELECT id FROM ext_files_shared_files",
            )?
            .into_iter()
            .map(Self::blob_id)
            .collect();
        owned.extend(
            self.ids("SELECT id FROM ext_files_held")?
                .into_iter()
                .map(Self::held_blob),
        );
        self.objects.recover(&owned)?;
        Ok(())
    }

    /// Journal the temporary path of a file about to be created. `false`
    /// when that path is already journaled.
    pub(crate) fn journal(&mut self, path: &JournalPath) -> Result<bool, StoreError> {
        Ok(self.journal.execute(
            "INSERT INTO ext_files_writing(path) VALUES (?1) ON CONFLICT(path) DO NOTHING",
            params![path.encode()?],
        )? == 1)
    }

    /// Forget a journaled temporary path once its file is gone or placed.
    pub(crate) fn unjournal(&mut self, path: &JournalPath) -> Result<(), StoreError> {
        self.journal.execute(
            "DELETE FROM ext_files_writing WHERE path = ?1",
            params![path.encode()?],
        )?;
        Ok(())
    }

    fn blob_id(id: SharedFileId) -> ObjectId {
        ObjectId::new(*id.as_bytes())
    }

    /// Where a held copy of `id` is stored, apart from any copy this device
    /// shared, so a held file can never overwrite one of its own.
    fn held_blob(id: SharedFileId) -> ObjectId {
        let held: [u8; 32] = Sha256::new()
            .chain_update(b"vor.files.held.v1")
            .chain_update(id.as_bytes())
            .finalize()
            .into();
        ObjectId::new(held)
    }

    /// The digest of every record of the copy stored as `blob`, which has
    /// the records `stored` counts. `None` for a copy this device keeps none
    /// for, which it does not serve.
    pub(crate) fn leaves(
        &self,
        blob: ObjectId,
        stored: StoredRecords,
    ) -> Result<Option<RecordLeaves>, StoreError> {
        let leaves: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT leaves FROM ext_files_leaves WHERE blob = ?1",
                params![blob.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(leaves
            .map(|leaves| RecordLeaves::from_bytes(stored, &leaves))
            .transpose()?)
    }

    /// Forget the record digests of the copy stored as `blob`.
    fn forget_leaves(&self, blob: ObjectId) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM ext_files_leaves WHERE blob = ?1",
            params![blob.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    /// The facts and file key of copy `id` in `table`.
    fn copy_row(
        &self,
        table: &str,
        id: SharedFileId,
    ) -> Result<Option<(FileFacts, FileKey)>, StoreError> {
        let row = self
            .conn
            .query_row(
                &format!("SELECT name, size, sha256, records, file_key FROM {table} WHERE id = ?1"),
                params![id.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, u64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        Zeroizing::new(row.get::<_, Vec<u8>>(4)?),
                    ))
                },
            )
            .optional()?;
        row.map(|(name, size, sha256, records, file_key)| {
            Ok((
                decode_facts(name, size, &sha256, &records)?,
                FileKey::from_bytes(key32(&file_key)?),
            ))
        })
        .transpose()
    }

    /// The stage of the copy `descriptor` names, when this store holds exactly
    /// that file. Values are untrusted: an entry naming another file under the
    /// same id names no copy here.
    pub(crate) fn stage(
        &self,
        descriptor: &UnboundDescriptor,
    ) -> Result<Option<Stage>, StoreError> {
        for (table, stage) in [
            ("ext_files_shared_files", Stage::Committed),
            ("ext_files_imports", Stage::Pending),
        ] {
            if let Some((facts, key)) = self.copy_row(table, descriptor.id())? {
                if facts != *descriptor.file() || key != *descriptor.key() {
                    return Err(StoreError::Conflicting);
                }
                return Ok(Some(stage));
            }
        }
        Ok(None)
    }

    /// Record that a current version naming `descriptor` is committed: its
    /// copy is committed, and served from then on while a current version
    /// carries it.
    pub(crate) fn commit(&mut self, descriptor: &OwnDescriptor) -> Result<(), StoreError> {
        let id = *descriptor.id().as_bytes();
        if self.stage(descriptor)?.ok_or(StoreError::UnknownCopy)? == Stage::Pending {
            let tx = self.conn.transaction()?;
            tx.execute(
                "INSERT INTO ext_files_shared_files SELECT * FROM ext_files_imports WHERE id = ?1",
                params![id.as_slice()],
            )?;
            tx.execute(
                "DELETE FROM ext_files_imports WHERE id = ?1",
                params![id.as_slice()],
            )?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Settle what an interrupted share left behind: commit each pending copy
    /// a share in `committed` names, and delete every other pending copy.
    pub(crate) fn settle(&mut self, committed: &[OwnDescriptor]) -> Result<(), StoreError> {
        for id in self.ids(
            "SELECT id FROM ext_files_imports WHERE id NOT IN (SELECT id FROM ext_files_incoming)",
        )? {
            match committed.iter().find(|share| share.id() == id) {
                Some(share) => self.commit(share)?,
                None => self.discard(id)?,
            }
        }
        Ok(())
    }

    fn ids(&self, query: &str) -> Result<Vec<SharedFileId>, StoreError> {
        let mut statement = self.conn.prepare(query)?;
        let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        rows.map(|id| Ok(SharedFileId::new(key32(&id?)?))).collect()
    }

    /// Delete a copy whose entry write did not commit. A committed copy stays.
    pub(crate) fn discard(&mut self, id: SharedFileId) -> Result<(), StoreError> {
        let deleted = self.conn.execute(
            "DELETE FROM ext_files_imports WHERE id = ?1",
            params![id.as_bytes().as_slice()],
        )?;
        if deleted > 0 {
            self.objects.remove(Self::blob_id(id))?;
            self.forget_leaves(Self::blob_id(id))?;
        }
        Ok(())
    }

    /// This device's committed copy of the file it shared that `descriptor` names.
    fn own_copy(&self, descriptor: &UnboundDescriptor) -> Result<Option<CompleteCopy>, StoreError> {
        let Some((facts, key)) = self.copy_row("ext_files_shared_files", descriptor.id())? else {
            return Ok(None);
        };
        if facts != *descriptor.file() || key != *descriptor.key() {
            return Err(StoreError::Conflicting);
        }
        Ok(Some(CompleteCopy(CopyData {
            blob: Self::blob_id(descriptor.id()),
            objects: self.objects.clone(),
            key,
            facts,
        })))
    }

    /// The stored records this device, `device`, serves of `file` as
    /// `role` lets it, and the facts of the file they are: its own
    /// committed copy when it shared the file, otherwise a held copy whose
    /// records are all in. Whether a current version carries exactly those
    /// facts is the gate's one check, made after this one.
    pub(crate) fn served_copy(
        &self,
        device: DeviceKey,
        file: SharedFileId,
        role: Role,
    ) -> Result<Option<ServedCopy>, StoreError> {
        if role.serves_own() {
            if let Some((facts, key)) = self.copy_row("ext_files_shared_files", file)? {
                return Ok(Some(ServedCopy {
                    object: UnboundDescriptor::new(device, file, key, facts).object(),
                    blob: Self::blob_id(file),
                    objects: self.objects.clone(),
                }));
            }
        }
        if !role.serves_held() {
            return Ok(None);
        }
        Ok(self.held(file)?.and_then(|(object, stored)| {
            stored.then(|| ServedCopy {
                object,
                blob: Self::held_blob(file),
                objects: self.objects.clone(),
            })
        }))
    }

    /// The facts of the file this device holds a copy of as `file`, and
    /// whether all its records are in.
    pub(crate) fn held(
        &self,
        file: SharedFileId,
    ) -> Result<Option<(FileObject, bool)>, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT sharer, stored_records, records, sealed, stored FROM ext_files_held
                 WHERE id = ?1",
                params![file.as_bytes().as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, u64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, u8>(4)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(sharer, count, records, sealed, stored)| {
            let object = FileObject::from_columns(
                file,
                (key32(&sharer)?, count, key32(&records)?, key32(&sealed)?),
            )?;
            Ok((object, stored == 1))
        })
        .transpose()
    }

    /// Every file this device holds whole to serve.
    pub(crate) fn held_files(&self) -> Result<BTreeSet<SharedFileId>, StoreError> {
        Ok(self
            .ids("SELECT id FROM ext_files_held WHERE stored = 1")?
            .into_iter()
            .collect())
    }

    /// The facts of every file this device holds whole to serve.
    pub(crate) fn held_objects(&self) -> Result<Vec<FileObject>, StoreError> {
        let mut objects = Vec::new();
        for file in self.held_files()? {
            if let Some((object, true)) = self.held(file)? {
                objects.push(object);
            }
        }
        Ok(objects)
    }

    /// The held copy of the file `object` names that a fetch fills: begun
    /// now when this device holds none. A file this device shared itself is
    /// never held, and a held copy under other facts is another file.
    pub(crate) fn begin_held(&mut self, object: &FileObject) -> Result<HeldCopy, StoreError> {
        let file = object.id();
        if self.copy_row("ext_files_shared_files", file)?.is_some()
            || self.copy_row("ext_files_imports", file)?.is_some()
        {
            return Err(StoreError::Conflicting);
        }
        match self.held(file)? {
            Some((held, _)) if held != *object => return Err(StoreError::Conflicting),
            Some(_) => {}
            None => {
                let (sharer, count, records, sealed) = object.columns();
                self.conn.execute(
                    "INSERT INTO ext_files_held(id, sharer, stored_records, records, sealed, stored)
                     VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                    params![
                        file.as_bytes().as_slice(),
                        sharer.as_slice(),
                        count,
                        records.as_slice(),
                        sealed.as_slice()
                    ],
                )?;
            }
        }
        Ok(HeldCopy {
            object: *object,
            blob: Self::held_blob(file),
            objects: self.objects.clone(),
        })
    }

    /// All the records of the held copy of `file` are in, flushed, with
    /// `leaves` the digest of each: it is served from now on.
    pub(crate) fn held_stored(
        &mut self,
        file: SharedFileId,
        leaves: &RecordLeaves,
    ) -> Result<(), StoreError> {
        let blob = Self::held_blob(file);
        let tx = self.conn.transaction()?;
        if tx.execute(
            "UPDATE ext_files_held SET stored = 1 WHERE id = ?1",
            params![file.as_bytes().as_slice()],
        )? != 1
        {
            return Err(StoreError::UnknownCopy);
        }
        keep_leaves(&tx, blob, leaves)?;
        tx.commit()?;
        Ok(())
    }

    /// Keep the held copies of exactly the files in `kept`, removing the
    /// records of every other one first, so an interrupted cleanup retries.
    pub(crate) fn retain_held(&mut self, kept: &BTreeSet<SharedFileId>) -> Result<(), StoreError> {
        for id in self.ids("SELECT id FROM ext_files_held")? {
            if !kept.contains(&id) {
                self.drop_held(id)?;
            }
        }
        Ok(())
    }

    /// Remove the held copy of `file`, its records first.
    pub(crate) fn drop_held(&mut self, file: SharedFileId) -> Result<(), StoreError> {
        self.objects.remove(Self::held_blob(file))?;
        self.forget_leaves(Self::held_blob(file))?;
        self.conn.execute(
            "DELETE FROM ext_files_held WHERE id = ?1",
            params![file.as_bytes().as_slice()],
        )?;
        Ok(())
    }

    /// The generation of every copy this device stores.
    pub(crate) fn stored_generation(&self) -> Result<StoredGeneration, StoreError> {
        Ok(StoredGeneration(self.conn.query_row(
            "SELECT value FROM ext_files_stored_generation WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?))
    }

    /// The whole file `descriptor` names as this device stores it: its own
    /// committed copy when it shared the file.
    pub(crate) fn stored_copy(
        &self,
        descriptor: &UnboundDescriptor,
    ) -> Result<Option<CompleteCopy>, StoreError> {
        self.own_copy(descriptor)
    }

    pub(crate) fn download_receipt(
        &self,
        descriptor: &UnboundDescriptor,
    ) -> Result<Option<Receipt>, StoreError> {
        let row: Option<(Vec<u8>, u8)> = self
            .conn
            .query_row(
                "SELECT statement,stage FROM ext_files_download_receipts WHERE download=?1",
                params![descriptor.download_id().as_bytes().as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(statement, stage)| {
            if statement != descriptor.statement() {
                return Err(StoreError::Conflicting);
            }
            Receipt::decode(stage)
        })
        .transpose()
    }

    /// Record how far the download of `descriptor` has come.
    pub(crate) fn record_download(
        &mut self,
        descriptor: &UnboundDescriptor,
        receipt: Receipt,
    ) -> Result<(), StoreError> {
        self.download_receipt(descriptor)?;
        self.conn.execute(
            "INSERT INTO ext_files_download_receipts(download,statement,stage) VALUES (?1,?3,?2)
             ON CONFLICT(download) DO UPDATE SET stage=excluded.stage",
            params![
                descriptor.download_id().as_bytes().as_slice(),
                receipt.encode(),
                descriptor.statement()
            ],
        )?;
        Ok(())
    }

    /// Remove the partial copy `id`: its rows, the file key among them, in
    /// one transaction, then its encrypted records. Records left by a crash
    /// or a disk failure between the two belong to no row, and the next
    /// opening of the store deletes them. A committed copy is no partial
    /// and stays.
    pub(crate) fn abort_incoming(&mut self, id: SharedFileId) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let partial = tx.execute(
            "DELETE FROM ext_files_imports WHERE id=?1 AND id IN (SELECT id FROM ext_files_incoming)",
            params![id.as_bytes().as_slice()],
        )? > 0;
        if partial {
            tx.execute(
                "DELETE FROM ext_files_incoming WHERE id=?1",
                params![id.as_bytes().as_slice()],
            )?;
        }
        tx.commit()?;
        if partial {
            self.objects.remove(Self::blob_id(id))?;
        }
        Ok(())
    }

    /// The person canceled `download`: remove the partial copy it fills in
    /// this store, as [`Self::abort_incoming`] does. A download that
    /// finished, or never began here, leaves nothing to remove.
    pub(crate) fn discard_incoming(&mut self, download: DownloadId) -> Result<(), StoreError> {
        let id: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT id FROM ext_files_incoming WHERE download = ?1",
                params![download.0.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match id {
            Some(id) => self.abort_incoming(SharedFileId::new(key32(&id)?)),
            None => Ok(()),
        }
    }

    /// The private copy a download of `descriptor` fills, under the file's
    /// own key from the descriptor, so it holds the very records every
    /// holder serves. A download begun before keeps its copy, still filling
    /// or stored once its entry committed; a fresh one takes the id `fresh`.
    pub(crate) fn begin_incoming(
        &mut self,
        descriptor: &UnboundDescriptor,
        fresh: SharedFileId,
    ) -> Result<(SharedFileId, Received), StoreError> {
        let download = descriptor.download_id();
        let facts = descriptor.file();
        let tx = self.conn.transaction()?;
        let held: Option<Vec<u8>> = tx
            .query_row(
                "SELECT id FROM ext_files_incoming WHERE download = ?1",
                params![download.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let id = if let Some(held) = held {
            SharedFileId::new(key32(&held)?)
        } else {
            record_import(&tx, fresh, facts, descriptor.key())?;
            tx.execute(
                "INSERT INTO ext_files_incoming(download,id) VALUES (?1,?2)",
                params![download.as_bytes().as_slice(), fresh.as_bytes().as_slice()],
            )?;
            fresh
        };
        let (name, size, digest, records, key): (
            String,
            u64,
            Vec<u8>,
            Vec<u8>,
            Zeroizing<Vec<u8>>,
        ) = tx.query_row(
            "SELECT name,size,sha256,records,file_key FROM ext_files_imports WHERE id=?1
                 UNION ALL SELECT name,size,sha256,records,file_key FROM ext_files_shared_files
                 WHERE id=?1",
            params![id.as_bytes().as_slice()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    Zeroizing::new(r.get(4)?),
                ))
            },
        )?;
        if decode_facts(name, size, &digest, &records)? != *facts
            || key.as_slice() != descriptor.key().as_bytes().as_slice()
        {
            return Err(StoreError::Conflicting);
        }
        let stored: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM ext_files_shared_files WHERE id = ?1)",
            params![id.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        tx.commit()?;
        let copy = CopyData {
            blob: Self::blob_id(id),
            objects: self.objects.clone(),
            key: descriptor.key().clone(),
            facts: facts.clone(),
        };
        Ok((
            id,
            if stored {
                Received::Stored(CompleteCopy(copy))
            } else {
                Received::Filling(PartialCopy(copy))
            },
        ))
    }

    /// Record the private copy `download` fills stored, as the entry write
    /// that stores a finished download does.
    #[cfg(feature = "test-utils")]
    pub(crate) fn store_received(&mut self, download: DownloadId) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let moved = tx.execute(
            "INSERT INTO ext_files_shared_files SELECT * FROM ext_files_imports
             WHERE id = (SELECT id FROM ext_files_incoming WHERE download = ?1)",
            params![download.as_bytes().as_slice()],
        )?;
        if moved != 1 {
            return Err(StoreError::UnknownCopy);
        }
        tx.execute(
            "DELETE FROM ext_files_imports
             WHERE id = (SELECT id FROM ext_files_incoming WHERE download = ?1)",
            params![download.as_bytes().as_slice()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The person asked for `download`: it is kept until it is stored, the
    /// person cancels it, or its file is gone.
    pub(crate) fn request(&mut self, download: DownloadId) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT OR IGNORE INTO ext_files_requested(download) VALUES (?1)",
            params![download.0.as_slice()],
        )?;
        Ok(())
    }

    /// `download` is no longer asked for.
    pub(crate) fn unrequest(&mut self, download: DownloadId) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM ext_files_requested WHERE download = ?1",
            params![download.0.as_slice()],
        )?;
        Ok(())
    }

    /// Remove unreferenced bytes first, so an interrupted cleanup retries.
    /// Shared metadata stays to recognize a file this device shared.
    pub(crate) fn cleanup(
        &mut self,
        retained: &BTreeSet<SharedFileId>,
        private: bool,
    ) -> Result<(), StoreError> {
        for id in self.ids("SELECT id FROM ext_files_shared_files")? {
            if !retained.contains(&id) {
                self.objects.remove(Self::blob_id(id))?;
                self.forget_leaves(Self::blob_id(id))?;
                if private {
                    self.conn.execute(
                        "DELETE FROM ext_files_shared_files WHERE id = ?1",
                        params![id.as_bytes().as_slice()],
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Every download the person asked for and that is still to finish.
    pub(crate) fn requested(&self) -> Result<BTreeSet<DownloadId>, StoreError> {
        let mut statement = self
            .conn
            .prepare("SELECT download FROM ext_files_requested")?;
        let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        rows.map(|row| {
            let bytes = row?;
            <[u8; 32]>::try_from(bytes.as_slice())
                .map(DownloadId)
                .map_err(|_| StoreError::KeyLength)
        })
        .collect()
    }

    /// Record what the stored version `entry` holds.
    pub(crate) fn index(&mut self, entry: &EntryVersion) -> Result<(), StoreError> {
        let content = VersionContent::of(entry);
        if matches!(content, VersionContent::Deleted) {
            return Ok(());
        }
        let revision = entry.revision();
        let tx = self.conn.transaction()?;
        let added = tx.execute(
            "INSERT INTO ext_files_versions(revision) VALUES (?1) ON CONFLICT(revision) DO NOTHING",
            params![revision.as_bytes().as_slice()],
        )?;
        if added == 1 {
            for (position, descriptor) in (0_u64..).zip(content.descriptors()) {
                tx.execute(
                    "INSERT INTO ext_files_carried(revision, position, descriptor) VALUES (?1, ?2, ?3)",
                    params![revision.as_bytes().as_slice(), position, descriptor.encode()?],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// What the stored version `revision` holds, as recorded when it was
    /// stored. `None` for a version not recorded.
    pub(crate) fn indexed(&self, revision: RevisionId) -> Result<Option<Indexed>, StoreError> {
        let recorded = self
            .conn
            .query_row(
                "SELECT 1 FROM ext_files_versions WHERE revision = ?1",
                params![revision.as_bytes().as_slice()],
                |_| Ok(()),
            )
            .optional()?;
        if recorded.is_none() {
            return Ok(None);
        }
        let mut statement = self.conn.prepare(
            "SELECT descriptor FROM ext_files_carried WHERE revision = ?1 ORDER BY position",
        )?;
        let rows = statement.query_map(params![revision.as_bytes().as_slice()], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        rows.map(|row| SignedDescriptor::parse(&row?).map_err(|_| StoreError::Descriptor))
            .collect::<Result<Vec<_>, _>>()
            .map(|found| Some(Indexed(found)))
    }

    /// Keep the records of exactly the versions in `current`.
    pub(crate) fn retain_versions(
        &mut self,
        current: &BTreeSet<RevisionId>,
    ) -> Result<(), StoreError> {
        let recorded: Vec<Vec<u8>> = {
            let mut statement = self
                .conn
                .prepare("SELECT revision FROM ext_files_versions")?;
            let rows = statement.query_map([], |row| row.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        let tx = self.conn.transaction()?;
        for revision in recorded {
            if !current.contains(&RevisionId::from_bytes(key32(&revision)?)) {
                tx.execute(
                    "DELETE FROM ext_files_carried WHERE revision = ?1",
                    params![revision],
                )?;
                tx.execute(
                    "DELETE FROM ext_files_versions WHERE revision = ?1",
                    params![revision],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

/// Record an imported copy, pending until its entry write commits.
fn record_import(
    tx: &vor_vault::extension::ExtensionTransaction<'_>,
    id: SharedFileId,
    facts: &FileFacts,
    file_key: &FileKey,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO ext_files_imports(id, name, size, sha256, records, file_key)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id.as_bytes().as_slice(),
            facts.name().as_str(),
            facts.size().get(),
            facts.sha256().as_slice(),
            facts.records().as_bytes().as_slice(),
            file_key.as_bytes().as_slice()
        ],
    )?;
    Ok(())
}

/// Keep `leaves`, the digest of every record of the copy stored as `blob`,
/// which a holder sends before the records it serves.
fn keep_leaves(
    tx: &vor_vault::extension::ExtensionTransaction<'_>,
    blob: ObjectId,
    leaves: &RecordLeaves,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT OR REPLACE INTO ext_files_leaves(blob, leaves) VALUES (?1, ?2)",
        params![blob.as_bytes().as_slice(), leaves.as_bytes()],
    )?;
    Ok(())
}

fn remove_blob(disk: &dyn Disk, path: &Path) -> Result<(), StoreError> {
    match disk.remove(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

fn read_full(input: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

#[derive(Debug, thiserror::Error)]
pub enum ViewError {
    #[error(transparent)]
    Local(#[from] vor_vault::local::LocalVaultError),
    #[error(transparent)]
    Vault(#[from] vor_vault::VaultError),
    #[error("device is not a current member")]
    NotMember,
    #[error("download request is not tagged by a current member for this holder")]
    Tag,
    #[error("current member has no serving address")]
    NoAddress,
    #[error("vault view lock is poisoned")]
    Poisoned,
}

/// The unlocked vault as the file layer sees it at the moment of asking:
/// its roster, the one current-entry check, this device's serving role,
/// its extension-signature check, and its provider's entropy, which
/// simulations control. The gate asks at every admission and before every
/// record, so a removal, a file no current version carries any more, or a
/// setting turned off takes effect however the vault learned of it.
#[async_trait::async_trait]
pub trait VaultView: Send + Sync {
    /// `Ok` when `device` is a current member.
    async fn member(&self, device: DeviceKey) -> Result<(), ViewError>;
    /// This device's member tag over `message`, in its current address
    /// generation, and that generation.
    async fn member_tag(&self, message: &[u8]) -> Result<(GenerationId, MemberTag), ViewError>;
    /// The vault's membership generation, when `tag` is a current
    /// member's over `message` in this device's current address
    /// generation, `generation`: checked together, in one read
    /// ([`vor_vault::VaultAccess::verify_member_tag`]).
    async fn verify_member_tag(
        &self,
        generation: GenerationId,
        message: &[u8],
        tag: &MemberTag,
    ) -> Result<GenerationWatch, ViewError>;
    /// Whether a current version carries exactly `file`, as its sharer
    /// signed it: the one current-entry check every holder makes before it
    /// serves a file ([`crate::transfer::carries_current`]).
    async fn carries_current(&self, file: &FileObject) -> Result<bool, ViewError>;
    /// What this device serves now, from its level and its own setting.
    async fn role(&self) -> Result<Role, ViewError>;
    /// Where current member `device` serves its files now, and this
    /// device's discovery secret to find it with.
    async fn route_to(&self, device: DeviceKey) -> Result<Route, ViewError>;
    /// Fresh entropy from the vault's provider.
    async fn entropy(&self) -> Result<Zeroizing<[u8; 32]>, ViewError>;
}

/// How this device reaches a member's file port: the member's address, and
/// this device's discovery secret, which the member's service may require.
pub struct Route {
    pub address: OnionAddress,
    pub discovery: vor_crypto::onion::DiscoverySecret,
}

/// A device's serving role from its level in the vault and its "Help
/// share files I've downloaded" setting `help`: the one place a level and
/// the setting become a role.
#[must_use]
pub fn role_of(level: vor_core::vault::AccessLevel, help: vor_vault::Switch) -> Role {
    use vor_core::vault::{AccessLevel, MemberAccess};
    match level {
        AccessLevel::Member(MemberAccess::Mailbox) => Role::Mailbox,
        level if level.writes() => Role::Writer(match help {
            vor_vault::Switch::On => HelpShare::On,
            vor_vault::Switch::Off => HelpShare::Off,
        }),
        AccessLevel::Admin | AccessLevel::Member(_) => Role::Reader,
    }
}

/// The unlocked vault. A locked vault, or one this device no longer has
/// access to, admits nobody and provides nothing.
#[async_trait::async_trait]
impl VaultView for tokio::sync::Mutex<vor_vault::local::LocalVault> {
    async fn member(&self, device: DeviceKey) -> Result<(), ViewError> {
        let local = self.lock().await;
        let access = local
            .view()
            .member()
            .ok_or(vor_vault::local::LocalVaultError::SessionExpired)?
            .access()?;
        if !access.is_member(device) {
            return Err(ViewError::NotMember);
        }
        Ok(())
    }

    async fn member_tag(&self, message: &[u8]) -> Result<(GenerationId, MemberTag), ViewError> {
        let local = self.lock().await;
        let access = local
            .view()
            .member()
            .ok_or(vor_vault::local::LocalVaultError::SessionExpired)?
            .access()?;
        Ok(access.member_tag(crate::PURPOSE, message)?)
    }

    async fn verify_member_tag(
        &self,
        generation: GenerationId,
        message: &[u8],
        tag: &MemberTag,
    ) -> Result<GenerationWatch, ViewError> {
        let local = self.lock().await;
        let access = local
            .view()
            .member()
            .ok_or(vor_vault::local::LocalVaultError::SessionExpired)?
            .access()?;
        access
            .verify_member_tag(crate::PURPOSE, generation, message, tag)
            .map_err(|_| ViewError::Tag)
    }

    async fn carries_current(&self, file: &FileObject) -> Result<bool, ViewError> {
        let local = self.lock().await;
        let access = local
            .view()
            .member()
            .ok_or(vor_vault::local::LocalVaultError::SessionExpired)?
            .access()?;
        Ok(crate::transfer::carries_current(&access, file)?)
    }

    async fn role(&self) -> Result<Role, ViewError> {
        let local = self.lock().await;
        let level = local
            .view()
            .member()
            .ok_or(vor_vault::local::LocalVaultError::SessionExpired)?
            .access()?
            .level()?;
        Ok(role_of(level, local.toggle(vor_vault::Toggle::HelpShare)?))
    }

    async fn entropy(&self) -> Result<Zeroizing<[u8; 32]>, ViewError> {
        let local = self.lock().await;
        let access = local
            .view()
            .member()
            .ok_or(vor_vault::local::LocalVaultError::SessionExpired)?
            .access()?;
        access
            .random_array()
            .map(Zeroizing::new)
            .map_err(ViewError::from)
    }

    async fn route_to(&self, device: DeviceKey) -> Result<Route, ViewError> {
        let local = self.lock().await;
        let access = local
            .view()
            .member()
            .ok_or(vor_vault::local::LocalVaultError::SessionExpired)?
            .access()?;
        Ok(Route {
            address: access.address_of(device)?.ok_or(ViewError::NoAddress)?,
            discovery: access.discovery().clone(),
        })
    }
}

/// The store with the vault's roster, current entries and identity, as
/// the transfer's gatekeeper: the one way a download is admitted, whoever
/// holds the file. Storage failures deny access.
///
/// Lock order, outermost first: the application's command lock, the vault
/// lock, a file job's step lock ([`Cancel`]), then this store lock. The store
/// lock is innermost: it is held for one SQLite transaction or the removal
/// of one file, never while reading, encrypting, or flushing a whole file,
/// or for any network I/O, and nothing else is locked while it is held. So
/// every long file operation runs outside [`ShareStore`], whose methods are
/// all short bookkeeping; [`StoreGate::import`] takes the store only to
/// journal, record, and discard, and the vault view is asked with the store
/// unlocked.
pub struct StoreGate {
    store: vor_vault::extension::Kept<OpenStore>,
    lifetime: Cancel,
    /// Where imported copies are placed, fixed when the store opens.
    objects: std::sync::Arc<dyn ObjectStore>,
    device: DeviceKey,
    vault: std::sync::Arc<dyn VaultView>,
    /// The separate filesystem port for imports and explicit plaintext exports.
    disk: std::sync::Arc<dyn Disk>,
}

/// The store, its connections and the key its file names derive from,
/// kept while the vault that opened it stays unlocked: the vault's lock, or
/// [`StoreGate::close`], drops it, and ends the store's lifetime with it.
struct OpenStore {
    store: ShareStore,
    lifetime: Cancel,
}

impl Drop for OpenStore {
    fn drop(&mut self) {
        self.lifetime.cancel();
    }
}

impl StoreGate {
    #[cfg(feature = "test-utils")]
    pub(crate) fn device(&self) -> DeviceKey {
        self.device
    }
    /// Open the file state in the vault's `home`, for this device `device`
    /// of the vault `vault`, its files on `disk`.
    ///
    /// # Errors
    /// Returns an error if the vault lease ended, the storage schema cannot
    /// be opened, or startup recovery fails.
    pub fn open(
        home: &ExtensionHome,
        device: DeviceKey,
        vault: std::sync::Arc<dyn VaultView>,
        disk: std::sync::Arc<dyn Disk>,
    ) -> Result<Self, StoreError> {
        let store = ShareStore::open(home, disk.clone())?;
        Self::from_store(home, store, device, vault, disk)
    }

    /// Open metadata against a supplied ciphertext backend; no key is passed to it.
    ///
    /// # Errors
    /// Returns an error if the vault lease ended, metadata cannot be opened,
    /// or recovery through the supplied object backend fails.
    pub fn open_with_objects(
        home: &ExtensionHome,
        device: DeviceKey,
        vault: std::sync::Arc<dyn VaultView>,
        disk: std::sync::Arc<dyn Disk>,
        objects: std::sync::Arc<dyn ObjectStore>,
    ) -> Result<Self, StoreError> {
        let store = ShareStore::open_with_objects(home, disk.clone(), objects)?;
        Self::from_store(home, store, device, vault, disk)
    }

    fn from_store(
        home: &ExtensionHome,
        store: ShareStore,
        device: DeviceKey,
        vault: std::sync::Arc<dyn VaultView>,
        disk: std::sync::Arc<dyn Disk>,
    ) -> Result<Self, StoreError> {
        let lifetime = Cancel::default();
        Ok(Self {
            objects: store.objects.clone(),
            store: home.keep(OpenStore {
                store,
                lifetime: lifetime.clone(),
            })?,
            lifetime,
            device,
            vault,
            disk,
        })
    }

    /// Reserve one incoming private copy and open its write-only lease.
    /// Entropy remains inside the issuing store; the copy keeps the
    /// records under the file's own key from `descriptor`.
    ///
    /// # Errors
    /// Returns an error if entropy or the store lease is unavailable, copy
    /// metadata conflicts, or opening, authenticating, repairing, or checking
    /// capacity for the incoming copy fails.
    pub fn incoming(
        self: &std::sync::Arc<Self>,
        access: &vor_vault::VaultAccess<'_>,
        descriptor: &UnboundDescriptor,
    ) -> Result<crate::incoming::IncomingCopy, crate::transfer::TransferError> {
        let fresh = SharedFileId::new(access.random_array().map_err(StoreError::from)?);
        let (id, copy) = self.with_store(|store| store.begin_incoming(descriptor, fresh))??;
        let own = UnboundDescriptor::new(
            self.device,
            id,
            descriptor.key().clone(),
            descriptor.file().clone(),
        );
        Ok(crate::incoming::IncomingCopy::new(
            crate::transfer::Partial::resume(copy, self.lifetime.clone())?,
            OwnDescriptor::bind(own, self.device).map_err(StoreError::from)?,
            self.lifetime.clone(),
            std::sync::Arc::downgrade(self),
        ))
    }

    /// The held copy of the file `object` names, open for a fetch to fill:
    /// blind on the mailbox, under `key` on a member that helps share.
    pub(crate) fn held_partial(
        self: &std::sync::Arc<Self>,
        object: &FileObject,
        check: crate::held::Check,
        cancel: &Cancel,
    ) -> Result<crate::held::HeldPartial, crate::transfer::TransferError> {
        let copy = self.with_store(|store| store.begin_held(object))??;
        crate::held::HeldPartial::open(copy, check, cancel.clone(), std::sync::Arc::downgrade(self))
    }

    /// The file system this file state's files are on.
    pub(crate) fn disk(&self) -> &std::sync::Arc<dyn Disk> {
        &self.disk
    }

    /// `Ok` when `device` is a current member.
    pub(crate) async fn member(&self, device: DeviceKey) -> Result<(), ViewError> {
        self.vault.member(device).await
    }

    /// This device's member tag over `message`, in its current address
    /// generation.
    pub(crate) async fn member_tag(&self, message: &[u8]) -> Result<Tagged, ViewError> {
        let (generation, tag) = self.vault.member_tag(message).await?;
        Ok(Tagged::new(generation, tag))
    }

    /// Where current member `device` serves its files now.
    pub(crate) async fn route_to(&self, device: DeviceKey) -> Result<Route, ViewError> {
        self.vault.route_to(device).await
    }

    /// Fresh entropy from the vault's provider.
    pub(crate) async fn entropy(&self) -> Result<Zeroizing<[u8; 32]>, ViewError> {
        self.vault.entropy().await
    }

    /// What this device serves now.
    pub(crate) async fn role(&self) -> Result<Role, ViewError> {
        self.vault.role().await
    }

    /// The one serving decision every holder makes, the sharer, a member
    /// that helps share and the mailbox alike: this device serves `file`
    /// now as its role lets it, and a current version carries exactly the
    /// facts of its copy, as their sharer signed them.
    async fn serving(&self, file: SharedFileId) -> Option<ServedCopy> {
        let role = self.vault.role().await.ok()?;
        let copy = self
            .with_store(|store| store.served_copy(self.device, file, role))
            .ok()
            .and_then(Result::ok)
            .flatten()?;
        matches!(self.vault.carries_current(&copy.object).await, Ok(true)).then_some(copy)
    }

    /// Run one short bookkeeping step under the store lock.
    pub(crate) fn with_store<T>(
        &self,
        operate: impl FnOnce(&mut ShareStore) -> T,
    ) -> Result<T, StoreError> {
        use vor_vault::extension::KeptError;
        self.store
            .with(|open| operate(&mut open.store))
            .map_err(|error| match error {
                KeptError::Revoked => StoreError::Closed,
                KeptError::Poisoned => StoreError::Poisoned,
            })
    }

    /// Capture the vault's database, the records of every stored copy
    /// inside it, once every complete copy checks.
    pub(crate) fn snapshot_storage(
        &self,
        vault: &vor_vault::Vault,
        directory: &vor_fs::StorageDir,
        name: vor_fs::FileName<'_>,
        cancel: &Cancel,
    ) -> Result<(), StoreError> {
        self.with_store(|store| {
            store.check_copies(crate::backup::Check::Capture, cancel)?;
            store.conn.snapshot_vault(vault, directory, name)?;
            Ok(())
        })?
    }

    /// Close the store's connection now, whoever still holds this gate, as
    /// the vault's lock does: every later step fails with
    /// [`StoreError::Closed`].
    pub fn close(&self) {
        self.store.revoke();
    }

    /// Encrypt exactly `file.size` bytes of `input` into a pending copy
    /// under the new copy's file key, the one encryption the file ever
    /// has. Input that ends early or continues past `size` is rejected, so
    /// a file modified during import is never shared. Reading, encrypting,
    /// and flushing hold no lock, and stop before the next record once
    /// `cancel` is canceled. The copy is placed and recorded only once its
    /// file and folder are flushed, as one step of `cancel`.
    ///
    /// # Errors
    /// Returns an error for cancellation, exhausted staging names, source length
    /// mismatch, encryption or storage failure, identity collision, or
    /// unconfirmed durability. A failed metadata commit attempts to remove
    /// the newly published object.
    pub fn import(
        &self,
        input: &mut impl Read,
        file: Import,
        cancel: &Cancel,
        report: Report<'_>,
    ) -> Result<SharedFile, StoreError> {
        let Import {
            name,
            size,
            copy: NewCopy { id, key, names },
        } = file;
        let destination = ShareStore::blob_id(id);
        let layout = Layout::new(size);
        let mut writing = None;
        for token in names.tokens() {
            match self.objects.stage(StageId::from_bytes(token)) {
                Ok(stage) => {
                    writing = Some(stage);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut writing =
            writing.ok_or_else(|| StoreError::Io(std::io::ErrorKind::AlreadyExists.into()))?;
        let mut hash = Sha256::new();
        let mut leaves = RecordLeaves::new();
        let mut chunk = Zeroizing::new(vec![0u8; CHUNK_BYTES]);
        report(Progress::after(layout.stored(), RecordCount::ZERO));
        for slot in layout.slots() {
            if cancel.is_canceled() {
                return Err(StoreError::Canceled);
            }
            let expected = slot.length();
            if read_full(input, &mut chunk[..expected])? != expected {
                return Err(StoreError::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
            hash.update(&chunk[..expected]);
            let record = key
                .seal(slot.chunk(&chunk[..expected])?)
                .map_err(StoreError::Record)?;
            leaves.push(slot.index(), &record)?;
            writing.append(&record)?;
            report(Progress::after(layout.stored(), slot.index().through()));
        }
        if read_full(input, &mut chunk[..1])? != 0 {
            return Err(StoreError::Io(std::io::ErrorKind::InvalidData.into()));
        }
        let prepared = writing.flush()?;
        let records = leaves
            .root(layout.stored())
            .ok_or(StoreError::Record(crate::record::RecordError::Index))?;
        let facts = FileFacts::new(name, size, FileDigest::new(hash.finalize().into()), records);
        cancel
            .proceed(|| {
                let durability = prepared.publish(destination).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::AlreadyExists {
                        StoreError::Collision
                    } else {
                        StoreError::Io(error)
                    }
                })?;
                let recorded = match durability {
                    Durability::Durable => self
                        .with_store(|store| {
                            let tx = store.conn.transaction()?;
                            record_import(&tx, id, &facts, &key)?;
                            keep_leaves(&tx, destination, &leaves)?;
                            tx.commit()?;
                            Ok::<_, StoreError>(())
                        })
                        .and_then(|result| result),
                    Durability::Unconfirmed => Err(StoreError::Unflushed),
                };
                recorded.or_else(|error| {
                    self.objects.remove(destination)?;
                    Err(error)
                })
            })
            .ok_or(StoreError::Canceled)??;
        Ok(SharedFile { id, key, facts })
    }
}

#[async_trait::async_trait]
impl Gatekeeper for StoreGate {
    /// A request is refused silently unless a current member tagged it
    /// for this holder. That member, whoever it is, is told plainly when
    /// this device does not serve the file now, from the record it resumes
    /// at.
    async fn authorize(&self, request: &UnverifiedRequest) -> Admission {
        let Ok(membership) = self
            .vault
            .verify_member_tag(
                request.generation(),
                &request.statement(self.device),
                request.tag(),
            )
            .await
        else {
            return Admission::Refused;
        };
        let Some(copy) = self.serving(request.file()).await else {
            return Admission::Absent(membership);
        };
        if copy.stored().index(request.from()).is_err() {
            return Admission::Refused;
        }
        let Some(tree) = self
            .with_store(|store| store.leaves(copy.blob, copy.stored()))
            .ok()
            .and_then(Result::ok)
            .flatten()
            .and_then(|leaves| leaves.into_tree(copy.stored()))
            .filter(|tree| tree.root() == copy.object.records())
        else {
            return Admission::Absent(membership);
        };
        Admission::Admitted(Box::new(Authorized {
            copy,
            from: request.from(),
            membership,
            tree,
        }))
    }

    /// The requester's membership is the generation it was admitted at,
    /// which the stream checks before every write: only a removal starts a
    /// generation.
    async fn still_valid(&self, authorized: &Authorized) -> bool {
        self.serving(authorized.copy.object.id())
            .await
            .is_some_and(|copy| copy.blob == authorized.copy.blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Ciphertext, RECORD_BYTES};
    use std::path::PathBuf;

    fn system() -> std::sync::Arc<dyn Disk> {
        std::sync::Arc::new(crate::transfer::SystemDisk)
    }

    /// Draws `[seed, seed + 1, ...]`, one byte value per 32-byte draw.
    fn counting(seed: u8) -> impl FnMut() -> Result<[u8; 32], vor_vault::VaultError> {
        let mut next = seed;
        move || {
            let drawn = [next; 32];
            next = next.wrapping_add(1);
            Ok(drawn)
        }
    }

    #[test]
    fn a_seed_replays_every_temporary_name_a_new_copy_tries() {
        let tokens = |seed| -> Vec<[u8; 16]> {
            NewCopy::draw_with(counting(seed))
                .unwrap()
                .names
                .tokens()
                .collect()
        };
        assert_eq!(tokens(7), tokens(7));
        assert_ne!(tokens(7), tokens(8));
        let names = tokens(7);
        assert_eq!(names.len(), NAMES);
        // The copy's identity and key come first; the names follow them.
        assert_eq!(names[0], [9; 16]);
        assert_eq!(names[NAMES - 1], [12; 16]);
        let mut distinct = names.clone();
        distinct.dedup();
        assert_eq!(distinct.len(), NAMES / 2, "each draw names two attempts");
        assert_eq!(
            JournalNames::draw_with(counting(3))
                .unwrap()
                .tokens()
                .collect::<Vec<_>>(),
            JournalNames::draw_with(counting(3))
                .unwrap()
                .tokens()
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_older_copy_schema_is_refused_before_recovery() {
        let directory = vor_test_fixtures::vault_directory();
        let home = vor_test_fixtures::extension_home(directory.path(), 21);
        let old = home
            .open(ExtensionTables::new(
                NAMESPACE,
                "CREATE TABLE ext_files_imports (
                id BLOB PRIMARY KEY, name TEXT, size INTEGER, sha256 BLOB, blob_key BLOB
            ) WITHOUT ROWID;",
            ))
            .unwrap();
        drop(old);
        assert!(matches!(
            ShareStore::open(&home, system()),
            Err(StoreError::Schema)
        ));
    }

    /// Each level and setting serves exactly what the role table says: a
    /// reader nothing, a writer its own files and, helping share, what it
    /// downloaded, and the mailbox what it holds.
    #[test]
    fn only_writers_and_the_mailbox_serve_and_helping_share_is_off_until_turned_on() {
        use vor_core::vault::{AccessLevel, MemberAccess};
        use vor_vault::Switch;
        for help in [Switch::Off, Switch::On] {
            let reader = role_of(AccessLevel::Member(MemberAccess::ReadOnly), help);
            assert_eq!(reader, Role::Reader);
            assert!(!reader.serves_own() && !reader.serves_held());
            let mailbox = role_of(AccessLevel::Member(MemberAccess::Mailbox), help);
            assert!(!mailbox.serves_own() && mailbox.serves_held());
            for level in [
                AccessLevel::Admin,
                AccessLevel::Member(MemberAccess::ReadWrite),
                AccessLevel::Member(MemberAccess::Contributor),
            ] {
                let writer = role_of(level, help);
                assert!(writer.serves_own());
                assert_eq!(writer.serves_held(), help == Switch::On, "{level:?}");
            }
        }
    }

    #[test]
    fn a_held_copy_never_shares_a_name_with_a_copy_this_device_shared() {
        let id = SharedFileId::new([5; 32]);
        assert_ne!(ShareStore::blob_id(id), ShareStore::held_blob(id));
    }

    /// A held copy whose records are gone, as after a restore, is forgotten
    /// when file state opens, and a held copy of a file this device shared
    /// is refused.
    #[test]
    fn a_held_copy_without_its_records_is_forgotten_and_an_own_file_is_never_held() {
        let dir = vor_test_fixtures::vault_directory();
        let home = vor_test_fixtures::extension_home(dir.path(), 33);
        let mut store = ShareStore::open(&home, system()).unwrap();
        let size = FileSize::new(3).unwrap();
        let file = |id: u8| {
            UnboundDescriptor::new(
                vor_test_fixtures::clock::fixture_device(5),
                SharedFileId::new([id; 32]),
                FileKey::from_bytes([9; 32]),
                FileFacts::new(
                    FileName::new("own.txt".into()).unwrap(),
                    size,
                    FileDigest::new([8; 32]),
                    RecordsRoot::from_bytes([4; 32]),
                ),
            )
        };
        let held = file(6).object();
        store.begin_held(&held).unwrap();
        store.held_stored(held.id(), &RecordLeaves::new()).unwrap();
        assert_eq!(store.held(held.id()).unwrap(), Some((held, true)));
        drop(store);
        let mut store = ShareStore::open(&home, system()).unwrap();
        assert_eq!(store.held(held.id()).unwrap(), None);
        let own = file(7);
        let tx = store.conn.transaction().unwrap();
        record_import(&tx, own.id(), own.file(), own.key()).unwrap();
        tx.commit().unwrap();
        assert!(matches!(
            store.begin_held(&own.object()),
            Err(StoreError::Conflicting)
        ));
    }

    #[test]
    fn backup_requires_complete_imports_but_allows_unstarted_incoming_copies() {
        use crate::backup::Check;
        let cancel = Cancel::default();
        let dir = vor_test_fixtures::vault_directory();
        let home = vor_test_fixtures::extension_home(dir.path(), 31);
        let mut store = ShareStore::open(&home, system()).unwrap();
        let facts = FileFacts::new(
            FileName::new("attachment.txt".into()).unwrap(),
            FileSize::new(6).unwrap(),
            FileDigest::new(Sha256::digest(b"secret").into()),
            RecordsRoot::from_bytes([3; 32]),
        );
        let id = SharedFileId::new([31; 32]);
        let key = FileKey::from_bytes([32; 32]);
        let tx = store.conn.transaction().unwrap();
        record_import(&tx, id, &facts, &key).unwrap();
        tx.commit().unwrap();
        assert!(
            store.check_copies(Check::Capture, &cancel).is_err(),
            "a missing completed import must fail backup"
        );
        store
            .conn
            .execute(
                "INSERT INTO ext_files_incoming(download,id) VALUES (?1,?2)",
                params![[33u8; 32].as_slice(), id.as_bytes().as_slice()],
            )
            .unwrap();
        store.check_copies(Check::Capture, &cancel).unwrap();
        store.check_copies(Check::Restore, &cancel).unwrap();
        // An incoming copy restored with a record that does not open keeps
        // only the records before it.
        let records = |key: &FileKey| -> Vec<Ciphertext> {
            Layout::new(facts.size())
                .slots()
                .map(|slot| {
                    let chunk: &[u8] = if slot.length() == 0 { &[] } else { b"secret" };
                    key.seal(slot.chunk(chunk).unwrap()).unwrap()
                })
                .collect()
        };
        let (good, other) = (records(&key), records(&FileKey::from_bytes([1; 32])));
        let mut stage = store.objects.stage(StageId::from_bytes([35; 16])).unwrap();
        stage.append(&good[0]).unwrap();
        stage.append(&other[1]).unwrap();
        stage
            .flush()
            .unwrap()
            .publish(ShareStore::blob_id(id))
            .unwrap();
        store.check_copies(Check::Restore, &cancel).unwrap();
        assert_eq!(
            store
                .objects
                .resume(ShareStore::blob_id(id))
                .unwrap()
                .len()
                .unwrap()
                .bytes(),
            RECORD_BYTES as u64,
            "a restored incoming copy keeps its authenticated prefix"
        );
        store.objects.remove(ShareStore::blob_id(id)).unwrap();

        store
            .conn
            .execute("DELETE FROM ext_files_incoming", [])
            .unwrap();
        let mut stage = store.objects.stage(StageId::from_bytes([34; 16])).unwrap();
        for record in &good {
            stage.append(record).unwrap();
        }
        stage
            .flush()
            .unwrap()
            .publish(ShareStore::blob_id(id))
            .unwrap();
        store.check_copies(Check::Capture, &cancel).unwrap();
        store
            .objects
            .resume(ShareStore::blob_id(id))
            .unwrap()
            .truncate(crate::objects::ObjectLength::ZERO)
            .unwrap();
        assert!(
            store.check_copies(Check::Capture, &cancel).is_err(),
            "a truncated completed copy cannot produce a successful backup"
        );
        assert!(
            store.check_copies(Check::Restore, &cancel).is_err(),
            "nor restore"
        );
    }

    /// A download into `store` of the six-byte file `seed` names, with one
    /// sealed record of it stored.
    fn begun(store: &mut ShareStore, seed: u8) -> (UnboundDescriptor, SharedFileId) {
        let facts = FileFacts::new(
            FileName::new(format!("file-{seed}.txt")).unwrap(),
            FileSize::new(6).unwrap(),
            FileDigest::new(Sha256::digest(b"secret").into()),
            RecordsRoot::from_bytes([seed; 32]),
        );
        let key = FileKey::from_bytes([seed; 32]);
        let descriptor = UnboundDescriptor::new(
            vor_test_fixtures::clock::fixture_device(seed),
            SharedFileId::new([seed; 32]),
            key.clone(),
            facts.clone(),
        );
        let (id, _) = store
            .begin_incoming(&descriptor, SharedFileId::new([seed.wrapping_add(100); 32]))
            .unwrap();
        let sealed = key
            .seal(
                Layout::new(facts.size())
                    .slots()
                    .next()
                    .unwrap()
                    .chunk(b"secret")
                    .unwrap(),
            )
            .unwrap();
        let mut stage = store
            .objects
            .stage(StageId::from_bytes([seed; 16]))
            .unwrap();
        stage.append(&sealed).unwrap();
        stage
            .flush()
            .unwrap()
            .publish(ShareStore::blob_id(id))
            .unwrap();
        (descriptor, id)
    }

    fn rows(store: &ShareStore, table: &str, id: SharedFileId) -> i64 {
        store
            .conn
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE id = ?1"),
                params![id.as_bytes().as_slice()],
                |row| row.get(0),
            )
            .unwrap()
    }

    #[test]
    fn a_canceled_download_leaves_no_partial_key_or_records_and_a_stored_one_stays() {
        let dir = vor_test_fixtures::vault_directory();
        let home = vor_test_fixtures::extension_home(dir.path(), 41);
        let mut store = ShareStore::open(&home, system()).unwrap();
        let (canceled, partial) = begun(&mut store, 1);
        let (finished, stored) = begun(&mut store, 2);
        let tx = store.conn.transaction().unwrap();
        tx.execute(
            "INSERT INTO ext_files_shared_files SELECT * FROM ext_files_imports WHERE id = ?1",
            params![stored.as_bytes().as_slice()],
        )
        .unwrap();
        tx.execute(
            "DELETE FROM ext_files_imports WHERE id = ?1",
            params![stored.as_bytes().as_slice()],
        )
        .unwrap();
        tx.commit().unwrap();

        store.discard_incoming(canceled.download_id()).unwrap();
        store.discard_incoming(finished.download_id()).unwrap();

        for table in ["ext_files_imports", "ext_files_incoming"] {
            assert_eq!(rows(&store, table, partial), 0, "{table} keeps no partial");
        }
        let objects = store.objects.list().unwrap();
        assert!(
            !objects.contains(&ShareStore::blob_id(partial)),
            "the partial's records are gone"
        );
        assert_eq!(rows(&store, "ext_files_shared_files", stored), 1);
        assert_eq!(
            rows(&store, "ext_files_incoming", stored),
            1,
            "the stored copy is still the one its download names"
        );
        assert!(
            objects.contains(&ShareStore::blob_id(stored)),
            "the stored private copy stays"
        );
        store
            .discard_incoming(canceled.download_id())
            .expect("discarding again is a no-op");
    }

    #[test]
    fn records_a_discard_left_behind_go_at_the_next_opening() {
        let dir = vor_test_fixtures::vault_directory();
        let home = vor_test_fixtures::extension_home(dir.path(), 42);
        let mut store = ShareStore::open(&home, system()).unwrap();
        let (_, partial) = begun(&mut store, 3);
        let blob = ShareStore::blob_id(partial);
        store
            .conn
            .execute(
                "DELETE FROM ext_files_imports WHERE id = ?1",
                params![partial.as_bytes().as_slice()],
            )
            .unwrap();
        drop(store);
        let store = ShareStore::open(&home, system()).unwrap();
        assert!(!store.objects.list().unwrap().contains(&blob));
    }

    /// Portable file metadata shares the vault database. Only device-local
    /// export cleanup lives in the vault's local encrypted database.
    #[test]
    fn portable_file_state_and_local_cleanup_are_separate() {
        let dir = vor_test_fixtures::vault_directory();
        let home = vor_test_fixtures::extension_home(dir.path(), 1);
        drop(ShareStore::open(&home, system()).unwrap());
        let conn = home.raw_for_test().unwrap();
        let names = conn
            .prepare("SELECT name FROM sqlite_master")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(names.iter().any(|name| name == "ext_files_incoming"));
        assert!(names.iter().any(|name| name == "ext_files_held"));
        assert!(
            names.iter().all(|name| name.starts_with("ext_files_")
                || name.starts_with("sqlite_autoindex_ext_files_")),
            "{names:?}"
        );
        assert!(!names.iter().any(|name| name == "ext_files_writing"));
        let files: BTreeSet<PathBuf> = vor_test_fixtures::at_rest::files_under(dir.path())
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        assert_eq!(
            files,
            BTreeSet::from([
                dir.path().join(vor_vault::layout::shared_database(
                    vor_vault::home::SharedSlot::FIRST
                )),
                vor_vault::layout::local_database(&dir.path().join(
                    vor_vault::layout::shared_database(vor_vault::home::SharedSlot::FIRST)
                )),
            ]),
            "portable metadata and local cleanup only"
        );
    }
}
