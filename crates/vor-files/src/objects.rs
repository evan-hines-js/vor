//! Ciphertext storage, independent of encryption and vault metadata: the
//! port every copy's records go through, and its one adapter, the records
//! inside the vault's own database ([`VaultObjects`]).
//!
//! A successful sync/publish precedes metadata committing a reference. A
//! failed write may leave a tail; the encryption layer authenticates the
//! prefix and truncates it on resume. Records and the rows that name them
//! commit in separate transactions; what a crash leaves between the two,
//! the next opening removes.
use crate::{
    record::{Ciphertext, RECORD_BYTES},
    transfer::{Disk, Durability},
};
use rusqlite::{params, OptionalExtension};
use std::{collections::BTreeSet, io, io::Read, path::PathBuf, sync::Arc};
use vor_vault::extension::{ExtensionHome, ExtensionStore, Kept};

pub use vor_ids::ObjectId;

/// A staging identity, distinct from the identity of a published object.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct StageId([u8; 16]);
impl StageId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Object positions must be addressable by every supported filesystem adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("object position exceeds the supported address range")]
pub struct ObjectRangeError;
impl From<ObjectRangeError> for io::Error {
    fn from(error: ObjectRangeError) -> Self {
        Self::new(io::ErrorKind::InvalidInput, error)
    }
}

macro_rules! object_quantity {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
        pub struct $name(u64);
        impl $name {
            pub const ZERO: Self = Self(0);
            /// # Errors
            /// Returns an error if the quantity exceeds `i64::MAX`, the
            /// shared address limit of the storage adapters.
            pub const fn new(bytes: u64) -> Result<Self, ObjectRangeError> {
                if bytes > i64::MAX as u64 {
                    Err(ObjectRangeError)
                } else {
                    Ok(Self(bytes))
                }
            }
            #[must_use]
            pub fn bytes(self) -> u64 {
                self.0
            }
        }
        impl TryFrom<u64> for $name {
            type Error = ObjectRangeError;
            fn try_from(bytes: u64) -> Result<Self, Self::Error> {
                Self::new(bytes)
            }
        }
    };
}
object_quantity!(ObjectLength);
object_quantity!(ObjectOffset);

/// Free capacity reported by a backend, never interchangeable with a position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AvailableBytes(u64);
impl AvailableBytes {
    #[must_use]
    pub const fn new(bytes: u64) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub fn fits(self, required: ObjectLength, reserve: ObjectLength) -> bool {
        self.0 >= required.0 + reserve.0
    }
}

/// A resumable encrypted object. Reads remain untrusted until authenticated.
/// No raw writable handle crosses this boundary.
///
/// ```compile_fail
/// use vor_files::objects::ObjectWriter;
/// fn store_plaintext(writer: &mut dyn ObjectWriter) {
///     writer.append(b"password").unwrap();
/// }
/// ```
pub trait ObjectWriter: Read + Send {
    ///
    /// # Errors
    /// Returns an error if the backend cannot read the length or the
    /// length exceeds the supported object range.
    fn len(&self) -> io::Result<ObjectLength>;
    ///
    /// # Errors
    /// Propagates errors reading the object length.
    fn is_empty(&self) -> io::Result<bool> {
        self.len().map(|len| len == ObjectLength::ZERO)
    }
    /// Remove a tail; growing an object this way is forbidden.
    ///
    /// # Errors
    /// Returns an error if the length would grow the object, is not a
    /// record boundary, or the backend cannot remove the tail.
    fn truncate(&mut self, length: ObjectLength) -> io::Result<()>;
    ///
    /// # Errors
    /// Returns an error if the backend cannot append or commit the record.
    fn append(&mut self, ciphertext: &Ciphertext) -> io::Result<()>;
    /// Commit every record appended so far.
    ///
    /// # Errors
    /// Returns an error if the backend cannot commit pending records.
    fn sync(&mut self) -> io::Result<Durability>;
}

/// An unpublished writable object. Dropping it aborts. Flushing consumes
/// write access and produces the only capability that can publish.
///
/// ```compile_fail
/// use vor_files::objects::{StagedObject, ObjectId};
/// fn premature(stage: Box<dyn StagedObject>, id: ObjectId) {
///     stage.publish(id);
/// }
/// ```
pub trait StagedObject: Send {
    ///
    /// # Errors
    /// Returns an error if the backend cannot append or commit the record.
    fn append(&mut self, ciphertext: &Ciphertext) -> io::Result<()>;
    ///
    /// # Errors
    /// Returns an error if the backend cannot flush the staged records.
    /// Dropping the consumed stage attempts cleanup on failure; recovery
    /// removes any abandoned records.
    fn flush(self: Box<Self>) -> io::Result<Box<dyn PreparedObject>>;
}

/// A flushed upload. It cannot be written again, and publication consumes it.
///
/// ```compile_fail
/// use vor_files::{objects::PreparedObject, record::Ciphertext};
/// fn stale_flush(mut prepared: Box<dyn PreparedObject>, bytes: &Ciphertext) {
///     prepared.append(bytes);
/// }
/// ```
pub trait PreparedObject: Send {
    ///
    /// # Errors
    /// Returns an error if the destination is occupied or publication fails.
    /// Dropping the consumed unpublished stage attempts cleanup on failure;
    /// recovery removes any abandoned records.
    fn publish(self: Box<Self>, destination: ObjectId) -> io::Result<Durability>;
}

/// Storage accepts domain identities and quantities, never interchangeable raw values.
///
/// ```compile_fail
/// use vor_files::objects::{ObjectStore, ObjectId, ObjectLength};
/// fn wrong_unit(store: &dyn ObjectStore, id: ObjectId, length: ObjectLength) {
///     store.read(id, length);
/// }
/// ```
///
/// ```compile_fail
/// use vor_files::objects::{ObjectStore, ObjectId};
/// fn wrong_identity(store: &dyn ObjectStore, id: ObjectId) {
///     store.stage(id);
/// }
/// ```
pub trait ObjectStore: Send + Sync {
    ///
    /// # Errors
    /// Returns an error if the object is missing or the backend cannot open
    /// it at the requested offset. Later read failures reach the reader.
    fn read(&self, id: ObjectId, offset: ObjectOffset) -> io::Result<Box<dyn Read + Send>>;
    ///
    /// # Errors
    /// Returns an error if the backend cannot open the resumable object.
    fn resume(&self, id: ObjectId) -> io::Result<Box<dyn ObjectWriter>>;
    ///
    /// # Errors
    /// Returns an error if the staging identity is occupied or the backend
    /// cannot create the stage.
    fn stage(&self, token: StageId) -> io::Result<Box<dyn StagedObject>>;
    ///
    /// # Errors
    /// Returns an error if enumeration fails or a stored identity is malformed.
    fn list(&self) -> io::Result<Vec<ObjectId>>;
    ///
    /// # Errors
    /// Returns an error if the backend cannot remove the object. Removal
    /// may have committed some batches before failing.
    fn remove(&self, id: ObjectId) -> io::Result<()>;
    ///
    /// # Errors
    /// Returns an error if the backend cannot determine available capacity.
    fn available(&self) -> io::Result<AvailableBytes>;
    /// At exclusive startup, discard abandoned stages and objects not named by metadata.
    ///
    /// # Errors
    /// Returns an error if enumeration or cleanup fails. Already completed
    /// removals remain committed; recovery can be retried.
    fn recover(&self, retained: &BTreeSet<ObjectId>) -> io::Result<()>;
}

/// What is done to the records of stored copies, which the [`Disk`] port
/// sees before it is done.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordOperation {
    /// Records are read.
    Read,
    /// Records are written, renamed or cut short, in one transaction.
    Write,
    /// Records are removed, a batch per transaction.
    Remove,
    /// The objects that have records are listed.
    List,
}

/// How many records a writer keeps in memory before it commits them in one
/// transaction, and how many a removal deletes in one: 4 MiB. A commit per
/// record would cost several flushes per record, and a whole copy in one
/// transaction would hold it all in the rollback journal at once.
pub const BATCH_RECORDS: usize = 64;

/// The tables that hold the encrypted records of every copy this device
/// stores, in the vault's database: each record's bytes in a row of their
/// own, and which record of which object it is. A staged object is named by
/// its 16-byte stage, a published one by its 32-byte identity, so publishing
/// renames the small index rows and never rewrites a record.
const RECORD_TABLES: vor_vault::extension::ExtensionTables =
    vor_vault::extension::ExtensionTables::new(
        crate::store::NAMESPACE,
        "CREATE TABLE IF NOT EXISTS ext_files_record_bytes (
            id INTEGER PRIMARY KEY,
            bytes BLOB NOT NULL CHECK(typeof(bytes)='blob' AND length(bytes)=65552)
        );
        CREATE TABLE IF NOT EXISTS ext_files_records (
            object BLOB NOT NULL CHECK(typeof(object)='blob' AND length(object) IN (16, 32)),
            idx INTEGER NOT NULL CHECK(typeof(idx)='integer' AND idx >= 0),
            record INTEGER NOT NULL UNIQUE REFERENCES ext_files_record_bytes(id),
            PRIMARY KEY (object, idx)
        ) WITHOUT ROWID;
        CREATE TRIGGER IF NOT EXISTS ext_files_records_removed AFTER DELETE ON ext_files_records
        BEGIN DELETE FROM ext_files_record_bytes WHERE id = old.record; END;",
    );

const _: () = assert!(RECORD_BYTES == 65552, "the record table's length check");

/// The encrypted records of every copy this device stores, inside the
/// vault's own database, on a connection of the file layer's own that the
/// vault's lock closes. A copy is no file of its own: a locked home shows
/// neither how many copies it stores nor their sizes or times, only its
/// database's bucket of pages. A writer commits every [`BATCH_RECORDS`]
/// records and at its flush, so a crash keeps every record up to the last
/// commit, and a removal deletes a batch per transaction from the end.
#[derive(Clone)]
pub struct VaultObjects(Arc<Records>);

struct Records {
    conn: Kept<ExtensionStore>,
    directory: PathBuf,
    disk: Arc<dyn Disk>,
}

/// The name an object's records carry: a stage's 16 bytes or a published
/// object's 32.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Name {
    Stage(StageId),
    Object(ObjectId),
}

impl Name {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Stage(stage) => stage.as_bytes(),
            Self::Object(object) => object.as_bytes(),
        }
    }
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if let Ok(object) = <[u8; 32]>::try_from(bytes) {
            Ok(Self::Object(ObjectId::new(object)))
        } else if let Ok(stage) = <[u8; 16]>::try_from(bytes) {
            Ok(Self::Stage(StageId::from_bytes(stage)))
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    }
}

fn record_count(bytes: u64) -> u64 {
    bytes / RECORD_BYTES as u64
}

impl VaultObjects {
    /// The records the file layer keeps in the vault `home` belongs to,
    /// whose file system `disk` reports the free space of.
    ///
    /// # Errors
    /// Returns an error if the vault lease is invalid or its record tables
    /// cannot be opened and registered with that lease.
    pub fn open(home: &ExtensionHome, disk: Arc<dyn Disk>) -> Result<Self, vor_vault::VaultError> {
        let conn = home.open(RECORD_TABLES)?;
        Ok(Self(Arc::new(Records {
            conn: home.keep(conn)?,
            directory: home.directory().to_owned(),
            disk,
        })))
    }

    fn with<T>(
        &self,
        operate: impl FnOnce(&mut ExtensionStore) -> rusqlite::Result<T>,
    ) -> io::Result<T> {
        self.0
            .conn
            .with(operate)
            .map_err(io::Error::other)?
            .map_err(io::Error::other)
    }

    /// Pass `operation` to the disk under the vault's database.
    fn before(&self, operation: RecordOperation) -> io::Result<()> {
        self.0.disk.records(operation)
    }

    /// How many records `name` has: they run from 0 without a gap.
    fn count(&self, name: Name) -> io::Result<u64> {
        self.with(|conn| {
            conn.query_row(
                "SELECT coalesce(max(idx) + 1, 0) FROM ext_files_records WHERE object = ?1",
                params![name.bytes()],
                |row| row.get(0),
            )
        })
    }

    /// Record `index` of `name`, when it has one.
    fn record(&self, name: Name, index: u64) -> io::Result<Option<Vec<u8>>> {
        self.before(RecordOperation::Read)?;
        self.with(|conn| {
            conn.query_row(
                "SELECT b.bytes FROM ext_files_records r
                 JOIN ext_files_record_bytes b ON b.id = r.record
                 WHERE r.object = ?1 AND r.idx = ?2",
                params![name.bytes(), index],
                |row| row.get(0),
            )
            .optional()
        })
    }

    /// Commit `pending` as the records of `name` from `from` on, in one
    /// transaction.
    fn commit(&self, name: Name, from: u64, pending: &[Ciphertext]) -> io::Result<()> {
        if pending.is_empty() {
            return Ok(());
        }
        self.before(RecordOperation::Write)?;
        self.with(|conn| {
            let tx = conn.transaction()?;
            for (index, record) in (from..).zip(pending) {
                let id: i64 = tx.query_row(
                    "INSERT INTO ext_files_record_bytes(bytes) VALUES (?1) RETURNING id",
                    params![record.as_bytes()],
                    |row| row.get(0),
                )?;
                tx.execute(
                    "INSERT INTO ext_files_records(object, idx, record) VALUES (?1, ?2, ?3)",
                    params![name.bytes(), index, id],
                )?;
            }
            tx.commit()
        })
    }

    /// Delete every record of `name` from `kept` on, the last
    /// [`BATCH_RECORDS`] in each transaction, so an interrupted removal
    /// leaves a shorter copy.
    fn cut(&self, name: Name, kept: u64) -> io::Result<()> {
        loop {
            self.before(RecordOperation::Remove)?;
            let deleted = self.with(|conn| {
                conn.execute(
                    "DELETE FROM ext_files_records WHERE object = ?1 AND idx >= max(?2,
                         (SELECT coalesce(max(idx), 0) FROM ext_files_records WHERE object = ?1) - ?3)",
                    params![name.bytes(), kept, BATCH_RECORDS as u64 - 1],
                )
            })?;
            if deleted == 0 {
                return Ok(());
            }
        }
    }

    /// Every name that has records.
    fn names(&self) -> io::Result<Vec<Name>> {
        self.before(RecordOperation::List)?;
        let names: Vec<Vec<u8>> = self.with(|conn| {
            let mut statement = conn.prepare("SELECT DISTINCT object FROM ext_files_records")?;
            let rows = statement.query_map([], |row| row.get(0))?;
            rows.collect()
        })?;
        names.iter().map(|name| Name::decode(name)).collect()
    }
}

impl ObjectStore for VaultObjects {
    fn read(&self, id: ObjectId, offset: ObjectOffset) -> io::Result<Box<dyn Read + Send>> {
        let name = Name::Object(id);
        self.before(RecordOperation::Read)?;
        if self.count(name)? == 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mut reader = RecordReader::new(self.clone(), name, record_count(offset.bytes()));
        let skip = usize::try_from(offset.bytes() % RECORD_BYTES as u64)
            .map_err(|_| io::Error::from(ObjectRangeError))?;
        if skip > 0 {
            io::copy(&mut (&mut reader).take(skip as u64), &mut io::sink())?;
        }
        Ok(Box::new(reader))
    }
    fn resume(&self, id: ObjectId) -> io::Result<Box<dyn ObjectWriter>> {
        let name = Name::Object(id);
        Ok(Box::new(RecordWriter {
            committed: self.count(name)?,
            reader: RecordReader::new(self.clone(), name, 0),
            pending: Vec::new(),
        }))
    }
    fn stage(&self, token: StageId) -> io::Result<Box<dyn StagedObject>> {
        let name = Name::Stage(token);
        if self.count(name)? != 0 {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        Ok(Box::new(Stage {
            objects: self.clone(),
            token,
            committed: 0,
            pending: Vec::new(),
        }))
    }
    fn list(&self) -> io::Result<Vec<ObjectId>> {
        let mut ids: Vec<ObjectId> = self
            .names()?
            .into_iter()
            .filter_map(|name| match name {
                Name::Object(id) => Some(id),
                Name::Stage(_) => None,
            })
            .collect();
        ids.sort_unstable();
        Ok(ids)
    }
    fn remove(&self, id: ObjectId) -> io::Result<()> {
        self.cut(Name::Object(id), 0)
    }
    fn available(&self) -> io::Result<AvailableBytes> {
        self.0
            .disk
            .available(&self.0.directory)
            .map(AvailableBytes::new)
    }
    fn recover(&self, retained: &BTreeSet<ObjectId>) -> io::Result<()> {
        for name in self.names()? {
            let kept = matches!(name, Name::Object(id) if retained.contains(&id));
            if !kept {
                self.cut(name, 0)?;
            }
        }
        Ok(())
    }
}

/// The records of one object read in order from one of them, one record
/// in memory at a time.
struct RecordReader {
    objects: VaultObjects,
    name: Name,
    next: u64,
    record: Vec<u8>,
    at: usize,
}

impl RecordReader {
    fn new(objects: VaultObjects, name: Name, next: u64) -> Self {
        Self {
            objects,
            name,
            next,
            record: Vec::new(),
            at: 0,
        }
    }
}

impl Read for RecordReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.at == self.record.len() {
            let Some(record) = self.objects.record(self.name, self.next)? else {
                return Ok(0);
            };
            self.record = record;
            self.at = 0;
            self.next += 1;
        }
        let count = out.len().min(self.record.len() - self.at);
        out[..count].copy_from_slice(&self.record[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}

/// A published object being extended: its committed records, then the
/// ones kept in memory until the next commit.
struct RecordWriter {
    reader: RecordReader,
    committed: u64,
    pending: Vec<Ciphertext>,
}

impl RecordWriter {
    fn flush_pending(&mut self) -> io::Result<()> {
        self.reader
            .objects
            .commit(self.reader.name, self.committed, &self.pending)?;
        self.committed += self.pending.len() as u64;
        self.pending.clear();
        Ok(())
    }
}

impl Read for RecordWriter {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.reader.read(out)
    }
}

impl ObjectWriter for RecordWriter {
    fn len(&self) -> io::Result<ObjectLength> {
        ObjectLength::new((self.committed + self.pending.len() as u64) * RECORD_BYTES as u64)
            .map_err(io::Error::from)
    }
    fn truncate(&mut self, length: ObjectLength) -> io::Result<()> {
        if length > self.len()? || !length.bytes().is_multiple_of(RECORD_BYTES as u64) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let kept = record_count(length.bytes());
        if kept >= self.committed {
            self.pending
                .truncate(usize::try_from(kept - self.committed).map_err(io::Error::other)?);
        } else {
            self.pending.clear();
            self.reader.objects.cut(self.reader.name, kept)?;
            self.committed = kept;
        }
        self.reader = RecordReader::new(self.reader.objects.clone(), self.reader.name, kept);
        Ok(())
    }
    fn append(&mut self, ciphertext: &Ciphertext) -> io::Result<()> {
        self.pending.push(ciphertext.clone());
        if self.pending.len() == BATCH_RECORDS {
            self.flush_pending()?;
        }
        Ok(())
    }
    fn sync(&mut self) -> io::Result<Durability> {
        self.flush_pending()?;
        Ok(Durability::Durable)
    }
}

/// An object being staged under its stage. Dropping it unpublished removes
/// what it committed.
struct Stage {
    objects: VaultObjects,
    token: StageId,
    committed: u64,
    pending: Vec<Ciphertext>,
}

impl Stage {
    fn flush_pending(&mut self) -> io::Result<()> {
        self.objects
            .commit(Name::Stage(self.token), self.committed, &self.pending)?;
        self.committed += self.pending.len() as u64;
        self.pending.clear();
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if self.committed > 0 {
            // What a failed removal leaves, the next opening's recovery
            // removes.
            let _ = self.objects.cut(Name::Stage(self.token), 0);
        }
    }
}

impl StagedObject for Stage {
    fn append(&mut self, ciphertext: &Ciphertext) -> io::Result<()> {
        self.pending.push(ciphertext.clone());
        if self.pending.len() == BATCH_RECORDS {
            self.flush_pending()?;
        }
        Ok(())
    }
    fn flush(mut self: Box<Self>) -> io::Result<Box<dyn PreparedObject>> {
        self.flush_pending()?;
        Ok(Box::new(Prepared(Some(*self))))
    }
}

/// A flushed stage, published by renaming its records to the object.
struct Prepared(Option<Stage>);

impl PreparedObject for Prepared {
    fn publish(mut self: Box<Self>, destination: ObjectId) -> io::Result<Durability> {
        let stage = self.0.as_ref().ok_or(io::ErrorKind::InvalidInput)?;
        let objects = stage.objects.clone();
        let token = stage.token;
        objects.before(RecordOperation::Write)?;
        let published = objects.with(|conn| {
            let tx = conn.transaction()?;
            let occupied: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM ext_files_records WHERE object = ?1)",
                params![destination.as_bytes().as_slice()],
                |row| row.get(0),
            )?;
            if occupied {
                return Ok(false);
            }
            tx.execute(
                "UPDATE ext_files_records SET object = ?1 WHERE object = ?2",
                params![
                    destination.as_bytes().as_slice(),
                    token.as_bytes().as_slice()
                ],
            )?;
            tx.commit()?;
            Ok(true)
        })?;
        if !published {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if let Some(mut stage) = self.0.take() {
            stage.committed = 0;
        }
        Ok(Durability::Durable)
    }
}
