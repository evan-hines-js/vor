//! What tests of the transfer protocol need without a vault to write entries
//! into: committing a shared copy as an entry write would, and a recipient's
//! own file state to receive into, and the one fault-injecting disk.
use crate::{
    agent::FileAgent,
    objects::RecordOperation,
    payload::UnboundDescriptor,
    store::{PartialCopy, ShareStore, StoreError, StoreGate},
    transfer::{Disk, EntryKind, Source, SystemDisk},
};
use std::path::Path;

/// Commit the copy `descriptor` names as a committed entry write would.
///
/// # Errors
/// Returns an error if the descriptor belongs to another device, the
/// store lease ended, or committing the copy fails.
pub fn commit(gate: &StoreGate, descriptor: &UnboundDescriptor) -> Result<(), StoreError> {
    let own = crate::payload::OwnDescriptor::bind(descriptor.clone(), gate.device())?;
    gate.with_store(|store| store.commit(&own))?
}

/// Commit the copy `agent` shared that `descriptor` names, as publishing it
/// does once its entry is written.
///
/// # Errors
/// Returns an error if the agent cannot access or commit the shared copy.
pub fn commit_share(
    agent: &FileAgent,
    descriptor: &UnboundDescriptor,
) -> Result<(), crate::agent::AgentError> {
    let own = crate::payload::OwnDescriptor::bind(descriptor.clone(), descriptor.from())
        .map_err(StoreError::from)?;
    agent.commit(&own)
}

/// `holdings`, the files `access`'s device serves besides its own, as a
/// holdings value signed by that device, as [`FileAgent::announce`] writes
/// it.
///
/// # Errors
/// Returns an error if there are too many holdings, signing fails, or
/// the encoded value is invalid or exceeds the vault value bound.
pub fn holdings(
    access: &vor_vault::VaultAccess<'_>,
    files: std::collections::BTreeSet<crate::payload::SharedFileId>,
) -> Result<vor_core::vault::EntryValue, vor_vault::VaultError> {
    let holdings = crate::payload::Holdings::new(access.device(), files)
        .map_err(|_| vor_vault::VaultError::Invalid)?;
    let signed = crate::payload::SignedHoldings {
        signature: access.sign_extension(crate::PURPOSE, &holdings.statement())?,
        holdings,
    };
    Ok(vor_core::vault::EntryValue::new(
        signed
            .encode()
            .map_err(|_| vor_vault::VaultError::Invalid)?,
    )?)
}

/// `descriptor` as a file value signed by the device of `access`, as its
/// sharing device publishes it.
///
/// # Errors
/// Returns an error if the access grant cannot sign for the descriptor.
///
/// # Panics
/// If binding a descriptor to its own named device violates its structural invariant.
pub fn signed(
    access: &vor_vault::VaultAccess<'_>,
    descriptor: &UnboundDescriptor,
) -> Result<crate::payload::SignedDescriptor, vor_vault::VaultError> {
    let own = crate::payload::OwnDescriptor::bind(descriptor.clone(), descriptor.from())
        .expect("a descriptor is bound to the device it names");
    crate::transfer::sign_share(access, &own)
}

/// A document holding `signed` as its attachments, `File`, `File 2`, …,
/// after a text field, as an entry attaching files is written.
///
/// # Errors
/// Returns an error if the assembled document exceeds the vault value bound.
///
/// # Panics
/// If a typed descriptor cannot encode as JSON or the assembled JSON value
/// cannot serialize.
pub fn attached(
    signed: &[crate::payload::SignedDescriptor],
) -> Result<vor_core::vault::EntryValue, vor_vault::VaultError> {
    let files: Vec<serde_json::Value> = signed
        .iter()
        .enumerate()
        .map(|(index, signed)| {
            let file: serde_json::Value =
                serde_json::from_slice(&signed.encode().expect("a descriptor encodes"))
                    .expect("a descriptor is JSON");
            let name = if index == 0 {
                "File".to_owned()
            } else {
                format!("File {}", index + 1)
            };
            serde_json::json!({"name": name, "file": file})
        })
        .collect();
    let document = serde_json::json!({
        "fields": [{"name": "Notes", "kind": "secret", "value": "attached"}],
        "files": files,
    });
    Ok(vor_core::vault::EntryValue::new(
        serde_json::to_vec(&document).expect("a document encodes"),
    )?)
}

/// A recipient's file state, where its downloads are stored.
pub struct Recipient(ShareStore);

impl Recipient {
    ///
    /// # Errors
    /// Returns an error if the vault lease ended or the copy store cannot open.
    pub fn open(home: &vor_vault::extension::ExtensionHome) -> Result<Self, StoreError> {
        ShareStore::open(home, std::sync::Arc::new(crate::transfer::SystemDisk)).map(Self)
    }

    ///
    /// # Errors
    /// Returns an error if opening or recovering the copy store fails.
    pub fn open_with_objects(
        home: &vor_vault::extension::ExtensionHome,
        objects: std::sync::Arc<dyn crate::objects::ObjectStore>,
    ) -> Result<Self, StoreError> {
        ShareStore::open_with_objects(home, std::sync::Arc::new(SystemDisk), objects).map(Self)
    }

    /// The encrypted copy a download of `descriptor` fills, under the id
    /// `fresh` when it begins now. A copy already stored fills no more.
    ///
    /// # Errors
    /// Returns an error if the copy is already complete, its metadata conflicts,
    /// or creating or opening the incoming copy fails.
    pub fn begin(
        &mut self,
        descriptor: &UnboundDescriptor,
        fresh: [u8; 32],
    ) -> Result<PartialCopy, StoreError> {
        match self
            .0
            .begin_incoming(descriptor, crate::payload::SharedFileId::new(fresh))?
        {
            (_, crate::store::Received::Filling(copy)) => Ok(copy),
            (_, crate::store::Received::Stored(_)) => Err(StoreError::Conflicting),
        }
    }
}

///
/// # Errors
/// Returns an error if opening, reading, repairing, or checking capacity
/// for the partial copy fails.
pub fn partial(
    copy: PartialCopy,
    cancel: crate::cancel::Cancel,
) -> Result<crate::transfer::Partial, crate::transfer::TransferError> {
    crate::transfer::Partial::open(copy, cancel)
}

///
/// # Errors
/// Returns an error if the supplied object store cannot open, read, repair,
/// or provide enough capacity for the partial copy.
pub fn partial_with_objects(
    mut copy: PartialCopy,
    objects: std::sync::Arc<dyn crate::objects::ObjectStore>,
    cancel: crate::cancel::Cancel,
) -> Result<crate::transfer::Partial, crate::transfer::TransferError> {
    copy.0.objects = objects;
    crate::transfer::Partial::open(copy, cancel)
}

///
/// # Panics
/// If `draw` panics. The fixture supplies infallible entropy to the constructor.
pub fn new_copy(mut draw: impl FnMut() -> [u8; 32]) -> crate::store::NewCopy {
    crate::store::NewCopy::draw_with(|| Ok(draw())).expect("infallible seeded entropy")
}

/// The temporary names a saved copy tries, from `draw`.
///
/// # Panics
/// If `draw` panics. The fixture supplies infallible entropy to the constructor.
pub fn journal_names(mut draw: impl FnMut() -> [u8; 32]) -> crate::store::JournalNames {
    crate::store::JournalNames::draw_with(|| Ok(draw())).expect("infallible seeded entropy")
}

/// Every temporary path `agent`'s file state has journaled and not yet
/// cleared.
///
/// # Errors
/// Returns an error if the store lease ended or its journal cannot be read.
pub fn journaled(agent: &FileAgent) -> Result<Vec<std::path::PathBuf>, StoreError> {
    let encoded = agent.gate().with_store(|store| store.journaled())??;
    Ok(encoded.into_iter().map(std::path::PathBuf::from).collect())
}

#[must_use]
pub fn descriptor(
    from: vor_ids::DeviceKey,
    id: crate::payload::SharedFileId,
    key: crate::record::FileKey,
    file: crate::payload::FileFacts,
) -> UnboundDescriptor {
    UnboundDescriptor::new(from, id, key, file)
}

/// The descriptor of `file`, a copy `from` imported, as its share names it:
/// its id, its file key and its facts.
#[must_use]
pub fn shared_descriptor(
    from: vor_ids::DeviceKey,
    file: &crate::store::SharedFile,
) -> UnboundDescriptor {
    UnboundDescriptor::new(from, file.id, file.key.clone(), file.facts.clone())
}

/// Every object whose encrypted records `home`'s vault database holds:
/// the copies its device shared, received and holds, each named by its
/// identity, published or not.
///
/// # Panics
/// When the database cannot be read.
#[must_use]
pub fn stored_objects(home: &vor_vault::extension::ExtensionHome) -> Vec<Vec<u8>> {
    let conn = home.raw_for_test().expect("the vault database");
    let present: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'ext_files_records')",
            [],
            |row| row.get(0),
        )
        .expect("the schema");
    if !present {
        return Vec::new();
    }
    let mut statement = conn
        .prepare("SELECT DISTINCT object FROM ext_files_records ORDER BY object")
        .expect("the records table");
    let objects = statement
        .query_map([], |row| row.get(0))
        .expect("the stored objects")
        .collect::<Result<_, _>>()
        .expect("each object");
    objects
}

/// The stored bytes of every published copy whose records `home`'s vault
/// database holds, each its records in order, by object.
///
/// # Panics
/// When the database cannot be read.
#[must_use]
pub fn stored_copies(
    home: &vor_vault::extension::ExtensionHome,
) -> Vec<(crate::objects::ObjectId, Vec<u8>)> {
    let conn = home.raw_for_test().expect("the vault database");
    let mut copies: Vec<(crate::objects::ObjectId, Vec<u8>)> = Vec::new();
    for object in stored_objects(home) {
        let Ok(id) = <[u8; 32]>::try_from(object.as_slice()) else {
            continue;
        };
        let mut statement = conn
            .prepare(
                "SELECT b.bytes FROM ext_files_records r
                 JOIN ext_files_record_bytes b ON b.id = r.record
                 WHERE r.object = ?1 ORDER BY r.idx",
            )
            .expect("the records table");
        let records: Vec<Vec<u8>> = statement
            .query_map([object.as_slice()], |row| row.get(0))
            .expect("the copy's records")
            .collect::<Result<_, _>>()
            .expect("each record");
        copies.push((crate::objects::ObjectId::new(id), records.concat()));
    }
    copies
}

/// Overwrite record `index` of the copy `object` in `home`'s vault
/// database with `bytes`, as damage on disk would.
///
/// # Panics
/// When the copy holds no such record.
pub fn replace_record(
    home: &vor_vault::extension::ExtensionHome,
    object: crate::objects::ObjectId,
    index: u64,
    bytes: &[u8],
) {
    let changed = home
        .raw_for_test()
        .expect("the vault database")
        .execute(
            "UPDATE ext_files_record_bytes SET bytes = ?3 WHERE id =
             (SELECT record FROM ext_files_records WHERE object = ?1 AND idx = ?2)",
            rusqlite::params![object.as_bytes().as_slice(), index, bytes],
        )
        .expect("overwrite the record");
    assert_eq!(changed, 1, "the copy holds record {index}");
}

/// Delete the records of every copy `home`'s vault database holds.
///
/// # Panics
/// When the database cannot be written.
pub fn forget_copies(home: &vor_vault::extension::ExtensionHome) {
    home.raw_for_test()
        .expect("the vault database")
        .execute("DELETE FROM ext_files_records", [])
        .expect("delete the records");
}

/// One operation of a [`Disk`](crate::transfer::Disk), with the path it
/// acts on, as a [`FaultDisk`]'s [`Faults`] see it before it runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation<'a> {
    OpenSource(&'a Path),
    Available(&'a Path),
    Create(&'a Path),
    Records(RecordOperation),
    Entry(&'a Path),
    Remove(&'a Path),
    SyncFile,
    Place(&'a Path),
    SyncDirectory(&'a Path),
}

/// What a [`FaultDisk`] does unlike the system disk. Every method defaults
/// to the system disk's behaviour.
pub trait Faults: Send + Sync {
    /// Runs before each operation: an error fails the operation with it,
    /// and `Ok` lets the operation run.
    ///
    /// # Errors
    /// Implementations return the injected failure to prevent the operation.
    fn before(&self, _operation: Operation<'_>) -> std::io::Result<()> {
        Ok(())
    }
    /// The free space reported for `directory`.
    ///
    /// # Errors
    /// Returns a capacity-query error or an injected failure.
    fn available(&self, directory: &Path) -> std::io::Result<u64> {
        SystemDisk.available(directory)
    }
    /// The file opened to share from `path`.
    ///
    /// # Errors
    /// Returns an error if the source cannot be opened or validated, or an
    /// injected failure.
    fn open_source(&self, path: &Path) -> std::io::Result<Source> {
        SystemDisk.open_source(path)
    }
}

/// The system disk, with `faults` deciding before each operation whether it
/// runs, and what free space and shared sources it reports. It reads as its
/// faults, so a test keeps one handle to drive and inspect both.
pub struct FaultDisk<F>(F);

impl<F: Faults> FaultDisk<F> {
    pub fn new(faults: F) -> Self {
        Self(faults)
    }
}

impl<F> std::ops::Deref for FaultDisk<F> {
    type Target = F;
    fn deref(&self) -> &F {
        &self.0
    }
}

impl<F: Faults> Disk for FaultDisk<F> {
    fn open_source(&self, path: &Path) -> std::io::Result<Source> {
        self.0.before(Operation::OpenSource(path))?;
        self.0.open_source(path)
    }
    fn available(&self, directory: &Path) -> std::io::Result<u64> {
        self.0.before(Operation::Available(directory))?;
        self.0.available(directory)
    }
    fn create(&self, path: &Path) -> std::io::Result<std::fs::File> {
        self.0.before(Operation::Create(path))?;
        SystemDisk.create(path)
    }
    fn records(&self, operation: RecordOperation) -> std::io::Result<()> {
        self.0.before(Operation::Records(operation))
    }
    fn entry(&self, path: &Path) -> std::io::Result<Option<EntryKind>> {
        self.0.before(Operation::Entry(path))?;
        SystemDisk.entry(path)
    }
    fn remove(&self, path: &Path) -> std::io::Result<()> {
        self.0.before(Operation::Remove(path))?;
        SystemDisk.remove(path)
    }
    fn sync_file(&self, file: &std::fs::File) -> std::io::Result<()> {
        self.0.before(Operation::SyncFile)?;
        SystemDisk.sync_file(file)
    }
    fn place(
        &self,
        file: tempfile::NamedTempFile,
        destination: &Path,
    ) -> Result<(), tempfile::PersistError> {
        if let Err(error) = self.0.before(Operation::Place(destination)) {
            return Err(tempfile::PersistError { error, file });
        }
        SystemDisk.place(file, destination)
    }
    fn sync_directory(&self, directory: &Path) -> std::io::Result<()> {
        self.0.before(Operation::SyncDirectory(directory))?;
        SystemDisk.sync_directory(directory)
    }
}

/// Signature fixture for tests whose fake roster supplies the author binding.
///
/// # Errors
/// Returns an error if the vault access grant cannot provide the download
/// credential or its fresh key material.
pub fn credential(
    access: &vor_vault::VaultAccess<'_>,
    descriptor: &UnboundDescriptor,
) -> Result<crate::transfer::Credential, crate::transfer::CredentialError> {
    crate::transfer::Credential::draw(
        access,
        &crate::payload::SharedDescriptor(descriptor.clone()),
    )
}

/// The private copy store used by protocol tests. Entry transactions are
/// covered by the application tests; this fixture supplies the same opaque
/// sink and gives only the test driver a separate local save capability.
pub struct DownloadStore {
    gate: std::sync::Arc<StoreGate>,
    next: std::sync::atomic::AtomicU8,
}
impl DownloadStore {
    ///
    /// # Errors
    /// Returns an error if opening or recovering the leased store fails.
    pub fn open(
        home: &vor_vault::extension::ExtensionHome,
        device: vor_ids::DeviceKey,
        view: std::sync::Arc<dyn crate::store::VaultView>,
        disk: std::sync::Arc<dyn Disk>,
    ) -> Result<Self, StoreError> {
        Ok(Self {
            gate: std::sync::Arc::new(StoreGate::open(home, device, view, disk)?),
            next: std::sync::atomic::AtomicU8::new(1),
        })
    }
    fn fresh(&self) -> crate::payload::SharedFileId {
        crate::payload::SharedFileId::new(
            [self.next.fetch_add(1, std::sync::atomic::Ordering::SeqCst); 32],
        )
    }
    fn copy(&self, descriptor: &UnboundDescriptor) -> Result<crate::store::CopyData, StoreError> {
        let fresh = self.fresh();
        self.gate.with_store(|store| {
            store
                .begin_incoming(descriptor, fresh)
                .map(|(_, copy)| match copy {
                    crate::store::Received::Filling(copy) => copy.0,
                    crate::store::Received::Stored(copy) => copy.0,
                })
        })?
    }
    ///
    /// # Errors
    /// Returns an error if the store cannot create or reopen the incoming copy
    /// with matching descriptor metadata.
    pub fn validate(&self, descriptor: &UnboundDescriptor) -> Result<(), StoreError> {
        self.copy(descriptor).map(|_| ())
    }
    /// Record the private copy of `descriptor` stored, as the entry write
    /// that stores a finished download does: it is never written again.
    ///
    /// # Errors
    /// Returns an error if the lease ended or the copy cannot be marked stored.
    pub fn store_received(&self, descriptor: &UnboundDescriptor) -> Result<(), StoreError> {
        self.gate
            .with_store(|store| store.store_received(descriptor.download_id()))?
    }
    ///
    /// # Errors
    /// Returns an error if the source copy or destination cannot be opened,
    /// authentication fails, cancellation is requested, or saving fails.
    pub fn save(
        &self,
        descriptor: &UnboundDescriptor,
        directory: &Path,
        names: &crate::store::JournalNames,
        cancel: &crate::cancel::Cancel,
        report: crate::progress::Report<'_>,
    ) -> Result<crate::transfer::Published, crate::agent::AgentError> {
        let copy = crate::store::CompleteCopy(self.copy(descriptor)?);
        Ok(crate::transfer::save_copy(
            &copy,
            &crate::transfer::SaveDirectory::open(directory).map_err(StoreError::from)?,
            &self.gate,
            names,
            cancel,
            report,
        )?)
    }
}
#[async_trait::async_trait]
impl crate::incoming::DownloadTarget for DownloadStore {
    async fn begin(
        &self,
        descriptor: &UnboundDescriptor,
        cancel: &crate::cancel::Cancel,
    ) -> Result<Box<dyn crate::transfer::DownloadSink>, crate::agent::AgentError> {
        let fresh = self.fresh();
        let (id, copy) = self
            .gate
            .with_store(|store| store.begin_incoming(descriptor, fresh))??;
        Ok(Box::new(TestSink {
            partial: crate::transfer::Partial::resume(copy, cancel.clone())?,
            gate: self.gate.clone(),
            id,
        }))
    }

    fn discard(
        &self,
        download: crate::payload::DownloadId,
    ) -> Result<(), crate::agent::AgentError> {
        self.gate
            .with_store(|store| store.discard_incoming(download))??;
        Ok(())
    }
}

struct TestSink {
    partial: crate::transfer::Partial,
    gate: std::sync::Arc<StoreGate>,
    id: crate::payload::SharedFileId,
}
#[async_trait::async_trait]
impl crate::transfer::DownloadSink for TestSink {
    fn records(&self) -> crate::record::RecordCount {
        self.partial.records()
    }
    fn progress(&self) -> crate::progress::Progress {
        self.partial.progress()
    }
    fn append(
        &mut self,
        record: crate::transfer::ReceivedRecord,
    ) -> Result<(), crate::transfer::TransferError> {
        self.partial.append(record)
    }
    fn keep(&mut self) -> Result<(), crate::transfer::TransferError> {
        crate::transfer::DownloadSink::keep(&mut self.partial)
    }
    async fn commit(
        &mut self,
    ) -> Result<crate::transfer::Durability, crate::transfer::TransferError> {
        self.partial.commit().await
    }
    fn abort(&mut self) -> Result<(), crate::transfer::TransferError> {
        self.gate
            .with_store(|store| store.abort_incoming(self.id))??;
        Ok(())
    }
}

/// [`crate::agent::reading_files`], for a test vault that keeps no files,
/// so it writes and keeps versions as a device running the file layer does.
#[must_use]
pub fn reading_files() -> std::sync::Arc<dyn vor_vault::extension::VaultObserver> {
    crate::agent::reading_files()
}

/// A vault observer that names `forged` as the files of every version its
/// vault writes, whatever the version's content holds: a writer attaching
/// facts its content does not carry.
#[must_use]
pub fn forging(
    forged: vor_core::vault::Objects,
) -> std::sync::Arc<dyn vor_vault::extension::VaultObserver> {
    std::sync::Arc::new(Forging(forged))
}

struct Forging(vor_core::vault::Objects);

impl vor_vault::extension::VaultObserver for Forging {
    fn objects(
        &self,
        _name: &vor_core::vault::EntryPath,
        _content: &vor_core::vault::EntryContent,
    ) -> Result<vor_core::vault::Objects, vor_core::vault::VaultError> {
        Ok(self.0.clone())
    }
    fn stored(&self, _entry: &vor_core::vault::EntryVersion) {}
    fn membership_changed(&self) {}
}

/// `carried` with the count of stored records its facts name changed to
/// `records`, the sharer's signature left as it was.
#[must_use]
pub fn recounted(carried: &vor_core::vault::ObjectRef, records: u64) -> vor_core::vault::ObjectRef {
    let mut facts = *carried.facts().as_bytes();
    facts[crate::payload::FACTS_STORED..crate::payload::FACTS_RECORDS]
        .copy_from_slice(&records.to_le_bytes());
    vor_core::vault::ObjectRef::new(*carried.id(), vor_core::vault::ObjectFacts::new(facts))
}

/// The devices a test download dials, in this order.
#[must_use]
pub fn sources(devices: &[vor_ids::DeviceKey]) -> crate::agent::Sources {
    crate::agent::Sources::of(devices.to_vec())
}
