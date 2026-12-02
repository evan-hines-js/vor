//! The file layer as one object per unlocked vault: share, host, receive into
//! encrypted storage, help share, and save a copy on request. It keeps its
//! own record of which stored versions are files, and after a pull or a
//! membership change finds the downloads to start and the files it holds.
//! Every holder of a file, the sharer, a member that helps share and the
//! mailbox, serves it the one way [`FileAgent::host`] does.
use crate::{
    cancel::Cancel,
    held::{Both, Check},
    payload::{
        holdings_path, DownloadId, FileName, FileObject, Held, Holdings, OwnDescriptor,
        SharedDescriptor, SharedFileId, SignedDescriptor, SignedHoldings, UnboundDescriptor,
        HOLDINGS_FOLDER,
    },
    progress::Report,
    record::FileSize,
    store::{
        role_of, CompleteCopy, Import, Indexed, JournalNames, NewCopy, Receipt, Role, ShareStore,
        StoreError, StoreGate, VaultView,
    },
    transfer::{
        carried_file, carries_current, receive, save_copy, serve, shared_file, sign_share,
        BlindFile, Credential, CredentialError, Disk, DownloadSink, Durability, Fetched, Published,
        TransferError,
    },
    PURPOSE,
};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::{Arc, Weak},
};
use tokio_util::sync::CancellationToken;
use vor_core::vault::{EntryContent, EntryValue, EntryVersion, RevisionId, Selection};
use vor_ids::DeviceKey;
use vor_onion::{
    egress::{OnionListenerPort, OutboundStream},
    handlers::{HandlerFailed, Handlers},
    AttemptEnd, DialPort, Progress, Reconnect, ServicePort, StallRule, Stalled, Watched,
};
use vor_vault::{extension::VaultObserver, Vault, VaultAccess, VaultError};

/// Where a requested download stands while it runs, as it tells its caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DownloadStep {
    /// Records are arriving: this much of the file is stored.
    Downloading(crate::progress::Progress),
    /// No device holding the file answered; the download asks again.
    Unreachable,
}

/// How a download tells its caller each step.
pub type DownloadReport<'a> = &'a (dyn Fn(DownloadStep) + Sync);

/// The value a published file is written in, made of its signed
/// descriptor.
pub type Compose<'a> = &'a dyn Fn(&[SignedDescriptor]) -> Result<EntryValue, VaultError>;

/// What a published entry's write records beside it, in its one
/// transaction: a statement on another extension's own tables, such as the
/// bundle layer marking the bundle the entry came from as applied. A failed
/// statement writes neither.
pub struct Alongside<'a> {
    pub namespace: vor_vault::extension::ExtensionNamespace,
    pub record: &'a dyn Fn(&vor_vault::extension::ExtensionWrite<'_>) -> rusqlite::Result<()>,
}

/// A file to share with current members as an attachment.
pub struct Offer {
    name: FileName,
    size: FileSize,
}

impl Offer {
    #[must_use]
    pub fn private_copy(&self) -> Self {
        Self::new(self.name.clone(), self.size)
    }

    #[must_use]
    pub fn new(name: FileName, size: FileSize) -> Self {
        Self { name, size }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error(transparent)]
    Store(StoreError),
    #[error(transparent)]
    Transfer(TransferError),
    #[error(transparent)]
    Credential(#[from] CredentialError),
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Payload(#[from] crate::payload::PayloadError),
    #[error("this file is not stored on this device yet")]
    NoLocalCopy,
    #[error("this device shared this file, so it already stores it")]
    OwnFile,
    #[error("the file job was canceled")]
    Canceled,
    #[error(
        "this entry names a file this device already holds under different details, so it cannot be downloaded. Ask the member who shared it to share it again."
    )]
    Conflicting,
    #[error("this device is no longer a member of this vault")]
    Revoked,
}

impl From<StoreError> for AgentError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Canceled => Self::Canceled,
            StoreError::Conflicting => Self::Conflicting,
            error => Self::Store(error),
        }
    }
}

impl From<TransferError> for AgentError {
    fn from(error: TransferError) -> Self {
        match error {
            TransferError::Canceled => Self::Canceled,
            TransferError::Store(StoreError::Conflicting) => Self::Conflicting,
            error => Self::Transfer(error),
        }
    }
}

/// An imported copy awaiting the entry write that publishes it.
pub struct PendingShare {
    descriptor: OwnDescriptor,
    gate: Weak<StoreGate>,
}
impl std::ops::Deref for PendingShare {
    type Target = OwnDescriptor;
    fn deref(&self) -> &Self::Target {
        &self.descriptor
    }
}
impl Drop for PendingShare {
    fn drop(&mut self) {
        if let Some(gate) = self.gate.upgrade() {
            let _ = gate.with_store(|store| store.discard(self.descriptor.id()));
        }
    }
}

/// The devices a download dials, one per attempt, in this order: the
/// vault's mailbox when the roster names one, then the sharer and every
/// member whose holdings entry names the file, in an order this device
/// shuffled privately. Attempts go round them in turn until one serves the
/// whole file, passing over every device that sent a record its sharer did
/// not commit to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Sources(Vec<DeviceKey>);

impl Sources {
    #[cfg(feature = "test-utils")]
    pub(crate) fn of(devices: Vec<DeviceKey>) -> Self {
        Self(devices)
    }

    /// The device the attempt numbered `attempt` dials, among those not in
    /// `skipped`; `None` when no other device holds the file.
    #[must_use]
    pub fn nth(&self, attempt: usize, skipped: &BTreeSet<DeviceKey>) -> Option<DeviceKey> {
        let left: Vec<DeviceKey> = self
            .0
            .iter()
            .copied()
            .filter(|device| !skipped.contains(device))
            .collect();
        (!left.is_empty()).then(|| left[attempt % left.len()])
    }

    #[must_use]
    pub fn devices(&self) -> &[DeviceKey] {
        &self.0
    }
}

/// A download a pull found: a file shared with this device, signed for,
/// and the devices that hold it.
pub struct Download {
    /// The entry that holds the file.
    pub name: vor_core::vault::EntryPath,
    pub credential: Credential,
    pub sources: Sources,
}

/// A file the vault's mailbox fetches to hold: what the signed metadata
/// beside a current version names, signed for, and its sharer to fetch it
/// from.
pub struct Relay {
    pub credential: Credential<BlindFile>,
    pub sources: Sources,
}

/// Why publishing a file value did not finish.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// The vault refused the write; nothing changed.
    #[error(transparent)]
    Unwritten(VaultError),
    /// The entry is saved, and its copy is not committed yet. The next
    /// reconcile commits it.
    #[error("the entry was saved, but its file is not being served yet ({error})")]
    Unserved {
        revision: RevisionId,
        error: AgentError,
    },
}

/// A current version that is a file, bound to the device that shared it.
pub struct SharedVersion {
    /// The entry that holds it.
    pub name: vor_core::vault::EntryPath,
    pub descriptor: SharedDescriptor,
}

/// The vault observer that records each stored version, and passes on
/// each stored version and membership change.
struct Observer {
    gate: Weak<StoreGate>,
    changed: Arc<dyn Fn() + Send + Sync>,
}

impl VaultObserver for Observer {
    fn objects(
        &self,
        name: &vor_core::vault::EntryPath,
        content: &vor_core::vault::EntryContent,
    ) -> Result<vor_core::vault::Objects, vor_core::vault::VaultError> {
        crate::payload::objects(name, content)
    }

    fn stored(&self, entry: &EntryVersion) {
        let recorded = self
            .gate
            .upgrade()
            .map(|gate| gate.with_store(|store| store.index(entry)));
        if !matches!(recorded, Some(Ok(Ok(())))) {
            // Opening file state again records it.
            tracing::warn!(target: "vor_files", "a stored version could not be recorded");
        }
        (self.changed)();
    }

    fn membership_changed(&self) {
        (self.changed)();
    }
}

/// The file layer's reading of the files each version carries, with no
/// file state behind it: what a vault whose file state did not open
/// observes with, so it still keeps a version only when its signed files
/// are the files its content carries. Opening the file state later records
/// every version it kept meanwhile.
#[must_use]
pub fn reading_files() -> Arc<dyn VaultObserver> {
    Arc::new(ReadingFiles)
}

struct ReadingFiles;

impl VaultObserver for ReadingFiles {
    fn objects(
        &self,
        name: &vor_core::vault::EntryPath,
        content: &vor_core::vault::EntryContent,
    ) -> Result<vor_core::vault::Objects, vor_core::vault::VaultError> {
        crate::payload::objects(name, content)
    }

    fn stored(&self, _entry: &EntryVersion) {}

    fn membership_changed(&self) {}
}

/// Which downloads a reconcile finds to start.
#[derive(Clone, Copy)]
pub enum FindDownloads<'a> {
    /// Every download the person asked for that is not running.
    Requested { running: &'a BTreeSet<DownloadId> },
    /// Those, and every file shared with this device that never started:
    /// automatic downloads.
    Shared {
        running: &'a BTreeSet<DownloadId>,
        started: &'a BTreeSet<DownloadId>,
    },
}

impl FindDownloads<'_> {
    fn running(&self) -> &BTreeSet<DownloadId> {
        match self {
            Self::Requested { running } | Self::Shared { running, .. } => running,
        }
    }
}

pub struct FileAgent {
    incoming: std::sync::RwLock<Option<Arc<dyn crate::incoming::DownloadTarget>>>,
    gate: Arc<StoreGate>,
    device: DeviceKey,
    /// Called once a held copy is whole, so the holdings entry follows it.
    changed: std::sync::RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl FileAgent {
    /// The file layer of the vault `access` reads. `view` is the unlocked
    /// vault: its roster, its current entries, this device's role, and its
    /// provider's entropy for every serving decision and every channel key.
    /// Opening records every current version not yet recorded, forgets the
    /// others, and settles copies an interrupted share left pending: each
    /// one a current version shares from this device is committed, and
    /// every other one is deleted. The mailbox reads no version and shares
    /// none.
    ///
    /// # Errors
    /// Returns an error if opening or recovering the store, reading current
    /// vault versions, or settling pending shares fails.
    pub fn open(
        home: &vor_vault::extension::ExtensionHome,
        access: &VaultAccess<'_>,
        view: Arc<dyn VaultView>,
        disk: Arc<dyn Disk>,
    ) -> Result<Self, AgentError> {
        let gate = StoreGate::open(home, access.device(), view, disk)?;
        Self::from_gate(access, gate)
    }

    /// Use a ciphertext backend supplied by the application composition root.
    /// Plaintext imports and explicit exports still use the separate disk port.
    ///
    /// # Errors
    /// Returns an error if opening or recovering the supplied backend, reading
    /// current vault versions, or settling pending shares fails.
    pub fn open_with_objects(
        home: &vor_vault::extension::ExtensionHome,
        access: &VaultAccess<'_>,
        view: Arc<dyn VaultView>,
        disk: Arc<dyn Disk>,
        objects: Arc<dyn crate::objects::ObjectStore>,
    ) -> Result<Self, AgentError> {
        let gate = StoreGate::open_with_objects(home, access.device(), view, disk, objects)?;
        Self::from_gate(access, gate)
    }

    fn from_gate(access: &VaultAccess<'_>, gate: StoreGate) -> Result<Self, AgentError> {
        let agent = Self {
            incoming: std::sync::RwLock::new(None),
            gate: Arc::new(gate),
            device: access.device(),
            changed: std::sync::RwLock::new(None),
        };
        if !reads_now(access)? {
            return Ok(agent);
        }
        let mut current = BTreeSet::new();
        let mut own = Vec::new();
        for row in access.directory()? {
            for revision in row.revisions() {
                current.insert(revision);
                own.extend(agent.own_shares(access, revision)?);
            }
        }
        agent.store(|store| {
            store.retain_versions(&current)?;
            store.settle(&own)
        })?;
        Ok(agent)
    }

    ///
    /// # Errors
    /// Returns an error if entropy or the store lease is unavailable, metadata
    /// conflicts, or opening and validating the incoming copy fails.
    pub fn incoming(
        &self,
        access: &VaultAccess<'_>,
        descriptor: &UnboundDescriptor,
    ) -> Result<crate::incoming::IncomingCopy, TransferError> {
        self.gate.incoming(access, descriptor)
    }

    pub fn set_download_target(&self, target: Arc<dyn crate::incoming::DownloadTarget>) {
        *self
            .incoming
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(target);
    }

    /// Close the file store's connection now, while hosting and downloads
    /// that still hold this agent wind down: from here on each of their
    /// steps fails with [`StoreError::Closed`].
    pub fn close(&self) {
        self.gate.close();
    }

    #[cfg(feature = "test-utils")]
    pub(crate) fn gate(&self) -> &StoreGate {
        &self.gate
    }

    fn store<T>(
        &self,
        operate: impl FnOnce(&mut ShareStore) -> Result<T, StoreError>,
    ) -> Result<T, AgentError> {
        Ok(self.gate.with_store(operate)??)
    }

    /// Capture the encrypted database, with the records of every stored
    /// copy inside it, under one metadata lock, once every complete copy
    /// checks. The caller holds the vault borrow through capture.
    ///
    /// # Errors
    /// Returns an error if canceled, a complete copy fails verification, or
    /// the leased store cannot capture the encrypted database.
    pub fn snapshot_storage(
        &self,
        vault: &Vault,
        directory: &vor_fs::StorageDir,
        name: vor_fs::FileName<'_>,
        cancel: &Cancel,
    ) -> Result<(), AgentError> {
        Ok(self.gate.snapshot_storage(vault, directory, name, cancel)?)
    }

    /// Save a private archive through the same journal, flush and publication
    /// path as other explicit exports. Capture runs before the archive is
    /// written.
    ///
    /// # Errors
    /// Returns an error if canceled, capture fails, or the archive cannot be
    /// written, flushed, or published through the export journal.
    pub fn save_backup(
        &self,
        request: crate::backup::Save,
        directory: &Path,
        names: &JournalNames,
        cancel: &Cancel,
        capture: impl FnOnce(
            &vor_fs::StorageDir,
            vor_fs::FileName<'_>,
            &Cancel,
        ) -> Result<(), AgentError>,
    ) -> Result<Published, AgentError> {
        crate::backup::save_archive(&self.gate, request, directory, names, cancel, capture)
    }

    /// The observer to register on this agent's vault engine: it records
    /// every stored version, and calls `changed` after each stored version,
    /// each membership commit, and each held copy that is now whole, any of
    /// which can change what this device downloads, holds and announces.
    #[must_use]
    pub fn observer(&self, changed: Arc<dyn Fn() + Send + Sync>) -> Arc<dyn VaultObserver> {
        *self
            .changed
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(changed.clone());
        Arc::new(Observer {
            gate: Arc::downgrade(&self.gate),
            changed,
        })
    }

    fn changed(&self) {
        if let Some(changed) = self
            .changed
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            changed();
        }
    }

    /// What the current version `revision` of the vault `_access` reads
    /// holds, from the record made when it was stored, without reading the
    /// value. `None` for a version not recorded.
    ///
    /// # Errors
    /// Returns an error if the leased store cannot read or decode the version index.
    pub fn indexed(
        &self,
        _access: &VaultAccess<'_>,
        revision: RevisionId,
    ) -> Result<Option<Indexed>, AgentError> {
        self.store(|store| store.indexed(revision))
    }

    /// What the current version `revision` holds, recorded now from its
    /// value when it was not recorded yet.
    fn recorded(
        &self,
        access: &VaultAccess<'_>,
        revision: RevisionId,
    ) -> Result<Option<Indexed>, AgentError> {
        if let Some(indexed) = self.store(|store| store.indexed(revision))? {
            return Ok(Some(indexed));
        }
        let entry = access.reveal(revision)?;
        self.store(|store| {
            store.index(&entry)?;
            store.indexed(revision)
        })
    }

    /// The files the current version `revision` carries that this device
    /// shared, each signed by this device: the copies it keeps and serves
    /// while a current version carries them, whichever member wrote it.
    fn own_shares(
        &self,
        access: &VaultAccess<'_>,
        revision: RevisionId,
    ) -> Result<Vec<OwnDescriptor>, AgentError> {
        let Some(indexed) = self.recorded(access, revision)? else {
            return Ok(Vec::new());
        };
        let mut own = Vec::new();
        for signed in indexed.into_descriptors() {
            if signed.from() != self.device {
                continue;
            }
            let Ok(shared) = shared_file(access, signed) else {
                continue;
            };
            own.push(
                OwnDescriptor::bind(UnboundDescriptor::clone(&shared), self.device)
                    .map_err(StoreError::from)?,
            );
        }
        Ok(own)
    }

    /// The file `file` the current version `revision` shares, bound to the
    /// device that shared it.
    ///
    /// # Errors
    /// Returns an error if the revision is not current, the file is not indexed,
    /// its sharer or signature is invalid, or vault/store reads fail.
    pub fn shared_version(
        &self,
        access: &VaultAccess<'_>,
        revision: RevisionId,
        file: SharedFileId,
    ) -> Result<SharedVersion, AgentError> {
        let name = access
            .directory()?
            .into_iter()
            .find(|row| row.revisions().contains(&revision))
            .map(|row| row.name().to_owned())
            .ok_or(VaultError::NotFound)?;
        let signed = self
            .indexed(access, revision)?
            .and_then(|indexed| {
                indexed
                    .into_descriptors()
                    .into_iter()
                    .find(|signed| signed.id() == file)
            })
            .ok_or(CredentialError::NotFile)?;
        Ok(SharedVersion {
            name,
            descriptor: shared_file(access, signed)?,
        })
    }

    /// Encrypt a local file into the pending copy `copy` and describe it,
    /// under the file key the copy drew. The caller
    /// [`publish`](Self::publish)es it, or [`discard`](Self::discard)s it.
    /// File state stays available to every other caller while the file is
    /// read and encrypted.
    ///
    /// # Errors
    /// Returns an error if canceled, the source length changes, encryption or
    /// storage fails, or the pending copy cannot be durably recorded.
    pub fn share(
        &self,
        input: &mut impl std::io::Read,
        offer: Offer,
        copy: NewCopy,
        cancel: &Cancel,
        report: Report<'_>,
    ) -> Result<PendingShare, AgentError> {
        let file = self.gate.import(
            input,
            Import {
                name: offer.name,
                size: offer.size,
                copy,
            },
            cancel,
            report,
        )?;
        let descriptor = UnboundDescriptor::new(self.device, file.id, file.key, file.facts);
        Ok(PendingShare {
            descriptor: OwnDescriptor::bind(descriptor, self.device).map_err(StoreError::from)?,
            gate: Arc::downgrade(&self.gate),
        })
    }

    /// The one way a file is published: sign `descriptor` with this
    /// device's key, write the value `compose` makes of it (a document
    /// holding it as an attachment) as the value of `key` over exactly the
    /// versions `expected`, then commit its copy, which this device serves
    /// from then on while a current version carries it. A failed write
    /// commits nothing. `alongside` records what the write carries beside
    /// the entry, in its transaction.
    ///
    /// # Errors
    /// Returns [`PublishError::Unwritten`] if signing, composition, or the
    /// atomic entry write fails. [`PublishError::Unserved`] means the entry
    /// was written but a copy could not be committed for serving; its
    /// revision and copies are retained for recovery.
    pub fn publish(
        &self,
        vault: &mut Vault,
        key: &vor_core::vault::EntryPath,
        expected: &BTreeSet<RevisionId>,
        mut pending: Vec<PendingShare>,
        compose: Compose<'_>,
        alongside: Option<&Alongside<'_>>,
    ) -> Result<RevisionId, PublishError> {
        let descriptors: Vec<&OwnDescriptor> =
            pending.iter().map(|share| &share.descriptor).collect();
        let result = self.publish_owned(vault, key, expected, &descriptors, compose, alongside);
        if matches!(result, Ok(_) | Err(PublishError::Unserved { .. })) {
            // The saved entry owns these copies, committed again at reopen.
            for share in &mut pending {
                share.gate = Weak::new();
            }
        }
        drop(pending);
        result
    }

    fn publish_owned(
        &self,
        vault: &mut Vault,
        key: &vor_core::vault::EntryPath,
        expected: &BTreeSet<RevisionId>,
        descriptors: &[&OwnDescriptor],
        compose: Compose<'_>,
        alongside: Option<&Alongside<'_>>,
    ) -> Result<RevisionId, PublishError> {
        let signed = vault
            .access()
            .and_then(|access| {
                descriptors
                    .iter()
                    .map(|descriptor| sign_share(&access, descriptor))
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(PublishError::Unwritten)?;
        let value = compose(&signed).map_err(PublishError::Unwritten)?;
        let content = vor_core::vault::EntryContent::Value(value);
        let revision = match alongside {
            None => vault.write(key, content, expected),
            Some(alongside) => vault.write_with_extension(
                key,
                content,
                expected,
                alongside.namespace,
                &mut |write| (alongside.record)(write),
            ),
        }
        .map_err(PublishError::Unwritten)?;
        descriptors
            .iter()
            .try_for_each(|descriptor| self.commit(descriptor))
            .map_err(|error| PublishError::Unserved { revision, error })?;
        Ok(revision)
    }

    /// A current version naming `descriptor` is committed: its copy is
    /// served from now on, while a current version carries it.
    pub(crate) fn commit(&self, descriptor: &OwnDescriptor) -> Result<(), AgentError> {
        self.store(|store| store.commit(descriptor))
    }

    /// Bring this device's files in line with the vault, and find the
    /// downloads to start. Every current version this device shared commits
    /// its copy, so a share an interrupted write left pending is served.
    /// `help` is this device's "Help share files I've downloaded" setting.
    ///
    /// Each download the person asked for, of any current version shared
    /// with this device, starts again unless it is running. A request ends
    /// once its file is stored, or when no current version shares its file
    /// any more. With `FindDownloads::Shared`, each file shared with this
    /// device as the selected content of its entry, signed by its sharing
    /// device, a current member, is also requested and started unless it
    /// started before or it is stored. Conflicting versions download only
    /// when asked for. While this device helps share, each current file it
    /// stored and does not hold yet starts too, filling only the copy it
    /// holds; it holds exactly the files current versions carry, and none
    /// once it stops helping.
    ///
    /// # Errors
    /// Returns an error if vault access, metadata reads, copy commits, download
    /// credential creation, request updates, or held-copy cleanup fails.
    /// Earlier completed bookkeeping operations remain committed.
    pub fn reconcile(
        &self,
        vault: &Vault,
        find: FindDownloads<'_>,
        help: vor_vault::Switch,
    ) -> Result<Vec<Download>, AgentError> {
        let access = vault.access()?;
        let level = access.level()?;
        if !reads_now(&access)? {
            return Ok(Vec::new());
        }
        let role = role_of(level, help);
        let (mut downloads, mut found) = self.requested_downloads(&access, find.running())?;
        let held_files = self.store(|store| store.held_files())?;
        let mut current = BTreeSet::new();
        for row in access.directory()? {
            for revision in row.revisions() {
                for share in self.own_shares(&access, revision)? {
                    if self.store(|store| store.stage(&share))?.is_some() {
                        self.commit(&share)?;
                    }
                }
                let Some(indexed) = self.indexed(&access, revision)? else {
                    continue;
                };
                for signed in indexed.into_descriptors() {
                    let Ok(descriptor) = shared_file(&access, signed) else {
                        continue;
                    };
                    current.insert(descriptor.id());
                    let download = descriptor.download_id();
                    if !role.serves_held()
                        || descriptor.from() == self.device
                        || held_files.contains(&descriptor.id())
                        || find.running().contains(&download)
                        || self.received(&descriptor)? != Some(Receipt::Stored)
                        || !found.insert(download)
                    {
                        continue;
                    }
                    downloads.push(self.download_job(&access, row.name(), &descriptor)?);
                }
            }
            let FindDownloads::Shared { started, .. } = find else {
                continue;
            };
            let selected: Vec<RevisionId> = match row.selection() {
                Selection::Single(revision) => vec![revision],
                Selection::Agreed(agreed) => agreed.revisions().collect(),
                Selection::Conflict => Vec::new(),
            };
            let mut files = Vec::new();
            for revision in selected {
                if let Some(indexed) = self.indexed(&access, revision)? {
                    for signed in indexed.into_descriptors() {
                        if !files
                            .iter()
                            .any(|kept: &SignedDescriptor| kept.id() == signed.id())
                        {
                            files.push(signed);
                        }
                    }
                }
            }
            for descriptor in files
                .into_iter()
                .filter_map(|signed| shared_file(&access, signed).ok())
            {
                let download = descriptor.download_id();
                if self.received(&descriptor)? == Some(Receipt::Stored)
                    || started.contains(&download)
                    || find.running().contains(&download)
                    || !found.insert(download)
                {
                    continue;
                }
                // Automatic downloads are requests the setting made.
                match self.request(&descriptor) {
                    Err(AgentError::OwnFile) => continue,
                    requested => requested?,
                }
                downloads.push(self.download_job(&access, row.name(), &descriptor)?);
            }
        }
        let kept = if role.serves_held() {
            current
        } else {
            BTreeSet::new()
        };
        self.store(|store| store.retain_held(&kept))?;
        Ok(downloads)
    }

    /// A download of `descriptor`, the file of the entry `name`, signed for
    /// now, from the devices that hold it: the one way a download is made.
    ///
    /// # Errors
    /// Returns an error if fresh credential entropy or the current source
    /// roster and holdings cannot be read.
    pub fn download_job(
        &self,
        access: &VaultAccess<'_>,
        name: &vor_core::vault::EntryPath,
        descriptor: &SharedDescriptor,
    ) -> Result<Download, AgentError> {
        Ok(Download {
            name: name.to_owned(),
            credential: Credential::draw(access, descriptor)?,
            sources: self.sources(access, descriptor.id(), descriptor.from())?,
        })
    }

    /// Every download the person asked for, of any current version shared
    /// with this device, that is not running, with every requested download
    /// still current. A request ends once its file is stored, or when no
    /// current version shares its file with this device.
    fn requested_downloads(
        &self,
        access: &vor_vault::VaultAccess<'_>,
        running: &BTreeSet<DownloadId>,
    ) -> Result<(Vec<Download>, BTreeSet<DownloadId>), AgentError> {
        let mut requested = self.store(|store| store.requested())?;
        let mut asked = BTreeSet::new();
        let mut downloads = Vec::new();
        for row in access.directory()? {
            for revision in row.revisions() {
                let Some(indexed) = self.indexed(access, revision)? else {
                    continue;
                };
                for signed in indexed.into_descriptors() {
                    let Ok(descriptor) = shared_file(access, signed) else {
                        continue;
                    };
                    let download = descriptor.download_id();
                    if !requested.remove(&download) || !asked.insert(download) {
                        continue;
                    }
                    if self.received(&descriptor)? == Some(Receipt::Stored) {
                        self.store(|store| store.unrequest(download))?;
                        continue;
                    }
                    if !running.contains(&download) {
                        downloads.push(self.download_job(access, row.name(), &descriptor)?);
                    }
                }
            }
        }
        // No current version shares these files with this device.
        for download in requested {
            self.store(|store| store.unrequest(download))?;
        }
        Ok((downloads, asked))
    }

    /// The devices a download of `file`, which `sharer` shared, dials: the
    /// vault's mailbox first, then the sharer and every member whose
    /// holdings entry names the file, shuffled with this vault's entropy so
    /// no member learns another's order. This device is never among them.
    fn sources(
        &self,
        access: &VaultAccess<'_>,
        file: SharedFileId,
        sharer: DeviceKey,
    ) -> Result<Sources, AgentError> {
        let mut others: Vec<DeviceKey> = Vec::new();
        if sharer != self.device && access.is_member(sharer) {
            others.push(sharer);
        }
        for holder in Self::holders(access, file)? {
            if holder != self.device && !others.contains(&holder) {
                others.push(holder);
            }
        }
        for at in (1..others.len()).rev() {
            let drawn = u64::from_le_bytes(access.random_array::<8>()?);
            let choices = u64::try_from(at + 1).map_err(|_| VaultError::Invalid)?;
            let to = usize::try_from(drawn % choices).map_err(|_| VaultError::Invalid)?;
            others.swap(at, to);
        }
        let mut sources: Vec<DeviceKey> = access
            .mailbox()
            .filter(|mailbox| *mailbox != self.device)
            .into_iter()
            .collect();
        sources.extend(others);
        Ok(Sources(sources))
    }

    /// Every member whose holdings entry names `file`: the one check of a
    /// holdings entry. It counts only at its device's own holdings key,
    /// written by that device, a current member that writes, and signed by
    /// it, so a removed member's entry, another member's copy of it, or a
    /// reader's names nobody.
    fn holders(
        access: &VaultAccess<'_>,
        file: SharedFileId,
    ) -> Result<BTreeSet<DeviceKey>, AgentError> {
        let mut holders = BTreeSet::new();
        for holdings in Self::holdings(access)? {
            if holdings.files().contains(&file) {
                holders.insert(holdings.device());
            }
        }
        Ok(holders)
    }

    /// Every current holdings entry that counts.
    fn holdings(access: &VaultAccess<'_>) -> Result<Vec<SignedHoldings>, AgentError> {
        let folder = format!("{HOLDINGS_FOLDER}/");
        let mut found = Vec::new();
        for row in access.directory()? {
            if !row.name().as_str().starts_with(&folder) {
                continue;
            }
            for revision in row.revisions() {
                let version = access.reveal(revision)?;
                let Some(value) = version.content().value() else {
                    continue;
                };
                let Held::Holdings(holdings) = Held::of(version.name(), value.as_bytes()) else {
                    continue;
                };
                let device = holdings.device();
                if version.author() == device
                    && access.writes(device)
                    && access
                        .verify_member_extension(
                            PURPOSE,
                            device,
                            &holdings.statement(),
                            &holdings.signature,
                        )
                        .is_ok()
                {
                    found.push(*holdings);
                }
            }
        }
        Ok(found)
    }

    /// Bring this device's holdings entry in line with the files it serves
    /// besides its own: every held copy a current version carries, while
    /// it helps share (`help`). It writes the entry when the set changed,
    /// deletes it once the set is empty, and writes nothing otherwise; a
    /// device that cannot write keeps none. The one way a holdings entry is
    /// written.
    ///
    /// # Errors
    /// Returns an error if access, holdings metadata, signing, encoding, or
    /// writing the holdings entry fails, including a stale revision set.
    pub fn announce(
        &self,
        vault: &mut Vault,
        help: vor_vault::Switch,
    ) -> Result<Option<RevisionId>, AgentError> {
        let (path, expected, change) = {
            let access = vault.access()?;
            if !reads_now(&access)? || !matches!(role_of(access.level()?, help), Role::Writer(_)) {
                return Ok(None);
            }
            let path = holdings_path(self.device)?;
            let mut served = BTreeSet::new();
            if role_of(access.level()?, help).serves_held() {
                for object in self.store(|store| store.held_objects())? {
                    if carries_current(&access, &object)? {
                        served.insert(object.id());
                    }
                }
            }
            let expected = access
                .directory()?
                .into_iter()
                .find(|row| *row.name() == path)
                .map(|row| row.revisions())
                .unwrap_or_default();
            let mut announced = Vec::new();
            for revision in &expected {
                let version = access.reveal(*revision)?;
                announced.push(version.content().value().map(|value| {
                    match Held::of(version.name(), value.as_bytes()) {
                        Held::Holdings(holdings) if version.author() == self.device => {
                            Some(holdings.files().clone())
                        }
                        Held::Holdings(_) | Held::Fields(_) | Held::Damaged => None,
                    }
                }));
            }
            let change = match announced.as_slice() {
                [] | [None] if served.is_empty() => None,
                [Some(Some(files))] if *files == served => None,
                _ if served.is_empty() => Some(EntryContent::Tombstone),
                _ => {
                    let holdings = Holdings::new(self.device, served)?;
                    let signed = SignedHoldings {
                        signature: access.sign_extension(PURPOSE, &holdings.statement())?,
                        holdings,
                    };
                    Some(EntryContent::Value(
                        EntryValue::new(signed.encode()?).map_err(VaultError::from)?,
                    ))
                }
            };
            (path, expected, change)
        };
        let Some(content) = change else {
            return Ok(None);
        };
        Ok(Some(vault.write(&path, content, &expected)?))
    }

    /// The files the vault's mailbox fetches to hold: each one a current
    /// version carries, from the signed metadata beside it, as its sharer
    /// signed it, that it does not hold whole yet, signed for now, fetched
    /// from its sharer. Facts no current member signed name nothing, and a
    /// file its sharer signed under two sets of facts is fetched under
    /// neither. It keeps the copies of exactly the files it fetches.
    /// Nothing for a device that is not the mailbox.
    ///
    /// # Errors
    /// Returns an error if current file facts, held-copy cleanup, storage
    /// metadata, or fresh download credentials cannot be obtained.
    pub fn relays(&self, access: &VaultAccess<'_>) -> Result<Vec<Relay>, AgentError> {
        if role_of(access.level()?, vor_vault::Switch::Off) != Role::Mailbox {
            return Ok(Vec::new());
        }
        let mut signed: std::collections::BTreeMap<SharedFileId, Vec<FileObject>> =
            std::collections::BTreeMap::new();
        for carried in access.current_objects()? {
            if let Some(object) = carried_file(access, &carried) {
                let facts = signed.entry(object.id()).or_default();
                if !facts.contains(&object) {
                    facts.push(object);
                }
            }
        }
        let current: Vec<FileObject> = signed
            .into_values()
            .filter_map(|facts| match facts.as_slice() {
                [object] => Some(*object),
                _ => None,
            })
            .collect();
        let ids: BTreeSet<SharedFileId> = current.iter().map(FileObject::id).collect();
        self.store(|store| store.retain_held(&ids))?;
        let held_files = self.store(|store| store.held_files())?;
        let mut relays = Vec::new();
        for object in current {
            if held_files.contains(&object.id()) || object.from() == self.device {
                continue;
            }
            let file = BlindFile(object);
            relays.push(Relay {
                credential: Credential::draw(access, &file)?,
                sources: Sources(vec![file.from()]),
            });
        }
        Ok(relays)
    }

    /// Serve this vault's onion listener until `stop` or until the listener
    /// closes. At most `limit` streams are handled at once; further streams
    /// wait in the listener queue. The stall rule ends a stream that stops
    /// moving; its recipient resumes. A handler that panics ends hosting,
    /// and is reported.
    ///
    /// # Errors
    /// Returns a handler task failure, such as a panic. Peer failures stay
    /// within their handler; stopping or a closed listener ends successfully.
    pub async fn host(
        &self,
        listener: Arc<dyn OnionListenerPort>,
        rule: StallRule,
        limit: std::num::NonZeroUsize,
        stop: CancellationToken,
    ) -> Result<(), HandlerFailed> {
        let mut handlers = Handlers::new(limit);
        let hosted = loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break Ok(()),
                Some(ended) = handlers.next(), if !handlers.is_empty() => {
                    if let Err(failed) = ended {
                        break Err(failed);
                    }
                }
                stream = listener.accept(), if handlers.has_room() => match stream {
                    Ok(stream) => self.spawn_handler(&mut handlers, stream, rule),
                    Err(_) => break Ok(()),
                },
            }
        };
        handlers.shutdown().await;
        hosted
    }

    /// Serve one download stream.
    fn spawn_handler(&self, handlers: &mut Handlers<()>, stream: OutboundStream, rule: StallRule) {
        let gate = self.gate.clone();
        handlers.spawn(async move {
            // A locked vault provides no entropy and serves nothing.
            let (Ok(secret), Ok(encapsulation)) = (gate.entropy().await, gate.entropy().await)
            else {
                return;
            };
            let keys = crate::transfer::ServerKeys::new(&secret, &encapsulation);
            let progress = Progress::new();
            let mut stream = Watched::new(stream, progress.clone());
            let _ = rule
                .guard(&progress, serve(&mut stream, gate.as_ref(), rule, keys))
                .await;
        });
    }

    /// The person, or the automatic-download setting, asked for the file
    /// `descriptor` names: every reconcile starts its download again until
    /// it is stored, they cancel it, or the file is gone. This device never
    /// downloads a file it shared.
    ///
    /// # Errors
    /// Returns [`AgentError::OwnFile`] for this device's own share, or a
    /// store error if the durable request cannot be recorded.
    pub fn request(&self, descriptor: &UnboundDescriptor) -> Result<(), AgentError> {
        if descriptor.from() == self.device {
            return Err(AgentError::OwnFile);
        }
        self.store(|store| store.request(descriptor.download_id()))
    }

    /// The person canceled the download of `download`.
    ///
    /// # Errors
    /// Returns a store error if the durable request cannot be removed.
    pub fn unrequest(&self, download: DownloadId) -> Result<(), AgentError> {
        self.store(|store| store.unrequest(download))
    }

    /// The person canceled `download`, which fills a copy in this store:
    /// the partial copy goes, with its file key and encrypted records.
    ///
    /// # Errors
    /// Returns a store error if the partial copy cannot be removed.
    pub fn discard_incoming(&self, download: DownloadId) -> Result<(), AgentError> {
        self.store(|store| store.discard_incoming(download))
    }

    /// The person canceled `download`, whose run has stopped: the partial
    /// copy it filled through this agent's download target goes.
    pub(crate) fn discard_download(&self, download: DownloadId) -> Result<(), AgentError> {
        let target = self
            .incoming
            .read()
            .map_err(|_| StoreError::Poisoned)?
            .clone();
        target.map_or(Ok(()), |target| target.discard(download))
    }

    /// How far this device's download of this payload has come, if it began.
    ///
    /// # Errors
    /// Returns a store error if the receipt cannot be read or its metadata conflicts.
    pub fn received(&self, descriptor: &UnboundDescriptor) -> Result<Option<Receipt>, AgentError> {
        self.store(|store| store.download_receipt(descriptor))
    }

    /// Whether this device stores the whole file `descriptor` names as its
    /// own shared copy.
    ///
    /// # Errors
    /// Returns a store error if the stored copy cannot be read or decoded.
    pub fn is_stored(&self, descriptor: &UnboundDescriptor) -> Result<bool, AgentError> {
        Ok(self.store(|store| store.stored_copy(descriptor))?.is_some())
    }

    /// Whether this device holds the whole file `file` to serve besides its
    /// own.
    ///
    /// # Errors
    /// Returns a store error if the held-file identities cannot be read.
    pub fn holds(&self, file: SharedFileId) -> Result<bool, AgentError> {
        Ok(self.store(|store| store.held_files())?.contains(&file))
    }

    /// The generation of every copy this device stores, which moves with
    /// each change to whether a file is stored here.
    ///
    /// # Errors
    /// Returns a store error if the generation cannot be read.
    pub fn stored_generation(&self) -> Result<crate::store::StoredGeneration, AgentError> {
        self.store(|store| store.stored_generation())
    }

    /// Save an ordinary, unprotected copy of the stored file `descriptor`
    /// names into `directory`, written under one of the temporary `names`
    /// before it is placed. It is the only way file plaintext leaves this
    /// device's storage. It can repeat.
    ///
    /// # Errors
    /// Returns an error if no local copy exists, its metadata or records cannot
    /// be read and authenticated, cancellation is requested, or export fails.
    pub fn save_copy(
        &self,
        descriptor: &UnboundDescriptor,
        directory: &Path,
        names: &JournalNames,
        cancel: &Cancel,
        report: Report<'_>,
    ) -> Result<Published, AgentError> {
        let copy = self
            .store(|store| store.stored_copy(descriptor))?
            .ok_or(AgentError::NoLocalCopy)?;
        self.save(&copy, directory, names, cancel, report)
    }

    /// The one way file plaintext leaves this device's storage: `copy`,
    /// decrypted into `directory`.
    fn save(
        &self,
        copy: &CompleteCopy,
        directory: &Path,
        names: &JournalNames,
        cancel: &Cancel,
        report: Report<'_>,
    ) -> Result<Published, AgentError> {
        Ok(save_copy(
            copy,
            &crate::transfer::SaveDirectory::open(directory).map_err(StoreError::from)?,
            &self.gate,
            names,
            cancel,
            report,
        )?)
    }

    /// The stored file `descriptor` names, as the source of a new share:
    /// its plaintext read in memory and verified against its recorded
    /// digest as the share reads it.
    ///
    /// # Errors
    /// Returns an error if no local copy exists or its metadata or encrypted
    /// records cannot be opened. Authentication errors surface while reading.
    pub fn stored_source(
        &self,
        descriptor: &UnboundDescriptor,
    ) -> Result<crate::transfer::Source, AgentError> {
        let copy = self
            .store(|store| store.stored_copy(descriptor))?
            .ok_or(AgentError::NoLocalCopy)?;
        let blob = copy
            .objects
            .read(copy.blob, crate::objects::ObjectOffset::ZERO)
            .map_err(StoreError::from)?;
        Ok(crate::transfer::stored_source(copy, blob))
    }

    /// Download the file `credential` grants into this device's private
    /// copy, from `sources`, one per attempt, until it is stored or
    /// `cancel`. While this device helps share, the same records also fill
    /// the copy it holds to serve, so a file stored before it helped is
    /// fetched again into that copy alone, its private copy left as it is.
    ///
    /// # Errors
    /// Returns an error if the download target is unavailable, access is
    /// revoked, cancellation is requested, local storage or verification
    /// fails, or the completed receipt cannot be recorded. Transient peer
    /// failures are retried through the shared download loop.
    pub async fn download(
        &self,
        dial: &dyn DialPort,
        credential: &Credential,
        sources: &Sources,
        reconnect: Reconnect,
        cancel: &Cancel,
        report: DownloadReport<'_>,
    ) -> Result<Durability, AgentError> {
        let descriptor = credential.descriptor();
        let target = self
            .incoming
            .read()
            .map_err(|_| StoreError::Poisoned)?
            .clone()
            .ok_or(AgentError::NoLocalCopy)?;
        // The receipt comes first, so a copy the download begins is never
        // left untracked by a crash.
        let stored = self.received(descriptor)? == Some(Receipt::Stored);
        if !stored {
            self.store(|store| store.record_download(descriptor, Receipt::Partial))?;
        }
        let held = || {
            self.gate.held_partial(
                &descriptor.object(),
                Check::Keyed {
                    key: descriptor.key().clone(),
                    layout: crate::record::Layout::new(descriptor.file().size()),
                    digest: descriptor.file().sha256(),
                },
                cancel,
            )
        };
        let helps = self
            .gate
            .role()
            .await
            .is_ok_and(super::store::Role::serves_held);
        let mut sink: Box<dyn DownloadSink> = match (helps, stored) {
            (true, true) => Box::new(held()?),
            (true, false) => Box::new(Both {
                private: target.begin(descriptor, cancel).await?,
                held: held()?,
            }),
            (false, _) => target.begin(descriptor, cancel).await?,
        };
        report(DownloadStep::Downloading(sink.progress()));
        let durability = self
            .fill(
                dial,
                Fetch {
                    credential,
                    sources,
                },
                sink.as_mut(),
                reconnect,
                cancel,
                report,
            )
            .await?;
        cancel
            .proceed(|| self.store(|store| store.record_download(descriptor, Receipt::Stored)))
            .ok_or(AgentError::Canceled)??;
        self.changed();
        Ok(durability)
    }

    /// Fetch the file `relay` names into the copy the mailbox holds, from
    /// its sources, until it is whole or `cancel`. It holds no key: it
    /// keeps each record of the right length, and serves the copy once
    /// every record is in.
    ///
    /// # Errors
    /// Returns an error if opening the held copy, local storage, verification,
    /// or final commit fails, or access is revoked or cancellation requested.
    /// Transient peer failures are retried through the shared download loop.
    pub async fn relay(
        &self,
        dial: &dyn DialPort,
        relay: &Relay,
        reconnect: Reconnect,
        cancel: &Cancel,
    ) -> Result<Durability, AgentError> {
        let mut held =
            self.gate
                .held_partial(relay.credential.file().object(), Check::Blind, cancel)?;
        self.fill(
            dial,
            Fetch {
                credential: &relay.credential,
                sources: &relay.sources,
            },
            &mut held,
            reconnect,
            cancel,
            &|_| {},
        )
        .await
    }

    /// Fill `sink` with the file `fetch` names from its sources, one
    /// device per attempt, resuming from whichever answers, until the file
    /// is stored or `cancel`. A device that is away or that does not serve
    /// the file now costs that attempt only; the next attempt asks the next
    /// device, paced by `reconnect`. A device that sends digests or a
    /// record the sharer did not commit to is caught at that record, and no
    /// later attempt of this download, resumed from whichever device
    /// answers, asks it again. Records the sharer committed to that do not
    /// open under the file's key, or add up to another file, are useless:
    /// the copy is dropped and the download waits for its next start.
    async fn fill<F: Fetched>(
        &self,
        dial: &dyn DialPort,
        fetch: Fetch<'_, F>,
        sink: &mut dyn DownloadSink,
        mut reconnect: Reconnect,
        cancel: &Cancel,
        report: DownloadReport<'_>,
    ) -> Result<Durability, AgentError> {
        let Fetch {
            credential,
            sources,
        } = fetch;
        let downloading = |progress| report(DownloadStep::Downloading(progress));
        let stored = credential.file().stored();
        let mut attempt = 0_usize;
        // Every holder that sent digests or a record its sharer did not
        // commit to, passed over for the rest of this download.
        let mut forged = BTreeSet::new();
        loop {
            if self.gate.member(self.device).await.is_err() {
                return Err(AgentError::Revoked);
            }
            let before = sink.records();
            let end = if sink.records() == stored.count() {
                None
            } else if let Some(source) = sources.nth(attempt, &forged) {
                let rule = reconnect.stall();
                let Ok(tagged) = self.gate.member_tag(&credential.statement(source)).await else {
                    return Err(AgentError::Revoked);
                };
                let fetched = async {
                    let (progress, mut stream) =
                        match connect(dial, &self.gate, source, rule).await? {
                            Ok(connected) => connected,
                            Err(error) => return Ok(Err(error)),
                        };
                    rule.guard(
                        &progress,
                        receive(&mut stream, credential, &tagged, &mut *sink, &downloading),
                    )
                    .await
                };
                let outcome: Result<Result<(), TransferError>, Stalled> = tokio::select! {
                    () = cancel.canceled() => return Err(AgentError::Canceled),
                    outcome = fetched => outcome,
                };
                match outcome {
                    Ok(Ok(())) => None,
                    Err(Stalled) => Some(AttemptEnd::Stalled),
                    // A holder that sends digests or a record its sharer
                    // did not commit to ends this attempt, and no later
                    // attempt of this download asks it again.
                    Ok(Err(TransferError::PeerRecord(_))) => {
                        forged.insert(source);
                        Some(AttemptEnd::Ended)
                    }
                    // A holder that is away, does not serve the file now,
                    // or answers out of turn costs only this attempt.
                    Ok(Err(
                        TransferError::Unavailable
                        | TransferError::Absent
                        | TransferError::Response
                        | TransferError::KeyAgreement,
                    )) => Some(AttemptEnd::Ended),
                    // Records its sharer committed to that are not the
                    // file: the copy is dropped.
                    Ok(Err(TransferError::Mismatch)) => {
                        sink.abort()?;
                        return Err(TransferError::Mismatch.into());
                    }
                    // Local failures do not retry.
                    Ok(Err(error)) => return Err(error.into()),
                }
            } else {
                Some(AttemptEnd::Ended)
            };
            let Some(end) = end else {
                return match sink.commit().await {
                    Err(TransferError::Mismatch) => {
                        sink.abort()?;
                        Err(TransferError::Mismatch.into())
                    }
                    committed => Ok(committed?),
                };
            };
            report(DownloadStep::Unreachable);
            if sink.records() > before {
                reconnect.progressed();
            }
            attempt = attempt.wrapping_add(1);
            tokio::select! {
                () = cancel.canceled() => return Err(AgentError::Canceled),
                () = reconnect.pause(end) => {}
            }
        }
    }

    /// Remove bytes no entry needs. Shared serving copies follow current
    /// entries; private attachments also follow retained history.
    ///
    /// # Errors
    /// Returns an error if current or retained historical versions cannot be
    /// read, or the store cannot remove unused copies.
    pub fn cleanup(&self, access: &VaultAccess<'_>, private: bool) -> Result<(), AgentError> {
        if !reads_now(access)? {
            return Ok(());
        }
        let mut retained = BTreeSet::new();
        for row in access.directory()? {
            let revisions: Vec<_> = if private {
                access
                    .history(row.name())?
                    .versions
                    .into_iter()
                    .map(|row| row.revision)
                    .collect()
            } else {
                row.revisions().into_iter().collect()
            };
            for revision in revisions {
                for share in self.own_shares(access, revision)? {
                    retained.insert(share.id());
                }
            }
        }
        self.store(|store| store.cleanup(&retained, private))
    }
}

/// One file to fetch: the credential that signs for it, and the devices
/// that hold it.
struct Fetch<'a, F> {
    credential: &'a Credential<F>,
    sources: &'a Sources,
}

/// Connect to the file port at `device`'s current address within one
/// stall window, and watch the stream's progress. A device that is not a
/// current member is unreachable, like a device that is offline.
async fn connect(
    dial: &dyn DialPort,
    gate: &StoreGate,
    device: DeviceKey,
    rule: StallRule,
) -> Result<Result<(Progress, Watched<OutboundStream>), TransferError>, Stalled> {
    let Ok(route) = gate.route_to(device).await else {
        return Ok(Err(TransferError::Unavailable));
    };
    let stream = rule
        .guard(
            &Progress::new(),
            dial.open(
                route.address,
                ServicePort::Files,
                vor_onion::ClientDiscovery::Restricted(&route.discovery),
            ),
        )
        .await?;
    let progress = Progress::new();
    Ok(stream
        .map(|stream| (progress.clone(), Watched::new(stream, progress)))
        .map_err(|_| TransferError::Unavailable))
}

/// Whether this device reads the vault now: its level reads and it holds
/// the data keys, which a reader that just joined holds once the
/// authority's key grant reaches it. Until then the file layer has nothing
/// of the vault to act on, and acts on the next change.
fn reads_now(access: &VaultAccess<'_>) -> Result<bool, AgentError> {
    Ok(access.level()?.reads() && access.reads_now())
}
