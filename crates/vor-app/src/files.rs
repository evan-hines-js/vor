//! File sharing for one unlocked vault. Sharing writes a `"type": "vor"`
//! payload into the vault; a payload addressed to this device downloads
//! over Tor into the vault's encrypted file storage when the person asks,
//! or after each pull once they turned on automatic downloads. Saving a
//! copy, which a person asks for, is the only way a file leaves it.
mod blocking;
#[cfg(feature = "networked")]
mod incoming;

use crate::{blocking_pool::BlockingPool, read_access, AppError, FileFault};
use blocking::Blocking;
use serde::{Deserialize, Serialize};
#[cfg(feature = "networked")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    path::PathBuf,
    sync::Arc,
};
use tokio::{
    runtime::Handle,
    sync::{watch, Mutex, Notify},
    task::JoinHandle,
};
#[cfg(feature = "networked")]
use tokio_util::sync::CancellationToken;
use vor_core::vault::{EntryPath, RevisionId};
use vor_files::{
    agent::{AgentError, FileAgent, Offer, PublishError, SharedVersion},
    cancel::Cancel,
    downloads::{DownloadState, Downloads, Failure, Unforgotten},
    payload::{DownloadId, FileName, SharedFileId, SignedDescriptor, UnboundDescriptor},
    progress::Progress,
    store::{JournalNames, NewCopy, Receipt},
    transfer::{Disk, Durability, Published},
};
#[cfg(feature = "networked")]
use vor_files::{
    agent::{Download, FindDownloads},
    downloads::{Closed, Start},
};
#[cfg(feature = "networked")]
use vor_onion::{egress::OnionListenerPort, DialPort};
use vor_vault::{local::LocalVault, VaultAccess};

#[cfg(feature = "networked")]
const HOST_SLOTS: std::num::NonZeroUsize = match std::num::NonZeroUsize::new(8) {
    Some(slots) => slots,
    None => panic!("nonzero slots"),
};
/// A file job: a download by the durable id of the shared copy it
/// receives, so asking for one file again names the same job; a share or a
/// saved copy by the count this session gave it. Replies carry it as text,
/// `download-` and 64 hex digits, or `share-` or `save-` and the count.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FileJobId {
    Download(DownloadId),
    Share(NonZeroU64),
    Save(NonZeroU64),
}

impl std::fmt::Display for FileJobId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Download(download) => write!(
                f,
                "download-{}",
                vor_ids::hex_id::encode_bytes(download.as_bytes())
            ),
            Self::Share(count) => write!(f, "share-{count}"),
            Self::Save(count) => write!(f, "save-{count}"),
        }
    }
}

/// Text that names no file job.
#[derive(Debug, thiserror::Error)]
#[error("not a file job id")]
pub struct NotAFileJob;

impl std::str::FromStr for FileJobId {
    type Err = NotAFileJob;
    fn from_str(text: &str) -> Result<Self, NotAFileJob> {
        let count = |digits: &str| {
            digits
                .parse::<NonZeroU64>()
                .ok()
                .filter(|count| count.to_string() == digits)
                .ok_or(NotAFileJob)
        };
        match text.split_once('-').ok_or(NotAFileJob)? {
            ("download", digits) => {
                let bytes = vor_ids::hex_id::decode_array(digits).map_err(|_| NotAFileJob)?;
                Ok(Self::Download(DownloadId::from_bytes(bytes)))
            }
            ("share", digits) => count(digits).map(Self::Share),
            ("save", digits) => count(digits).map(Self::Save),
            _ => Err(NotAFileJob),
        }
    }
}

impl Serialize for FileJobId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for FileJobId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A job's status, tagged by what it does; each direction has only the
/// states a job of that direction reaches.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "direction", content = "status", rename_all = "snake_case")]
pub enum FileJobStatus {
    Sharing(SharingStatus),
    Receiving(ReceivingStatus),
    Saving(SavingStatus),
}

/// Encrypting a file in, then writing its entry.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SharingStatus {
    /// Started, and not yet reporting progress.
    Starting,
    /// The cleaner this device chose is cleaning a file before it is
    /// encrypted.
    Cleaning,
    /// `done` of the file's `total` bytes are encrypted in.
    Running(Progress),
    Canceled,
    Shared {
        revision: String,
    },
    Failed {
        error: crate::error::ErrorReport,
    },
}

/// Downloading a file into this device's encrypted file storage.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReceivingStatus {
    /// Started, and not yet reporting progress.
    Starting,
    /// An automatic download waiting for its turn.
    Queued,
    /// `done` of the file's `total` bytes are downloaded.
    Running(Progress),
    /// A requested download waiting for a device that holds the file,
    /// its sharer `sharer` among them, to come online. It asks again on
    /// its own.
    Unreachable {
        sharer: String,
    },
    /// A download waiting for the network, which it resumes on.
    Paused,
    /// A requested download whose last attempt stopped with `error`, such
    /// as the records it received adding up to another file. It is still
    /// requested and starts again after the next sync or unlock.
    Waiting {
        error: crate::error::ErrorReport,
    },
    Canceled,
    /// Stored in this device's encrypted file storage.
    Downloaded,
    /// Stored, but the disk could not confirm it survives a crash.
    DownloadedUnconfirmed,
    Failed {
        error: crate::error::ErrorReport,
    },
}

/// Saving an ordinary copy of a stored file.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SavingStatus {
    /// Started, and not yet reporting progress.
    Starting,
    /// `done` of the file's `total` bytes are saved.
    Running(Progress),
    Canceled,
    /// An ordinary copy saved at `path`.
    Saved {
        path: PathBuf,
    },
    SavedUnconfirmed {
        path: PathBuf,
    },
    Failed {
        error: crate::error::ErrorReport,
    },
}

/// The states every direction shares: running with progress, and stopping.
trait JobStatus: Clone {
    /// Record `progress` while the job is starting or running; whether it
    /// did. A job that stopped keeps the status it stopped with.
    fn progress(&mut self, progress: Progress) -> bool;
    /// How a job stopped by `error` ends: canceled, or failed.
    fn stopped(error: AgentError) -> Self;
}

impl JobStatus for SharingStatus {
    fn progress(&mut self, progress: Progress) -> bool {
        let running = matches!(self, Self::Starting | Self::Cleaning | Self::Running(_));
        if running {
            *self = Self::Running(progress);
        }
        running
    }
    fn stopped(error: AgentError) -> Self {
        match error {
            AgentError::Canceled => Self::Canceled,
            error => Self::Failed {
                error: crate::error::ErrorReport::new(error),
            },
        }
    }
}

impl JobStatus for SavingStatus {
    fn progress(&mut self, progress: Progress) -> bool {
        let running = matches!(self, Self::Starting | Self::Running(_));
        if running {
            *self = Self::Running(progress);
        }
        running
    }
    fn stopped(error: AgentError) -> Self {
        match error {
            AgentError::Canceled => Self::Canceled,
            error => Self::Failed {
                error: crate::error::ErrorReport::new(error),
            },
        }
    }
}

impl SharingStatus {
    fn is_active(&self) -> bool {
        matches!(self, Self::Starting | Self::Cleaning | Self::Running(_))
    }

    /// How a share whose cleaner refused a file ends: canceled, or failed.
    fn refused(error: crate::cleaner::CleanError) -> Self {
        match error {
            crate::cleaner::CleanError::Canceled => Self::Canceled,
            error => Self::Failed {
                error: crate::error::ErrorReport::new(error),
            },
        }
    }
}

impl SavingStatus {
    fn is_active(&self) -> bool {
        matches!(self, Self::Starting | Self::Running(_))
    }
}

#[derive(Serialize)]
pub struct FileJobSnapshot {
    job: FileJobId,
    /// The entry's key.
    name: String,
    /// The file's name.
    file: String,
    #[serde(flatten)]
    status: FileJobStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileHostingStatus {
    Offline,
    Serving,
    Unavailable,
}

/// What a share or save job does, and its status.
enum Work {
    Sharing(watch::Receiver<SharingStatus>),
    Saving(watch::Receiver<SavingStatus>),
}

/// A job's status as it changes, for reading once the job lock is let go.
#[derive(Clone)]
enum StatusWatch {
    Sharing(watch::Receiver<SharingStatus>),
    Saving(watch::Receiver<SavingStatus>),
}

impl StatusWatch {
    fn status(&self) -> FileJobStatus {
        match self {
            Self::Sharing(status) => FileJobStatus::Sharing(status.borrow().clone()),
            Self::Saving(status) => FileJobStatus::Saving(status.borrow().clone()),
        }
    }
}

impl Work {
    fn watch(&self) -> StatusWatch {
        match self {
            Self::Sharing(status) => StatusWatch::Sharing(status.clone()),
            Self::Saving(status) => StatusWatch::Saving(status.clone()),
        }
    }

    fn status(&self) -> FileJobStatus {
        self.watch().status()
    }

    fn is_active(&self) -> bool {
        match self {
            Self::Sharing(status) => status.borrow().is_active(),
            Self::Saving(status) => status.borrow().is_active(),
        }
    }
}

struct Job {
    name: String,
    file: String,
    work: Work,
    cancel: Cancel,
    task: JoinHandle<()>,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.task.abort();
    }
}

/// Serving downloads, and reconciling after each pull or membership change.
#[cfg(feature = "networked")]
struct Hosting {
    stop: CancellationToken,
    task: JoinHandle<()>,
    reconciling: JoinHandle<()>,
}

#[cfg(feature = "networked")]
impl Drop for Hosting {
    fn drop(&mut self) {
        self.stop.cancel();
        self.task.abort();
        self.reconciling.abort();
    }
}

/// Wakes reconciling: after a pull finishes, and after each stored version
/// or membership change. A wake while nothing reconciles is kept for the
/// next start.
#[derive(Default)]
pub(crate) struct FileWake {
    #[cfg(feature = "networked")]
    pulled: AtomicBool,
    notify: Notify,
}

impl FileWake {
    /// A pull finished: reconcile, and, with automatic downloads on, start
    /// the downloads it found.
    #[cfg(feature = "networked")]
    pub fn pulled(&self) {
        self.pulled.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    pub(crate) fn changed(&self) {
        self.notify.notify_one();
    }

    #[cfg(feature = "networked")]
    fn take_pulled(&self) -> bool {
        self.pulled.swap(false, Ordering::SeqCst)
    }
}

/// Every share and save job, by the count this session gave it.
#[derive(Default)]
struct Jobs {
    table: BTreeMap<FileJobId, Job>,
    next: u64,
}

impl Jobs {
    /// The next count, as the id `kind` makes of it.
    fn allocate(&mut self, kind: fn(NonZeroU64) -> FileJobId) -> Result<FileJobId, AppError> {
        self.next = self
            .next
            .checked_add(1)
            .ok_or(AppError::FileJobsExhausted)?;
        Ok(kind(
            NonZeroU64::new(self.next).ok_or(AppError::FileJobsExhausted)?,
        ))
    }
}

/// A download's status as replies show it.
fn receiving(state: DownloadState) -> ReceivingStatus {
    match state {
        DownloadState::Starting => ReceivingStatus::Starting,
        DownloadState::Queued => ReceivingStatus::Queued,
        DownloadState::Running(progress) => ReceivingStatus::Running(progress),
        DownloadState::Unreachable { sharer } => ReceivingStatus::Unreachable {
            sharer: vor_ids::hex_id::encode_bytes(sharer.as_bytes()),
        },
        DownloadState::Paused => ReceivingStatus::Paused,
        DownloadState::Waiting(error) => ReceivingStatus::Waiting {
            error: crate::error::ErrorReport::shared(error),
        },
        DownloadState::Canceled => ReceivingStatus::Canceled,
        DownloadState::Stored(Durability::Durable) => ReceivingStatus::Downloaded,
        DownloadState::Stored(Durability::Unconfirmed) => ReceivingStatus::DownloadedUnconfirmed,
        DownloadState::Failed(Failure::Revoked) => ReceivingStatus::Failed {
            error: crate::error::ErrorReport::new(AgentError::Revoked),
        },
        DownloadState::Failed(Failure::Stopped) => ReceivingStatus::Failed {
            error: crate::error::ErrorReport::new(AppError::DownloadsStopped),
        },
    }
}

pub(crate) struct Files {
    /// The first field, so it is dropped first once [`Files`]'s own drop
    /// has canceled every job: dropping it waits for every blocking job.
    blocking: Blocking,
    /// Dropped next, once no blocking job runs: it closes the file store.
    agent: Agent,
    disk: Arc<dyn Disk>,
    /// The session's one vault handle, which reconciling locks.
    shared: Arc<Mutex<LocalVault>>,
    jobs: std::sync::Mutex<Jobs>,
    /// Every download, shared by commands and reconciling.
    downloads: Arc<std::sync::Mutex<Downloads>>,
    #[cfg(feature = "networked")]
    wake: Arc<FileWake>,
    #[cfg(feature = "networked")]
    hosting: Option<Hosting>,
}

/// The file agent of open file state. Dropping it closes the file store's
/// connection at once, although aborted hosting, reconciling and download
/// tasks still hold the agent until the runtime drops them.
struct Agent(Arc<FileAgent>);

impl Drop for Agent {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Locking drops file state. Every job is canceled first, and this returns
/// only once every blocking job has stopped and the file store is closed,
/// so none writes a saved copy, places a file, commits an entry or touches
/// the file store after the vault reports locked. Asynchronous downloads
/// are aborted; their every write is a step of their [`Cancel`], so none
/// happens after this either.
impl Drop for Files {
    fn drop(&mut self) {
        #[cfg(feature = "networked")]
        {
            self.hosting = None;
        }
        let downloads = match self.downloads.lock() {
            Ok(mut downloads) => downloads.close(),
            Err(poisoned) => poisoned.into_inner().close(),
        };
        drop(downloads);
        let table = match self.jobs.lock() {
            Ok(mut jobs) => std::mem::take(&mut jobs.table),
            Err(poisoned) => std::mem::take(&mut poisoned.into_inner().table),
        };
        for job in table.values() {
            job.cancel.cancel();
        }
        drop(table);
    }
}

/// The job status for a finished saved copy.
fn saved(result: Result<Published, AgentError>) -> SavingStatus {
    match result {
        Ok(published) => {
            let (path, durability) = published.into_parts();
            match durability {
                Durability::Durable => SavingStatus::Saved { path },
                Durability::Unconfirmed => SavingStatus::SavedUnconfirmed { path },
            }
        }
        Err(error) => SavingStatus::stopped(error),
    }
}

/// What a saved copy is listed under: the entry it comes from,
/// the file's name, and the folder a person chose for it.
struct Saving {
    name: String,
    file: String,
    directory: PathBuf,
}

/// The file `file` of `revision`, bound to its sharer.
fn shared_version(
    agent: &FileAgent,
    local: &LocalVault,
    revision: RevisionId,
    file: SharedFileId,
) -> Result<SharedVersion, AppError> {
    let access = read_access(local)?;
    agent
        .shared_version(&access, revision, file)
        .map_err(AppError::from)
}

/// Where a job reports its progress: its status, while it runs. A job that
/// stopped keeps the status it stopped with.
fn report<S: JobStatus + Send + Sync>(status: &watch::Sender<S>) -> impl Fn(Progress) + Sync + '_ {
    move |progress| {
        status.send_if_modified(|current| current.progress(progress));
    }
}

/// The value a share writes once its files are encrypted, made of their
/// signed descriptors.
type ComposeValue = Box<
    dyn Fn(&[SignedDescriptor]) -> Result<vor_core::vault::EntryValue, vor_vault::VaultError>
        + Send,
>;

/// A free private entry name for a kept attachment.
fn private_name(
    folder: &str,
    title: &str,
    taken: &BTreeSet<String>,
) -> Result<EntryPath, vor_vault::VaultError> {
    for number in 1u64.. {
        let suffix = if number == 1 {
            String::new()
        } else {
            format!(" ({number})")
        };
        let room =
            vor_core::vault::MAX_SECRET_NAME_BYTES.saturating_sub(folder.len() + 1 + suffix.len());
        let mut end = title.len().min(room);
        while !title.is_char_boundary(end) {
            end -= 1;
        }
        let prefix = title.get(..end).unwrap_or_default();
        let prefix = if end < title.len() {
            prefix.trim_end_matches(['/', '.'])
        } else {
            prefix
        };
        let name = EntryPath::new(format!("{folder}/{prefix}{suffix}"))?;
        if !taken.contains(name.as_str()) {
            return Ok(name);
        }
    }
    Err(vor_vault::VaultError::Invalid)
}

/// Local command access used before publishing a share. This reader never
/// enters the network agent or its download target.
pub(crate) struct Originals {
    agent: Arc<FileAgent>,
    local: Arc<Mutex<LocalVault>>,
}
impl Originals {
    fn keep(
        &self,
        input: &mut Box<dyn std::io::Read + Send>,
        offer: &Offer,
        title: &EntryPath,
        cancel: &Cancel,
        progress: vor_files::progress::Report<'_>,
    ) -> Result<vor_files::transfer::Source, AgentError> {
        let (copy, lease) = {
            let local = self.local.blocking_lock();
            let access = local
                .view()
                .member()
                .ok_or(AgentError::Canceled)?
                .access()?;
            (
                NewCopy::draw(&access)?,
                local.lease().map_err(|_| AgentError::Canceled)?,
            )
        };
        let pending = self
            .agent
            .share(input, offer.private_copy(), copy, cancel, progress)?;
        let descriptor = UnboundDescriptor::clone(&pending);
        let mut local = self.local.blocking_lock();
        let mut vault = local.engine_for(&lease).map_err(|_| AgentError::Canceled)?;
        let rows = vault.access()?.directory()?;
        let taken = rows
            .iter()
            .map(|row| row.name().as_str().to_owned())
            .collect();
        let name = private_name("Shared by me", title.as_str(), &taken)?;
        cancel
            .proceed(|| {
                self.agent.publish(
                    &mut vault,
                    &name,
                    &BTreeSet::new(),
                    vec![pending],
                    &|signed| {
                        let [signed] = signed else {
                            return Err(vor_vault::VaultError::Invalid);
                        };
                        crate::values::Document::default()
                            .attach("File".into(), signed)
                            .and_then(|document| document.encode())
                            .map_err(|_| vor_vault::VaultError::Invalid)
                    },
                    None,
                )
            })
            .ok_or(AgentError::Canceled)?
            .map_err(|error| match error {
                PublishError::Unwritten(error) => AgentError::Vault(error),
                PublishError::Unserved { error, .. } => error,
            })?;
        self.agent.stored_source(&descriptor)
    }
}

struct PreparedFile {
    source: vor_files::transfer::Source,
    name: FileName,
    copy: NewCopy,
    keep_original: bool,
}

/// What a share with a vault's members takes beside its files: the private
/// vault that keeps each original, and the cleaner each file goes through
/// first when this device turned cleaning on.
pub(crate) struct ToMembers {
    pub(crate) originals: Originals,
    pub(crate) cleaner: Option<crate::cleaner::Cleaner>,
}

/// One share on the blocking pool: import each file, then write the entry
/// holding them all.
struct Share {
    members: Option<ToMembers>,
    agent: Arc<FileAgent>,
    local: Arc<Mutex<LocalVault>>,
    cancel: Cancel,
    status: watch::Sender<SharingStatus>,
    key: EntryPath,
    expected: BTreeSet<RevisionId>,
    compose: ComposeValue,
    /// The bundle this share applies, recorded applied in its entry's write.
    applying: Option<vor_bundle::BundleId>,
}

impl Share {
    fn run(self, files: Vec<PreparedFile>) {
        let mut pending = Vec::with_capacity(files.len());
        for PreparedFile {
            source,
            name,
            copy,
            keep_original,
        } in files
        {
            let source = match self.cleaned(source) {
                Ok(source) => source,
                Err(status) => {
                    self.status.send_replace(status);
                    return;
                }
            };
            let offer = Offer::new(name, source.size());
            let mut input = source.into_reader();
            let originals = self.members.as_ref().map(|members| &members.originals);
            if let Some(originals) = originals.filter(|_| keep_original) {
                match originals.keep(
                    &mut input,
                    &offer,
                    &self.key,
                    &self.cancel,
                    &report(&self.status),
                ) {
                    Ok(source) => input = source.into_reader(),
                    Err(error) => {
                        self.status.send_replace(SharingStatus::stopped(error));
                        return;
                    }
                }
            }
            match self
                .agent
                .share(&mut input, offer, copy, &self.cancel, &report(&self.status))
            {
                Ok(share) => pending.push(share),
                Err(error) => {
                    self.status.send_replace(SharingStatus::stopped(error));
                    return;
                }
            }
        }
        if let Err(status) = self.write(pending) {
            self.status.send_replace(status);
        }
    }

    /// `source` as the cleaner gave it back, when this share has one.
    fn cleaned(
        &self,
        source: vor_files::transfer::Source,
    ) -> Result<vor_files::transfer::Source, SharingStatus> {
        let Some(cleaner) = self
            .members
            .as_ref()
            .and_then(|members| members.cleaner.as_ref())
        else {
            return Ok(source);
        };
        self.status.send_replace(SharingStatus::Cleaning);
        let size = source.size();
        cleaner
            .clean(
                &mut source.into_reader(),
                size,
                &self.cancel,
                crate::cleaner::STALL,
            )
            .map(crate::cleaner::Cleaned::into_source)
            .map_err(SharingStatus::refused)
    }

    /// Publish the entry as one step of the job, under the vault lock: a
    /// Cancel or Lock either finds the files shared or they are never
    /// written. The locks are taken in the order
    /// [`vor_files::store::StoreGate`] documents: vault, step, file store.
    fn write(&self, pending: Vec<vor_files::agent::PendingShare>) -> Result<(), SharingStatus> {
        let failed = |error: AppError| SharingStatus::Failed {
            error: crate::error::ErrorReport::new(error),
        };
        let applying = self.applying;
        let record = move |write: &vor_vault::extension::ExtensionWrite<'_>| match &applying {
            Some(bundle) => crate::bundles::record(write, bundle),
            None => Ok(()),
        };
        let alongside = applying.map(|_| vor_files::agent::Alongside {
            namespace: crate::bundles::NAMESPACE,
            record: &record,
        });
        let mut local = self.local.blocking_lock();
        self.cancel
            .proceed(|| {
                let mut vault = local.state().member_for_command().map_err(failed)?;
                let published = self.agent.publish(
                    &mut vault,
                    &self.key,
                    &self.expected,
                    pending,
                    &*self.compose,
                    alongside.as_ref(),
                );
                match published {
                    Ok(revision) => {
                        self.status.send_replace(SharingStatus::Shared {
                            revision: vor_ids::hex_id::encode_bytes(revision.as_bytes()),
                        });
                        Ok(())
                    }
                    Err(PublishError::Unwritten(error)) => Err(failed(error.into())),
                    Err(error @ PublishError::Unserved { .. }) => {
                        self.status
                            .send_replace(failed(AppError::FilePublish(error)));
                        Ok(())
                    }
                }
            })
            .unwrap_or(Err(SharingStatus::Canceled))
    }
}

/// One reconcile under the vault lock. Every requested download that is not
/// running, after a pull with automatic downloads on every file shared with
/// this device, and while this device helps share every file it stored and
/// does not hold yet, then starts in its turn; its holdings entry then
/// follows the files it holds. A pull whose reconcile failed is kept for the
/// next wake.
#[cfg(feature = "networked")]
async fn reconcile(
    agent: &Arc<FileAgent>,
    shared: &Mutex<LocalVault>,
    downloads: &std::sync::Mutex<Downloads>,
    wake: &FileWake,
    runtime: &Handle,
) {
    let after_pull = wake.take_pulled();
    let found = {
        let mut local = shared.lock().await;
        let (Ok(setting), Ok(help)) = (
            local.toggle(vor_vault::Toggle::AutoDownload),
            local.toggle(vor_vault::Toggle::HelpShare),
        ) else {
            if after_pull {
                wake.pulled.store(true, Ordering::SeqCst);
            }
            tracing::warn!(target: "vor_files", "a file setting is unreadable");
            return;
        };
        let automatic = after_pull && setting == vor_vault::Switch::On;
        let Ok(mut vault) = local.state().member_for_command() else {
            return;
        };
        let Ok((running, started)) = downloads
            .lock()
            .map(|downloads| (downloads.running(), downloads.received()))
        else {
            return;
        };
        let find = if automatic {
            FindDownloads::Shared {
                running: &running,
                started: &started,
            }
        } else {
            FindDownloads::Requested { running: &running }
        };
        let found = agent.reconcile(&vault, find, help);
        if agent.announce(&mut vault, help).is_err() {
            tracing::warn!(target: "vor_files", "the holdings entry could not be written");
        }
        let relays = vault
            .access()
            .map_err(AgentError::from)
            .and_then(|access| agent.relays(&access));
        found.and_then(|found| relays.map(|relays| (found, relays)))
    };
    let Ok((found, relays)) = found else {
        if after_pull {
            wake.pulled.store(true, Ordering::SeqCst);
        }
        // The error text can name entries.
        tracing::warn!(target: "vor_files", "file reconcile failed");
        return;
    };
    let Ok(mut downloads) = downloads.lock() else {
        return;
    };
    for relay in relays {
        downloads.relay(relay, runtime);
    }
    for Download {
        name,
        credential,
        sources,
    } in found
    {
        if downloads
            .start(name, credential, sources, Start::InTurn, runtime)
            .is_err()
        {
            break;
        }
    }
}

impl Files {
    /// `local` is the guard of `shared`, the session's one vault handle, which
    /// the file gate asks for the current roster on every decision. File
    /// state records every version the engine stores from here on, and each
    /// stored version or membership change wakes reconciling.
    fn open(
        local: &mut LocalVault,
        shared: Arc<Mutex<LocalVault>>,
        disk: Arc<dyn Disk>,
        pool: Arc<dyn BlockingPool>,
        wake: Arc<FileWake>,
    ) -> Result<Self, AppError> {
        let home = local.extension_home().map_err(AppError::from)?;
        let agent = {
            let access = read_access(local)?;
            FileAgent::open(&home, &access, shared.clone(), disk.clone())?
        };
        #[cfg(feature = "networked")]
        let observer_wake = wake.clone();
        #[cfg(not(feature = "networked"))]
        let observer_wake = wake;
        local.state().member_for_command()?.observe(Some(
            agent.observer(Arc::new(move || observer_wake.changed())),
        ));
        let agent = Arc::new(agent);
        Ok(Self {
            downloads: Arc::new(std::sync::Mutex::new(Downloads::new(agent.clone()))),
            agent: Agent(agent),
            disk,
            shared,
            jobs: std::sync::Mutex::default(),
            #[cfg(feature = "networked")]
            wake,
            #[cfg(feature = "networked")]
            hosting: None,
            blocking: Blocking::new(pool),
        })
    }

    #[cfg(feature = "networked")]
    pub(crate) fn originals(&self) -> Originals {
        Originals {
            agent: self.agent.0.clone(),
            local: self.shared.clone(),
        }
    }

    #[cfg(feature = "networked")]
    pub(crate) fn download_target(&self) -> Arc<dyn vor_files::incoming::DownloadTarget> {
        Arc::new(incoming::Target {
            local: Arc::downgrade(&self.shared),
            agent: Arc::downgrade(&self.agent.0),
        })
    }
    #[cfg(feature = "networked")]
    pub(crate) fn set_download_target(&self, target: Arc<dyn vor_files::incoming::DownloadTarget>) {
        self.agent.0.set_download_target(target);
    }

    /// The vault's one handle, which this file state's jobs write through.
    pub(crate) fn vault(&self) -> Arc<Mutex<LocalVault>> {
        self.shared.clone()
    }

    fn jobs(&self) -> Result<std::sync::MutexGuard<'_, Jobs>, AppError> {
        self.jobs.lock().map_err(|_| AppError::FileJobsUnavailable)
    }

    /// Close the downloads, as dropping the layer does, for a test of what
    /// a closing layer refuses.
    #[cfg(all(test, feature = "networked"))]
    pub(crate) fn close_downloads(&self) {
        let closing = self.downloads.lock().map(|mut downloads| downloads.close());
        drop(closing);
    }

    fn downloads(&self) -> Result<std::sync::MutexGuard<'_, Downloads>, AppError> {
        self.downloads
            .lock()
            .map_err(|_| AppError::FileJobsUnavailable)
    }

    /// Downloads run over `dial`, and those paused resume on it.
    #[cfg(feature = "networked")]
    pub fn attach_dial(
        &mut self,
        dial: Arc<dyn DialPort>,
        runtime: &Handle,
    ) -> Result<(), AppError> {
        self.downloads()?
            .attach(dial, runtime)
            .map_err(|Closed| AppError::DownloadsStopped)
    }

    /// Hosting ends and running downloads pause until the next network.
    #[cfg(feature = "networked")]
    pub fn detach_network(&mut self) {
        #[cfg(feature = "networked")]
        {
            self.hosting = None;
        }
        if let Ok(mut downloads) = self.downloads.lock() {
            downloads.detach();
        }
    }

    /// Serve downloads arriving at this device's onion service file port, and
    /// reconcile now and after every pull or membership change.
    #[cfg(feature = "networked")]
    pub fn start_hosting(&mut self, listener: Arc<dyn OnionListenerPort>, runtime: &Handle) {
        #[cfg(feature = "networked")]
        {
            self.hosting = None;
        }
        let stop = CancellationToken::new();
        let task = runtime.spawn({
            let (agent, stop) = (self.agent.0.clone(), stop.clone());
            async move {
                let hosted = agent
                    .host(listener, vor_onion::StallRule::default(), HOST_SLOTS, stop)
                    .await;
                if hosted.is_err() {
                    tracing::warn!(target: "vor_files", "file hosting stopped: a download handler failed");
                }
            }
        });
        let reconciling = runtime.spawn({
            let (agent, shared, downloads, wake, stop) = (
                self.agent.0.clone(),
                self.shared.clone(),
                self.downloads.clone(),
                self.wake.clone(),
                stop.clone(),
            );
            let runtime = runtime.clone();
            async move {
                loop {
                    reconcile(&agent, &shared, &downloads, &wake, &runtime).await;
                    tokio::select! {
                        () = stop.cancelled() => break,
                        () = wake.notify.notified() => {}
                    }
                }
            }
        });
        self.hosting = Some(Hosting {
            stop,
            task,
            reconciling,
        });
    }

    #[cfg(feature = "networked")]
    pub fn hosting_status(&self) -> FileHostingStatus {
        match &self.hosting {
            None => FileHostingStatus::Offline,
            Some(hosting) if hosting.task.is_finished() => FileHostingStatus::Unavailable,
            Some(_) => FileHostingStatus::Serving,
        }
    }

    /// Encrypt each file of `request` and write the entry holding them, for
    /// every other current member. Runs on the blocking pool; each copy is
    /// served only once the entry write commits.
    pub fn set_file(
        &mut self,
        request: SetFile,
        members: Option<ToMembers>,
        runtime: &Handle,
    ) -> Result<FileJobId, AppError> {
        let SetFile {
            key,
            sources,
            expected,
            compose,
            applying,
        } = request;
        let copies = {
            let local = self.shared.blocking_lock();
            let access = read_access(&local)?;
            sources
                .iter()
                .map(|_| NewCopy::draw(&access).map_err(AppError::from))
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut files = Vec::with_capacity(sources.len());
        let mut names = Vec::with_capacity(sources.len());
        for (source, copy) in sources.into_iter().zip(copies) {
            let keep_original = !matches!(source, FileSource::Copied { .. });
            let (source, name) = self.opened(source)?;
            names.push(name.as_str().to_owned());
            files.push(PreparedFile {
                source,
                name,
                copy,
                keep_original,
            });
        }
        let mut jobs = self.jobs()?;
        let job = jobs.allocate(FileJobId::Share)?;
        let (status, receiver) = watch::channel(SharingStatus::Starting);
        let cancel = Cancel::default();
        let name = key.as_str().to_owned();
        let share = Share {
            members,
            agent: self.agent.0.clone(),
            local: self.shared.clone(),
            cancel: cancel.clone(),
            status,
            key,
            expected,
            compose,
            applying,
        };
        let task = self.blocking.spawn(runtime, move || share.run(files));
        jobs.table.insert(
            job,
            Job {
                name,
                file: names.join(", "),
                work: Work::Sharing(receiver),
                cancel,
                task,
            },
        );
        Ok(job)
    }

    /// The bytes `source` holds, ready to encrypt, and the name they are
    /// shared as.
    fn opened(
        &self,
        source: FileSource,
    ) -> Result<(vor_files::transfer::Source, FileName), AppError> {
        Ok(match source {
            FileSource::Path(path) => {
                let source = self.disk.open_source(&path).map_err(AppError::from)?;
                let filename = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_owned)
                    .ok_or(AppError::FileNameRequired)?;
                (
                    source,
                    FileName::new(filename).map_err(|_| AppError::InvalidFileName)?,
                )
            }
            FileSource::Bytes { name, bytes } => (memory_source(bytes)?, name),
            FileSource::Attachment { name, bytes } => (memory_source(bytes)?, name),
            FileSource::Copied { name, source } => (source, name),
        })
    }

    /// Download the file `file` of `revision` into this device's encrypted
    /// storage over Tor, when it was shared with this device.
    #[cfg(feature = "networked")]
    pub fn download(
        &mut self,
        local: &LocalVault,
        revision: RevisionId,
        file: SharedFileId,
        runtime: &Handle,
    ) -> Result<FileJobId, AppError> {
        let SharedVersion { name, descriptor } =
            shared_version(&self.agent.0, local, revision, file)?;
        // Kept until the file is stored, the person cancels, or it is gone.
        self.agent
            .0
            .request(&descriptor)
            .map_err(|error| match error {
                AgentError::OwnFile => AppError::FileAlreadyStored,
                error => AppError::from(error),
            })?;
        let download = descriptor.download_id();
        let mut downloads = self.downloads()?;
        if downloads.promote(download) {
            return Ok(FileJobId::Download(download));
        }
        let stopped = |Closed| AppError::DownloadsStopped;
        if self.agent.0.received(&descriptor).map_err(AppError::from)? == Some(Receipt::Stored) {
            return downloads
                .stored(name, descriptor.file().name().clone(), download)
                .map(FileJobId::Download)
                .map_err(stopped);
        }
        let access = read_access(local)?;
        let Download {
            name,
            credential,
            sources,
        } = self
            .agent
            .0
            .download_job(&access, &name, &descriptor)
            .map_err(AppError::from)?;
        downloads
            .start(name, credential, sources, Start::Now, runtime)
            .map(FileJobId::Download)
            .map_err(stopped)
    }

    /// Whether this device stores the whole file `descriptor` names.
    pub fn is_downloaded(&self, descriptor: &UnboundDescriptor) -> Result<bool, AppError> {
        Ok(self.agent.0.received(descriptor)? == Some(Receipt::Stored))
    }

    pub fn is_stored(&self, descriptor: &UnboundDescriptor) -> Result<bool, AppError> {
        self.agent.0.is_stored(descriptor).map_err(AppError::from)
    }

    /// Remove copies no retained entry needs, under the vault lock.
    pub fn cleanup(&self, access: &VaultAccess<'_>, private: bool) -> Result<(), AppError> {
        self.agent
            .0
            .cleanup(access, private)
            .map_err(AppError::from)
    }

    /// The generation of every file copy this device stores.
    pub fn stored_generation(&self) -> Result<u64, AppError> {
        Ok(self
            .agent
            .0
            .stored_generation()
            .map_err(AppError::from)?
            .get())
    }

    /// What the stored file in `revision` is, for an entry copy bundle: its
    /// name, size and digest, when this device stores it.
    pub fn stored_facts(
        &self,
        local: &LocalVault,
        revision: RevisionId,
        file: SharedFileId,
    ) -> Result<vor_files::payload::FileFacts, AppError> {
        let SharedVersion { descriptor, .. } =
            shared_version(&self.agent.0, local, revision, file)?;
        if !self.agent.0.is_stored(&descriptor)? {
            return Err(AgentError::NoLocalCopy.into());
        }
        Ok(descriptor.file().clone())
    }

    /// The stored file in `revision`, as an entry copy bundle carries it:
    /// its plaintext read from this device's encrypted storage one record
    /// at a time, checked against its digest as it is read.
    pub fn stored_source(
        &self,
        local: &LocalVault,
        revision: RevisionId,
        file: SharedFileId,
    ) -> Result<vor_files::transfer::Source, AppError> {
        let SharedVersion { descriptor, .. } =
            shared_version(&self.agent.0, local, revision, file)?;
        Ok(self.agent.0.stored_source(&descriptor)?)
    }

    /// Save an ordinary, unprotected copy of the stored file in `revision`
    /// into the folder `directory` a person chose, on the blocking pool.
    pub fn save_copy(
        &mut self,
        local: &LocalVault,
        revision: RevisionId,
        file: SharedFileId,
        directory: PathBuf,
        runtime: &Handle,
    ) -> Result<FileJobId, AppError> {
        let SharedVersion { name, descriptor } =
            shared_version(&self.agent.0, local, revision, file)?;
        let file = descriptor.file().name().as_str().to_owned();
        self.start_saving(
            JournalNames::draw(&read_access(local)?).map_err(AppError::from)?,
            Saving {
                name: name.into_string(),
                file,
                directory,
            },
            runtime,
            move |agent, directory, names, cancel, report| {
                agent.save_copy(&descriptor, directory, names, cancel, report)
            },
        )
    }

    /// Backup shares the private vault's job cancellation and blocking-task
    /// drain. The vault borrow covers capture only, not attachment streaming.
    pub(crate) fn save_backup(
        &mut self,
        request: vor_files::backup::Save,
        directory: PathBuf,
        runtime: &Handle,
    ) -> Result<FileJobId, AppError> {
        let source = self.shared.clone();
        let names = {
            let local = source.blocking_lock();
            JournalNames::draw(&read_access(&local)?).map_err(AppError::from)?
        };
        let saving = Saving {
            name: String::new(),
            file: request.name.as_str().to_owned(),
            directory,
        };
        self.start_saving(
            names,
            saving,
            runtime,
            move |agent, directory, names, cancel, _| {
                agent.save_backup(
                    request,
                    directory,
                    names,
                    cancel,
                    |directory, name, cancel| {
                        let local = source.blocking_lock();
                        let vault = local.view().member().ok_or(AgentError::Revoked)?;
                        agent.snapshot_storage(vault, directory, name, cancel)
                    },
                )
            },
        )
    }

    /// Start the job that saves a copy for `saving` with `save`, on the
    /// blocking pool, after drawing temporary names and releasing vault borrows.
    fn start_saving(
        &mut self,
        names: JournalNames,
        saving: Saving,
        runtime: &Handle,
        save: impl FnOnce(
                &FileAgent,
                &std::path::Path,
                &JournalNames,
                &Cancel,
                vor_files::progress::Report<'_>,
            ) -> Result<Published, AgentError>
            + Send
            + 'static,
    ) -> Result<FileJobId, AppError> {
        let Saving {
            name,
            file,
            directory,
        } = saving;
        if !directory.is_dir() {
            return Err(AppError::DirectoryRequired);
        }
        let mut jobs = self.jobs()?;
        let job = jobs.allocate(FileJobId::Save)?;
        let (status, receiver) = watch::channel(SavingStatus::Starting);
        let agent = self.agent.0.clone();
        let cancel = Cancel::default();
        let task = self.blocking.spawn(runtime, {
            let cancel = cancel.clone();
            move || {
                let result = save(&agent, &directory, &names, &cancel, &report(&status));
                status.send_replace(saved(result));
            }
        });
        jobs.table.insert(
            job,
            Job {
                name,
                file,
                work: Work::Saving(receiver),
                cancel,
                task,
            },
        );
        Ok(job)
    }

    pub fn status(&self, job: FileJobId) -> Result<FileJobStatus, AppError> {
        match job {
            FileJobId::Download(download) => self
                .downloads()?
                .state(download)
                .map(|state| FileJobStatus::Receiving(receiving(state))),
            FileJobId::Share(_) | FileJobId::Save(_) => {
                self.jobs()?.table.get(&job).map(|job| job.work.status())
            }
        }
        .ok_or(AppError::UnknownFileJob)
    }

    pub fn cancel(&self, job: FileJobId) -> Result<FileJobStatus, AppError> {
        if let FileJobId::Download(download) = job {
            let canceling = self
                .downloads()?
                .cancel(download)?
                .ok_or(AppError::UnknownFileJob)?;
            // Canceling waits for a step in progress, with no lock held.
            return Ok(FileJobStatus::Receiving(receiving(canceling.finish()?)));
        }
        let (cancel, status) = {
            let jobs = self.jobs()?;
            let entry = jobs.table.get(&job).ok_or(AppError::UnknownFileJob)?;
            (entry.cancel.clone(), entry.work.watch())
        };
        // Canceling waits for a step in progress, with no job lock held.
        cancel.cancel();
        Ok(status.status())
    }

    pub fn forget(&mut self, job: FileJobId) -> Result<(), AppError> {
        if let FileJobId::Download(download) = job {
            return self
                .downloads()?
                .forget(download)
                .map_err(|unforgotten| match unforgotten {
                    Unforgotten::Unknown => AppError::UnknownFileJob,
                    Unforgotten::Running => AppError::FileJobRunning,
                });
        }
        let mut jobs = self.jobs()?;
        let entry = jobs.table.get(&job).ok_or(AppError::UnknownFileJob)?;
        if entry.work.is_active() {
            return Err(AppError::FileJobRunning);
        }
        jobs.table.remove(&job);
        Ok(())
    }

    /// Every file job: shares and saved copies in the order they started,
    /// then downloads.
    pub fn snapshot(&self) -> Vec<FileJobSnapshot> {
        let mut snapshot: Vec<FileJobSnapshot> = self.jobs().map_or_else(
            |_| Vec::new(),
            |jobs| {
                jobs.table
                    .iter()
                    .map(|(job, entry)| FileJobSnapshot {
                        job: *job,
                        name: entry.name.clone(),
                        file: entry.file.clone(),
                        status: entry.work.status(),
                    })
                    .collect()
            },
        );
        if let Ok(downloads) = self.downloads() {
            snapshot.extend(downloads.list().into_iter().map(|listed| FileJobSnapshot {
                job: FileJobId::Download(listed.download),
                name: listed.name.as_str().to_owned(),
                file: listed.file.as_str().to_owned(),
                status: FileJobStatus::Receiving(receiving(listed.state)),
            }));
        }
        snapshot
    }
}

/// The file layer of an unlocked member's vault: open, or unavailable with
/// the reason it did not open. Passwords read either way.
pub(crate) enum FileLayer {
    Open(Files),
    Unavailable(FileFault),
}

impl FileLayer {
    /// Open file state beside the unlocked vault `local`, the guard of
    /// `shared`.
    pub fn open(
        local: &mut LocalVault,
        shared: Arc<Mutex<LocalVault>>,
        disk: Arc<dyn Disk>,
        pool: Arc<dyn BlockingPool>,
        wake: Arc<FileWake>,
    ) -> Self {
        match Files::open(local, shared, disk, pool, wake) {
            Ok(files) => Self::Open(files),
            Err(error) => {
                // The error text can name local paths.
                tracing::warn!(target: "vor_files", "file state could not be opened");
                if let Ok(mut vault) = local.state().member_for_command() {
                    vault.observe(Some(vor_files::agent::reading_files()));
                }
                Self::Unavailable(FileFault::new(error))
            }
        }
    }

    pub fn files(&self) -> Option<&Files> {
        match self {
            Self::Open(files) => Some(files),
            Self::Unavailable(_) => None,
        }
    }

    /// The open file state, or why it is unavailable.
    pub fn files_or_fault(&self) -> Result<&Files, AppError> {
        match self {
            Self::Open(files) => Ok(files),
            Self::Unavailable(fault) => Err(AppError::FileUnavailable(fault.clone())),
        }
    }

    pub fn files_mut(&mut self) -> Result<&mut Files, AppError> {
        match self {
            Self::Open(files) => Ok(files),
            Self::Unavailable(fault) => Err(AppError::FileUnavailable(fault.clone())),
        }
    }

    #[cfg(feature = "networked")]
    pub fn hosting_status(&self) -> FileHostingStatus {
        match self {
            Self::Open(files) => files.hosting_status(),
            Self::Unavailable(_) => FileHostingStatus::Unavailable,
        }
    }
}

/// A local file to attach to an entry as its field `field`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attach {
    pub field: crate::values::Text,
    pub source: PathBuf,
}

/// A validated command to attach files to the document at `key`.
pub struct SetFile {
    pub key: vor_core::vault::EntryPath,
    pub sources: Vec<FileSource>,
    pub expected: BTreeSet<RevisionId>,
    compose: ComposeValue,
    applying: Option<vor_bundle::BundleId>,
}

impl SetFile {
    /// `document`, with each of `sources` attached as its field in
    /// `fields`, written as `key` over `expected`.
    #[must_use]
    pub fn attaching(
        key: vor_core::vault::EntryPath,
        expected: BTreeSet<RevisionId>,
        document: crate::values::Document,
        fields: Vec<crate::values::Text>,
        sources: Vec<FileSource>,
    ) -> Self {
        Self {
            key,
            sources,
            expected,
            applying: None,
            compose: Box::new(move |signed| {
                let mut attached = document.clone();
                for (field, signed) in fields.iter().zip(signed) {
                    attached = attached
                        .attach(field.clone(), signed)
                        .map_err(|_| vor_vault::VaultError::Invalid)?;
                }
                // The one way the document fails here is its size.
                attached.encode().map_err(|_| {
                    vor_vault::VaultError::from(vor_core::vault::VaultError::ValueTooLarge)
                })
            }),
        }
    }

    /// This share applies the bundle `bundle`: its entry's write records
    /// the bundle applied, in the same transaction.
    #[must_use]
    pub(crate) fn applying(mut self, bundle: vor_bundle::BundleId) -> Self {
        self.applying = Some(bundle);
        self
    }
}

fn memory_source(
    bytes: impl AsRef<[u8]> + Send + 'static,
) -> Result<vor_files::transfer::Source, AppError> {
    let size = u64::try_from(bytes.as_ref().len())
        .ok()
        .and_then(|length| vor_files::record::FileSize::new(length).ok())
        .ok_or(AppError::FileTooLarge)?;
    Ok(vor_files::transfer::Source::new(
        Box::new(std::io::Cursor::new(bytes)),
        size,
    ))
}

/// What a shared file holds.
pub enum FileSource {
    /// The local file a person chose.
    Path(PathBuf),
    /// Bytes already in memory, such as a `KeePass` attachment, shared as
    /// `name` and wiped once the share is done with them.
    Bytes {
        name: FileName,
        bytes: zeroize::Zeroizing<Vec<u8>>,
    },
    /// A shared, wiped backing buffer from a `KeePass` database.
    Attachment {
        name: FileName,
        bytes: crate::keepass::AttachmentBytes,
    },
    /// A file an entry copy bundle carries, read from the bundle one
    /// record at a time as it is encrypted again into this vault, with no
    /// original kept beside it.
    Copied {
        name: FileName,
        source: vor_files::transfer::Source,
    },
}

use crate::error::CommandPhase;

#[cfg(test)]
mod job_id_tests {
    use super::*;

    #[test]
    fn long_private_attachment_titles_stay_valid_and_do_not_collide() {
        for title in ["é".repeat(127), format!("{}/file", "x".repeat(240))] {
            for folder in ["Downloads", "Shared by me"] {
                let mut taken = BTreeSet::new();
                for _ in 0..3 {
                    let name = private_name(folder, &title, &taken).unwrap();
                    assert!(name.as_str().starts_with(&format!("{folder}/")));
                    assert!(taken.insert(name.as_str().to_owned()));
                }
            }
        }
    }

    /// A job id reads back from the text it shows as, and nothing else
    /// names a job.
    #[test]
    fn a_file_job_id_reads_back_as_the_text_it_shows_as() {
        let count = |count| NonZeroU64::new(count).unwrap();
        for (job, text) in [
            (
                FileJobId::Download(DownloadId::from_bytes([0xab; 32])),
                format!("download-{}", "ab".repeat(32)),
            ),
            (FileJobId::Share(count(3)), "share-3".to_owned()),
            (FileJobId::Save(count(12)), "save-12".to_owned()),
        ] {
            assert_eq!(serde_json::to_value(job).unwrap(), serde_json::json!(text));
            assert_eq!(
                serde_json::from_value::<FileJobId>(serde_json::json!(text)).unwrap(),
                job
            );
        }
        let upper = format!("download-{}", "AB".repeat(32));
        for text in [
            "3",
            "share-0",
            "share-03",
            "share-+3",
            "save-",
            "download-ab",
            &upper,
            "upload-1",
            "",
        ] {
            assert!(text.parse::<FileJobId>().is_err(), "{text}");
        }
        assert!(serde_json::from_value::<FileJobId>(serde_json::json!(3)).is_err());
    }
}
