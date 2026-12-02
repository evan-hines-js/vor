//! The downloads this device asked for, scheduled by each one's durable
//! [`DownloadId`]: one entry per shared copy. A download a person asks for
//! connects at once; one found automatically waits for its turn among
//! [`AUTOMATIC_DOWNLOADS`], and gives its turn to the next waiting one while
//! no device holding its file answers. A requested download never gives up: it waits,
//! paused, while the vault is offline, resumes once it is online again,
//! from whichever device holding the file answers, and ends only stored,
//! canceled, or once this device is no longer a member.
use crate::{
    agent::{AgentError, DownloadStep, FileAgent, Relay, Sources},
    cancel::Cancel,
    payload::{DownloadId, FileName},
    progress::Progress,
    transfer::{Credential, Durability, Fetched},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};
use tokio::{
    runtime::Handle,
    sync::{mpsc, oneshot, watch, Notify, OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};
use vor_core::vault::EntryPath;
use vor_ids::DeviceKey;
use vor_onion::DialPort;

/// Automatic downloads connect to onion services the devices holding a
/// file host; at most this many run at once.
pub const AUTOMATIC_DOWNLOADS: usize = 3;

/// Where one download stands.
#[derive(Clone, Debug)]
pub enum DownloadState {
    /// Started, and not yet reporting progress.
    Starting,
    /// An automatic download waiting for its turn.
    Queued,
    /// Records are arriving: this much of the file is stored.
    Running(Progress),
    /// Waiting for a device that holds the file, its sharer `sharer`
    /// among them, to come online. It asks again on its own.
    Unreachable {
        sharer: DeviceKey,
    },
    /// Waiting for the network, which it resumes on.
    Paused,
    /// Its last attempt stopped with this error, such as the records it
    /// received adding up to another file. It is still requested and starts
    /// again after the next sync or unlock.
    Waiting(Arc<AgentError>),
    Canceled,
    /// Stored in this device's encrypted file storage, durably or with the
    /// disk unable to confirm it survives a crash.
    Stored(Durability),
    Failed(Failure),
}

/// Why a download ended without its file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// This device is no longer a member of the vault.
    Revoked,
    /// Scheduling stopped with the file layer.
    Stopped,
}

impl DownloadState {
    /// Still to finish: running, waiting for its turn, a device holding
    /// the file, or the network.
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Paused) || self.is_connecting()
    }

    /// Connecting or downloading: a lost network pauses it.
    fn is_connecting(&self) -> bool {
        matches!(
            self,
            Self::Starting | Self::Queued | Self::Running(_) | Self::Unreachable { .. }
        )
    }

    /// Reporting steps: started and not stopped, waiting for no turn.
    fn is_reporting(&self) -> bool {
        matches!(
            self,
            Self::Starting | Self::Running(_) | Self::Unreachable { .. }
        )
    }
}

/// When a download connects: at once when a person asks for it, otherwise
/// in its turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Start {
    Now,
    InTurn,
}

/// The downloads are closed with their file layer: none starts again.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("downloads stopped with the file layer")]
pub struct Closed;

/// Why a download could not be forgotten.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unforgotten {
    Unknown,
    Running,
}

/// What a download needs to run, each time the network lets it.
struct Receive {
    credential: Credential,
    /// The devices that hold the file, one dialed per attempt.
    sources: Sources,
    start: Start,
    status: watch::Sender<DownloadState>,
    /// A person canceled it; it never runs again.
    canceled: AtomicBool,
}

/// One download's entry: what it receives, and how it runs again after a
/// pause. One this device found already stored has nothing to run.
struct Job {
    /// Its place among the downloads, in the order each last started.
    order: u64,
    name: EntryPath,
    file: FileName,
    status: watch::Receiver<DownloadState>,
    run: Option<Arc<Receive>>,
    /// Starts an automatic download without waiting for its turn.
    promote: Option<Arc<Notify>>,
    cancel: Cancel,
    task: Option<JoinHandle<()>>,
}

impl Job {
    fn is_active(&self) -> bool {
        self.status.borrow().is_active()
    }

    /// The download this entry receives, while it may still run.
    fn running(&self) -> Option<&Arc<Receive>> {
        self.run
            .as_ref()
            .filter(|run| !run.canceled.load(Ordering::SeqCst))
    }

    fn stop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        self.stop();
    }
}

type Turn = oneshot::Sender<OwnedSemaphorePermit>;
type Granted = oneshot::Receiver<OwnedSemaphorePermit>;

/// Where automatic downloads ask for a turn, and how many are waiting.
#[derive(Clone)]
struct Queue {
    turns: mpsc::UnboundedSender<Turn>,
    /// Turns asked for and not yet handed out or dropped.
    waiting: Arc<AtomicUsize>,
    /// Signalled each time a download asks for a turn.
    asked: Arc<Notify>,
}

impl Queue {
    /// Ask for the next turn, behind every download already waiting.
    fn ask(&self) -> Result<Granted, Closed> {
        let (turn, granted) = oneshot::channel();
        self.waiting.fetch_add(1, Ordering::SeqCst);
        if self.turns.send(turn).is_err() {
            self.waiting.fetch_sub(1, Ordering::SeqCst);
            return Err(Closed);
        }
        self.asked.notify_waiters();
        Ok(granted)
    }

    /// Completes once the download `status` reports is waiting for a device
    /// holding its file while another download waits for a turn.
    async fn wanted_while_away(&self, mut status: watch::Receiver<DownloadState>) {
        loop {
            let asked = self.asked.notified();
            tokio::pin!(asked);
            asked.as_mut().enable();
            let away = matches!(
                *status.borrow_and_update(),
                DownloadState::Unreachable { .. }
            );
            if away && self.waiting.load(Ordering::SeqCst) > 0 {
                return;
            }
            tokio::select! {
                changed = status.changed() => {
                    if changed.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
                () = asked => {}
            }
        }
    }
}

/// Hands out turns for automatic downloads in the order they asked. A turn
/// returns when its download ends or gives it up, which starts the next one
/// waiting.
struct Turns {
    queue: Queue,
    task: JoinHandle<()>,
}

impl Turns {
    fn start(runtime: &Handle) -> Self {
        let (turns, mut asked) = mpsc::unbounded_channel::<Turn>();
        let queue = Queue {
            turns,
            waiting: Arc::new(AtomicUsize::new(0)),
            asked: Arc::new(Notify::new()),
        };
        let slots = Arc::new(Semaphore::new(AUTOMATIC_DOWNLOADS));
        let waiting = queue.waiting.clone();
        let task = runtime.spawn(async move {
            while let Some(turn) = asked.recv().await {
                if !turn.is_closed() {
                    let Ok(slot) = slots.clone().acquire_owned().await else {
                        break;
                    };
                    // A download canceled or started by hand meanwhile frees it at once.
                    let _ = turn.send(slot);
                }
                waiting.fetch_sub(1, Ordering::SeqCst);
            }
        });
        Self { queue, task }
    }
}

/// Wait for `granted`, unless the download is canceled or promoted first: a
/// promoted download runs without a turn.
async fn take_turn(
    granted: Granted,
    promote: &Notify,
    cancel: &Cancel,
) -> Result<Option<OwnedSemaphorePermit>, DownloadState> {
    tokio::select! {
        biased;
        () = cancel.canceled() => Err(DownloadState::Canceled),
        () = promote.notified() => Ok(None),
        slot = granted => slot
            .map(Some)
            .map_err(|_| DownloadState::Failed(Failure::Stopped)),
    }
}

impl Drop for Turns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Whether downloads can connect: offline, online over a dial port with
/// the turns of automatic downloads, or closed with the file layer.
enum Network {
    Offline,
    Online {
        dial: Arc<dyn DialPort>,
        turns: Turns,
    },
    Closed,
}

/// A started run: its cancel handle, the turn it waits for, and its task.
struct Started {
    cancel: Cancel,
    promote: Option<Arc<Notify>>,
    task: JoinHandle<()>,
}

/// A cancel asked for under the downloads' lock, which finishes once that
/// lock is let go: canceling waits for a step in progress.
pub struct Canceling {
    agent: Arc<FileAgent>,
    download: DownloadId,
    cancel: Cancel,
    status: watch::Receiver<DownloadState>,
}

impl Canceling {
    /// Cancel, waiting for a step in progress, then remove the partial copy
    /// the download filled, its file key and encrypted records, and answer
    /// where the download stands. A copy it finished stays.
    ///
    /// # Errors
    /// Returns an error if removing the canceled download's partial copy
    /// fails. Cancellation has already taken effect.
    pub fn finish(self) -> Result<DownloadState, AgentError> {
        self.cancel.cancel();
        self.agent.discard_download(self.download)?;
        Ok(self.status.borrow().clone())
    }
}

/// The downloads of a closed file layer, each stopped as this drops.
pub struct Closing(BTreeMap<DownloadId, Job>);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.values_mut().for_each(Job::stop);
    }
}

/// One download as a listing shows it.
pub struct Listed<'a> {
    pub download: DownloadId,
    /// The entry that holds the file.
    pub name: &'a EntryPath,
    pub file: &'a FileName,
    pub state: DownloadState,
}

/// Every download of one vault's file layer.
pub struct Downloads {
    agent: Arc<FileAgent>,
    table: BTreeMap<DownloadId, Job>,
    /// The mailbox's fetches of the files it holds, each running until its
    /// file is whole or the network goes.
    relays: BTreeMap<DownloadId, JoinHandle<()>>,
    /// The order the next download to start takes.
    next: u64,
    network: Network,
}

impl Downloads {
    /// No downloads yet, with the vault offline.
    #[must_use]
    pub fn new(agent: Arc<FileAgent>) -> Self {
        Self {
            agent,
            table: BTreeMap::new(),
            relays: BTreeMap::new(),
            next: 0,
            network: Network::Offline,
        }
    }

    fn order(&mut self) -> u64 {
        self.next = self.next.saturating_add(1);
        self.next
    }

    /// Every file a download entry receives, ended ones included.
    #[must_use]
    pub fn received(&self) -> BTreeSet<DownloadId> {
        self.table.keys().copied().collect()
    }

    /// Every file a download is still receiving.
    #[must_use]
    pub fn running(&self) -> BTreeSet<DownloadId> {
        self.table
            .iter()
            .filter(|(_, job)| job.is_active())
            .map(|(download, _)| *download)
            .collect()
    }

    /// Where `download` stands; `None` when this device has no entry for it.
    #[must_use]
    pub fn state(&self, download: DownloadId) -> Option<DownloadState> {
        self.table
            .get(&download)
            .map(|job| job.status.borrow().clone())
    }

    /// Every download, in the order each last started.
    #[must_use]
    pub fn list(&self) -> Vec<Listed<'_>> {
        let mut jobs: Vec<_> = self.table.iter().collect();
        jobs.sort_by_key(|(_, job)| job.order);
        jobs.into_iter()
            .map(|(download, job)| Listed {
                download: *download,
                name: &job.name,
                file: &job.file,
                state: job.status.borrow().clone(),
            })
            .collect()
    }

    /// Start a still running `download` waiting for its turn at once.
    /// Whether it is still running.
    #[must_use]
    pub fn promote(&self, download: DownloadId) -> bool {
        let Some(job) = self.table.get(&download).filter(|job| job.is_active()) else {
            return false;
        };
        if let Some(promote) = &job.promote {
            promote.notify_one();
        }
        true
    }

    /// Download the file `credential` grants, the value of the entry
    /// `name`, from `sources`, as `start` says. It takes the place of an
    /// earlier entry for the same file that ended or waits after a failed
    /// try; one still running stays as it is.
    ///
    /// # Errors
    /// Returns [`Closed`] if the file layer or its automatic-download queue
    /// has stopped. Offline downloads are accepted and remain paused.
    pub fn start(
        &mut self,
        name: EntryPath,
        credential: Credential,
        sources: Sources,
        start: Start,
        runtime: &Handle,
    ) -> Result<DownloadId, Closed> {
        let download = credential.descriptor().download_id();
        if matches!(self.network, Network::Closed) {
            return Err(Closed);
        }
        if self.table.get(&download).is_some_and(Job::is_active) {
            return Ok(download);
        }
        let file = credential.descriptor().file().name().clone();
        let (status, receiver) = watch::channel(DownloadState::Starting);
        let run = Arc::new(Receive {
            credential,
            sources,
            start,
            status,
            canceled: AtomicBool::new(false),
        });
        let started = self.run(&run, runtime)?;
        let order = self.order();
        self.table.insert(
            download,
            Job {
                order,
                name,
                file,
                status: receiver,
                run: Some(run),
                promote: started.as_ref().and_then(|started| started.promote.clone()),
                cancel: started
                    .as_ref()
                    .map_or_else(Cancel::default, |started| started.cancel.clone()),
                task: started.map(|started| started.task),
            },
        );
        Ok(download)
    }

    /// An entry for `download`, the file `file` in the entry `name`, which
    /// this device already stores.
    ///
    /// # Errors
    /// Returns [`Closed`] if the file layer has stopped.
    pub fn stored(
        &mut self,
        name: EntryPath,
        file: FileName,
        download: DownloadId,
    ) -> Result<DownloadId, Closed> {
        if matches!(self.network, Network::Closed) {
            return Err(Closed);
        }
        let (_, status) = watch::channel(DownloadState::Stored(Durability::Durable));
        let order = self.order();
        self.table.insert(
            download,
            Job {
                order,
                name,
                file,
                status,
                run: None,
                promote: None,
                cancel: Cancel::default(),
                task: None,
            },
        );
        Ok(download)
    }

    /// Run `receive` over the network, in its turn or at once; `None` with
    /// the vault offline, where it waits, paused, for the network.
    fn run(&self, receive: &Arc<Receive>, runtime: &Handle) -> Result<Option<Started>, Closed> {
        let (dial, turns) = match &self.network {
            Network::Offline => {
                receive.status.send_replace(DownloadState::Paused);
                return Ok(None);
            }
            Network::Closed => return Err(Closed),
            Network::Online { dial, turns } => (dial.clone(), turns),
        };
        let turn = match receive.start {
            Start::Now => None,
            Start::InTurn => {
                let queue = turns.queue.clone();
                let granted = queue.ask()?;
                Some((queue, granted, Arc::new(Notify::new())))
            }
        };
        let promote = turn.as_ref().map(|(_, _, promote)| promote.clone());
        receive.status.send_replace(match turn {
            Some(_) => DownloadState::Queued,
            None => DownloadState::Starting,
        });
        let cancel = Cancel::default();
        let agent = self.agent.clone();
        let task = runtime.spawn({
            let cancel = cancel.clone();
            let receive = receive.clone();
            async move {
                let Some((queue, granted, promote)) = turn else {
                    receive.status.send_replace(DownloadState::Starting);
                    let result = receive_once(&agent, dial.as_ref(), &receive, &cancel).await;
                    receive.status.send_replace(downloaded(result));
                    return;
                };
                in_turns(
                    &agent,
                    dial.as_ref(),
                    &receive,
                    &cancel,
                    queue,
                    granted,
                    &promote,
                )
                .await;
            }
        });
        Ok(Some(Started {
            cancel,
            promote,
            task,
        }))
    }

    /// Downloads connect over `dial` from now on, and those paused resume
    /// on it.
    ///
    /// # Errors
    /// Returns [`Closed`] if the file layer has stopped or the automatic
    /// queue cannot accept a resumed download. Earlier resumed jobs stay running.
    pub fn attach(&mut self, dial: Arc<dyn DialPort>, runtime: &Handle) -> Result<(), Closed> {
        self.network = match std::mem::replace(&mut self.network, Network::Closed) {
            Network::Closed => return Err(Closed),
            Network::Online { turns, .. } => Network::Online { dial, turns },
            Network::Offline => Network::Online {
                dial,
                turns: Turns::start(runtime),
            },
        };
        let paused: Vec<(DownloadId, Arc<Receive>)> = self
            .table
            .iter()
            .filter(|(_, job)| matches!(*job.status.borrow(), DownloadState::Paused))
            .filter_map(|(download, job)| job.running().map(|run| (*download, run.clone())))
            .collect();
        for (download, run) in paused {
            let started = self.run(&run, runtime)?;
            if let (Some(job), Some(started)) = (self.table.get_mut(&download), started) {
                job.cancel = started.cancel;
                job.task = Some(started.task);
                job.promote = started.promote;
            }
        }
        Ok(())
    }

    /// The mailbox fetches the file `relay` names to hold it, unless a
    /// fetch of it is running; with the vault offline it waits for the
    /// next reconcile online.
    pub fn relay(&mut self, relay: Relay, runtime: &Handle) {
        let Network::Online { dial, .. } = &self.network else {
            return;
        };
        let download = relay.credential.file().download_id();
        if self
            .relays
            .get(&download)
            .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        let (agent, dial) = (self.agent.clone(), dial.clone());
        let task = runtime.spawn(async move {
            let cancel = Cancel::default();
            if agent
                .relay(
                    dial.as_ref(),
                    &relay,
                    vor_onion::Reconnect::default(),
                    &cancel,
                )
                .await
                .is_err()
            {
                tracing::warn!(target: "vor_files", "a file the mailbox holds could not be fetched");
            }
        });
        self.relays.insert(download, task);
    }

    /// The network is gone: every download still to finish stops where it
    /// is and waits, paused, for the next network.
    pub fn detach(&mut self) {
        if matches!(self.network, Network::Closed) {
            return;
        }
        for task in std::mem::take(&mut self.relays).into_values() {
            task.abort();
        }
        for job in self.table.values_mut() {
            let Some(run) = job.running().cloned() else {
                continue;
            };
            if !job.status.borrow().is_connecting() {
                continue;
            }
            job.stop();
            job.promote = None;
            run.status.send_if_modified(|status| {
                let pauses = status.is_connecting() || matches!(status, DownloadState::Canceled);
                if pauses {
                    *status = DownloadState::Paused;
                }
                pauses
            });
        }
        self.network = Network::Offline;
    }

    /// The file layer closes: none starts again, and every download stops
    /// as the answer drops, which its caller does once it let go of the
    /// downloads' lock.
    #[must_use]
    pub fn close(&mut self) -> Closing {
        self.network = Network::Closed;
        for task in std::mem::take(&mut self.relays).into_values() {
            task.abort();
        }
        Closing(std::mem::take(&mut self.table))
    }

    /// The person canceled `download`: it is no longer requested, and it
    /// stops before its next write once [`Canceling::finish`] runs, which
    /// then removes its partial copy. `None` when this device has no entry
    /// for it.
    ///
    /// # Errors
    /// Returns an error if the durable download request cannot be removed.
    /// In that case the job has not yet been marked canceled.
    pub fn cancel(&self, download: DownloadId) -> Result<Option<Canceling>, AgentError> {
        let Some(job) = self.table.get(&download) else {
            return Ok(None);
        };
        self.agent.unrequest(download)?;
        if let Some(run) = job.running() {
            run.canceled.store(true, Ordering::SeqCst);
            run.status.send_if_modified(|status| {
                let paused = matches!(status, DownloadState::Paused | DownloadState::Waiting(_));
                if paused {
                    *status = DownloadState::Canceled;
                }
                paused
            });
        }
        Ok(Some(Canceling {
            agent: self.agent.clone(),
            download,
            cancel: job.cancel.clone(),
            status: job.status.clone(),
        }))
    }

    /// Remove the entry of `download`, which ended.
    ///
    /// # Errors
    /// Returns [`Unforgotten::Unknown`] for an unknown download or
    /// [`Unforgotten::Running`] while it is active.
    pub fn forget(&mut self, download: DownloadId) -> Result<(), Unforgotten> {
        let job = self.table.get(&download).ok_or(Unforgotten::Unknown)?;
        if job.is_active() {
            return Err(Unforgotten::Running);
        }
        self.table.remove(&download);
        Ok(())
    }
}

/// One run of `receive`'s download until it ends.
async fn receive_once(
    agent: &FileAgent,
    dial: &dyn DialPort,
    receive: &Receive,
    cancel: &Cancel,
) -> Result<Durability, AgentError> {
    agent
        .download(
            dial,
            &receive.credential,
            &receive.sources,
            vor_onion::Reconnect::default(),
            cancel,
            &report(&receive.status, receive.credential.descriptor().from()),
        )
        .await
}

/// An automatic download, taking turns from `queue` from its first,
/// `granted`. While no device holding its file answers and another download
/// waits, it gives its turn up, pauses, and asks for a turn again behind
/// the others; its partial copy stays, so the next turn resumes it. A
/// promoted download runs without a turn, and keeps running.
async fn in_turns(
    agent: &FileAgent,
    dial: &dyn DialPort,
    receive: &Receive,
    cancel: &Cancel,
    queue: Queue,
    granted: Granted,
    promote: &Notify,
) {
    let mut between = vor_onion::Reconnect::default();
    let mut granted = Some(granted);
    loop {
        let slot = match granted.take() {
            None => None,
            Some(granted) => match take_turn(granted, promote, cancel).await {
                Ok(slot) => slot,
                Err(stopped) => {
                    receive.status.send_replace(stopped);
                    return;
                }
            },
        };
        receive.status.send_replace(DownloadState::Starting);
        let download = receive_once(agent, dial, receive, cancel);
        let result = if slot.is_some() {
            tokio::select! {
                result = download => Some(result),
                () = queue.wanted_while_away(receive.status.subscribe()) => None,
            }
        } else {
            Some(download.await)
        };
        if let Some(result) = result {
            receive.status.send_replace(downloaded(result));
            return;
        }
        drop(slot);
        let promoted = tokio::select! {
            biased;
            () = cancel.canceled() => {
                receive.status.send_replace(DownloadState::Canceled);
                return;
            }
            () = promote.notified() => true,
            () = between.pause(vor_onion::AttemptEnd::Ended) => false,
        };
        if !promoted {
            let Ok(next) = queue.ask() else {
                receive
                    .status
                    .send_replace(DownloadState::Failed(Failure::Stopped));
                return;
            };
            granted = Some(next);
        }
    }
}

/// Where a download reports each step: its status, while it runs. A
/// download that stopped keeps the status it stopped with.
fn report(
    status: &watch::Sender<DownloadState>,
    sharer: DeviceKey,
) -> impl Fn(DownloadStep) + Sync + '_ {
    move |step| {
        status.send_if_modified(|current| {
            let running = current.is_reporting();
            if running {
                *current = match step {
                    DownloadStep::Downloading(progress) => DownloadState::Running(progress),
                    DownloadStep::Unreachable => DownloadState::Unreachable { sharer },
                };
            }
            running
        });
    }
}

/// Where a download that stopped stands. Every download is a request that
/// only completing, a Cancel, its file going or the loss of vault access
/// ends; any other stop waits for the next try.
fn downloaded(result: Result<Durability, AgentError>) -> DownloadState {
    match result {
        Ok(durability) => DownloadState::Stored(durability),
        Err(AgentError::Canceled) => DownloadState::Canceled,
        Err(AgentError::Revoked) => DownloadState::Failed(Failure::Revoked),
        Err(error) => DownloadState::Waiting(Arc::new(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stop that is not a Cancel or a lost membership leaves the
    /// download requested, waiting for its next try.
    #[test]
    fn a_download_ends_only_stored_canceled_or_revoked() {
        assert!(matches!(
            downloaded(Ok(Durability::Unconfirmed)),
            DownloadState::Stored(Durability::Unconfirmed)
        ));
        assert!(matches!(
            downloaded(Err(AgentError::Canceled)),
            DownloadState::Canceled
        ));
        assert!(matches!(
            downloaded(Err(AgentError::Revoked)),
            DownloadState::Failed(Failure::Revoked)
        ));
        let waiting = downloaded(Err(AgentError::Transfer(
            crate::transfer::TransferError::Mismatch,
        )));
        assert!(matches!(waiting, DownloadState::Waiting(_)));
        assert!(!waiting.is_active(), "a waiting download is not running");
        assert!(DownloadState::Paused.is_active());
        assert!(!DownloadState::Paused.is_connecting());
    }
}
