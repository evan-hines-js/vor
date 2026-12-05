//! The app owns one live vault session, the one owner of its vault and of
//! all of its background work. Commands run on the session one at a time;
//! background work borrows the vault under leases that end with its
//! lifetime. The session holds two lifetimes side by side: what this device
//! may do in the vault ([`Access`]), and whether the vault is on the
//! network ([`Net`]).
use crate::error::CommandPhase;
use crate::files::{FileLayer, Files};
use crate::AppError;
use std::sync::Arc;
use tokio::{runtime::Handle, sync::Mutex, task::JoinHandle, time::Instant};
use vor_gossip::{
    goal::{
        self, Admission, GoalEnd, MemberState, PeerEnd, PeerStatus, SessionEnd, Status, Target,
    },
    services::ServiceSet,
};
use vor_onion::{DialPort, Reconnect};
use vor_vault::local::{LocalVault, LocalVaultStatus};

#[derive(Clone)]
pub(crate) struct Network {
    pub ports: crate::network::Launched,
    pub ended: crate::NetworkEnded,
}

/// What this device may do in the open vault, from the session's start
/// until the vault locks or shows itself a copy. A join granted moves it
/// from joining to member ([`Session::follow`]); nothing in a session
/// opens access again once it ended, and a vault opened again gets a new
/// session.
enum Access {
    Joining,
    Member(FileLayer),
    Ended,
}

/// Whether the open vault is on the network. Online, it holds the network
/// run that owns its Tor client; offline, no Tor client runs for it.
enum Net {
    Offline(Rest),
    /// `link` is declared first, so it drops first: the services are
    /// withdrawn before the network rests.
    Online {
        link: Link,
        run: crate::network::NetworkRun,
    },
}

/// Why an open vault is offline.
#[derive(Clone, Copy)]
enum Rest {
    /// It opened offline, or the person took it offline.
    Chosen,
    /// Its network stopped for good on this device's own failure; going
    /// online starts it again.
    Stopped(crate::NetworkStop),
}

/// How far an online vault's network has come.
enum Link {
    Connecting(tokio::sync::watch::Receiver<crate::ConnectingStep>),
    Retrying(crate::NetworkFailure),
    Ready(Ready),
}

/// A launched network attached to the vault, and what it serves for the
/// vault's access.
struct Ready {
    network: Network,
    served: Served,
}

/// What a ready network runs for the vault's access: nothing for a device
/// still joining, whose Sync reaches the owner on its own; a member's
/// responder.
enum Served {
    Joining,
    Member(MemberServices),
}

struct MemberServices {
    responder: Responder,
}

/// The vault is offline, so nothing that needs the network started.
#[derive(Debug)]
pub(crate) struct Offline;

struct Responder {
    worker: JoinHandle<Result<(), NetworkError>>,
    services: Arc<ServiceSet>,
    reconcile: Arc<tokio::sync::Notify>,
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.worker.abort();
        self.services.clear();
    }
}

pub(crate) struct Session {
    incoming: Option<Arc<dyn vor_files::incoming::DownloadTarget>>,
    /// The one handle on the vault: commands borrow it through the session,
    /// background work under a lease.
    local: Arc<Mutex<LocalVault>>,
    disk: Arc<dyn vor_files::transfer::Disk>,
    pool: Arc<dyn crate::blocking_pool::BlockingPool>,
    access: Access,
    net: Net,
    sync: Pull,
    /// Marked whenever a Sync starts or stops or the automatic Sync setting
    /// changes.
    sync_changes: tokio::sync::watch::Sender<()>,
    file_wake: Arc<crate::files::FileWake>,
    /// The runtime whose clock pace windows are measured on.
    clock: Handle,
}

/// Where the latest Sync goal stands.
pub(crate) enum Goal {
    Live(tokio::sync::watch::Receiver<Status>),
    /// Requested, waiting for the network.
    Waiting,
    /// None yet, or finished.
    Settled,
}

/// The latest Sync goal: none yet, one waiting for the network to connect,
/// or one started (live, or finished with its report).
enum Pull {
    Idle,
    Waiting,
    Started(SyncRun),
}

struct SyncRun {
    task: JoinHandle<()>,
    goal: tokio::sync::watch::Receiver<Status>,
    /// A Sync pressed before the vault's pacing opened waits, banked, until
    /// then.
    banked: Option<Instant>,
}

struct SyncTaskEnded;

impl SyncRun {
    /// Progress is live only while its producer exists. A task that unwinds or
    /// is aborted can close the watch without publishing Done; retaining that
    /// last message would strand both the UI and the automatic-sync scheduler.
    fn status(&self) -> Result<Status, SyncTaskEnded> {
        let status = self.goal.borrow();
        match &*status {
            Status::Done(_) => Ok(status.clone()),
            _ if self.goal.has_changed().is_err() => Err(SyncTaskEnded),
            _ => Ok(status.clone()),
        }
    }

    fn live(&self) -> bool {
        matches!(self.status(), Ok(status) if !matches!(status, Status::Done(_)))
    }

    /// The person's Sync still stands: it runs, or it ended only because a
    /// network restart replaced its lease, so it resumes on the next network.
    fn wanted(&self) -> bool {
        match self.status() {
            Ok(Status::Done(end)) => matches!(end, GoalEnd::SessionEnded(SessionEnd::Replaced)),
            Ok(_) => true,
            Err(SyncTaskEnded) => false,
        }
    }
}

impl Drop for SyncRun {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Where a Sync goal stands with one member, named by its place in the
/// member list.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct MemberSync {
    pub member: usize,
    #[serde(flatten)]
    pub state: MemberProgress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MemberProgress {
    /// Exchanging changes now.
    Syncing,
    /// This goal finished with the member.
    Synced,
    /// The member has not answered this attempt for `seconds`.
    Unanswered { seconds: u64 },
}

/// The latest Sync goal: complete once it exchanged with two distinct
/// peers, or with every other member when there are fewer. A peer that
/// does not answer costs one attempt; admission continues its separately
/// paced owner polling.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SyncReport {
    Idle,
    /// Requested while the network is still connecting; it runs once connected.
    Waiting,
    /// Pressed before this device may pull again: it starts by itself in
    /// `starts_in_seconds`.
    Queued {
        starts_in_seconds: u64,
    },
    /// A joining device is reaching the owner's device.
    Asking {
        seconds: u64,
    },
    /// The owner's device answered and holds this device until the owner
    /// checks its join code.
    AwaitingVerification {
        seconds: u64,
    },
    /// Pulling from members. `joined_seconds` counts since this goal let the
    /// device in; `members` lists every member this goal pulls from that is
    /// still in the vault.
    Running {
        joined_seconds: Option<u64>,
        members: Vec<MemberSync>,
    },
    /// There was no other member to pull from.
    NoPeers,
    /// Admission completed; this says nothing about data convergence.
    Joined,
    /// The goal tried every other member and none answered; it ended.
    Unreached,
    /// The goal tried every other member and too few exchanges completed;
    /// `members` lists how each attempt ended, in order.
    Checked {
        members: Vec<MemberCheck>,
    },
    /// The goal completed with `devices` distinct peers.
    Synced {
        devices: usize,
        joined: bool,
    },
    /// The owner's device refused this device: the vault is full, or its
    /// invitation ended.
    Refused {
        error: Refusal,
    },
    /// This device's own store or state failed, so the Sync stopped.
    Failed {
        error: Failure,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct MemberCheck {
    member: usize,
    outcome: CheckOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum CheckOutcome {
    Matched,
    ReceivedChanges,
    Unfinished,
    WorkLimit,
    StateChanged,
}

impl MemberCheck {
    /// Only outcomes observed by this device, never inferred from a closed
    /// socket.
    fn new((member, end): &(std::num::NonZeroUsize, PeerEnd)) -> Self {
        Self {
            member: member.get(),
            outcome: match end {
                PeerEnd::Finished => CheckOutcome::Matched,
                PeerEnd::ReceivedChanges(_) => CheckOutcome::ReceivedChanges,
                PeerEnd::Yielded => CheckOutcome::WorkLimit,
                PeerEnd::Retry => CheckOutcome::StateChanged,
                PeerEnd::Deferred | PeerEnd::Departed | PeerEnd::Frozen => CheckOutcome::Unfinished,
            },
        }
    }
}

/// The admission refusal shown by a Sync report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Full,
    Ended,
}
impl serde::Serialize for Refusal {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Full => serializer.collect_str(&AppError::VaultFull),
            Self::Ended => serializer.collect_str(&AppError::InvitationEnded),
        }
    }
}

/// Why a Sync stopped on this device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    LocalState,
    TaskEnded,
}
impl serde::Serialize for Failure {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::LocalState => serializer.collect_str(&AppError::SyncStopped),
            Self::TaskEnded => serializer.collect_str(&AppError::SyncTaskEnded),
        }
    }
}

/// Whole seconds until `moment`, rounded up, so a countdown reads 1 until
/// the moment arrives.
fn seconds_until(moment: Instant, now: Instant) -> u64 {
    let left = moment.saturating_duration_since(now);
    left.as_secs() + u64::from(left.subsec_nanos() > 0)
}

fn seconds_since(moment: Instant) -> u64 {
    Instant::now().saturating_duration_since(moment).as_secs()
}

fn end_report(end: &GoalEnd) -> SyncReport {
    match end {
        GoalEnd::Finished(done) => match done.round() {
            goal::RoundOutcome::NoPeer => match done.admission() {
                Admission::Joined { .. } => SyncReport::Joined,
                Admission::Existing => SyncReport::NoPeers,
            },
            goal::RoundOutcome::Complete(attempts) => SyncReport::Synced {
                devices: attempts
                    .iter()
                    .filter(|(_, end)| *end == PeerEnd::Finished)
                    .count(),
                joined: matches!(done.admission(), Admission::Joined { .. }),
            },
            goal::RoundOutcome::Partial(attempts) => SyncReport::Checked {
                members: attempts.iter().map(MemberCheck::new).collect(),
            },
            goal::RoundOutcome::Unreached(_) => SyncReport::Unreached,
        },
        GoalEnd::Full => SyncReport::Refused {
            error: Refusal::Full,
        },
        GoalEnd::Ended => SyncReport::Refused {
            error: Refusal::Ended,
        },
        GoalEnd::LocalFailure => SyncReport::Failed {
            error: Failure::LocalState,
        },
        GoalEnd::Stopped | GoalEnd::SessionEnded(_) => SyncReport::Idle,
    }
}
fn goal_report(goal: &Status) -> SyncReport {
    match goal {
        Status::Starting => SyncReport::Waiting,
        Status::Asking { since } => SyncReport::Asking {
            seconds: seconds_since(*since),
        },
        Status::AwaitingVerification { since } => SyncReport::AwaitingVerification {
            seconds: seconds_since(*since),
        },
        Status::Pulling { admission, member } => SyncReport::Running {
            joined_seconds: match admission {
                Admission::Existing => None,
                Admission::Joined { at } => Some(seconds_since(*at)),
            },
            members: std::iter::once(member)
                .filter_map(|goal| {
                    let state = match goal.state {
                        MemberState::Pulling(PeerStatus::Exchanging) => MemberProgress::Syncing,
                        MemberState::Pulling(PeerStatus::Connecting { since }) => {
                            MemberProgress::Unanswered {
                                seconds: seconds_since(since),
                            }
                        }
                        MemberState::Done(PeerEnd::Finished) => MemberProgress::Synced,
                        MemberState::Done(
                            PeerEnd::Departed
                            | PeerEnd::Frozen
                            | PeerEnd::Deferred
                            | PeerEnd::Yielded
                            | PeerEnd::ReceivedChanges(_)
                            | PeerEnd::Retry,
                        ) => return None,
                    };
                    Some(MemberSync {
                        member: goal.member.get(),
                        state,
                    })
                })
                .collect(),
        },
        Status::Done(end) => end_report(end),
    }
}

/// Publication state reported by the hosted service.
fn address_reach(status: vor_gossip::services::ServiceStatus) -> crate::AddressReach {
    use crate::AddressReach;
    use vor_gossip::services::{PublishAttempt, ServiceStatus};
    match status {
        ServiceStatus::Alone => AddressReach::Alone,
        ServiceStatus::Reachable => AddressReach::Reachable,
        ServiceStatus::Updating => AddressReach::Updating,
        ServiceStatus::Publishing(PublishAttempt::First) => AddressReach::Publishing,
        ServiceStatus::Publishing(PublishAttempt::Relaunched) => AddressReach::Relaunched,
        ServiceStatus::Unavailable => AddressReach::Unavailable,
    }
}

impl Responder {
    fn start(local: Arc<Mutex<LocalVault>>, network: &Network, runtime: &Handle) -> Self {
        let services = ServiceSet::new(network.ports.host.clone(), runtime.clone());
        let reconcile = Arc::new(tokio::sync::Notify::new());
        local.blocking_lock().on_services_changed({
            let reconcile = reconcile.clone();
            Arc::new(move || reconcile.notify_one())
        });
        let dial = network.ports.dial.clone();
        let network_ended = network.ended.clone();
        let worker = runtime.spawn({
            let services = services.clone();
            let changed = reconcile.clone();
            async move {
                let ended = tokio::select! {
                    biased;
                    () = dial.closed() => Err(NetworkError::TransportClosed),
                    result = vor_gossip::services::run(local.clone(), services.clone(), changed) => result.map_err(NetworkError::Services),
                    result = vor_gossip::listen(local, services.clone(), vor_onion::StallRule::default(), vor_gossip::Capacities::default()) => result.map_err(NetworkError::Listener),
                };
                services.clear();
                let end = ended.as_ref().err().map_or(
                    crate::NetworkEnd::Failed(crate::NetworkFailure::Lost),
                    NetworkError::end,
                );
                tracing::warn!(target: "vor_network", ?end, "the vault's network ended");
                network_ended.end(end);
                ended
            }
        });
        Self {
            worker,
            services,
            reconcile,
        }
    }
}

impl Access {
    fn file_layer(&self) -> Option<&FileLayer> {
        match self {
            Self::Member(files) => Some(files),
            Self::Joining | Self::Ended => None,
        }
    }
}

/// A member's services on a ready `network`, started here: the one place
/// they start. Its file layer downloads over the network and serves its
/// file port.
fn serve_member(
    local: &Arc<Mutex<LocalVault>>,
    files: &mut FileLayer,
    network: &Network,
    runtime: &Handle,
) -> Result<MemberServices, AppError> {
    if let FileLayer::Open(open) = &mut *files {
        open.attach_dial(network.ports.dial.clone(), runtime)?;
    }
    let responder = Responder::start(local.clone(), network, runtime);
    if let FileLayer::Open(open) = &mut *files {
        open.start_hosting(responder.services.files(), runtime);
    }
    Ok(MemberServices { responder })
}

impl Session {
    pub fn new(
        local: LocalVault,
        disk: Arc<dyn vor_files::transfer::Disk>,
        pool: Arc<dyn crate::blocking_pool::BlockingPool>,
        runtime: Handle,
    ) -> Self {
        let mut session = Self {
            incoming: None,
            local: Arc::new(Mutex::new(local)),
            disk,
            pool,
            access: Access::Joining,
            net: Net::Offline(Rest::Chosen),
            sync: Pull::Idle,
            sync_changes: tokio::sync::watch::Sender::new(()),
            file_wake: Arc::default(),
            clock: runtime,
        };
        let status = session.local.blocking_lock().status();
        session.access = match status {
            LocalVaultStatus::Unlocked => Access::Member(session.open_files()),
            LocalVaultStatus::Joining => Access::Joining,
            LocalVaultStatus::Locked | LocalVaultStatus::Copied => Access::Ended,
        };
        session
    }

    pub(crate) fn set_download_target(
        &mut self,
        target: Arc<dyn vor_files::incoming::DownloadTarget>,
    ) {
        if let Access::Member(files) = &self.access {
            if let Some(files) = files.files() {
                files.set_download_target(target.clone());
            }
        }
        self.incoming = Some(target);
    }

    /// The vault, for one command.
    pub(crate) fn vault(&self) -> tokio::sync::MutexGuard<'_, LocalVault> {
        self.local.blocking_lock()
    }

    fn open_files(&self) -> FileLayer {
        let files = FileLayer::open(
            &mut self.local.blocking_lock(),
            self.local.clone(),
            self.disk.clone(),
            self.pool.clone(),
            self.file_wake.clone(),
        );
        if let (Some(target), Some(open)) = (&self.incoming, files.files()) {
            open.set_download_target(target.clone());
        }
        files
    }

    /// When the next Sync may dial, by the vault's pacing: `None` when it
    /// may now. A vault that is not unlocked has no windows to wait for.
    fn pull_opens(&self) -> Option<Instant> {
        let _clock = self.clock.enter();
        let mut local = self.local.blocking_lock();
        let now = Instant::now();
        local
            .lease()
            .ok()
            .and_then(|lease| local.pull_window(&lease, now.into_std()).ok().flatten())
            .map(Instant::from_std)
    }

    /// How long until the next Sync may dial.
    #[must_use]
    pub fn pull_wait(&self) -> std::time::Duration {
        let _clock = self.clock.enter();
        self.pull_opens()
            .map_or(std::time::Duration::ZERO, |opens| opens - Instant::now())
    }

    fn ready(&self) -> Option<&Ready> {
        match &self.net {
            Net::Online {
                link: Link::Ready(ready),
                ..
            } => Some(ready),
            _ => None,
        }
    }

    fn member(&self) -> Option<&MemberServices> {
        match self.ready().map(|ready| &ready.served) {
            Some(Served::Member(member)) => Some(member),
            Some(Served::Joining) | None => None,
        }
    }

    pub fn file_layer(&self) -> Option<&FileLayer> {
        self.access.file_layer()
    }

    pub fn files(&self) -> Option<&Files> {
        self.file_layer().and_then(FileLayer::files)
    }

    /// The open file layer, or why file commands cannot run now.
    pub fn files_mut(&mut self) -> Result<&mut Files, AppError> {
        match &mut self.access {
            Access::Member(files) => files.files_mut(),
            Access::Joining => Err(AppError::MembershipPending),
            Access::Ended => Err(AppError::VaultLocked),
        }
    }

    pub fn is_online(&self) -> bool {
        matches!(self.net, Net::Online { .. })
    }

    pub fn is_ready(&self) -> bool {
        self.ready().is_some()
    }

    pub fn connectivity(&self) -> crate::Connectivity {
        let link = match &self.net {
            Net::Offline(Rest::Chosen) => return crate::Connectivity::Offline,
            Net::Offline(Rest::Stopped(stop)) => {
                return crate::Connectivity::Stopped { stop: *stop }
            }
            Net::Online { link, .. } => link,
        };
        match link {
            Link::Connecting(step) => crate::Connectivity::Connecting {
                step: *step.borrow(),
            },
            Link::Retrying(failure) => crate::Connectivity::Retrying { failure: *failure },
            Link::Ready(ready) => match &ready.served {
                Served::Member(member) if member.responder.worker.is_finished() => {
                    crate::Connectivity::Interrupted
                }
                Served::Member(member) => crate::Connectivity::Ready {
                    address: address_reach(member.responder.services.status()),
                },
                Served::Joining => crate::Connectivity::Ready {
                    address: crate::AddressReach::Reachable,
                },
            },
        }
    }

    /// The network no longer serves the vault: file hosting and services end,
    /// and its downloads pause.
    fn withdraw(&mut self, served: Served) {
        match served {
            Served::Joining => {}
            Served::Member(MemberServices { responder }) => {
                if let Access::Member(FileLayer::Open(files)) = &mut self.access {
                    files.detach_network();
                }
                drop(responder);
            }
        }
    }

    /// Take the network apart, ending what a ready network served. The
    /// relay choices are sealed first; one that arrives later waits in
    /// memory for the next start. The person's Sync waits for the next
    /// network. Online, the run it held comes back.
    fn unlink(&mut self) -> Result<crate::network::NetworkRun, Rest> {
        if self.seal_relays().is_err() {
            tracing::warn!(target: "vor_network", "Tor relay choices could not be sealed");
        }
        let taken = match std::mem::replace(&mut self.net, Net::Offline(Rest::Chosen)) {
            Net::Offline(rest) => Err(rest),
            Net::Online { link, run } => {
                if let Link::Ready(Ready { served, .. }) = link {
                    self.withdraw(served);
                }
                Ok(run)
            }
        };
        self.sync = match std::mem::replace(&mut self.sync, Pull::Idle) {
            Pull::Started(run) if run.wanted() => Pull::Waiting,
            other => other,
        };
        taken
    }

    /// Move an online vault's network to `link`; an offline vault stays as
    /// it is.
    fn relink(&mut self, link: Link) -> Result<(), AppError> {
        match self.unlink() {
            Err(rest) => {
                self.net = Net::Offline(rest);
                Err(AppError::NetworkUnavailable)
            }
            Ok(run) => {
                self.net = Net::Online { link, run };
                Ok(())
            }
        }
    }

    /// Go online on `run`, which is connecting at `step`. An online vault's
    /// earlier network ends first, and the person's Sync resumes on the new
    /// one.
    pub fn go_online(
        &mut self,
        run: crate::network::NetworkRun,
        step: tokio::sync::watch::Receiver<crate::ConnectingStep>,
    ) -> Result<(), AppError> {
        drop(self.unlink());
        if matches!(self.access, Access::Ended) {
            return Err(AppError::VaultLocked);
        }
        self.net = Net::Online {
            link: Link::Connecting(step),
            run,
        };
        Ok(())
    }

    /// Go offline: the network's services are withdrawn, then it rests. The
    /// person's Sync ends with it.
    pub fn go_offline(&mut self) {
        self.rest(Rest::Chosen);
    }

    fn rest(&mut self, rest: Rest) {
        drop(self.unlink());
        self.net = Net::Offline(rest);
        self.sync = Pull::Idle;
        self.sync_changes.send_replace(());
    }

    /// Opening could not read whether this vault goes online as it opens:
    /// an offline vault stays offline, its network stopped on this
    /// device's own state, and Go online tries again.
    pub fn stays_offline(&mut self, stop: crate::NetworkStop) {
        if !self.is_online() {
            self.net = Net::Offline(Rest::Stopped(stop));
        }
    }

    pub fn connecting(
        &mut self,
        step: tokio::sync::watch::Receiver<crate::ConnectingStep>,
    ) -> Result<(), AppError> {
        self.relink(Link::Connecting(step))
    }

    pub fn failed(&mut self, failure: crate::NetworkFailure) -> Result<(), AppError> {
        self.relink(Link::Retrying(failure))
    }

    /// The network stopped for good on `stop`: the vault goes offline.
    pub fn stopped(&mut self, stop: crate::NetworkStop) -> Result<(), AppError> {
        if !self.is_online() {
            return Err(AppError::NetworkUnavailable);
        }
        self.rest(Rest::Stopped(stop));
        Ok(())
    }

    /// Attach the launched `network` to the online vault.
    pub fn attach(&mut self, network: Network, runtime: &Handle) -> Result<(), AppError> {
        let run = match self.unlink() {
            Err(rest) => {
                self.net = Net::Offline(rest);
                return Err(AppError::NetworkUnavailable);
            }
            Ok(run) => run,
        };
        let served = match &mut self.access {
            Access::Joining => Served::Joining,
            Access::Ended => {
                drop(run);
                return Err(AppError::NoVault);
            }
            Access::Member(files) => match serve_member(&self.local, files, &network, runtime) {
                Ok(member) => Served::Member(member),
                Err(error) => {
                    self.net = Net::Online {
                        link: Link::Retrying(crate::NetworkFailure::Lost),
                        run,
                    };
                    return Err(error);
                }
            },
        };
        if matches!(self.sync, Pull::Waiting)
            || matches!(&self.sync, Pull::Started(run) if run.wanted())
        {
            self.start_pull(&network, runtime);
        }
        self.net = Net::Online {
            link: Link::Ready(Ready { network, served }),
            run,
        };
        // What the client holds at the start; on failure it waits in memory.
        if self.seal_relays().is_err() {
            tracing::warn!(target: "vor_network", "Tor relay choices could not be sealed");
        }
        Ok(())
    }

    /// Seal the attached network's latest guard and vanguard choices in the
    /// vault. Nothing to seal while no network is attached.
    pub fn seal_relays(&self) -> Result<(), AppError> {
        let Some(ready) = self.ready() else {
            return Ok(());
        };
        let choices = ready.network.ports.relays.borrow().clone();
        crate::tor_relays::seal(&mut self.local.blocking_lock(), &choices).map_err(AppError::from)
    }

    /// Follow the vault's own lifecycle, the one path by which this
    /// session's access changes after it opened: a join granted makes the
    /// device a member, whose file layer opens and, on a ready network,
    /// serves; a vault that locked or showed itself a copy ends access and
    /// goes offline. Access that ended stays ended.
    pub fn follow(&mut self, runtime: &Handle) {
        let status = self.local.blocking_lock().status();
        let joining = matches!(self.access, Access::Joining);
        let ended = matches!(self.access, Access::Ended);
        match status {
            LocalVaultStatus::Unlocked if joining => {
                let files = self.open_files();
                self.admitted(files, runtime);
            }
            LocalVaultStatus::Locked | LocalVaultStatus::Copied if !ended => self.end(),
            LocalVaultStatus::Unlocked
            | LocalVaultStatus::Joining
            | LocalVaultStatus::Locked
            | LocalVaultStatus::Copied => {}
        }
    }

    /// A join was granted: the device is a member, with `files`, which a
    /// ready network serves. A network that cannot serve them ends, as a
    /// lost one does, so this vault's network starts again and serves them
    /// then; every other vault, and every command, goes on as it was.
    fn admitted(&mut self, mut files: FileLayer, runtime: &Handle) {
        if let Net::Online {
            link: Link::Ready(ready),
            ..
        } = &mut self.net
        {
            if let Ok(member) = serve_member(&self.local, &mut files, &ready.network, runtime) {
                ready.served = Served::Member(member);
            } else {
                tracing::warn!(target: "vor_network", "an admitted vault's network could not serve it; it starts again");
                ready
                    .network
                    .ended
                    .end(crate::NetworkEnd::Failed(crate::NetworkFailure::Lost));
            }
        }
        self.access = Access::Member(files);
    }

    /// Access ends: the network goes offline first, then the file layer
    /// closes.
    fn end(&mut self) {
        self.go_offline();
        self.access = Access::Ended;
    }

    /// Start a Sync goal, the person's or the automatic one, or join the
    /// live one. It waits while the online network connects; an offline
    /// vault starts nothing. The goal ends when it completes, or when the
    /// person stops it, goes offline or locks.
    pub fn sync(&mut self, runtime: &Handle) -> Result<(), Offline> {
        if !self.is_online() {
            return Err(Offline);
        }
        self.sync_changes.send_replace(());
        if let Some(member) = self.member() {
            member.responder.reconcile.notify_one();
        }
        if matches!(&self.sync, Pull::Started(run) if run.live()) {
            return Ok(());
        }
        match self.ready() {
            Some(ready) => {
                let network = ready.network.clone();
                self.start_pull(&network, runtime);
            }
            None => self.sync = Pull::Waiting,
        }
        Ok(())
    }

    /// Start a Sync goal. One pressed before the vault's pacing opens is
    /// banked: the goal waits out each member's window, and the report
    /// counts down to the moment the last one opens.
    fn start_pull(&mut self, network: &Network, runtime: &Handle) {
        let banked = self.pull_opens();
        let local = self.local.clone();
        let paced = local.blocking_lock().network_bootstrap().ok();
        let dial = network.ports.dial.clone();
        let file_wake = self.file_wake.clone();
        let (goal, receiver) = tokio::sync::watch::channel(Status::Asking {
            since: Instant::now(),
        });
        let task = runtime.spawn(async move {
            let mut end = goal::run(
                &local,
                dial.as_ref(),
                Target::Members,
                Reconnect::default(),
                &|status| {
                    // Completion is published only after the next pacing
                    // window is installed below.
                    if !matches!(status, Status::Done(_)) {
                        goal.send_replace(status);
                    }
                },
                std::future::pending(),
            )
            .await;
            // A goal whose lease a network restart replaced resumes; only
            // a Sync that ended starts the next rest.
            if let (Some(lease), false) = (
                &paced,
                matches!(end, GoalEnd::SessionEnded(SessionEnd::Replaced)),
            ) {
                let ended = local
                    .lock()
                    .await
                    .pull_ended(lease, Instant::now().into_std());
                if matches!(ended, Err(vor_vault::local::LocalVaultError::Vault(_))) {
                    tracing::warn!(target: "vor_network", "no pace window could be drawn");
                    end = GoalEnd::LocalFailure;
                }
            }
            file_wake.pulled();
            goal.send_replace(Status::Done(end));
        });
        self.sync = Pull::Started(SyncRun {
            task,
            goal: receiver,
            banked,
        });
    }

    pub fn reachable_invitations(
        &self,
    ) -> std::collections::BTreeSet<vor_crypto::pairing::InvitationId> {
        self.member().map_or_else(Default::default, |member| {
            member.responder.services.reachable_invitations()
        })
    }

    /// The person stops the live Sync goal.
    pub fn cancel_sync(&mut self) {
        self.sync = Pull::Idle;
        self.sync_changes.send_replace(());
    }

    /// Local failures need a person's retry, not an automatic busy loop.
    pub fn background_allowed(&self) -> bool {
        match &self.sync {
            Pull::Started(run) => !matches!(
                run.status(),
                Err(SyncTaskEnded)
                    | Ok(Status::Done(
                        GoalEnd::LocalFailure
                            | GoalEnd::Full
                            | GoalEnd::Ended
                            | GoalEnd::SessionEnded(SessionEnd::Locked | SessionEnd::Copied)
                    ))
            ),
            Pull::Idle | Pull::Waiting => true,
        }
    }

    pub fn goal(&self) -> Goal {
        match &self.sync {
            Pull::Started(run) if run.live() => Goal::Live(run.goal.clone()),
            Pull::Waiting => Goal::Waiting,
            Pull::Idle | Pull::Started(_) => Goal::Settled,
        }
    }
    pub fn sync_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.sync_changes.subscribe()
    }
    pub fn auto_sync_changed(&self) {
        self.sync_changes.send_replace(());
    }
    /// Now, on the runtime's clock.
    fn now(&self) -> Instant {
        let _clock = self.clock.enter();
        Instant::now()
    }

    /// Automatic downloads were turned on: the files already pulled start
    /// downloading as after a pull.
    pub fn auto_download_enabled(&self) {
        self.file_wake.pulled();
    }
    /// Helping share was turned on or off: the files this device holds,
    /// and its holdings entry, follow it at once.
    pub fn help_share_changed(&self) {
        self.file_wake.changed();
    }
    pub fn sync_report(&self) -> SyncReport {
        match &self.sync {
            Pull::Idle => SyncReport::Idle,
            Pull::Waiting => SyncReport::Waiting,
            Pull::Started(run) => {
                let status = run.status();
                match (&status, run.banked) {
                    (Err(SyncTaskEnded), _) => SyncReport::Failed {
                        error: Failure::TaskEnded,
                    },
                    (Ok(status @ Status::Done(_)), _) => goal_report(status),
                    (Ok(_), Some(opens)) if self.now() < opens => SyncReport::Queued {
                        starts_in_seconds: seconds_until(opens, self.now()),
                    },
                    (Ok(status), _) => goal_report(status),
                }
            }
        }
    }

    /// Ask through the normal membership path. Give an already connected,
    /// normally paced Sync a short opportunity to carry the request. Neither
    /// delivery nor owner approval is a condition of forgetting locally.
    pub fn request_departure(&mut self, runtime: &Handle) -> Result<(), AppError> {
        {
            let mut local = self.local.blocking_lock();
            let mut vault = local.state().member_for_command()?;
            let device = vault.device_id().map_err(AppError::from)?;
            vault.request_removal(device).map_err(AppError::from)?;
        }
        if !self.is_ready() {
            return Ok(());
        }
        if self.sync(runtime).is_err() {
            return Ok(());
        }
        if let Pull::Started(run) = &self.sync {
            let mut progress = run.goal.clone();
            let (finished, received) = std::sync::mpsc::sync_channel(1);
            let waiting = runtime.spawn(async move {
                loop {
                    if matches!(*progress.borrow(), Status::Done(_)) {
                        break;
                    }
                    if progress.changed().await.is_err() {
                        break;
                    }
                }
                let _ = finished.send(());
            });
            // Also bounded when a synchronous caller is outside the runtime's
            // driver. Handle::block_on(timeout(...)) would hang in that case.
            let _ = received.recv_timeout(std::time::Duration::from_secs(3));
            waiting.abort();
        }
        Ok(())
    }

    /// Lock the vault: the network goes offline, access ends, and the
    /// engine and its key reference drop.
    pub fn lock(&mut self) {
        self.end();
        self.local.blocking_lock().lock();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.lock();
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum NetworkError {
    #[error("local transport stopped")]
    TransportClosed,
    #[error(transparent)]
    Listener(vor_gossip::ListenerError),
    #[error(transparent)]
    Services(vor_vault::local::LocalVaultError),
}

impl NetworkError {
    /// How a responder that ended with this error ends its start. This
    /// device's own store or state failing stops the network: a restart
    /// would meet it again. Everything else is the network's, and retried.
    fn end(&self) -> crate::NetworkEnd {
        match self {
            Self::Services(vor_vault::local::LocalVaultError::Vault(_)) => {
                crate::NetworkEnd::Stopped(crate::NetworkStop::LocalState)
            }
            Self::TransportClosed | Self::Listener(_) | Self::Services(_) => {
                crate::NetworkEnd::Failed(crate::NetworkFailure::Lost)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CommandPhase;
    use std::time::Duration;
    use vor_gossip::services::ServiceClass;
    use vor_onion::MockNetwork;

    #[tokio::test(start_paused = true)]
    async fn one_sync_goal_delivers_a_slow_snapshot_whole() {
        slow_snapshot(8, false).await;
    }

    #[tokio::test(start_paused = true)]
    async fn one_sync_goal_delivers_slow_inventory_whole() {
        slow_snapshot(32, true).await;
    }

    /// Each slow-snapshot entry body's size.
    const BODY_BYTES: usize = 8 * 1024;

    /// An owner holding `entries` entries of `BODY_BYTES` each, and a
    /// read/write member that holds none of them yet, both in `dir`.
    fn owner_with_entries(dir: &std::path::Path, entries: u8) -> (LocalVault, LocalVault) {
        use vor_core::vault::EntryValue;
        let provider =
            |label| vor_test_fixtures::provider(8200, label, &vor_test_fixtures::clock());
        let key = vor_test_fixtures::test_master_key_arc();
        let mut owner = LocalVault::create(
            &dir.join("owner.db"),
            key,
            vor_test_fixtures::authority_root(),
            provider("owner"),
        )
        .unwrap();
        let reader = vor_test_fixtures::join_local(
            &mut owner.state().member_for_command().unwrap(),
            vor_core::vault::MemberAccess::ReadWrite,
            &dir.join("reader.db"),
            provider("reader"),
        );
        for index in 0..entries {
            owner
                .state()
                .member_for_command()
                .unwrap()
                .write(
                    &vor_test_fixtures::clock::path(&format!("secret-{index}")),
                    vor_core::vault::EntryContent::Value(
                        EntryValue::new(vec![index; BODY_BYTES]).unwrap(),
                    ),
                    &std::collections::BTreeSet::default(),
                )
                .unwrap();
        }
        (owner, reader)
    }

    async fn slow_snapshot(entries: u8, delay_inventory: bool) {
        let dir = vor_test_fixtures::vault_directory();
        let (owner, reader) = owner_with_entries(dir.path(), entries);
        let network = MockNetwork::new();
        let server = ServiceSet::new(network.host_port(4), Handle::current());
        let member = owner.view().member_for_command().unwrap();
        let plan = member.access().unwrap().service_plan().unwrap();
        server.reconcile(&plan).unwrap();
        let owner = Arc::new(Mutex::new(owner));
        let reader = Arc::new(Mutex::new(reader));
        let client = network.dial_port(5);
        // Ordered, reliable delivery with ten virtual seconds per entry body,
        // or three seconds of latency on every chunk when inventory is slow.
        // Real engine, MLS, durable store and production synchronization loop.
        let owner_to_reader = vor_onion::Links::from(4).to(5);
        if delay_inventory {
            let latency = Duration::from_secs(3);
            network.delay(owner_to_reader, latency, latency).unwrap();
        } else {
            network.throttle(
                owner_to_reader,
                std::num::NonZeroU64::new(BODY_BYTES as u64 / 10).unwrap(),
            );
        }
        let completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let serving = async {
            loop {
                let (stream, service) = server.accept(ServiceClass::Current).await.unwrap();
                let owner = owner.clone();
                let completed = completed.clone();
                tokio::spawn(async move {
                    let result =
                        vor_gossip::serve(&owner, stream, service, vor_onion::StallRule::default())
                            .await;
                    if matches!(
                        result,
                        Ok(vor_gossip::ServeOutcome::Exchange(
                            vor_crypto::connection::ExchangeOutcome::Finished
                        ))
                    ) {
                        completed.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                });
            }
        };
        // One person's Sync: the goal alone carries the snapshot to the end.
        let pull = async {
            let (goal, _) = tokio::sync::watch::channel(Status::Asking {
                since: Instant::now(),
            });
            end_report(
                &goal::run(
                    &reader,
                    client.as_ref(),
                    Target::Members,
                    Reconnect::default(),
                    &|status| {
                        goal.send_replace(status);
                    },
                    std::future::pending(),
                )
                .await,
            )
        };
        // The owner's side finishes once its acknowledgement is through.
        let finished = async {
            let report = pull.await;
            while !completed.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            report
        };
        let report = tokio::select! {
            report = finished => report,
            () = serving => panic!("server stopped"),
        };
        assert_eq!(
            report,
            SyncReport::Synced {
                devices: 1,
                joined: false
            }
        );
        assert_eq!(
            reader
                .lock()
                .await
                .view()
                .member_for_command()
                .unwrap()
                .access()
                .unwrap()
                .directory()
                .unwrap()
                .len(),
            usize::from(entries)
        );
    }

    fn new_session(
        local: LocalVault,
        disk: Arc<dyn vor_files::transfer::Disk>,
        network: Option<&Network>,
        runtime: &Handle,
    ) -> Session {
        let mut session = Session::new(
            local,
            disk,
            Arc::new(crate::blocking_pool::RuntimePool),
            runtime.clone(),
        );
        if let Some(network) = network {
            restart(&mut session, runtime);
            session.attach(network.clone(), runtime).unwrap();
        }
        session
    }

    /// Go online on a network run with no Tor client behind it, or restart
    /// the network of a session already online.
    fn restart(session: &mut Session, runtime: &Handle) {
        let run = crate::network::NetworkRun::new(runtime.spawn(std::future::pending()), || {});
        let step = tokio::sync::watch::channel(crate::ConnectingStep::Tor).1;
        session.go_online(run, step).unwrap();
    }

    /// An offline session starts nothing on Sync, reads offline, and goes
    /// online only when told; going offline lets the network rest after
    /// withdrawing its services and ends the person's Sync.
    #[test]
    fn an_offline_session_syncs_nothing_until_it_goes_online() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let local = LocalVault::create(
            &dir.path().join("vault.db"),
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3506, "offline", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            None,
            runtime.handle(),
        );
        assert!(session.sync(runtime.handle()).is_err());
        assert_eq!(session.sync_report(), SyncReport::Idle);
        assert_eq!(session.connectivity(), crate::Connectivity::Offline);
        assert!(session.files().is_some(), "files open offline");
        let network = MockNetwork::new();
        assert!(
            session
                .attach(pending_network(&network), runtime.handle(),)
                .is_err(),
            "an offline vault takes no network"
        );
        let rested = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let run = crate::network::NetworkRun::new(runtime.spawn(std::future::pending()), {
            let rested = rested.clone();
            move || rested.store(true, std::sync::atomic::Ordering::SeqCst)
        });
        session
            .go_online(
                run,
                tokio::sync::watch::channel(crate::ConnectingStep::Tor).1,
            )
            .unwrap();
        assert_eq!(
            session.connectivity(),
            crate::Connectivity::Connecting {
                step: crate::ConnectingStep::Tor
            }
        );
        session
            .attach(pending_network(&network), runtime.handle())
            .unwrap();
        assert!(session.is_ready());
        session.sync(runtime.handle()).unwrap();
        session.go_offline();
        assert!(rested.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(session.connectivity(), crate::Connectivity::Offline);
        assert_eq!(session.sync_report(), SyncReport::Idle);
        assert_eq!(
            session.file_layer().map(FileLayer::hosting_status),
            Some(crate::FileHostingStatus::Offline)
        );
        session.lock();
    }

    /// A background task disappearing is a terminal local failure, not proof
    /// that its last progress message is still live. Use the production
    /// session under the simulated clock and abort its actual spawned task.
    #[test]
    fn a_lost_sync_task_cannot_leave_the_ui_running_forever() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let local = LocalVault::create(
            &dir.path().join("vault.db"),
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3507, "lost-sync", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let network = MockNetwork::new();
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&pending_network(&network)),
            runtime.handle(),
        );
        session.sync(runtime.handle()).unwrap();
        let Pull::Started(run) = &session.sync else {
            panic!("sync did not start");
        };
        run.task.abort();
        runtime.block_on(async {
            while !run.task.is_finished() {
                tokio::task::yield_now().await;
            }
        });
        assert_eq!(
            session.sync_report(),
            SyncReport::Failed {
                error: Failure::TaskEnded
            },
        );
        assert!(!run.live());
        assert!(!run.wanted());
        let opens = session.now() + Duration::from_secs(30);
        if let Pull::Started(run) = &mut session.sync {
            run.banked = Some(opens);
        }
        assert_eq!(
            session.sync_report(),
            SyncReport::Failed {
                error: Failure::TaskEnded
            },
            "a dead task cannot remain queued either",
        );
        assert!(matches!(session.goal(), Goal::Settled));
        // The next user press starts a new task, rather than joining a corpse.
        session.sync(runtime.handle()).unwrap();
        assert!(matches!(session.goal(), Goal::Live(_)));
        session.lock();
    }

    /// An owner's vault and its one member's, in `dir` as `0.db` and
    /// `1.db`: the owner hosts a member address only with a member.
    fn with_member(dir: &std::path::Path, seed: u64) -> (LocalVault, LocalVault) {
        let mut vaults = vor_test_fixtures::local_group(
            dir,
            vor_ids::GroupId::from_bytes([33; 32]),
            2,
            |index, stream| {
                vor_test_fixtures::provider(
                    seed,
                    &format!("member-{index}-{stream}"),
                    &vor_test_fixtures::clock(),
                )
            },
        );
        let member = vaults.pop().unwrap();
        (vaults.pop().unwrap(), member)
    }

    /// Best-effort departure can reach the owner, but never approves its own
    /// removal. Offline departure starts no transport and does not wait.
    #[test]
    fn departure_requests_follow_existing_transport_and_owner_approval() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let (owner, member) = with_member(dir.path(), 3511);
        let leaving = member
            .view()
            .member_for_command()
            .unwrap()
            .device_id()
            .unwrap();
        let network = MockNetwork::new();
        let transport = |node| Network {
            ports: crate::network::Launched {
                dial: network.dial_port(node),
                host: network.host_port(node),
                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            },
            ended: crate::NetworkEnded::default(),
        };
        let mut owner = new_session(
            owner,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&transport(0)),
            runtime.handle(),
        );
        let mut member = new_session(
            member,
            Arc::new(vor_files::transfer::SystemDisk),
            None,
            runtime.handle(),
        );
        member.request_departure(runtime.handle()).unwrap();
        assert_eq!(member.connectivity(), crate::Connectivity::Offline);
        assert_eq!(member.sync_report(), SyncReport::Idle);
        restart(&mut member, runtime.handle());
        member.attach(transport(1), runtime.handle()).unwrap();
        member.request_departure(runtime.handle()).unwrap();
        member.lock();
        let local = owner.vault();
        let vault = local.view().member_for_command().unwrap();
        assert!(vault.access().unwrap().is_member(leaving));
        assert!(vault.unapproved_requests().unwrap().iter().any(|(_, asked)| {
            matches!(asked, vor_crypto::approvals::Asked::Removal { device, .. } if *device == leaving)
        }));
        drop(local);
        owner.lock();
    }

    /// A network on which nobody answers. It closes when `network` kills
    /// node 0, as a Tor client that went away does.
    fn pending_network(network: &Arc<MockNetwork>) -> Network {
        Network {
            ports: crate::network::Launched {
                dial: network.dial_port(0),
                host: network.host_port(0),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            },
            ended: crate::NetworkEnded::default(),
        }
    }

    #[test]
    fn joining_device_sends_nothing_until_pulled_and_an_unanswered_goal_keeps_asking() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let provider =
            vor_test_fixtures::provider(291, "pending-transport", &vor_test_fixtures::clock());
        let owner = vor_crypto::GroupSession::create(
            vor_test_fixtures::identity(
                vor_ids::GroupId::from_bytes([23; 32]),
                provider.fresh_storage(),
            ),
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap();
        let invitation = owner
            .as_committer()
            .unwrap()
            .create_invitation(vor_test_fixtures::onion_address(9))
            .unwrap();
        let local = vor_vault::location::Homes::for_test(dir.path().join(".vor"))
            .join_for_test(
                &vor_vault::location::Place::ThisComputer,
                &vor_keys::Password::new("synthetic password".into()).unwrap(),
                &invitation,
                provider,
            )
            .unwrap();
        let expected = local.view().joining().unwrap().request().encode();
        let network = MockNetwork::new();
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&pending_network(&network)),
            runtime.handle(),
        );
        assert!(
            session.member().is_none(),
            "a joining device runs no background task"
        );
        assert_eq!(session.sync_report(), SyncReport::Idle);
        session.sync(runtime.handle()).unwrap();
        runtime.block_on(async {
            tokio::time::sleep(Duration::from_secs(600)).await;
        });
        {
            let _clock = runtime.enter();
            assert!(
                matches!(session.sync_report(), SyncReport::Asking { seconds } if seconds >= 600),
                "{:?}",
                session.sync_report()
            );
        }
        session.cancel_sync();
        assert_eq!(session.sync_report(), SyncReport::Idle);
        let local = session.local.blocking_lock();
        assert_eq!(local.status(), LocalVaultStatus::Joining);
        assert_eq!(local.view().joining().unwrap().request().encode(), expected);
    }

    /// A settings change restarts the network: it ends the running goal's
    /// network lease before the session disconnects. The goal may notice the
    /// ended lease first; the person's Sync still waits for the network and
    /// resumes once it is back.
    #[test]
    fn a_sync_whose_lease_ended_for_a_network_restart_resumes_once_reattached() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let provider =
            vor_test_fixtures::provider(292, "restarted-transport", &vor_test_fixtures::clock());
        let owner = vor_crypto::GroupSession::create(
            vor_test_fixtures::identity(
                vor_ids::GroupId::from_bytes([24; 32]),
                provider.fresh_storage(),
            ),
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap();
        let invitation = owner
            .as_committer()
            .unwrap()
            .create_invitation(vor_test_fixtures::onion_address(9))
            .unwrap();
        let local = vor_vault::location::Homes::for_test(dir.path().join(".vor"))
            .join_for_test(
                &vor_vault::location::Place::ThisComputer,
                &vor_keys::Password::new("synthetic password".into()).unwrap(),
                &invitation,
                provider,
            )
            .unwrap();
        let network = MockNetwork::new();
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&pending_network(&network)),
            runtime.handle(),
        );
        session.sync(runtime.handle()).unwrap();
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(5)).await });
        session
            .local
            .blocking_lock()
            .invalidate_async_work()
            .unwrap();
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
        restart(&mut session, runtime.handle());
        assert_eq!(
            session.sync_report(),
            SyncReport::Waiting,
            "the Sync waits for the restarted network"
        );
        session
            .attach(pending_network(&network), runtime.handle())
            .unwrap();
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(5)).await });
        {
            let _clock = runtime.enter();
            assert!(
                matches!(session.sync_report(), SyncReport::Asking { .. }),
                "the Sync resumed on the restarted network: {:?}",
                session.sync_report()
            );
        }
        session.lock();
        assert_eq!(session.sync_report(), SyncReport::Idle);
    }

    #[test]
    fn a_pull_requested_while_connecting_waits_and_runs_once_connected() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let local = LocalVault::create(
            &dir.path().join("vault.db"),
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3502, "local-0", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            None,
            runtime.handle(),
        );
        restart(&mut session, runtime.handle());
        session.sync(runtime.handle()).unwrap();
        assert_eq!(session.sync_report(), SyncReport::Waiting);
        let network = MockNetwork::new();
        session
            .attach(pending_network(&network), runtime.handle())
            .unwrap();
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
        assert_eq!(
            session.sync_report(),
            SyncReport::NoPeers,
            "the waiting pull ran as soon as the network attached"
        );
        restart(&mut session, runtime.handle());
        session.sync(runtime.handle()).unwrap();
        session.lock();
        assert_eq!(
            session.sync_report(),
            SyncReport::Idle,
            "locking forgets a waiting pull"
        );
        network.kill_all();
    }

    /// An owner holding one login, and a device in `dir` that has not yet
    /// asked to join it through the owner's invitation.
    fn owner_and_joiner(dir: &std::path::Path) -> (LocalVault, LocalVault) {
        use vor_core::vault::EntryValue;
        use vor_crypto::pairing::{DispatchWindow, JoinAttempt};
        let provider =
            |label| vor_test_fixtures::provider(8250, label, &vor_test_fixtures::clock());
        let key = vor_test_fixtures::test_master_key_arc();
        let mut owner = LocalVault::create(
            &dir.join("owner.db"),
            key.clone(),
            vor_test_fixtures::authority_root(),
            provider("owner"),
        )
        .unwrap();
        owner
            .state()
            .member_for_command()
            .unwrap()
            .write(
                &vor_test_fixtures::clock::path("Logins/Router"),
                vor_core::vault::EntryContent::Value(EntryValue::new(b"hunter2".to_vec()).unwrap()),
                &std::collections::BTreeSet::default(),
            )
            .unwrap();
        let invite = owner
            .state()
            .member_for_command()
            .unwrap()
            .create_invitation(&vor_test_fixtures::policy(
                vor_core::vault::MemberAccess::ReadWrite,
            ))
            .unwrap();
        let attempt = JoinAttempt::from_invitation(
            &invite,
            DispatchWindow::IMMEDIATE,
            vor_test_fixtures::test_master_key(),
            provider("joiner"),
        )
        .unwrap();
        let joiner = LocalVault::from_join_attempt(&dir.join("joiner.db"), key, attempt).unwrap();
        (owner, joiner)
    }

    /// One press of Sync on a joining device is a goal: it survives the
    /// network restarting before the owner is reachable, lets the device in,
    /// and carries on until the owner's entries are here.
    #[test]
    fn one_sync_on_a_joining_device_survives_network_restarts_and_brings_over_the_vault() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let (mut owner, joiner) = owner_and_joiner(dir.path());
        let network = MockNetwork::new();
        let attached = || Network {
            ports: crate::network::Launched {
                dial: network.dial_port(0),
                host: network.host_port(1),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            },
            ended: crate::NetworkEnded::default(),
        };
        let mut session = new_session(
            joiner,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&attached()),
            runtime.handle(),
        );
        session.sync(runtime.handle()).unwrap();
        // The owner is not reachable yet: the goal keeps asking.
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(30)).await });
        {
            let _clock = runtime.enter();
            assert!(
                matches!(session.sync_report(), SyncReport::Asking { .. }),
                "{:?}",
                session.sync_report()
            );
        }
        // The network restarts: the live goal waits for it instead of ending.
        restart(&mut session, runtime.handle());
        assert_eq!(session.sync_report(), SyncReport::Waiting);
        let server = {
            let _context = runtime.enter();
            ServiceSet::new(network.host_port(2), runtime.handle().clone())
        };
        let changed = Arc::new(tokio::sync::Notify::new());
        owner.on_services_changed({
            let changed = changed.clone();
            Arc::new(move || changed.notify_one())
        });
        let owner = Arc::new(Mutex::new(owner));
        runtime.spawn(vor_gossip::services::run(
            owner.clone(),
            server.clone(),
            changed,
        ));
        let listener = runtime.spawn(vor_gossip::listen(
            owner.clone(),
            server,
            vor_onion::StallRule::default(),
            vor_gossip::Capacities::default(),
        ));
        session.attach(attached(), runtime.handle()).unwrap();
        loop {
            let report = {
                let _clock = runtime.enter();
                session.sync_report()
            };
            if report
                == (SyncReport::Synced {
                    devices: 1,
                    joined: true,
                })
            {
                break;
            }
            if matches!(report, SyncReport::AwaitingVerification { .. }) {
                let mut local = session.local.blocking_lock();
                let lease = local.join_lease().unwrap();
                let mut owner = owner.blocking_lock();
                vor_test_fixtures::approve_local(
                    &mut owner.state().member().unwrap(),
                    &mut local,
                    &lease,
                )
                .unwrap();
            }
            assert!(!listener.is_finished(), "owner listener stopped");
            runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
        }
        let local = session.local.blocking_lock();
        assert_eq!(local.status(), LocalVaultStatus::Unlocked);
        let names = local
            .view()
            .member_for_command()
            .unwrap()
            .access()
            .unwrap()
            .directory()
            .unwrap()
            .iter()
            .map(|row| row.name().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(names, ["Logins/Router"], "first Sync brings over entries");
    }

    /// A goal that ended on this device's own failure says so plainly,
    /// instead of reading as a Sync nobody asked for.
    #[test]
    fn a_goal_ended_by_a_local_failure_reports_that_sync_stopped() {
        assert_eq!(
            serde_json::to_value(end_report(&GoalEnd::LocalFailure)).unwrap(),
            serde_json::json!({
                "kind": "failed",
                "error": AppError::SyncStopped.to_string(),
            })
        );
    }

    #[test]
    fn a_goal_reports_where_it_stands_with_each_member_still_in_the_vault() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let _clock = runtime.enter();
        let since = Instant::now();
        runtime.block_on(async { tokio::time::sleep(Duration::from_mins(12)).await });
        for (state, expected) in [
            (
                MemberState::Pulling(PeerStatus::Connecting { since }),
                Some(MemberProgress::Unanswered { seconds: 720 }),
            ),
            (
                MemberState::Pulling(PeerStatus::Exchanging),
                Some(MemberProgress::Syncing),
            ),
            (
                MemberState::Done(PeerEnd::Finished),
                Some(MemberProgress::Synced),
            ),
            (MemberState::Done(PeerEnd::Departed), None),
            (MemberState::Done(PeerEnd::Deferred), None),
        ] {
            let goal = Status::Pulling {
                admission: Admission::Joined { at: since },
                member: vor_gossip::goal::MemberGoal {
                    member: std::num::NonZeroUsize::new(2).unwrap(),
                    state,
                },
            };
            assert_eq!(
                goal_report(&goal),
                SyncReport::Running {
                    joined_seconds: Some(720),
                    members: expected
                        .into_iter()
                        .map(|state| MemberSync { member: 2, state })
                        .collect(),
                }
            );
        }
    }

    /// A responder whose services loop meets an error in this device's own
    /// store ends once, stopped on that local failure: a restart would meet
    /// the same store again.
    #[test]
    fn a_store_error_in_the_services_loop_stops_the_network() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let path = dir.path().join("vault.db");
        let local = LocalVault::create(
            &path,
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3503, "local-1", &vor_test_fixtures::clock()),
        )
        .unwrap();
        // A query the service plan makes fails, as one naming a column an
        // older store lacks would.
        vor_test_fixtures::faults::raw_store(
            &path,
            vor_test_fixtures::test_master_key(),
            local.group_id(),
        )
        .unwrap()
        .execute_batch("DROP TABLE ended_invitations")
        .unwrap();
        let network = MockNetwork::new();
        let attached = Network {
            ports: crate::network::Launched {
                dial: network.dial_port(1),
                host: network.host_port(1),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            },
            ended: crate::NetworkEnded::default(),
        };
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&attached),
            runtime.handle(),
        );
        let end = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(60), attached.ended.wait()).await
        });
        assert_eq!(
            end.ok(),
            Some(crate::NetworkEnd::Stopped(crate::NetworkStop::LocalState))
        );
        session.lock();
    }

    /// A service that could not start is tried again when a Sync starts.
    #[test]
    fn sync_retries_a_service_that_could_not_start() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let (local, _) = with_member(dir.path(), 3502);
        let network = MockNetwork::new();
        network.refuse(vor_onion::Launches::On(1));
        let attached = Network {
            ports: crate::network::Launched {
                dial: network.dial_port(1),
                host: network.host_port(1),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            },
            ended: crate::NetworkEnded::default(),
        };
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&attached),
            runtime.handle(),
        );
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(60)).await });
        assert!(network.hosted_by(1).is_empty(), "the first launch failed");
        network.admit(vor_onion::Launches::On(1));
        session.sync(runtime.handle()).unwrap();
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
        assert_eq!(network.hosted_by(1).len(), 1, "Sync launched it again");
        session.lock();
    }

    /// A service that could not start is tried again when the vault is
    /// unlocked again: every unlock reconciles from the vault's plan.
    #[test]
    fn unlocking_again_retries_a_service_that_could_not_start() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let path = dir.path().join("0.db");
        let (local, _) = with_member(dir.path(), 3504);
        let group = local.group_id();
        let network = MockNetwork::new();
        network.refuse(vor_onion::Launches::On(1));
        let attached = Network {
            ports: crate::network::Launched {
                dial: network.dial_port(1),
                host: network.host_port(1),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            },
            ended: crate::NetworkEnded::default(),
        };
        let disk: Arc<dyn vor_files::transfer::Disk> = Arc::new(vor_files::transfer::SystemDisk);
        let session = new_session(local, disk.clone(), Some(&attached), runtime.handle());
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(60)).await });
        assert!(network.hosted_by(1).is_empty(), "the first launch failed");
        network.admit(vor_onion::Launches::On(1));
        drop(session);
        let mut reopened = LocalVault::at(&path, group);
        reopened
            .state()
            .locked()
            .unwrap()
            .unlock(
                vor_test_fixtures::test_master_key_arc(),
                vor_test_fixtures::provider(1110, "reopen", &vor_test_fixtures::clock()),
            )
            .unwrap();
        let mut session = new_session(reopened, disk, Some(&attached), runtime.handle());
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
        assert_eq!(network.hosted_by(1).len(), 1, "unlocking launched it again");
        session.lock();
    }

    /// The hosts attach a network more than once (at open, then once it
    /// launches); downloads must reach the file layer at whichever service
    /// set is live, not one a previous attach withdrew.
    #[test]
    fn a_network_attached_again_serves_downloads_at_its_current_file_port() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let (local, member) = with_member(dir.path(), 3505);
        let network = MockNetwork::new();
        let attached = || Network {
            ports: crate::network::Launched {
                dial: network.dial_port(0),
                host: network.host_port(1),

                relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
            },
            ended: crate::NetworkEnded::default(),
        };
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&attached()),
            runtime.handle(),
        );
        session.attach(attached(), runtime.handle()).unwrap();
        runtime.block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
        let [address] = network.hosted_by(1)[..] else {
            panic!("one current service")
        };
        let mut download = runtime.block_on(async {
            let mut stream = vor_onion::DialPort::open(
                network.dial_port(0).as_ref(),
                address,
                vor_onion::ServicePort::Files,
                vor_onion::ClientDiscovery::Restricted(
                    member.view().member().unwrap().discovery_secret(),
                ),
            )
            .await
            .unwrap();
            stream.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            stream
        });
        let mut byte = [0; 1];
        assert!(
            matches!(
                futures::FutureExt::now_or_never(download.read(&mut byte)),
                Some(Ok(0))
            ),
            "the file layer answered the download at the live file port"
        );
        session.lock();
    }

    /// A locked session's access stays ended: a vault unlocked again
    /// through a retained handle opens no file layer and takes no network
    /// in this session. Only a new session opens it again.
    #[test]
    fn a_locked_session_never_opens_access_again() {
        let runtime = vor_test_fixtures::command_runtime();
        let dir = vor_test_fixtures::vault_directory();
        let local = LocalVault::create(
            &dir.path().join("vault.db"),
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3507, "ended", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            None,
            runtime.handle(),
        );
        assert!(session.files().is_some(), "an unlocked member's files open");
        session.lock();
        session
            .local
            .blocking_lock()
            .state()
            .locked()
            .unwrap()
            .unlock(
                vor_test_fixtures::test_master_key_arc(),
                vor_test_fixtures::provider(3507, "unlocked-again", &vor_test_fixtures::clock()),
            )
            .unwrap();
        session.follow(runtime.handle());
        assert!(session.file_layer().is_none(), "no file layer opens again");
        assert!(matches!(session.files_mut(), Err(AppError::VaultLocked)));
        let run = crate::network::NetworkRun::new(runtime.spawn(std::future::pending()), || {});
        let step = tokio::sync::watch::channel(crate::ConnectingStep::Tor).1;
        assert!(matches!(
            session.go_online(run, step),
            Err(AppError::VaultLocked)
        ));
        assert_eq!(session.connectivity(), crate::Connectivity::Offline);
    }

    /// A vault that locks under its session, as through a retained handle,
    /// ends the session's access the next time a command follows it: its
    /// network goes offline and its file layer closes.
    #[test]
    fn a_vault_locked_under_its_session_ends_access_and_goes_offline() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let local = LocalVault::create(
            &dir.path().join("vault.db"),
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3508, "locked-under", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let network = MockNetwork::new();
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&pending_network(&network)),
            runtime.handle(),
        );
        assert!(session.is_ready());
        assert!(session.files().is_some());
        session.local.blocking_lock().lock();
        session.follow(runtime.handle());
        assert!(session.file_layer().is_none());
        assert_eq!(session.connectivity(), crate::Connectivity::Offline);
        assert_eq!(session.sync_report(), SyncReport::Idle);
    }

    /// A join granted while the vault's network cannot serve its files:
    /// following it fails nothing, so no command of the home is refused.
    /// The device is a member, and that vault's network ends as a lost one
    /// does, so it starts again and serves the files then.
    #[test]
    fn an_admission_its_network_cannot_serve_restarts_that_network_alone() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let dir = vor_test_fixtures::vault_directory();
        let local = LocalVault::create(
            &dir.path().join("vault.db"),
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3509, "admitted", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let mock = MockNetwork::new();
        let network = pending_network(&mock);
        let mut session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&network),
            runtime.handle(),
        );
        session.access = Access::Joining;
        let files = session.open_files();
        files.files().unwrap().close_downloads();
        session.admitted(files, runtime.handle());
        assert!(matches!(session.access, Access::Member(_)), "a member now");
        assert_eq!(
            futures::FutureExt::now_or_never(network.ended.wait()),
            Some(crate::NetworkEnd::Failed(crate::NetworkFailure::Lost)),
            "the vault's network starts again"
        );
        session.lock();
    }

    #[test]
    fn dropping_session_locks_handles_retained_by_background_work() {
        let runtime = vor_test_fixtures::command_runtime();
        let dir = vor_test_fixtures::vault_directory();
        let local = LocalVault::create(
            &dir.path().join("vault.db"),
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3502, "local-3", &vor_test_fixtures::clock()),
        )
        .unwrap();
        let session = new_session(
            local,
            Arc::new(vor_files::transfer::SystemDisk),
            None,
            runtime.handle(),
        );
        let retained = session.local.clone();
        let lease = retained.blocking_lock().lease().unwrap();
        drop(session);
        let mut local = retained.blocking_lock();
        assert_eq!(local.status(), LocalVaultStatus::Locked);
        assert!(local.engine_for(&lease).is_err());
    }

    /// Sync pressed again right after one finished is banked: the report
    /// counts down to the moment the vault's pacing opens, further presses
    /// join it, and it dials the member exactly once, then.
    #[test]
    fn a_sync_pressed_too_soon_is_banked_and_dials_once_when_the_window_opens() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let _clock = runtime.enter();
        let dir = vor_test_fixtures::vault_directory();
        let mut vaults = vor_test_fixtures::local_group(
            dir.path(),
            vor_ids::GroupId::from_bytes([31; 32]),
            2,
            |index, stream| {
                vor_test_fixtures::provider(
                    3511,
                    &format!("member-{index}-{stream}"),
                    &vor_test_fixtures::clock(),
                )
            },
        );
        let member = vaults.pop().unwrap();
        let owner = Arc::new(Mutex::new(vaults.pop().unwrap()));
        let network = MockNetwork::new();
        let services = ServiceSet::new(network.host_port(1), runtime.handle().clone());
        let changed = Arc::new(tokio::sync::Notify::new());
        runtime.spawn(vor_gossip::services::run(
            owner.clone(),
            services.clone(),
            changed,
        ));
        runtime.spawn(vor_gossip::listen(
            owner,
            services,
            vor_onion::StallRule::default(),
            vor_gossip::Capacities::default(),
        ));
        let mut session = new_session(
            member,
            Arc::new(vor_files::transfer::SystemDisk),
            Some(&pending_network(&network)),
            runtime.handle(),
        );
        let settle = |seconds| {
            runtime.block_on(async { tokio::time::sleep(Duration::from_secs(seconds)).await });
        };
        let synced = SyncReport::Synced {
            devices: 1,
            joined: false,
        };
        session.sync(runtime.handle()).unwrap();
        for _ in 0..30 {
            if session.sync_report() == synced {
                break;
            }
            settle(1);
        }
        assert_eq!(session.sync_report(), synced);
        let dials = || network.opened(0, 1, vor_onion::Traffic::Sync);
        assert_eq!(dials(), 1);
        session.sync(runtime.handle()).unwrap();
        let SyncReport::Queued { starts_in_seconds } = session.sync_report() else {
            panic!("{:?}", session.sync_report());
        };
        // The rest opens a window of this two-device vault's pace after the
        // first Sync ended, within the second already waited.
        let pace = vor_vault::pacing::Pace::of(2);
        assert!(
            (pace.shortest().as_secs() - 1..=pace.longest().as_secs()).contains(&starts_in_seconds),
            "{starts_in_seconds}"
        );
        settle(1);
        session.sync(runtime.handle()).unwrap();
        assert_eq!(
            session.sync_report(),
            SyncReport::Queued {
                starts_in_seconds: starts_in_seconds - 1
            },
            "a further press joins the banked Sync"
        );
        assert_eq!(dials(), 1);
        settle(starts_in_seconds - 1 + 5);
        assert_eq!(session.sync_report(), synced);
        assert_eq!(dials(), 2);
        session.lock();
    }

    /// A member that synced and then restarted forgot the window it dialed
    /// in: its next Sync starts at once, the owner refuses that dial without
    /// counting it. That round defers; a new request waits for the next window.
    #[test]
    fn a_sync_after_a_restart_starts_at_once_and_a_refused_dial_waits_one_window() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let _clock = runtime.enter();
        let dir = vor_test_fixtures::vault_directory();
        let group = vor_ids::GroupId::from_bytes([32; 32]);
        let provider = |index: usize, stream: &str| {
            vor_test_fixtures::provider(
                3521,
                &format!("member-{index}-{stream}"),
                &vor_test_fixtures::clock(),
            )
        };
        let mut vaults = vor_test_fixtures::local_group(dir.path(), group, 2, provider);
        let member = vaults.pop().unwrap();
        let device = member.view().member().unwrap().device_id().unwrap();
        let owner = Arc::new(Mutex::new(vaults.pop().unwrap()));
        let network = MockNetwork::new();
        let services = ServiceSet::new(network.host_port(1), runtime.handle().clone());
        runtime.spawn(vor_gossip::services::run(
            owner.clone(),
            services.clone(),
            Arc::new(tokio::sync::Notify::new()),
        ));
        runtime.spawn(vor_gossip::listen(
            owner.clone(),
            services,
            vor_onion::StallRule::default(),
            vor_gossip::Capacities::default(),
        ));
        let open = |local| {
            new_session(
                local,
                Arc::new(vor_files::transfer::SystemDisk),
                Some(&pending_network(&network)),
                runtime.handle(),
            )
        };
        let settle = |seconds| {
            runtime.block_on(async { tokio::time::sleep(Duration::from_secs(seconds)).await });
        };
        let synced = SyncReport::Synced {
            devices: 1,
            joined: false,
        };
        let dials = || network.opened(0, 1, vor_onion::Traffic::Sync);
        let mut session = open(member);
        session.sync(runtime.handle()).unwrap();
        // Restart well inside the owner's hold of this two-device vault.
        settle(1);
        assert!(Duration::from_secs(1) < vor_vault::pacing::Pace::of(2).held());
        assert_eq!(session.sync_report(), synced);
        assert_eq!(dials(), 1);
        drop(session);
        network.kill(0);
        let mut member = LocalVault::at(&dir.path().join("1.db"), group);
        member
            .state()
            .locked()
            .unwrap()
            .unlock(
                vor_test_fixtures::test_master_key_arc(),
                provider(1, "restart"),
            )
            .unwrap();
        let mut session = open(member);
        session.sync(runtime.handle()).unwrap();
        assert!(
            !matches!(session.sync_report(), SyncReport::Queued { .. }),
            "{:?}",
            session.sync_report()
        );
        settle(5);
        assert_eq!(dials(), 2, "the first dial is refused");
        assert_eq!(
            session.sync_report(),
            SyncReport::Unreached,
            "the only other member did not answer: the goal ended"
        );
        session.sync(runtime.handle()).unwrap();
        assert!(matches!(session.sync_report(), SyncReport::Queued { .. }));
        settle(40);
        assert_eq!(session.sync_report(), synced);
        assert_eq!(dials(), 3);
        assert!(runtime
            .block_on(owner.lock())
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .evidence(device)
            .unwrap()
            .is_empty());
        session.lock();
    }
}

#[cfg(test)]
mod scheduling_tests;

#[cfg(test)]
#[path = "session_overlay_tests.rs"]
mod overlay_tests;
