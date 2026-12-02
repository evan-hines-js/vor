//! The services a device hosts, kept equal to its vault's plan. The plan is
//! a pure function of durable vault state; reconciling is level-triggered
//! and idempotent, so a missed or repeated notice never leaves the wrong set
//! running once the next one arrives.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio::sync::{mpsc, watch, Mutex, Notify};
use vor_crypto::{
    onion::{Discovery, DiscoveryKey},
    pairing::InvitationId,
};
use vor_ids::OnionAddress;
use vor_onion::{
    egress::{EgressUnavailable, OnionListenerPort, OutboundStream},
    Arrival, HostError, Hosted, OnionHostPort, Ports, Reach, TransportError,
};
use vor_vault::{
    local::{LocalVault, LocalVaultError},
    plan::{Planned, PlannedService, Served, ServicePlan},
};

/// Arriving streams waiting for a handler, per class of service.
const ARRIVAL_DEPTH: usize = 16;

/// The classes of service a listener bounds separately, so callers of one
/// class cannot take the handlers of another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceClass {
    /// The current epoch's address.
    Current,
    /// Every earlier generation's address: a device's switch addresses for
    /// members that last met it there, and the owner's catch-up addresses
    /// for lagging members.
    Previous,
    /// The owner's invitation addresses.
    Invitation,
}

impl ServiceClass {
    fn index(self) -> usize {
        match self {
            Self::Current => 0,
            Self::Previous => 1,
            Self::Invitation => 2,
        }
    }
}

/// Which try at getting the current address out a running launch is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublishAttempt {
    /// The first launch at this address since the network started.
    First,
    /// Launched again after Tor reported that the previous service failed.
    Relaunched,
}

/// How others reach this device's current address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceStatus {
    /// This device is alone in its vault: no other member could discover
    /// a member address, so none is hosted.
    Alone,
    /// No service runs at the current address: its launch failed, and it is
    /// tried again at the next reconcile.
    Unavailable,
    /// The current service runs and Tor has not yet confirmed its
    /// descriptor, nor has a member arrived through it.
    Publishing(PublishAttempt),
    /// The current address is publishing while a previous address still answers.
    Updating,
    /// Tor confirmed the descriptor, or a member arrived through it.
    Reachable,
}

/// Why a planned service did not start; it is tried again at the next
/// reconcile.
#[derive(Debug, thiserror::Error)]
pub enum ReconcileError {
    #[error(transparent)]
    Host(HostError),
}

/// What failed in a reconcile, for logs: the adapter's error text can name
/// local state paths, so it is never logged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReconcileFailure {
    AlreadyHosted,
    Launch,
}

impl ReconcileError {
    #[must_use]
    pub fn kind(&self) -> ReconcileFailure {
        match self {
            Self::Host(HostError::AlreadyHosted) => ReconcileFailure::AlreadyHosted,
            Self::Host(_) => ReconcileFailure::Launch,
        }
    }
}

/// What one running service runs as.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Launch {
    served: Served,
    class: ServiceClass,
    ports: Ports,
    discovery: Discovery,
}

impl Launch {
    /// The devices that may discover this launch: its restricted keys, or
    /// for an open one every member of `members`, the roster's keys.
    fn audience(&self, members: &BTreeSet<DiscoveryKey>) -> BTreeSet<DiscoveryKey> {
        match &self.discovery {
            Discovery::Restricted(keys) => keys.clone(),
            Discovery::Open => members.clone(),
        }
    }
}

impl Running {
    /// Whether moving to `planned` needs a fresh launch: another service at
    /// the address, a file port it lacks, or a device that could discover
    /// it since launch, `audience`, now outside `members`, the current
    /// roster's keys, and outside `planned`'s discovery. Fresh introduction
    /// points then leave every descriptor a removed device cached reaching
    /// nothing. Everything else changes in place, a list a joiner's key
    /// widens included, so the address keeps answering throughout.
    fn relaunches_for(&self, planned: &Launch, members: &BTreeSet<DiscoveryKey>) -> bool {
        let shut_out = match &planned.discovery {
            Discovery::Open => false,
            Discovery::Restricted(next) => self
                .audience
                .iter()
                .any(|key| !next.contains(key) && !members.contains(key)),
        };
        self.launch.served != planned.served
            || (self.launch.ports == Ports::Sync && planned.ports == Ports::SyncAndFiles)
            || shut_out
    }
}

struct Running {
    launch: Launch,
    /// Every device that could discover this service since its launch.
    audience: BTreeSet<DiscoveryKey>,
    hosted: Arc<Hosted>,
    /// A member was admitted here, which proves others reach it.
    admitted: std::sync::atomic::AtomicBool,
    attempt: PublishAttempt,
    /// The class whose queue arriving sync streams join; it changes in
    /// place when the service turns previous.
    class: Arc<std::sync::atomic::AtomicUsize>,
    forwarders: Vec<tokio::task::JoinHandle<()>>,
}

impl Running {
    fn reach(&self) -> Reach {
        *self.hosted.reach().borrow()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        for forwarder in &self.forwarders {
            forwarder.abort();
        }
        // An aborted forwarder lets go of the service only once the runtime
        // polls it again; a relaunch at this address cannot wait for that.
        self.hosted.withdraw();
    }
}

struct Arrivals {
    sender: mpsc::Sender<(Arrival, Served)>,
    receiver: Mutex<mpsc::Receiver<(Arrival, Served)>>,
}

/// The services one vault's device hosts on one network.
pub struct ServiceSet {
    host: Arc<dyn OnionHostPort>,
    running: std::sync::Mutex<BTreeMap<OnionAddress, Running>>,
    /// Failed addresses being relaunched, including those waiting for the
    /// adapter to finish withdrawing their old publisher.
    relaunched: std::sync::Mutex<BTreeSet<OnionAddress>>,
    arrivals: [Arrivals; 3],
    files: Arc<FilePort>,
    runtime: tokio::runtime::Handle,
    /// Signalled when a running service fails, so it is launched again.
    failed: Arc<Notify>,
    /// Whether the current plan needs no member address.
    alone: std::sync::atomic::AtomicBool,
    invitations: std::sync::atomic::AtomicUsize,
}

/// The file port of whichever running service carries files now. Arriving
/// downloads wait in that service's own queue; accepting follows the
/// service through every relaunch and address change.
struct FilePort {
    current: watch::Sender<Option<Arc<Hosted>>>,
}

impl FilePort {
    /// Follow `hosted` from now on, unless it is already followed.
    fn follow(&self, hosted: Option<Arc<Hosted>>) {
        self.current.send_if_modified(move |current| {
            let same = match (current.as_ref(), hosted.as_ref()) {
                (Some(current), Some(hosted)) => Arc::ptr_eq(current, hosted),
                (None, None) => true,
                _ => false,
            };
            if !same {
                *current = hosted;
            }
            !same
        });
    }
}

#[async_trait::async_trait]
impl OnionListenerPort for FilePort {
    async fn accept(&self) -> Result<OutboundStream, EgressUnavailable> {
        let mut current = self.current.subscribe();
        loop {
            let files = current
                .borrow_and_update()
                .as_ref()
                .and_then(|hosted| hosted.files());
            let accepted = async {
                match &files {
                    Some(files) => files.accept().await.ok(),
                    None => None,
                }
            };
            tokio::select! {
                Some(stream) = accepted => return Ok(stream),
                changed = current.changed() => changed.map_err(|_| EgressUnavailable)?,
            }
        }
    }
}

fn arrivals() -> Arrivals {
    let (sender, receiver) = mpsc::channel(ARRIVAL_DEPTH);
    Arrivals {
        sender,
        receiver: Mutex::new(receiver),
    }
}

impl ServiceSet {
    /// An empty set hosting on `host`, forwarding arrivals on `runtime`.
    #[must_use]
    pub fn new(host: Arc<dyn OnionHostPort>, runtime: tokio::runtime::Handle) -> Arc<Self> {
        Arc::new(Self {
            host,
            running: std::sync::Mutex::new(BTreeMap::new()),
            relaunched: std::sync::Mutex::new(BTreeSet::new()),
            arrivals: [arrivals(), arrivals(), arrivals()],
            files: Arc::new(FilePort {
                current: watch::Sender::new(None),
            }),
            runtime,
            failed: Arc::new(Notify::new()),
            alone: std::sync::atomic::AtomicBool::new(false),
            invitations: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<OnionAddress, Running>> {
        self.running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Launch what `plan` holds and is not running, drop what runs and is
    /// not planned, change in place what a running service may change, and
    /// relaunch a service that failed or must start afresh.
    ///
    /// # Errors
    /// Returns the first service-launch error after attempting all planned
    /// services. Successful launches remain running; failed ones can be retried.
    pub fn reconcile(&self, plan: &ServicePlan) -> Result<(), ReconcileError> {
        let mut planned = BTreeMap::new();
        for service in plan.services() {
            let (class, ports) = match service.service() {
                PlannedService::Current(_) => (ServiceClass::Current, Ports::SyncAndFiles),
                PlannedService::Earlier(_) => (ServiceClass::Previous, Ports::Sync),
                PlannedService::Invitation(_) => (ServiceClass::Invitation, Ports::Sync),
            };
            let launch = Launch {
                served: service.service().served(),
                class,
                ports,
                discovery: service.discovery().clone(),
            };
            planned.insert(service.secret().address(), (launch, service));
        }
        self.alone
            .store(plan.is_alone(), std::sync::atomic::Ordering::SeqCst);
        self.invitations.store(
            planned
                .values()
                .filter(|(launch, _)| launch.class == ServiceClass::Invitation)
                .count(),
            std::sync::atomic::Ordering::SeqCst,
        );
        let mut running = self.lock();
        let mut relaunched = self
            .relaunched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        relaunched.retain(|address| planned.contains_key(address));
        running.retain(|address, service| {
            if service.reach() == Reach::Failed {
                relaunched.insert(*address);
                return false;
            }
            service.reach() != Reach::Failed
                && planned
                    .get(address)
                    .is_some_and(|(launch, _)| !service.relaunches_for(launch, plan.members()))
        });
        // A service that cannot start is tried again at the next reconcile;
        // the others start regardless.
        let mut failed = Ok(());
        for (address, (launch, service)) in planned {
            if let Some(existing) = running.get_mut(&address) {
                match self.change(existing, launch.clone(), &service, plan.members()) {
                    Ok(()) => continue,
                    Err(error) => {
                        tracing::warn!(
                            target: "vor_network",
                            kind = ?error.kind(),
                            "a running service could not change in place"
                        );
                        running.remove(&address);
                    }
                }
            }
            let launched = self
                .host
                .host(service.secret(), launch.ports, service.discovery())
                .map_err(ReconcileError::Host);
            let hosted = match launched {
                Ok(hosted) => Arc::new(hosted),
                Err(error) => {
                    if failed.is_ok() {
                        failed = Err(error);
                    }
                    continue;
                }
            };
            let class = Arc::new(std::sync::atomic::AtomicUsize::new(launch.class.index()));
            let forwarders = self.forward(&hosted, &launch, &class);
            running.insert(
                address,
                Running {
                    audience: launch.audience(plan.members()),
                    launch,
                    hosted,
                    admitted: std::sync::atomic::AtomicBool::new(false),
                    attempt: if relaunched.contains(&address) {
                        PublishAttempt::Relaunched
                    } else {
                        PublishAttempt::First
                    },
                    class,
                    forwarders,
                },
            );
        }
        self.files.follow(
            running
                .values()
                .find(|service| service.launch.ports == Ports::SyncAndFiles)
                .map(|service| service.hosted.clone()),
        );
        failed
    }

    /// Move a running service to `launch` without withdrawing it.
    fn change(
        &self,
        running: &mut Running,
        launch: Launch,
        service: &Planned<'_>,
        members: &BTreeSet<DiscoveryKey>,
    ) -> Result<(), ReconcileError> {
        if running.launch == launch {
            return Ok(());
        }
        running.audience.extend(launch.audience(members));
        if running.launch.discovery != launch.discovery {
            running
                .hosted
                .rediscover(service.discovery())
                .map_err(ReconcileError::Host)?;
        }
        if running.launch.ports != launch.ports {
            let hosted = running.hosted.clone();
            self.runtime
                .spawn(async move { hosted.close_files().await });
        }
        running
            .class
            .store(launch.class.index(), std::sync::atomic::Ordering::SeqCst);
        running.launch = launch;
        Ok(())
    }

    fn forward(
        &self,
        hosted: &Arc<Hosted>,
        launch: &Launch,
        class: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut forwarders = Vec::new();
        let senders: Vec<_> = self
            .arrivals
            .iter()
            .map(|arrivals| arrivals.sender.clone())
            .collect();
        let class = class.clone();
        let source = hosted.clone();
        let served = launch.served;
        forwarders.push(self.runtime.spawn(async move {
            while let Ok(stream) = source.accept().await {
                let sync = &senders[class.load(std::sync::atomic::Ordering::SeqCst)];
                if sync.send((stream, served)).await.is_err() {
                    return;
                }
            }
        }));
        let mut reach = hosted.reach();
        let failed = self.failed.clone();
        forwarders.push(self.runtime.spawn(async move {
            if reach
                .wait_for(|reach| *reach == Reach::Failed)
                .await
                .is_ok()
            {
                failed.notify_one();
            }
        }));
        forwarders
    }

    /// The next stream arriving at any running service of `class`, with the
    /// service it arrived on. Its caller has proven nothing yet.
    ///
    /// # Errors
    /// Returns `TransportError::Closed` if this class's arrival queue closes.
    pub async fn accept(&self, class: ServiceClass) -> Result<(Arrival, Served), TransportError> {
        self.arrivals[class.index()]
            .receiver
            .lock()
            .await
            .recv()
            .await
            .ok_or(TransportError::Closed)
    }

    /// A member was admitted at the service `served`: others reach it,
    /// whatever Tor reports yet.
    pub fn admitted(&self, served: Served) {
        for service in self.lock().values() {
            if service.launch.served == served {
                service.hosted.member_reached();
                service
                    .admitted
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    /// Whether a member arrived through the running current service: the one
    /// proof others reach it, which a launch reporting itself reachable is
    /// not.
    #[must_use]
    pub fn members_reached_current(&self) -> bool {
        self.lock().values().any(|service| {
            service.launch.class == ServiceClass::Current
                && service.admitted.load(std::sync::atomic::Ordering::SeqCst)
        })
    }

    /// Downloads arriving at the current service's file port.
    #[must_use]
    pub fn files(&self) -> Arc<dyn OnionListenerPort> {
        self.files.clone()
    }

    /// Every running address.
    #[must_use]
    pub fn running(&self) -> Vec<OnionAddress> {
        self.lock().keys().copied().collect()
    }

    #[must_use]
    pub fn status(&self) -> ServiceStatus {
        let running = self.lock();
        let current = if self.alone.load(std::sync::atomic::Ordering::SeqCst) {
            let expected = self.invitations.load(std::sync::atomic::Ordering::SeqCst);
            if expected == 0 {
                return ServiceStatus::Alone;
            }
            let invitations: Vec<_> = running
                .values()
                .filter(|service| service.launch.class == ServiceClass::Invitation)
                .collect();
            if invitations.len() != expected {
                return ServiceStatus::Unavailable;
            }
            invitations
                .into_iter()
                .min_by_key(|service| match service.reach() {
                    Reach::Failed => 0,
                    Reach::Publishing | Reach::Recovering => 1,
                    Reach::Reachable => 2,
                })
        } else {
            running
                .values()
                .find(|service| service.launch.class == ServiceClass::Current)
        };
        let Some(current) = current else {
            return ServiceStatus::Unavailable;
        };
        match current.reach() {
            Reach::Reachable => ServiceStatus::Reachable,
            Reach::Publishing | Reach::Recovering => {
                if running.values().any(|service| {
                    service.launch.class == ServiceClass::Previous
                        && service.reach() == Reach::Reachable
                }) {
                    ServiceStatus::Updating
                } else {
                    ServiceStatus::Publishing(current.attempt)
                }
            }
            Reach::Failed => ServiceStatus::Unavailable,
        }
    }

    /// The invitations whose addresses others reach now.
    #[must_use]
    pub fn reachable_invitations(&self) -> BTreeSet<InvitationId> {
        self.lock()
            .values()
            .filter_map(|service| match service.launch.served {
                Served::Invitation(id) if service.reach() == Reach::Reachable => Some(id),
                _ => None,
            })
            .collect()
    }

    /// Withdraw every service.
    pub fn clear(&self) {
        let mut running = self.lock();
        running.clear();
        self.relaunched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.files.follow(None);
    }
}

/// Keep `set` equal to the vault's plan until the vault locks: reconcile on
/// every notice, wake for the plan's next scheduled change, an invitation's
/// expiry, and relaunch a service that failed or could not start at a paced
/// interval, which resets once the current address is reachable again.
///
/// Recovery follows Tor's terminal service state. Publishing and recovering
/// services retain their introduction points and in-flight uploads.
///
/// # Errors
/// Returns failures acquiring or using the unlock lease, accessing the vault,
/// expiring invitations, or reading its service plan. Hosting failures are
/// retried within the loop rather than returned.
pub async fn run(
    local: Arc<Mutex<LocalVault>>,
    set: Arc<ServiceSet>,
    changed: Arc<Notify>,
) -> Result<(), LocalVaultError> {
    let lease = local.lock().await.lease()?;
    let mut retry = vor_onion::Reconnect::default();
    let mut paced = false;
    loop {
        if paced {
            retry.pause(vor_onion::AttemptEnd::Ended).await;
        }
        let notified = changed.notified();
        let failed = set.failed.notified();
        tokio::pin!(notified, failed);
        notified.as_mut().enable();
        failed.as_mut().enable();
        let (plan, expiry) = {
            let mut guard = local.lock().await;
            let mut engine = guard.engine_for(&lease)?;
            let mut access = engine.access_mut()?;
            let expiry = access.expire_invitations()?;
            (access.read().service_plan()?, expiry)
        };
        let unstarted = match set.reconcile(&plan) {
            Ok(()) => false,
            Err(error) => {
                tracing::warn!(
                    target: "vor_network",
                    kind = ?error.kind(),
                    "a planned service could not start"
                );
                true
            }
        };
        drop(plan);
        if set.members_reached_current() {
            retry.progressed();
        }
        // The vault's clock reads whole seconds: a change due now is reached
        // a second later.
        let expiry = expiry.map(|due| due.max(std::time::Duration::from_secs(1)));
        paced = false;
        tokio::select! {
            biased;
            () = notified => {}
            () = failed => paced = true,
            () = async {
                match expiry {
                    Some(due) => tokio::time::sleep(due).await,
                    None => std::future::pending().await,
                }
            } => {}
            () = async {
                if unstarted {
                    retry.pause(vor_onion::AttemptEnd::Ended).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
}
