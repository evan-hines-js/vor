//! The network launcher port: how a host starts the network for one vault.
//! Production uses one Tor client per vault: it dials other devices, hosts
//! this device's services from keys held only in memory, and carries
//! downloads. The UAT host swaps in loopback
//! sockets; both run the same host lifecycle above this port.
use crate::{
    auto_sync, bridges, bridges_reply, session, tor_relays, AppError, Application, NeedsNetwork,
    Reply, SharedRef,
};
use async_trait::async_trait;
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use vor_onion::bridges::TorEntry;
use vor_onion::{DialPort, OnionHostPort};
use vor_vault::local::LocalVaultStatus;

/// Everything one started network gives the open vault.
#[derive(Clone)]
pub struct Launched {
    /// Vault sync: dials other devices' sync ports.
    pub dial: Arc<dyn DialPort>,
    /// Hosts the services the vault plans for this device.
    pub host: Arc<dyn OnionHostPort>,
    /// The client's guard and vanguard choices, and each change to them,
    /// which the vault seals.
    pub relays: tokio::sync::watch::Receiver<vor_onion::RelayChoices>,
}

/// Reports each startup step as it begins.
pub type StepReporter = tokio::sync::watch::Sender<ConnectingStep>;

#[async_trait]
pub trait NetworkLauncher: Send + Sync + 'static {
    /// Start the network for the vault whose state directory is
    /// `vault_state`, entering Tor as `tor` says; a client new to this
    /// process starts from the sealed `relays`. No step has a deadline; the
    /// host retries a failure at a bounded rate, always with the same entry.
    async fn launch(
        &self,
        vault_state: &Path,
        tor: &TorEntry,
        relays: &vor_onion::RelayChoices,
        steps: &StepReporter,
    ) -> Result<Launched, NetworkFailure>;

    /// Let what the vault at `vault_state` holds between starts rest: once
    /// its services are withdrawn on lock, going offline or revocation, no key
    /// stays in the network's memory and no background traffic runs until the
    /// next launch.
    fn rest(&self, vault_state: &Path);
}

/// The production network: Arti in the vault's own Tor store, one client
/// per store at a time.
#[derive(Default)]
pub struct TorLauncher {
    clients: vor_onion::real::TorClients,
}

#[async_trait]
impl NetworkLauncher for TorLauncher {
    async fn launch(
        &self,
        vault_state: &Path,
        tor: &TorEntry,
        relays: &vor_onion::RelayChoices,
        steps: &StepReporter,
    ) -> Result<Launched, NetworkFailure> {
        steps.send_replace(ConnectingStep::entering(tor));
        let failure = match tor {
            TorEntry::Direct => NetworkFailure::Tor,
            TorEntry::Bridges(_) => NetworkFailure::Bridges,
        };
        let egress = Arc::new(
            self.clients
                .bootstrap(&vor_onion::real::tor_state_dir(vault_state), tor, relays)
                .await
                .map_err(|_| failure)?,
        );
        Ok(Launched {
            dial: egress.clone(),
            host: egress.clone(),
            relays: egress.relay_choices(),
        })
    }

    fn rest(&self, vault_state: &Path) {
        if self
            .clients
            .rest(&vor_onion::real::tor_state_dir(vault_state))
            .is_err()
        {
            tracing::warn!(target: "vor_network", "the Tor client could not rest");
        }
    }
}

/// One open vault's running network: the host's lifecycle task, which
/// launches and owns the vault's Tor client, and how that client rests. The
/// vault holds it exactly while it is online; dropping it stops the task
/// and lets the network rest.
pub struct NetworkRun {
    task: tokio::task::JoinHandle<()>,
    rest: Option<Box<dyn FnOnce() + Send>>,
}

impl NetworkRun {
    pub fn new(task: tokio::task::JoinHandle<()>, rest: impl FnOnce() + Send + 'static) -> Self {
        Self {
            task,
            rest: Some(Box::new(rest)),
        }
    }
}

impl Drop for NetworkRun {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(rest) = self.rest.take() {
            rest();
        }
    }
}

/// The network startup state machine, exactly as the UI shows it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Connectivity {
    Offline,
    Connecting {
        step: ConnectingStep,
    },
    /// The last start failed; another attempt follows shortly.
    Retrying {
        failure: NetworkFailure,
    },
    /// The network stopped on this device's own failure; Go online starts
    /// it again.
    Stopped {
        stop: NetworkStop,
    },
    /// Tor is up: sync, sharing and downloads work while this device's
    /// address spreads.
    Ready {
        address: AddressReach,
    },
    Interrupted,
}

/// How far this device's current onion address has spread on Tor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressReach {
    /// No other member is in the vault, so this device hosts no member
    /// address yet: only invited devices can find it.
    Alone,
    /// Tor confirmed the address published, or a member arrived through it.
    Reachable,
    /// The address is hosted and Tor has not confirmed it yet.
    Publishing,
    /// A previous address still answers while the current address publishes.
    Updating,
    /// The address could not be hosted; it is tried again.
    Unavailable,
    /// Tor reported a terminal service failure; a replacement is publishing.
    Relaunched,
}

/// The startup step: bootstrap Tor, directly or only through the person's
/// bridges. It has no deadline; it runs until it finishes or fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectingStep {
    Tor,
    Bridge,
}
impl ConnectingStep {
    /// The first step for how this start enters Tor.
    #[must_use]
    pub fn entering(tor: &vor_onion::bridges::TorEntry) -> Self {
        match tor {
            vor_onion::bridges::TorEntry::Direct => Self::Tor,
            vor_onion::bridges::TorEntry::Bridges(_) => Self::Bridge,
        }
    }
}

/// Payload-free reasons the network went down: a step that failed, or a
/// working connection that was lost. Every one is retried at a bounded rate.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetworkFailure {
    Tor,
    /// None of the person's bridges let this device into Tor.
    Bridges,
    Lost,
}

/// Why a vault's network stopped for good: a failure of this device's own
/// store or state, which a restart would only meet again.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NetworkStop {
    LocalState,
}

/// How a start's responder ended: a failure the lifecycle retries, or a
/// stop it does not.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkEnd {
    Failed(NetworkFailure),
    Stopped(NetworkStop),
}

/// Set once, when a start's responder ends, to how it ended.
#[derive(Clone)]
pub struct NetworkEnded(std::sync::Arc<tokio::sync::watch::Sender<Option<NetworkEnd>>>);

impl Default for NetworkEnded {
    fn default() -> Self {
        Self(std::sync::Arc::new(tokio::sync::watch::Sender::new(None)))
    }
}

impl NetworkEnded {
    /// Record how the start ended; the first end stays.
    pub(crate) fn end(&self, end: NetworkEnd) {
        self.0.send_if_modified(|ended| {
            let first = ended.is_none();
            if first {
                *ended = Some(end);
            }
            first
        });
    }

    /// Why the start ended, once it has.
    pub async fn wait(&self) -> NetworkEnd {
        let mut ended = self.0.subscribe();
        loop {
            if let Some(end) = *ended.borrow_and_update() {
                return end;
            }
            // This holds the sender, so the channel stays open.
            if ended.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// One network attempt for one shared vault of the open home, valid while
/// it stays current.
pub struct NetworkBootstrap {
    lease: vor_vault::local::NetworkLease,
    /// The shared vault this attempt belongs to.
    pub shared: SharedRef,
    /// The vault's state directory, which holds its one Tor store.
    pub vault_state: PathBuf,
    /// How this attempt enters Tor, read once when it begins.
    pub tor: vor_onion::bridges::TorEntry,
    /// The guard and vanguard choices the vault sealed, which a Tor client
    /// new to this process starts from.
    pub relays: vor_onion::RelayChoices,
}

impl Application {
    /// A new network attempt for the shared vault `shared`; it supersedes
    /// every earlier one of that vault.
    fn network_bootstrap(&mut self, shared: SharedRef) -> Result<NetworkBootstrap, AppError> {
        self.require_here(shared)?;
        let mut local = self.local(shared)?;
        local.invalidate_async_work().map_err(AppError::from)?;
        let lease = local
            .network_bootstrap()
            .map_err(vor_vault::local::LocalVaultError::from)?;
        let vault_state = vor_vault::layout::state_dir(local.path());
        let tor = bridges::load(&local)?;
        let relays = tor_relays::load(&local)?;
        drop(local);
        Ok(NetworkBootstrap {
            lease,
            shared,
            vault_state,
            tor,
            relays,
        })
    }

    /// Take the shared vault `shared` online on the network run `start`
    /// makes for this attempt. Its earlier network ends first; every other
    /// vault's network is its own and stays as it is.
    ///
    /// # Errors
    /// Returns an error if the vault cannot go online, its bootstrap settings
    /// cannot be read, or its session cannot accept the network run.
    pub fn go_online(
        &mut self,
        shared: SharedRef,
        start: impl FnOnce(std::sync::Arc<NetworkBootstrap>) -> NetworkRun,
    ) -> Result<std::sync::Arc<NetworkBootstrap>, AppError> {
        let bootstrap = std::sync::Arc::new(self.network_bootstrap(shared)?);
        let step = tokio::sync::watch::channel(ConnectingStep::entering(&bootstrap.tor)).1;
        let run = start(bootstrap.clone());
        self.session(shared)?.go_online(run, step)?;
        Ok(bootstrap)
    }

    /// Start the person's Sync on an online shared vault; an offline one
    /// answers that it is offline and starts nothing.
    pub(super) fn sync(&mut self, shared: SharedRef) -> Result<Option<Reply>, AppError> {
        self.check_networkable(shared)?;
        let runtime = self.runtime.clone();
        Ok(match self.session(shared)?.sync(&runtime) {
            Ok(()) => None,
            Err(session::Offline) => Some(Reply::Offline {
                action: NeedsNetwork::Sync,
            }),
        })
    }

    /// This device's bridge settings for the shared vault `shared`.
    pub(super) fn bridges(&self, shared: SharedRef) -> Result<Reply, AppError> {
        Ok(bridges_reply(&bridges::load(&*self.local(shared)?)?))
    }

    /// The shared vault `shared` can use the network: it is unlocked or
    /// joining, and this home did not leave it to keep its approvals here.
    /// The host takes such a vault online.
    pub(super) fn check_networkable(&self, shared: SharedRef) -> Result<(), AppError> {
        self.require_here(shared)?;
        self.local(shared)?
            .network_bootstrap()
            .map(drop)
            .map_err(|refused| vor_vault::local::LocalVaultError::from(refused).into())
    }

    /// Whether the shared vault `shared` is online.
    #[must_use]
    pub fn is_online(&self, shared: SharedRef) -> bool {
        self.local
            .shared(shared)
            .is_ok_and(session::Session::is_online)
    }

    /// The shared vaults whose "Go online when I open this vault" setting
    /// is on, to take online as the home opens. A vault whose setting cannot
    /// be read stays offline, its network stopped on this device's own
    /// state, where Go online tries again; opening goes on for the rest.
    pub fn opens_online(&mut self) -> Vec<SharedRef> {
        let shared: Vec<SharedRef> = self.local.sessions().map(|(shared, _)| shared).collect();
        let mut online = Vec::new();
        for shared in shared {
            match self.opens_on_open(shared) {
                Ok(true) => online.push(shared),
                Ok(false) => {}
                Err(_) => {
                    if let Ok(session) = self.local.shared_mut(shared) {
                        session.stays_offline(NetworkStop::LocalState);
                    }
                }
            }
        }
        online
    }

    /// Whether the shared vault `shared` goes online as the home opens.
    fn opens_on_open(&self, shared: SharedRef) -> Result<bool, AppError> {
        if self.moved_away(shared)? {
            return Ok(false);
        }
        let local = self.local.shared(shared)?.vault();
        Ok(match local.status() {
            LocalVaultStatus::Unlocked | LocalVaultStatus::Joining => {
                local.toggle(vor_vault::Toggle::OnlineOnOpen)? == vor_vault::Switch::On
            }
            LocalVaultStatus::Locked | LocalVaultStatus::Copied => false,
        })
    }

    /// Attach every adapter under the current vault lease.
    ///
    /// # Errors
    /// Returns an error if the bootstrap lease is stale or attaching the
    /// network adapters to the session fails.
    pub fn attach_network_for(
        &mut self,
        bootstrap: &NetworkBootstrap,
        ports: Launched,
    ) -> Result<NetworkEnded, AppError> {
        self.check_network_lease(bootstrap)?;
        let ended = NetworkEnded::default();
        let network = session::Network {
            ports,
            ended: ended.clone(),
        };
        let runtime = self.runtime.clone();
        self.session(bootstrap.shared)?.attach(network, &runtime)?;
        Ok(ended)
    }

    /// What the automatic Sync of the vault under `bootstrap` waits for next.
    pub(crate) fn auto_sync_next(
        &self,
        bootstrap: &NetworkBootstrap,
    ) -> Result<auto_sync::Next, AppError> {
        self.check_network_lease(bootstrap)?;
        let session = self.local.shared(bootstrap.shared)?;
        match session.goal() {
            session::Goal::Live(goal) => Ok(auto_sync::Next::Live(goal)),
            session::Goal::Settled if scheduled_sync_allowed(session)? => {
                Ok(auto_sync::Next::After(session.pull_wait()))
            }
            session::Goal::Waiting | session::Goal::Settled => Ok(auto_sync::Next::Rest),
        }
    }

    /// Start the automatic Sync's next goal, or join the live one.
    pub(crate) fn sync_automatically(
        &mut self,
        bootstrap: &NetworkBootstrap,
    ) -> Result<(), AppError> {
        self.check_network_lease(bootstrap)?;
        if scheduled_sync_allowed(self.local.shared(bootstrap.shared)?)? {
            let runtime = self.runtime.clone();
            self.session(bootstrap.shared)?
                .sync(&runtime)
                .map_err(|session::Offline| AppError::NetworkUnavailable)?;
        }
        Ok(())
    }

    pub(crate) fn auto_sync_changes(
        &self,
        bootstrap: &NetworkBootstrap,
    ) -> Result<tokio::sync::watch::Receiver<()>, AppError> {
        self.check_network_lease(bootstrap)?;
        Ok(self.local.shared(bootstrap.shared)?.sync_changes())
    }

    fn check_network_lease(&self, bootstrap: &NetworkBootstrap) -> Result<(), AppError> {
        self.local(bootstrap.shared)?
            .check_network_lease(&bootstrap.lease)
            .map_err(AppError::from)
    }
    pub fn network_is_current(&self, bootstrap: &NetworkBootstrap) -> bool {
        self.check_network_lease(bootstrap).is_ok()
    }
    /// A retry stays within the same attempt; going offline revokes it.
    /// The returned sender reports each startup step as it begins.
    ///
    /// # Errors
    /// Returns an error if the bootstrap lease is stale or the session cannot
    /// enter its connecting state.
    pub fn retry_network_for(
        &mut self,
        bootstrap: &NetworkBootstrap,
    ) -> Result<tokio::sync::watch::Sender<ConnectingStep>, AppError> {
        self.check_network_lease(bootstrap)?;
        let (progress, step) =
            tokio::sync::watch::channel(ConnectingStep::entering(&bootstrap.tor));
        self.session(bootstrap.shared)?.connecting(step)?;
        Ok(progress)
    }
    /// Seal the attached network's latest guard and vanguard choices in the
    /// vault, while the attempt is current.
    ///
    /// # Errors
    /// Returns an error if the bootstrap lease is stale or persisting relay
    /// choices in the vault fails.
    pub fn seal_relays_for(&mut self, bootstrap: &NetworkBootstrap) -> Result<(), AppError> {
        self.check_network_lease(bootstrap)?;
        self.session(bootstrap.shared)?.seal_relays()
    }
    ///
    /// # Errors
    /// Returns an error if the bootstrap lease is stale or the session cannot
    /// record and handle the failure.
    pub fn network_failed_for(
        &mut self,
        bootstrap: &NetworkBootstrap,
        failure: NetworkFailure,
    ) -> Result<(), AppError> {
        self.check_network_lease(bootstrap)?;
        self.session(bootstrap.shared)?.failed(failure)
    }
    /// The network of the vault under `bootstrap` stopped for good on `stop`.
    ///
    /// # Errors
    /// Returns an error if the bootstrap lease is stale or stopping the
    /// session fails.
    pub fn network_stopped_for(
        &mut self,
        bootstrap: &NetworkBootstrap,
        stop: NetworkStop,
    ) -> Result<(), AppError> {
        self.check_network_lease(bootstrap)?;
        self.session(bootstrap.shared)?.stopped(stop)
    }
}

/// Whether the vault of `session` starts its next Sync goal on its own: its
/// "Sync automatically" setting is on, it is unlocked and online, and its
/// last goal did not end in a failure that needs the person. A person's
/// Sync is one goal and starts nothing after it ends.
fn scheduled_sync_allowed(session: &session::Session) -> Result<bool, AppError> {
    if !session.is_ready() || !session.background_allowed() {
        return Ok(false);
    }
    let local = session.vault();
    if local.status() != LocalVaultStatus::Unlocked {
        return Ok(false);
    }
    Ok(local.toggle(vor_vault::Toggle::AutoSync)? == vor_vault::Switch::On)
}
