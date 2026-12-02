//! The two halves of a device's network: dialing other devices' sync ports,
//! and hosting its own services from keys held only in memory. A device may
//! host several addresses at once; none of them is its identity.
use crate::egress::{EgressUnavailable, OnionListenerPort, OutboundStream};
use crate::{Arrival, ServicePort, TransportError, TransportStream, STREAM_CHANNEL_DEPTH};
use async_trait::async_trait;
use std::sync::Arc;
use tokio::sync::{mpsc, watch, Mutex};
use vor_crypto::onion::{Discovery, DiscoverySecret, HostedKey};
use vor_ids::OnionAddress;

/// The discovery authority presented when dialing an onion service.
#[derive(Clone, Copy)]
pub enum ClientDiscovery<'a> {
    /// A public invitation service needs no discovery credential.
    Open,
    /// A member service requires this device's discovery credential.
    Restricted(&'a DiscoverySecret),
}

#[cfg(any(feature = "sim", feature = "loopback"))]
impl ClientDiscovery<'_> {
    pub(crate) fn admitted_by(self, discovery: &Discovery) -> bool {
        match (self, discovery) {
            (Self::Open, Discovery::Open) => true,
            (Self::Open, Discovery::Restricted(_)) => false,
            (Self::Restricted(key), discovery) => discovery.admits(&key.public()),
        }
    }
}

/// Dial a device through Tor. Public invitations carry no discovery key;
/// restricted services admit only the keys they authorised.
#[async_trait]
pub trait DialPort: Send + Sync {
    async fn open(
        &self,
        peer: OnionAddress,
        port: ServicePort,
        discovery: ClientDiscovery<'_>,
    ) -> Result<OutboundStream, TransportError>;

    /// Resolves when this network instance has permanently stopped.
    async fn closed(&self);
}

#[async_trait]
impl<D: DialPort + ?Sized> DialPort for Arc<D> {
    async fn open(
        &self,
        peer: OnionAddress,
        port: ServicePort,
        discovery: ClientDiscovery<'_>,
    ) -> Result<OutboundStream, TransportError> {
        (**self).open(peer, port, discovery).await
    }

    async fn closed(&self) {
        (**self).closed().await;
    }
}

/// Vault sync over a dial port: `peer`'s sync port, as the framed stream
/// sync runs over.
pub trait SyncDial: DialPort {
    fn sync(
        &self,
        peer: OnionAddress,
        discovery: &DiscoverySecret,
    ) -> impl std::future::Future<Output = Result<TransportStream, TransportError>> + Send {
        async move {
            self.open(
                peer,
                ServicePort::Sync,
                ClientDiscovery::Restricted(discovery),
            )
            .await
            .map(crate::framing::framed)
        }
    }
    /// Poll a public invitation without creating or presenting discovery keys.
    fn sync_public(
        &self,
        peer: OnionAddress,
    ) -> impl std::future::Future<Output = Result<TransportStream, TransportError>> + Send {
        async move {
            self.open(peer, ServicePort::Sync, ClientDiscovery::Open)
                .await
                .map(crate::framing::framed)
        }
    }
}
impl<D: DialPort + ?Sized> SyncDial for D {}

/// Which virtual ports a hosted service answers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ports {
    Sync,
    SyncAndFiles,
}

/// Whether others can reach a hosted service yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reach {
    /// Launched; its descriptor is not published yet.
    Publishing,
    /// Tor is repairing an unreachable service; keep its publisher alive.
    Recovering,
    /// Tor reports the service reachable.
    Reachable,
    /// It stopped working and will not recover: withdraw it and launch it
    /// again.
    Failed,
}

/// Why a service did not start or take new discovery keys. A source can
/// name local state paths, so its text stays out of every message and log.
#[derive(Debug, thiserror::Error)]
pub enum HostError {
    #[error("this address is already hosted here")]
    AlreadyHosted,
    /// The device's network stopped before the service could start.
    #[error("the network stopped")]
    Stopped,
    /// A local listener or the service registry failed.
    #[error("the onion service's local listener failed")]
    Io(#[source] std::io::Error),
    /// Tor refused to launch the service.
    #[cfg(feature = "tor")]
    #[error("Tor could not launch the onion service")]
    Tor(#[source] arti_client::Error),
    /// The Tor configuration has onion services turned off.
    #[cfg(feature = "tor")]
    #[error("onion services are off in the Tor configuration")]
    Disabled,
    /// Tor launched a service at another address than its key names.
    #[cfg(feature = "tor")]
    #[error("the onion service started at another address")]
    IdentityMismatch,
    /// The key does not expand to a service identity.
    #[cfg(feature = "tor")]
    #[error("the onion service key is not a service identity")]
    Key,
    /// A service or member nickname is not one Tor accepts.
    #[cfg(feature = "tor")]
    #[error("an onion service nickname is not one Tor accepts")]
    Nickname,
    /// The service configuration did not build.
    #[cfg(feature = "tor")]
    #[error("the onion service configuration is invalid")]
    Config(#[source] tor_config::ConfigBuildError),
    /// The running service refused its new discovery keys.
    #[cfg(feature = "tor")]
    #[error("the onion service did not take its new discovery keys")]
    Reconfigure(#[source] tor_config::ReconfigureError),
}

/// Host onion services from keys held only in memory.
pub trait OnionHostPort: Send + Sync {
    /// Launch a service with the supplied key, ports, and discovery policy.
    ///
    /// # Errors
    /// Returns an adapter-specific [`HostError`] if the address is already hosted,
    /// the network has stopped, or listener/service setup fails.
    fn host(
        &self,
        secret: &HostedKey,
        ports: Ports,
        discovery: &Discovery,
    ) -> Result<Hosted, HostError>;
}

/// Where an adapter delivers one service's arriving streams. Each port has a
/// bounded queue; a stream that does not fit is refused, never buffered.
pub struct Ingress {
    sync: mpsc::Sender<Arrival>,
    files: Option<mpsc::Sender<OutboundStream>>,
    reach: watch::Sender<Reach>,
}

impl Ingress {
    /// Room for one sync stream, or `None` when the queue is full or the
    /// service was withdrawn.
    #[must_use]
    pub fn sync(&self) -> Option<mpsc::OwnedPermit<Arrival>> {
        self.sync.clone().try_reserve_owned().ok()
    }

    /// Room for one download stream, or `None` when this service carries no
    /// files, its file port was closed, or the queue is full.
    #[must_use]
    pub fn files(&self) -> Option<mpsc::OwnedPermit<OutboundStream>> {
        self.files.as_ref()?.clone().try_reserve_owned().ok()
    }

    /// Report how others can reach the service. A failed service stays
    /// failed.
    pub fn reach(&self, reach: Reach) {
        update_reach(&self.reach, reach);
    }

    /// Resolves when the service was dropped.
    pub async fn withdrawn(&self) {
        self.sync.closed().await;
    }
}

struct FileQueue(Mutex<Option<mpsc::Receiver<OutboundStream>>>);

#[async_trait]
impl OnionListenerPort for FileQueue {
    async fn accept(&self) -> Result<OutboundStream, EgressUnavailable> {
        let mut queue = self.0.lock().await;
        match queue.as_mut() {
            Some(queue) => queue.recv().await.ok_or(EgressUnavailable),
            None => Err(EgressUnavailable),
        }
    }
}

/// How an adapter changes who may discover a running service.
pub type Rediscover = Box<dyn Fn(&Discovery) -> Result<(), HostError> + Send + Sync>;

/// Both adapter reports and incoming member evidence update one ordered state.
/// A late stream from a failed service must never revive it.
fn update_reach(reports: &watch::Sender<Reach>, reach: Reach) {
    reports.send_if_modified(|current| {
        let changes = *current != Reach::Failed && *current != reach;
        if changes {
            *current = reach;
        }
        changes
    });
}

/// One running service. Dropping it withdraws the service.
pub struct Hosted {
    address: OnionAddress,
    sync: Mutex<mpsc::Receiver<Arrival>>,
    files: Option<Arc<FileQueue>>,
    reach: watch::Receiver<Reach>,
    observed_reach: watch::Sender<Reach>,
    rediscover: Rediscover,
    guards: std::sync::Mutex<Vec<Box<dyn Send + Sync>>>,
}

impl std::fmt::Debug for Hosted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hosted([REDACTED])")
    }
}

impl Hosted {
    /// A service at `address` answering `ports`, and the ingress its adapter
    /// fills. `guard` lives exactly as long as the service; `rediscover`
    /// changes who may discover it while it runs.
    pub fn new(
        address: OnionAddress,
        ports: Ports,
        guard: impl Send + Sync + 'static,
        rediscover: impl Fn(&Discovery) -> Result<(), HostError> + Send + Sync + 'static,
    ) -> (Self, Ingress) {
        let (sync_tx, sync_rx) = mpsc::channel(STREAM_CHANNEL_DEPTH);
        let (files_tx, files) = match ports {
            Ports::Sync => (None, None),
            Ports::SyncAndFiles => {
                let (tx, rx) = mpsc::channel(STREAM_CHANNEL_DEPTH);
                (Some(tx), Some(Arc::new(FileQueue(Mutex::new(Some(rx))))))
            }
        };
        let (reach_tx, reach_rx) = watch::channel(Reach::Publishing);
        (
            Self {
                address,
                sync: Mutex::new(sync_rx),
                files,
                reach: reach_rx,
                observed_reach: reach_tx.clone(),
                rediscover: Box::new(rediscover),
                guards: std::sync::Mutex::new(vec![Box::new(guard)]),
            },
            Ingress {
                sync: sync_tx,
                files: files_tx,
                reach: reach_tx,
            },
        )
    }

    /// Keep a further guard alive for as long as the service.
    #[must_use]
    pub fn keeping(mut self, guard: impl Send + Sync + 'static) -> Self {
        self.guards
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Box::new(guard));
        self
    }

    #[must_use]
    pub fn address(&self) -> OnionAddress {
        self.address
    }

    /// Withdraw the service at once, while tasks handing out its streams may
    /// still hold it, so its address can be launched again right away.
    pub fn withdraw(&self) {
        let guards = std::mem::take(
            &mut *self
                .guards
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        drop(guards);
    }

    /// The next stream arriving at the sync port, from a caller that has
    /// proven nothing yet.
    ///
    /// # Errors
    /// Returns `Closed` when the ingress has closed and no queued arrival remains.
    pub async fn accept(&self) -> Result<Arrival, TransportError> {
        self.sync
            .lock()
            .await
            .recv()
            .await
            .ok_or(TransportError::Closed)
    }

    /// The download streams arriving at the file port, if this service has one.
    #[must_use]
    pub fn files(&self) -> Option<Arc<dyn OnionListenerPort>> {
        self.files
            .clone()
            .map(|files| files as Arc<dyn OnionListenerPort>)
    }

    /// Stop answering the file port. Arriving downloads are refused.
    pub async fn close_files(&self) {
        if let Some(files) = &self.files {
            files.0.lock().await.take();
        }
    }

    #[must_use]
    pub fn reach(&self) -> watch::Receiver<Reach> {
        self.reach.clone()
    }

    /// A member authenticated through this service after the last adapter
    /// report. This supersedes publication trouble, but never terminal failure;
    /// any subsequent adapter report can invalidate this reachability again.
    pub fn member_reached(&self) {
        update_reach(&self.observed_reach, Reach::Reachable);
    }

    /// Let exactly `discovery` discover the service from now on. The address,
    /// its introduction points and its open connections stay, so whoever
    /// still may discover it reaches it without a new publication; a dialer
    /// holding an older descriptor still reaches its introduction points.
    ///
    /// # Errors
    /// Propagates the adapter's [`HostError`] if discovery reconfiguration fails.
    pub fn rediscover(&self, discovery: &Discovery) -> Result<(), HostError> {
        (self.rediscover)(discovery)
    }
}
