//! Tor through Arti: one client per vault, purpose-isolated egress, dialing
//! other devices' sync ports, and hosting this device's onion services from
//! keys supplied in memory. Service keys, and every key Arti derives from
//! them, stay in Arti's in-memory keystore.

#[cfg(test)]
mod drain_tests;
mod lease;
use lease::StartLease;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use arti_client::{TorClient, TorClientConfig};
use async_trait::async_trait;
use futures::{FutureExt, StreamExt};
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, HsNickname, StreamRequest};
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;
use vor_crypto::onion::{Discovery, DiscoverySecret, HostedKey};
use vor_ids::OnionAddress;

use crate::bridges::TorEntry;
use crate::egress::{
    EgressUnavailable, MemberDestination, OutboundStream, TorDestination, TorEgressPort,
};
use crate::host::{DialPort, HostError, Hosted, Ingress, OnionHostPort, Ports, Reach};
use crate::onion::ServicePort;
use crate::tor_state::{RelayChoices, TorState};
use crate::TransportError;

/// One vault's Tor client: it dials, hosts, and carries the vault's other
/// Tor traffic, each purpose on its own circuits.
#[derive(Clone)]
pub struct TorEgress {
    isolation: CircuitIsolation,
    client: Arc<TorClient<PreferredRuntime>>,
    /// The runtime the client was created on; onion services run their
    /// accept loops here whichever thread asks to host.
    runtime: tokio::runtime::Handle,
    /// Local names of hosted services: a counter, so a name never derives
    /// from an address.
    nicknames: Arc<AtomicU64>,
    /// Live services share one identity registry across clones and restarts.
    services: Arc<std::sync::Mutex<std::collections::BTreeMap<OnionAddress, ServiceInstance>>>,
    /// Revocable authority for exactly this start, shared by every clone.
    lease: Arc<StartLease>,
    /// All key writers, registered before launch can partially fail.
    writers: Arc<std::sync::Mutex<Vec<tor_hsservice::KeyWritersShutdown>>>,
    /// Cleanup inherited from earlier starts; [`Claimed::drained`] awaits it.
    drained: Drain,
    /// The client's guard and vanguard choices, as Arti updates them.
    relays: tokio::sync::watch::Receiver<RelayChoices>,
}

fn tor_client_builder() -> arti_client::TorClientBuilder<PreferredRuntime> {
    // Arti's runtime uses Rustls's process provider. Another dependency that
    // enables aws-lc would make feature-based auto-selection ambiguous. A
    // previously installed provider remains valid; Rustls installs only once.
    #[expect(
        deprecated,
        reason = "Rustls would have aws-lc, for post-quantum key exchange. Vor builds one TLS backend, and Tor's own handshakes keep the circuits secret."
    )]
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    TorClient::builder()
}

/// Where a vault's Tor client is configured to keep state: it keeps all of
/// it in memory and the vault, and the path exists only while a pluggable
/// transport it launched holds a state directory there. Client transports
/// write nothing into it. Its name is neutral, as every name in a vault's
/// state folder is (`vor_vault::layout`).
#[must_use]
pub fn tor_state_dir(vault_state: &std::path::Path) -> std::path::PathBuf {
    vault_state.join("1")
}

/// Remove the state directories of the pluggable transports the client at
/// `tor_state` launched, whenever its vault's network starts or rests.
fn remove_transport_state(tor_state: &std::path::Path) -> Result<(), TorTransportError> {
    match std::fs::remove_dir_all(tor_state) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other.map_err(|_| TorTransportError::TransportState),
    }
}

/// Every Tor client setting, in one place. With bridges, Arti is told to
/// insist on them: it reaches the network through those bridges or not at
/// all, never directly.
fn tor_config(
    state_dir: &std::path::Path,
    entry: &TorEntry,
) -> Result<TorClientConfig, TorTransportError> {
    let mut cfg_builder = TorClientConfig::builder();
    match entry {
        TorEntry::Direct => {
            cfg_builder
                .bridges()
                .enabled(tor_config::BoolOrAuto::Explicit(false));
        }
        TorEntry::Bridges(bridges) => {
            let section = cfg_builder.bridges();
            section.enabled(tor_config::BoolOrAuto::Explicit(true));
            for bridge in bridges.lines() {
                section.bridges().push(bridge.config().clone());
            }
            for (path, transports) in bridges.programs() {
                let mut transport = arti_client::config::pt::TransportConfigBuilder::default();
                transport
                    .protocols(transports.to_vec())
                    .path(arti_client::config::CfgPath::new_literal(path))
                    .run_on_startup(false);
                section.transports().push(transport);
            }
        }
    }
    // Onion-service records, the directory cache, and the state Arti keeps
    // in files otherwise live in memory; only pluggable transports get a
    // directory under the state path.
    let path = arti_client::config::CfgPath::new_literal(state_dir);
    cfg_builder
        .storage()
        .cache_dir(path.clone())
        .state_dir(path)
        .memory_only(true);
    // Service and discovery keys live only in memory.
    cfg_builder
        .storage()
        .keystore()
        .primary()
        .kind(tor_config::ExplicitOrAuto::Explicit(
            tor_keymgr::config::ArtiKeystoreKind::Ephemeral,
        ));
    // Long-lived onion services are the classic target of guard discovery;
    // full vanguards pin second- and third-hop relays on onion circuits.
    cfg_builder
        .vanguards()
        .mode(tor_config::ExplicitOrAuto::Explicit(
            tor_guardmgr::VanguardMode::Full,
        ));
    let tor_cfg = cfg_builder
        .build()
        .map_err(|e| TorTransportError::Config(format!("client config: {e}")))?;

    Ok(tor_cfg)
}

// Restricted discovery lists every member's key, and past Arti's client limit
// the service descriptor is likely to exceed its 50 kB size limit.
const _: () = assert!(
    vor_crypto::MAX_MEMBERS
        <= tor_hsservice::config::restricted_discovery::MAX_RESTRICTED_DISCOVERY_CLIENTS
);

fn service_config(
    nickname: &str,
    discovery: &Discovery,
) -> Result<tor_hsservice::OnionServiceConfig, HostError> {
    let nickname = HsNickname::new(nickname.to_owned()).map_err(|_| HostError::Nickname)?;
    // Every other member can arrive together, or pull once per interval.
    // The compile-time discovery-client bound above also bounds these counts.
    let burst = u32::try_from(vor_crypto::MAX_MEMBERS - 1)
        .expect("the supported vault membership fits in an introduction bucket");
    let rate = u32::try_from(u64::from(burst).div_ceil(crate::INTRODUCTION_SECONDS))
        .expect("the per-second introduction rate cannot exceed the burst");
    let mut builder = OnionServiceConfigBuilder::default();
    builder.nickname(nickname);
    // Introduction points drop introductions beyond what members need,
    // before this device builds any rendezvous circuit for them, and under
    // load this device asks callers for proof of work.
    builder
        .rate_limit_at_intro(Some(tor_hsservice::config::TokenBucketConfig::new(
            rate, burst,
        )))
        .enable_pow(true);
    if let Discovery::Restricted(keys) = discovery {
        let restricted = builder.restricted_discovery();
        restricted.enabled(true);
        for (index, key) in keys.iter().enumerate() {
            let client: tor_hsservice::config::restricted_discovery::HsClientNickname =
                format!("m{index}")
                    .parse()
                    .map_err(|_| HostError::Nickname)?;
            let public = tor_llcrypto::pk::curve25519::PublicKey::from(*key.as_bytes());
            restricted
                .static_keys()
                .access()
                .push((client, tor_hscrypto::pk::HsClientDescEncKey::from(public)));
        }
    }
    builder.build().map_err(HostError::Config)
}

/// Arti's identity keypair for the service at `secret.address()`. The keypair
/// recomputes its public key from the scalar, so it cannot disagree.
fn hsid_keypair(secret: &HostedKey) -> Result<tor_hscrypto::pk::HsIdKeypair, HostError> {
    let expanded =
        tor_llcrypto::pk::ed25519::ExpandedKeypair::from_secret_key_bytes(*secret.expanded())
            .ok_or(HostError::Key)?;
    Ok(tor_hscrypto::pk::HsIdKeypair::from(expanded))
}

fn hsid(address: OnionAddress) -> tor_hscrypto::pk::HsId {
    tor_hscrypto::pk::HsId::from(*address.key())
}

/// The one owner of this process's Tor clients: one client per Tor store,
/// started once and handed out again to every later start of that vault's
/// network. Arti keeps a dropped client's tasks for the rest of the process,
/// so each vault keeps one client, and with it one in-memory state whose
/// guard and vanguard choices the vault seals. The vault's own lock keeps
/// other processes from starting a client for it. Between starts a client
/// rests: its keystore is empty and its background tasks are suspended.
#[derive(Default)]
pub struct TorClients {
    started: std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, Started>>,
}

type Drain =
    futures::future::Shared<futures::future::BoxFuture<'static, Result<(), TorTransportError>>>;

/// A store's client and how it currently enters Tor.
struct Started {
    egress: TorEgress,
    /// Everything Arti keeps between uses of the client, in memory.
    state: Arc<TorState>,
    entry: TorEntry,
}

/// Remove every key and certificate from the client's in-memory keystore:
/// service identities, the keys Arti derived from them, and the discovery
/// keys this device presented. Removal drops each item; it is not a
/// guaranteed erasure of every copy Arti made.
fn empty_keystore(client: &TorClient<PreferredRuntime>) -> Result<(), TorTransportError> {
    let keys = client.keymgr().map_err(|_| TorTransportError::Keystore)?;
    for entry in keys.list().map_err(|_| TorTransportError::Keystore)? {
        // The in-memory keystore only holds entries Arti recognizes.
        let entry = entry.map_err(|_| TorTransportError::Keystore)?;
        keys.remove_entry(&entry)
            .map_err(|_| TorTransportError::Keystore)?;
    }
    // Credentials now retain their circuit-cache identity across retries.
    // Drop our cached handles after removal, before another start can dial.
    client.clear_cached_service_discovery_keys();
    Ok(())
}

impl TorClients {
    /// The vault's client for the Tor store at `state_dir`, bootstrapped.
    /// A client the store has not run yet in this process starts from the
    /// relay choices the vault `sealed`; a client that ran before keeps its
    /// own, which are at least as new.
    ///
    /// # Errors
    /// Propagates configuration, transport-state cleanup, keystore, and Tor
    /// bootstrap errors. Returns `Stopped` if this start is revoked before
    /// bootstrap finishes.
    pub async fn bootstrap(
        &self,
        state_dir: &std::path::Path,
        entry: &TorEntry,
        sealed: &RelayChoices,
    ) -> Result<TorEgress, TorTransportError> {
        let egress = self.claim(state_dir, entry, sealed)?.drained().await?;
        {
            let _live = egress
                .lease
                .permit()
                .map_err(|_| TorTransportError::Stopped)?;
            egress.client.set_dormant(arti_client::DormantMode::Normal);
        }
        // Operational logs exclude onion addresses and device identifiers.
        tracing::info!("tor bootstrap: starting");
        let t0 = Instant::now();
        // Bootstrapping a client that already has a directory returns at once.
        egress
            .lease
            .until(egress.client.bootstrap())
            .await
            .map_err(|_| TorTransportError::Stopped)?
            .map_err(|e| TorTransportError::Bootstrap(format!("{e}")))?;
        tracing::info!(
            elapsed_ms = %t0.elapsed().as_millis(),
            "tor bootstrap: complete"
        );
        Ok(egress)
    }

    /// The store's client, entering Tor as `entry` says, before it contacts
    /// the network: the one already started there, woken with an empty
    /// keystore and an empty onion circuit pool, or a new one when the store
    /// is free. Each start isolates its circuits from earlier starts.
    fn claim(
        &self,
        state_dir: &std::path::Path,
        entry: &TorEntry,
        sealed: &RelayChoices,
    ) -> Result<Claimed, TorTransportError> {
        let mut started = self
            .started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let config = tor_config(state_dir, entry)?;
        if let Some(existing) = started.get_mut(state_dir) {
            let lease = existing.egress.lease.clone();
            let _ended = lease.end();
            existing.egress.stop_services();
            existing.egress.drain_writers();
            remove_transport_state(state_dir)?;
            // A key a withdrawn service stored after it was told to stop goes
            // before the next start hosts anything.
            empty_keystore(&existing.egress.client)?;
            // Onion circuits an earlier start built, the ones a stuck
            // publisher kept failing on among them, go too, as they would
            // with a new process. Arti hands out the pool only once the
            // client has bootstrapped; before that it has built none.
            if let Ok(pool) = existing.egress.client.hs_circ_pool() {
                pool.retire_all_circuits().map_err(|e| {
                    TorTransportError::Bootstrap(format!("onion circuit pool: {e}"))
                })?;
            }
            if existing.entry != *entry {
                existing
                    .egress
                    .client
                    .reconfigure(&config, tor_config::Reconfigure::AllOrNothing)
                    .map_err(|e| TorTransportError::Config(format!("reconfigure: {e}")))?;
                existing.entry = entry.clone();
            }
            existing.egress = TorEgress {
                isolation: CircuitIsolation::new(),
                lease: Arc::new(StartLease::default()),
                relays: existing.state.relay_choices(),
                ..existing.egress.clone()
            };
            return Ok(Claimed {
                egress: existing.egress.clone(),
            });
        }
        remove_transport_state(state_dir)?;
        let state = Arc::new(TorState::new(sealed.clone()));
        let client = tor_client_builder()
            .config(config)
            .state_store(state.clone())
            .create_unbootstrapped()
            .map_err(|e| TorTransportError::Bootstrap(format!("{e}")))?;
        let egress = TorEgress::from_client(client, state.relay_choices());
        started.insert(
            state_dir.to_owned(),
            Started {
                egress: egress.clone(),
                state,
                entry: entry.clone(),
            },
        );
        Ok(Claimed { egress })
    }

    /// Let the store's client rest while its vault is locked or offline,
    /// revoking ports immediately and withdrawing its services. Clear keys now
    /// and again after every key-writing task stops. The next start waits for
    /// that final clear before exposing any port.
    ///
    /// # Errors
    /// Propagates keystore and transport-state cleanup errors after revoking
    /// this start and withdrawing its services.
    pub fn rest(&self, state_dir: &std::path::Path) -> Result<(), TorTransportError> {
        let mut started = self
            .started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(existing) = started.get_mut(state_dir) else {
            return Ok(());
        };
        let lease = existing.egress.lease.clone();
        let _ended = lease.end();
        existing.egress.stop_services();
        existing.egress.drain_writers();
        existing
            .egress
            .client
            .set_dormant(arti_client::DormantMode::Soft);
        empty_keystore(&existing.egress.client)?;
        remove_transport_state(state_dir)
    }

    /// The store's client before it contacts the network, for offline tests.
    #[cfg(test)]
    async fn unbootstrapped(
        &self,
        state_dir: &std::path::Path,
        entry: &TorEntry,
    ) -> Result<TorEgress, TorTransportError> {
        self.claim(state_dir, entry, &RelayChoices::default())?
            .drained()
            .await
    }
}

/// A start that holds the store's client but cannot use it yet. Every
/// earlier start's key writers may still store a key, and the cleanup after
/// them empties the whole keystore; a start that hosted before then would
/// lose its service identity. Only [`Claimed::drained`] yields the egress.
struct Claimed {
    egress: TorEgress,
}

impl Claimed {
    /// This start's egress, once every earlier start's key writers have
    /// stopped and the keys they left are cleared, or `Stopped` when this
    /// start ends first.
    async fn drained(self) -> Result<TorEgress, TorTransportError> {
        self.egress
            .lease
            .until(self.egress.drained.clone())
            .await
            .map_err(|_| TorTransportError::Stopped)??;
        Ok(self.egress)
    }
}

impl TorEgress {
    fn from_client(
        client: Arc<TorClient<PreferredRuntime>>,
        relays: tokio::sync::watch::Receiver<RelayChoices>,
    ) -> Self {
        Self {
            client,
            isolation: CircuitIsolation::new(),
            runtime: tokio::runtime::Handle::current(),
            nicknames: Arc::new(AtomicU64::new(0)),
            services: Arc::default(),
            lease: Arc::new(StartLease::default()),
            writers: Arc::default(),
            drained: futures::future::ready(Ok(())).boxed().shared(),
            relays,
        }
    }

    fn track_writer(&self, writer: tor_hsservice::KeyWritersShutdown) {
        let mut writers = self
            .writers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        writers.retain(|writer| !writer.is_finished());
        writers.push(writer);
    }

    /// Called with the ended start's permit held, so no new writer can register.
    /// Chain cleanups: an overlapping rest/start cannot clear a newer start's keys.
    fn drain_writers(&mut self) {
        let writers = std::mem::take(
            &mut *self
                .writers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let previous = self.drained.clone();
        let client = self.client.clone();
        self.drained = async move {
            previous.await?;
            for writer in writers {
                writer.finished().await;
            }
            empty_keystore(&client)
        }
        .boxed()
        .shared();
        // Rest must complete cleanup even if nobody starts the vault again.
        let drain = self.drained.clone();
        self.runtime.spawn(async move {
            if let Err(error) = drain.await {
                tracing::warn!(%error, "Tor key cleanup failed");
            }
        });
    }

    /// The client's guard and vanguard choices, and each change Arti makes
    /// to them, for the vault to seal.
    #[must_use]
    pub fn relay_choices(&self) -> tokio::sync::watch::Receiver<RelayChoices> {
        self.relays.clone()
    }

    /// Present this device's discovery key for `peer`, so a service that
    /// restricts discovery to it can be found.
    fn present_discovery(
        &self,
        peer: OnionAddress,
        discovery: &DiscoverySecret,
    ) -> Result<(), TransportError> {
        let _live = self.lease.permit().map_err(|_| TransportError::Closed)?;
        let id = hsid(peer);
        let public = tor_hscrypto::pk::HsClientDescEncKey::from(
            tor_llcrypto::pk::curve25519::PublicKey::from(*discovery.public().as_bytes()),
        );
        match self.client.get_service_discovery_key(id) {
            Ok(Some(known)) if known == public => return Ok(()),
            Ok(Some(_)) => {
                self.client
                    .remove_service_discovery_key(arti_client::KeystoreSelector::Primary, id)
                    .map_err(|_| TransportError::PeerNotFound)?;
            }
            Ok(None) => {}
            Err(_) => return Err(TransportError::PeerNotFound),
        }
        let secret = tor_hscrypto::pk::HsClientDescEncSecretKey::from(
            tor_llcrypto::pk::curve25519::StaticSecret::from(*discovery.secret_bytes()),
        );
        self.client
            .insert_service_discovery_key(arti_client::KeystoreSelector::Primary, id, secret)
            .map(|_| ())
            .map_err(|_| TransportError::PeerNotFound)
    }
}

impl TorEgress {
    async fn connect_using(
        &self,
        destination: TorDestination,
        mut preferences: arti_client::StreamPrefs,
    ) -> Result<OutboundStream, EgressUnavailable> {
        let (host, port) = match destination {
            TorDestination::Member(member) => {
                (member.service().to_string(), member.port().number())
            }
            TorDestination::External(external) => (external.service().to_string(), external.port()),
        };
        preferences.set_isolation(self.isolation.token(&destination));
        // Arti owns the connection. Never resolve locally or retry with TCP.
        let stream = self
            .lease
            .until(
                self.client
                    .connect_with_prefs((host.as_str(), port.get()), &preferences),
            )
            .await?
            .map_err(|error| {
                // The category is a fieldless enum. The source error can carry
                // onion addresses and relay identities, so never log it here.
                tracing::debug!(
                    target: "vor_network",
                    kind = ?arti_client::HasKind::kind(&error),
                    "Tor connection attempt failed"
                );
                EgressUnavailable
            })?;
        Ok(Box::new(self.lease.stream(stream)?))
    }
}

#[async_trait]
impl TorEgressPort for TorEgress {
    async fn connect(
        &self,
        destination: TorDestination,
    ) -> Result<OutboundStream, EgressUnavailable> {
        let mut preferences = arti_client::StreamPrefs::new();
        preferences.disable_service_discovery_keys();
        self.connect_using(destination, preferences).await
    }
}

#[async_trait]
impl DialPort for TorEgress {
    async fn open(
        &self,
        peer: OnionAddress,
        port: ServicePort,
        discovery: crate::ClientDiscovery<'_>,
    ) -> Result<OutboundStream, TransportError> {
        let mut preferences = arti_client::StreamPrefs::new();
        match discovery {
            crate::ClientDiscovery::Restricted(key) => self.present_discovery(peer, key)?,
            crate::ClientDiscovery::Open => {
                // The preference survives any concurrent keystore mutation.
                let _live = self.lease.permit().map_err(|_| TransportError::Closed)?;
                preferences.disable_service_discovery_keys();
            }
        }
        self.connect_using(
            TorDestination::Member(MemberDestination::new(peer, port)),
            preferences,
        )
        .await
        .map_err(|_| TransportError::PeerNotFound)
    }

    /// This start ends when its client rests or a later start claims it,
    /// or when Arti ends its status events because the client stopped.
    async fn closed(&self) {
        let mut events = self.client.bootstrap_events();
        tokio::select! {
            biased;
            () = self.lease.closed() => {}
            () = async { while events.next().await.is_some() {} } => {}
        }
    }
}

/// A running service and its tasks, for as long as its `Hosted` lives.
struct Running(std::sync::Mutex<Option<RunningResources>>);
struct RunningResources {
    _service: Arc<tor_hsservice::RunningOnionService>,
    workers: Vec<tokio::task::JoinHandle<()>>,
}
impl Running {
    fn is_live(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }
    fn stop(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
}
impl Drop for RunningResources {
    fn drop(&mut self) {
        for worker in &self.workers {
            worker.abort();
        }
    }
}

/// An identity stays reserved until its running resources and every descriptor
/// upload end. A caller-retained handle whose start ended holds no resources.
struct ServiceInstance {
    service: std::sync::Weak<Running>,
    publication: Publications,
}

/// Every publisher that may still use this identity, including a defensive
/// mismatched launch colliding with an existing reservation. Never empty.
struct Publications {
    first: tor_hsservice::PublicationShutdown,
    remaining: Vec<tor_hsservice::PublicationShutdown>,
}
impl Publications {
    fn new(first: tor_hsservice::PublicationShutdown) -> Self {
        Self {
            first,
            remaining: Vec::new(),
        }
    }
    fn add(&mut self, publication: tor_hsservice::PublicationShutdown) {
        self.remaining.push(publication);
    }
    fn is_finished(&self) -> bool {
        self.first.is_finished()
            && self
                .remaining
                .iter()
                .all(tor_hsservice::PublicationShutdown::is_finished)
    }
}

fn reserve_identity(
    services: &mut std::collections::BTreeMap<OnionAddress, ServiceInstance>,
    address: OnionAddress,
    publication: tor_hsservice::PublicationShutdown,
) -> &mut ServiceInstance {
    match services.entry(address) {
        std::collections::btree_map::Entry::Occupied(occupied) => {
            let reserved = occupied.into_mut();
            reserved.publication.add(publication);
            reserved
        }
        std::collections::btree_map::Entry::Vacant(vacant) => vacant.insert(ServiceInstance {
            service: std::sync::Weak::new(),
            publication: Publications::new(publication),
        }),
    }
}

impl TorEgress {
    /// Called under the ended start's gate, before any client reset.
    fn stop_services(&self) {
        let services = self
            .services
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for instance in services.values() {
            if let Some(running) = instance.service.upgrade() {
                running.stop();
            }
        }
    }
}

/// Reserve immediately after launch, including defensive validation failures.
/// A mismatched service is dropped by the caller but its publisher may still
/// drain; neither its requested identity nor actual identity may relaunch yet.
fn reserve_publication<'a>(
    services: &'a mut std::collections::BTreeMap<OnionAddress, ServiceInstance>,
    requested: OnionAddress,
    service: &Arc<tor_hsservice::RunningOnionService>,
) -> Result<&'a mut ServiceInstance, HostError> {
    let publication = service.publication_shutdown();
    match service.onion_address() {
        Some(id) if id.as_ref() == requested.key() => {
            Ok(reserve_identity(services, requested, publication))
        }
        actual => {
            reserve_identity(services, requested, publication.clone());
            if let Some(address) = actual.and_then(|id| OnionAddress::try_from(*id.as_ref()).ok()) {
                reserve_identity(services, address, publication);
            }
            Err(HostError::IdentityMismatch)
        }
    }
}

impl OnionHostPort for TorEgress {
    fn host(
        &self,
        secret: &HostedKey,
        ports: Ports,
        discovery: &Discovery,
    ) -> Result<Hosted, HostError> {
        let _live = self.lease.permit().map_err(|_| HostError::Stopped)?;
        let mut services = self
            .services
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        services.retain(|_, instance| {
            instance
                .service
                .upgrade()
                .is_some_and(|running| running.is_live())
                || !instance.publication.is_finished()
        });
        if services.contains_key(&secret.address()) {
            return Err(HostError::AlreadyHosted);
        }
        let nickname = format!("s{}", self.nicknames.fetch_add(1, Ordering::SeqCst) + 1);
        let config = service_config(&nickname, discovery)?;
        let writers = tor_hsservice::KeyWriterScope::default();
        self.track_writer(writers.shutdown());
        let (service, requests) = self
            .client
            .launch_onion_service_with_hsid_tracked(config, hsid_keypair(secret)?, writers)
            .map_err(HostError::Tor)?
            .ok_or(HostError::Disabled)?;
        let reserved = reserve_publication(&mut services, secret.address(), &service)?;
        let status = service.status_events();
        let running = Arc::downgrade(&service);
        let lease = self.lease.clone();
        let (hosted, ingress) = Hosted::new(secret.address(), ports, (), move |discovery| {
            let _live = lease.permit().map_err(|_| HostError::Stopped)?;
            let Some(service) = running.upgrade() else {
                return Ok(());
            };
            service
                .reconfigure(
                    service_config(&nickname, discovery)?,
                    tor_config::Reconfigure::AllOrNothing,
                )
                .map_err(HostError::Reconfigure)
        });
        let ingress = Arc::new(ingress);
        let workers = vec![
            self.runtime.spawn(run_accept_loop(
                requests,
                ingress.clone(),
                self.lease.clone(),
            )),
            self.runtime
                .spawn(report_reach(status.map(|update| update.state()), ingress)),
        ];
        let running = Arc::new(Running(std::sync::Mutex::new(Some(RunningResources {
            _service: service,
            workers,
        }))));
        // The returned reservation is held through launch completion; it
        // cannot disappear or lose an earlier publication witness.
        reserved.service = Arc::downgrade(&running);
        Ok(hosted.keeping(running))
    }
}

/// Follow Arti's current reachability rather than latching its first success.
/// Startup's initial Shutdown is not a failure. Recovering and unreachable
/// states keep the publisher alive but clear readiness; a terminal state or
/// the end of the status stream fails the service.
async fn report_reach(
    mut states: impl futures::Stream<Item = tor_hsservice::status::State> + Unpin,
    ingress: Arc<Ingress>,
) {
    use tor_hsservice::status::State;
    let mut reached = false;
    while let Some(state) = states.next().await {
        match state {
            State::Running | State::DegradedReachable => {
                reached = true;
                ingress.reach(Reach::Reachable);
            }
            State::DegradedUnreachable | State::Recovering => ingress.reach(Reach::Recovering),
            State::Bootstrapping if reached => ingress.reach(Reach::Recovering),
            State::Bootstrapping => ingress.reach(Reach::Publishing),
            State::Broken => break,
            State::Shutdown if reached => break,
            _ => {}
        }
    }
    ingress.reach(Reach::Failed);
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum TorTransportError {
    /// This start ended while waiting for Tor.
    #[error("the Tor session ended")]
    Stopped,
    #[error("config: {0}")]
    Config(String),
    #[error("bootstrap: {0}")]
    Bootstrap(String),
    /// A pluggable transport's state directory could not be removed.
    #[error("a pluggable transport's state directory could not be removed")]
    TransportState,
    /// The client's in-memory keystore could not be listed or emptied.
    #[error("the Tor client's keystore could not be emptied")]
    Keystore,
}

/// Room in one port's queue for an arriving stream.
enum Permit {
    Sync(tokio::sync::mpsc::OwnedPermit<crate::Arrival>),
    Files(tokio::sync::mpsc::OwnedPermit<OutboundStream>),
}

/// Requests whose refusal is still being sent. A request beyond this is
/// dropped unanswered, which Arti closes.
const REFUSING: usize = crate::STREAM_CHANNEL_DEPTH;

/// Sort arriving streams by virtual port. A stream is accepted only once its
/// port's queue has room, so a full queue never accumulates accepted streams.
/// Each answer runs in its own task within one stall window, so one slow
/// rendezvous never holds up the others. Ends when the service stops.
async fn run_accept_loop(
    rend_requests: impl futures::Stream<Item = tor_hsservice::RendRequest> + Unpin,
    ingress: Arc<Ingress>,
    lease: Arc<StartLease>,
) {
    let refusing = Arc::new(tokio::sync::Semaphore::new(REFUSING));
    let mut streams = handle_rend_requests(rend_requests);
    let window = crate::StallRule::default();
    while let Some(req) = streams.next().await {
        let req: StreamRequest = req;
        let port = match req.request() {
            IncomingStreamRequest::Begin(begin) => ServicePort::from_number(begin.port().get()),
            _ => None,
        };
        let permit = match port {
            Some(ServicePort::Sync) => ingress.sync().map(Permit::Sync),
            Some(ServicePort::Files) => ingress.files().map(Permit::Files),
            None => None,
        };
        let Some(permit) = permit else {
            if let Ok(slot) = refusing.clone().try_acquire_owned() {
                let lease = lease.clone();
                tokio::spawn(async move {
                    let _ =
                        lease
                            .until(window.within_one_window(
                                req.reject(End::new_with_reason(EndReason::DONE)),
                            ))
                            .await;
                    drop(slot);
                });
            }
            continue;
        };
        // The permit bounds these tasks by the port's queue.
        let lease = lease.clone();
        tokio::spawn(async move {
            if let Ok(Ok(Ok(stream))) = lease
                .until(window.within_one_window(req.accept(Connected::new_empty())))
                .await
            {
                let Ok(stream) = lease.stream(stream) else {
                    return;
                };
                let stream: OutboundStream = Box::new(stream);
                match permit {
                    Permit::Sync(permit) => {
                        permit.send(crate::framing::arriving(stream));
                    }
                    Permit::Files(permit) => {
                        permit.send(stream);
                    }
                }
            }
        });
    }
}

/// One circuit scope for syncing with members' services, another for
/// external services, and a fresh one for every download: a holder that
/// tags streams by circuit cannot link a download to the authenticated
/// sync of the device that asked, since a download request names no
/// device.
#[derive(Clone)]
struct CircuitIsolation {
    member: arti_client::IsolationToken,
    external: arti_client::IsolationToken,
}
impl CircuitIsolation {
    fn new() -> Self {
        Self {
            member: arti_client::IsolationToken::new(),
            external: arti_client::IsolationToken::new(),
        }
    }
    fn token(&self, destination: &TorDestination) -> arti_client::IsolationToken {
        match destination {
            TorDestination::Member(member) => match member.port() {
                ServicePort::Sync => self.member,
                ServicePort::Files => arti_client::IsolationToken::new(),
            },
            TorDestination::External(_) => self.external,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Arti reports a new service as shut down until both of its halves
    /// start, then may pass through recovering states and flap after it was
    /// first reachable. Recovering clears reachability without killing the
    /// publisher; only a terminal state fails the service.
    #[tokio::test]
    async fn a_services_reachability_follows_tor_through_recovery() {
        use tor_hsservice::status::State;
        let (hosted, ingress) = Hosted::new(
            HostedKey::for_tests(&[3; 32]).address(),
            Ports::Sync,
            (),
            |_: &Discovery| Ok(()),
        );
        let ingress = Arc::new(ingress);
        let mut reach = hosted.reach();
        let (states, scripted) = futures::channel::mpsc::unbounded();
        let reporting = tokio::spawn(report_reach(scripted, ingress));
        for state in [State::Shutdown, State::Bootstrapping] {
            states.unbounded_send(state).unwrap();
            tokio::task::yield_now().await;
            assert_eq!(*reach.borrow_and_update(), Reach::Publishing, "{state:?}");
        }
        states.unbounded_send(State::DegradedReachable).unwrap();
        reach.changed().await.unwrap();
        assert_eq!(*reach.borrow_and_update(), Reach::Reachable);
        for state in [State::DegradedUnreachable, State::Recovering] {
            states.unbounded_send(state).unwrap();
            tokio::task::yield_now().await;
            assert_ne!(*reach.borrow_and_update(), Reach::Reachable, "{state:?}");
        }
        states.unbounded_send(State::Running).unwrap();
        tokio::task::yield_now().await;
        assert_eq!(*reach.borrow_and_update(), Reach::Reachable);
        states.unbounded_send(State::Broken).unwrap();
        reporting.await.unwrap();
        assert_eq!(*reach.borrow(), Reach::Failed);
    }

    /// A service that was reachable and shuts down has failed.
    #[tokio::test]
    async fn a_reachable_service_that_shuts_down_has_failed() {
        use tor_hsservice::status::State;
        let (hosted, ingress) = Hosted::new(
            HostedKey::for_tests(&[4; 32]).address(),
            Ports::Sync,
            (),
            |_: &Discovery| Ok(()),
        );
        let (states, scripted) = futures::channel::mpsc::unbounded();
        for state in [State::Shutdown, State::Running, State::Shutdown] {
            states.unbounded_send(state).unwrap();
        }
        report_reach(scripted, Arc::new(ingress)).await;
        assert_eq!(*hosted.reach().borrow(), Reach::Failed);
    }

    #[tokio::test]
    async fn the_runtime_selects_its_crypto_provider_before_initialization() {
        // Run this test alone in a fresh process: it must not depend on another
        // test installing a provider. Constructing the builder performs no I/O.
        let _builder = tor_client_builder();
        assert!(tokio_rustls::rustls::crypto::CryptoProvider::get_default().is_some());
    }

    #[tokio::test]
    async fn one_identity_cannot_run_under_two_service_nicknames() {
        let directory = tempfile::tempdir().unwrap();
        let clients = TorClients::default();
        let egress = clients
            .unbootstrapped(&tor_state_dir(directory.path()), &TorEntry::Direct)
            .await
            .unwrap();
        let key = HostedKey::for_tests(&[42; 32]);
        let first = egress.host(&key, Ports::Sync, &Discovery::Open).unwrap();
        let second = egress.clone().host(&key, Ports::Sync, &Discovery::Open);
        assert!(matches!(second, Err(HostError::AlreadyHosted)));
        drop(first);
    }

    #[tokio::test]
    async fn a_withdrawn_identity_waits_for_its_publisher_to_stop() {
        let directory = tempfile::tempdir().unwrap();
        let clients = TorClients::default();
        let egress = clients
            .unbootstrapped(&tor_state_dir(directory.path()), &TorEntry::Direct)
            .await
            .unwrap();
        let key = HostedKey::for_tests(&[43; 32]);
        let first = egress.host(&key, Ports::Sync, &Discovery::Open).unwrap();
        first.withdraw();
        // This thread has not polled Arti's shutdown yet.
        assert!(matches!(
            egress.host(&key, Ports::Sync, &Discovery::Open),
            Err(HostError::AlreadyHosted)
        ));
        // A publisher waiting for its first directory must also stop, so
        // going offline before bootstrap does not reserve the identity forever.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                tokio::task::yield_now().await;
                match egress.host(&key, Ports::Sync, &Discovery::Open) {
                    Ok(next) => break drop(next),
                    Err(HostError::AlreadyHosted) => {}
                    Err(error) => panic!("relaunch failed: {error}"),
                }
            }
        })
        .await
        .expect("the old publisher stopped without a directory");
    }

    /// An expanded onion secret is the identity Arti serves at its address.
    #[test]
    fn an_expanded_secret_becomes_the_same_hsid() {
        for seed in 0..32u8 {
            let secret = HostedKey::for_tests(&[seed; 32]);
            let keypair = hsid_keypair(&secret).unwrap();
            let id = tor_hscrypto::pk::HsId::from(tor_hscrypto::pk::HsIdKey::from(&keypair));
            assert_eq!(id.as_ref(), secret.address().key());
        }
    }

    /// The vault's own text form of an address is exactly the one Tor dials.
    #[test]
    fn onion_addresses_match_tor_in_both_directions() {
        use safelog::DisplayRedacted;
        for seed in 0..=u8::MAX {
            let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes();
            let address = OnionAddress::try_from(key).unwrap();
            let tor = tor_hscrypto::pk::HsId::from(key);
            assert_eq!(address.to_string(), tor.display_unredacted().to_string());
            let parsed: tor_hscrypto::pk::HsId = address.to_string().parse().unwrap();
            assert_eq!(parsed.as_ref(), address.key());
        }
    }

    /// Every state path a client takes offline, with bridges and without:
    /// starting, hosting two services, presenting a discovery key, resting,
    /// restarting and hosting again. Nothing Tor-related reaches the disk:
    /// the vault's state directory stays empty, not even a lock file.
    #[tokio::test]
    async fn nothing_tor_keeps_reaches_the_disk() {
        use crate::bridges::tests::{PLAIN, PROGRAMS};
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let clients = TorClients::default();
        let egress = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        let discovery = DiscoverySecret::from_seed(&[7; 32]);
        let hosted = [
            egress
                .host(
                    &HostedKey::for_tests(&[5; 32]),
                    Ports::SyncAndFiles,
                    &Discovery::Open,
                )
                .unwrap(),
            egress
                .host(
                    &HostedKey::for_tests(&[6; 32]),
                    Ports::Sync,
                    &Discovery::Restricted([discovery.public()].into()),
                )
                .unwrap(),
        ];
        egress
            .present_discovery(HostedKey::for_tests(&[9; 32]).address(), &discovery)
            .unwrap();
        drop(hosted);
        clients.rest(&tor).unwrap();
        let bridged = clients
            .unbootstrapped(&tor, &TorEntry::parse(PLAIN, PROGRAMS).unwrap())
            .await
            .unwrap();
        let again = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match bridged.host(
                    &HostedKey::for_tests(&[5; 32]),
                    Ports::Sync,
                    &Discovery::Open,
                ) {
                    Ok(hosted) => break hosted,
                    Err(HostError::AlreadyHosted) => tokio::task::yield_now().await,
                    Err(error) => panic!("hosting after restart failed: {error}"),
                }
            }
        })
        .await
        .expect("the previous publisher stopped");
        let left: Vec<_> = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(left.is_empty(), "Tor state on disk: {left:?}");
        drop(again);
    }

    /// A client the store first runs in this process starts from the relay
    /// choices the vault sealed; a later start of the same client keeps the
    /// client's own, which are at least as new.
    #[tokio::test]
    async fn a_new_client_starts_from_the_sealed_relay_choices() {
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let clients = TorClients::default();
        let sealed = RelayChoices::decode(br#"{"guards":"{}","vanguards":null}"#).unwrap();
        let first = clients
            .claim(&tor, &TorEntry::Direct, &sealed)
            .unwrap()
            .drained()
            .await
            .unwrap();
        assert_eq!(*first.relay_choices().borrow(), sealed);
        clients.rest(&tor).unwrap();
        let later = clients
            .claim(&tor, &TorEntry::Direct, &RelayChoices::default())
            .unwrap()
            .drained()
            .await
            .unwrap();
        assert_eq!(*later.relay_choices().borrow(), sealed);
    }

    /// Sealed choices Arti cannot read, as after an Arti upgrade changes
    /// their format, never keep Tor from starting: the client starts from
    /// fresh choices, and the next ones it makes replace the sealed ones.
    #[tokio::test]
    async fn sealed_relay_choices_arti_cannot_read_start_fresh_choices() {
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let clients = TorClients::default();
        let unreadable =
            RelayChoices::decode(br#"{"guards":"not an Arti record","vanguards":"[not either"}"#)
                .unwrap();
        let client = clients
            .claim(&tor, &TorEntry::Direct, &unreadable)
            .expect("Tor starts whatever the sealed choices hold")
            .egress;
        assert_eq!(*client.relay_choices().borrow(), RelayChoices::default());
    }

    /// Every start of a vault's network after the first gets the store's one
    /// client again, with circuits isolated from the earlier start, even while
    /// that start's service is still held.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restart_gets_the_one_client_of_its_store() {
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let clients = TorClients::default();
        let first = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        let held = first
            .host(
                &HostedKey::for_tests(&[4; 32]),
                Ports::Sync,
                &Discovery::Open,
            )
            .unwrap();
        let first_client = Arc::downgrade(&first.client);
        let first_isolation = first.isolation.clone();
        drop(first);
        let next = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        assert!(
            first_client
                .upgrade()
                .is_some_and(|client| Arc::ptr_eq(&client, &next.client)),
            "a restart started a second client in the store"
        );
        let member = TorDestination::Member(MemberDestination::new(
            vor_test_fixtures::onion_address(1),
            ServicePort::Sync,
        ));
        assert_ne!(
            first_isolation.token(&member),
            next.isolation.token(&member)
        );
        let hosted = next
            .host(
                &HostedKey::for_tests(&[5; 32]),
                Ports::Sync,
                &Discovery::Open,
            )
            .expect("a restart hosts beside a service still held");
        drop((held, hosted));
    }

    /// Saving bridges, or clearing them, switches the running client to the
    /// new entry instead of starting another one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_entry_reconfigures_the_stores_client() {
        use crate::bridges::tests::{PLAIN, PROGRAMS};
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let clients = TorClients::default();
        let bridges = TorEntry::parse(PLAIN, PROGRAMS).unwrap();
        let first = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        let through_bridges = clients.unbootstrapped(&tor, &bridges).await.unwrap();
        let direct = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        for egress in [&through_bridges, &direct] {
            assert!(Arc::ptr_eq(&first.client, &egress.client));
        }
    }

    /// Every entry in the client's in-memory keystore.
    fn keystore_entries(egress: &TorEgress) -> usize {
        egress.client.keymgr().unwrap().list().unwrap().len()
    }

    #[tokio::test]
    async fn retained_handles_cannot_host_dial_or_restore_keys_after_rest() {
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let clients = TorClients::default();
        let old = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        let key = HostedKey::for_tests(&[64; 32]);
        let held = old.host(&key, Ports::Sync, &Discovery::Open).unwrap();
        clients.rest(&tor).unwrap();
        assert!(matches!(
            old.host(&key, Ports::Sync, &Discovery::Open),
            Err(HostError::Stopped)
        ));
        assert!(matches!(
            held.rediscover(&Discovery::Open),
            Err(HostError::Stopped)
        ));
        let discovery = DiscoverySecret::from_seed(&[65; 32]);
        assert_eq!(
            old.present_discovery(key.address(), &discovery),
            Err(TransportError::Closed)
        );
        for credential in [
            crate::ClientDiscovery::Open,
            crate::ClientDiscovery::Restricted(&discovery),
        ] {
            assert!(matches!(
                old.open(key.address(), ServicePort::Sync, credential).await,
                Err(TransportError::Closed)
            ));
        }
        assert!(TorEgressPort::connect(
            &old,
            TorDestination::Member(MemberDestination::new(key.address(), ServicePort::Sync))
        )
        .await
        .is_err());
        assert_eq!(keystore_entries(&old), 0);
        let services = old.services.lock().unwrap();
        assert!(
            !services[&key.address()]
                .service
                .upgrade()
                .unwrap()
                .is_live(),
            "retained Hosted must not keep Tor publishing after rest"
        );
    }

    #[tokio::test]
    async fn reclaim_revokes_every_clone_before_new_start_can_host() {
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let clients = TorClients::default();
        let first = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        let clone = first.clone();
        let key = HostedKey::for_tests(&[66; 32]);
        let held = first.host(&key, Ports::Sync, &Discovery::Open).unwrap();
        let next = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        for stale in [&first, &clone] {
            assert!(matches!(
                stale.host(&key, Ports::Sync, &Discovery::Open),
                Err(HostError::Stopped)
            ));
        }
        assert!(matches!(
            held.rediscover(&Discovery::Open),
            Err(HostError::Stopped)
        ));
        assert!(next
            .host(
                &HostedKey::for_tests(&[67; 32]),
                Ports::Sync,
                &Discovery::Open
            )
            .is_ok());
    }

    #[tokio::test]
    async fn identity_mismatch_keeps_both_identities_reserved_until_publication_ends() {
        let directory = tempfile::tempdir().unwrap();
        let clients = TorClients::default();
        let egress = clients
            .unbootstrapped(&tor_state_dir(directory.path()), &TorEntry::Direct)
            .await
            .unwrap();
        let actual = HostedKey::for_tests(&[68; 32]);
        let requested = HostedKey::for_tests(&[69; 32]);
        let (service, requests) = egress
            .client
            .launch_onion_service_with_hsid(
                service_config("mismatch", &Discovery::Open).unwrap(),
                hsid_keypair(&actual).unwrap(),
            )
            .unwrap()
            .unwrap();
        {
            let mut services = egress.services.lock().unwrap();
            assert!(matches!(
                reserve_publication(&mut services, requested.address(), &service),
                Err(HostError::IdentityMismatch)
            ));
            assert!(!services[&requested.address()].publication.is_finished());
            assert!(!services[&actual.address()].publication.is_finished());
        }
        drop(requests);
        drop(service);
        // No reactor task has been polled since the service was dropped.
        for key in [&requested, &actual] {
            assert!(matches!(
                egress.host(key, Ports::Sync, &Discovery::Open),
                Err(HostError::AlreadyHosted)
            ));
        }
    }

    #[tokio::test]
    async fn a_mismatched_publisher_cannot_escape_an_existing_identity_reservation() {
        let directory = tempfile::tempdir().unwrap();
        let clients = TorClients::default();
        let egress = clients
            .unbootstrapped(&tor_state_dir(directory.path()), &TorEntry::Direct)
            .await
            .unwrap();
        let actual = HostedKey::for_tests(&[70; 32]);
        let requested = HostedKey::for_tests(&[71; 32]);
        let first = egress.host(&actual, Ports::Sync, &Discovery::Open).unwrap();
        let first_publication = egress.services.lock().unwrap()[&actual.address()]
            .publication
            .first
            .clone();
        // Bypass the adapter registry to exercise its defensive identity-mismatch
        // path: Arti has launched another publisher at the already reserved ID.
        let (second, requests) = egress
            .client
            .launch_onion_service_with_hsid(
                service_config("collision", &Discovery::Open).unwrap(),
                hsid_keypair(&actual).unwrap(),
            )
            .unwrap()
            .unwrap();
        {
            let mut services = egress.services.lock().unwrap();
            assert!(matches!(
                reserve_publication(&mut services, requested.address(), &second),
                Err(HostError::IdentityMismatch)
            ));
        }
        drop(first);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !first_publication.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("first publisher finishes while second stays alive");
        assert!(!second.publication_shutdown().is_finished());
        assert!(
            matches!(
                egress.host(&actual, Ports::Sync, &Discovery::Open),
                Err(HostError::AlreadyHosted)
            ),
            "finishing first publisher must not release the collision's identity"
        );
        drop(requests);
        drop(second);
    }

    /// A start of the store's client ends when a later start claims it or
    /// the client rests, and its network reports itself closed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_start_closes_when_the_next_claims_the_client_or_it_rests() {
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let clients = TorClients::default();
        let first = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        let second = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        DialPort::closed(&first).await;
        let open = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            DialPort::closed(&second),
        );
        assert!(open.await.is_err(), "the current start is still open");
        clients.rest(&tor).unwrap();
        DialPort::closed(&second).await;
    }

    /// Once a locked vault's services are withdrawn, its client's keystore
    /// holds no service identity, service key or discovery key, and the next
    /// start gets the same client back with an empty keystore.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resting_leaves_no_key_in_the_clients_keystore() {
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let clients = TorClients::default();
        let egress = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        let discovery = DiscoverySecret::from_seed(&[7; 32]);
        let hosted = [
            egress
                .host(
                    &HostedKey::for_tests(&[5; 32]),
                    Ports::SyncAndFiles,
                    &Discovery::Open,
                )
                .unwrap(),
            egress
                .host(
                    &HostedKey::for_tests(&[6; 32]),
                    Ports::Sync,
                    &Discovery::Restricted([discovery.public()].into()),
                )
                .unwrap(),
        ];
        egress
            .present_discovery(HostedKey::for_tests(&[9; 32]).address(), &discovery)
            .unwrap();
        assert!(
            keystore_entries(&egress) >= 3,
            "hosting and dialing hold keys"
        );
        drop(hosted);
        clients.rest(&tor).unwrap();
        assert_eq!(keystore_entries(&egress), 0, "a resting client holds keys");
        let next = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&egress.client, &next.client));
        assert_eq!(keystore_entries(&next), 0);
    }

    /// A pluggable transport's state directory goes when the vault's network
    /// starts and when it rests, so what a transport or an abrupt end left
    /// does not outlast the next start.
    #[tokio::test]
    async fn transport_state_goes_at_start_and_rest() {
        let directory = tempfile::tempdir().unwrap();
        let tor = tor_state_dir(directory.path());
        let leave = || {
            std::fs::create_dir_all(tor.join("pt_state").join("obfs4")).unwrap();
            std::fs::write(tor.join("pt_state").join("obfs4").join("left"), b"x").unwrap();
        };
        let clients = TorClients::default();
        leave();
        let _first = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        assert!(!tor.exists(), "a start keeps transport state");
        leave();
        clients.rest(&tor).unwrap();
        assert!(!tor.exists(), "a rest keeps transport state");
        leave();
        let _next = clients
            .unbootstrapped(&tor, &TorEntry::Direct)
            .await
            .unwrap();
        assert!(!tor.exists(), "a restart keeps transport state");
    }

    /// The stdio host hosts on its own command thread, which has no Tokio
    /// runtime entered.
    #[test]
    fn hosting_from_a_thread_without_a_runtime_serves_on_the_egress_runtime() {
        let directory = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let egress = runtime.block_on(async {
            TorClients::default()
                .unbootstrapped(&tor_state_dir(directory.path()), &TorEntry::Direct)
                .await
                .unwrap()
        });
        let secret = HostedKey::for_tests(&[9; 32]);
        let expected = secret.address();
        let hosted = std::thread::spawn(move || {
            egress
                .host(&secret, Ports::Sync, &Discovery::Open)
                .map(|hosted| hosted.address())
        })
        .join()
        .expect("hosting must not need the caller's runtime");
        assert_eq!(hosted.unwrap(), expected);
    }
}

#[cfg(test)]
mod publication_timing {
    use super::*;

    /// Measures, for a fresh service, when Arti's status changes (its Debug
    /// form names each component's state) against when another client first
    /// opens a stream to it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "publishes an onion service over public Tor and records timings"]
    async fn record_status_changes_against_the_first_dialable_moment() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("warn,tor_hsservice::publish=debug")
            .with_ansi(false)
            .try_init();
        let (owner_dir, dialer_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let clients = TorClients::default();
        let (owner_tor, dialer_tor) = (
            tor_state_dir(owner_dir.path()),
            tor_state_dir(dialer_dir.path()),
        );
        let unsealed = RelayChoices::default();
        let (owner, dialer) = tokio::try_join!(
            clients.bootstrap(&owner_tor, &TorEntry::Direct, &unsealed),
            clients.bootstrap(&dialer_tor, &TorEntry::Direct, &unsealed),
        )
        .unwrap();
        let secret = HostedKey::for_tests(&rand::random());
        let started = Instant::now();
        let (service, requests) = owner
            .client
            .launch_onion_service_with_hsid(
                service_config("s1", &Discovery::Open).unwrap(),
                hsid_keypair(&secret).unwrap(),
            )
            .unwrap()
            .unwrap();
        let (hosted, ingress) =
            Hosted::new(secret.address(), Ports::Sync, (), |_: &Discovery| Ok(()));
        let accepting = tokio::spawn(run_accept_loop(
            requests,
            Arc::new(ingress),
            owner.lease.clone(),
        ));
        let mut statuses = service.status_events();
        let recording = tokio::spawn(async move {
            while let Some(status) = statuses.next().await {
                eprintln!(
                    "TIMING status at {:>4} s: {:?} {status:?}",
                    started.elapsed().as_secs(),
                    status.state()
                );
            }
        });
        let destination =
            TorDestination::Member(MemberDestination::new(secret.address(), ServicePort::Sync));
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            let attempt = Instant::now();
            match dialer.connect(destination).await {
                Ok(_) => break,
                Err(_) => eprintln!(
                    "TIMING dial {attempts} failed at {} s after {} s",
                    started.elapsed().as_secs(),
                    attempt.elapsed().as_secs()
                ),
            }
        }
        eprintln!(
            "TIMING first dialable at {} s after {attempts} attempts",
            started.elapsed().as_secs()
        );
        // Keep recording until Arti reports the service fully running.
        let mut state = service.status_events();
        while !matches!(
            state.next().await.map(|status| status.state()),
            Some(tor_hsservice::status::State::Running) | None
        ) {}
        eprintln!("TIMING running at {} s", started.elapsed().as_secs());
        recording.abort();
        accepting.abort();
        drop(hosted);
    }
}

#[cfg(test)]
mod relay_choice_tests {
    use super::*;

    /// The relays named in Arti's guard record.
    fn guard_ids(choices: &RelayChoices) -> std::collections::BTreeSet<String> {
        fn ids(value: &serde_json::Value, found: &mut std::collections::BTreeSet<String>) {
            match value {
                serde_json::Value::Object(fields) => {
                    for (key, field) in fields {
                        if key == "id" {
                            found.insert(field.to_string());
                        } else {
                            ids(field, found);
                        }
                    }
                }
                serde_json::Value::Array(items) => items.iter().for_each(|item| ids(item, found)),
                _ => {}
            }
        }
        let mut found = std::collections::BTreeSet::new();
        if let Some(guards) = choices.guards() {
            ids(&serde_json::from_str(guards).unwrap(), &mut found);
        }
        found
    }

    /// Wait until Arti has chosen guards.
    async fn chosen(mut relays: tokio::sync::watch::Receiver<RelayChoices>) -> RelayChoices {
        relays
            .wait_for(|choices| choices.guards().is_some())
            .await
            .unwrap()
            .clone()
    }

    /// A device that restarts, here a fresh set of clients in a fresh
    /// directory given only the sealed choices, keeps the guards it chose.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "bootstraps two clients over public Tor"]
    async fn a_restart_keeps_the_same_guards() {
        let (first_dir, second_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let first = TorClients::default()
            .bootstrap(
                &tor_state_dir(first_dir.path()),
                &TorEntry::Direct,
                &RelayChoices::default(),
            )
            .await
            .unwrap();
        let sealed = RelayChoices::decode(&chosen(first.relay_choices()).await.encode()).unwrap();
        let before = guard_ids(&sealed);
        assert!(!before.is_empty());
        let second = TorClients::default()
            .bootstrap(
                &tor_state_dir(second_dir.path()),
                &TorEntry::Direct,
                &sealed,
            )
            .await
            .unwrap();
        // The second client's first own write of its guards, after it loaded
        // the sealed ones and saw the network.
        let mut relays = second.relay_choices();
        relays.mark_unchanged();
        relays.changed().await.unwrap();
        let after = guard_ids(&relays.borrow());
        assert!(before.is_subset(&after), "{before:?} became {after:?}");
    }
}

#[cfg(test)]
mod circuit_isolation_tests {
    use super::*;
    use crate::egress::{ExternalDestination, MemberDestination};

    /// The scope follows the destination's type: a member's sync port takes
    /// one, an external service at the very same onion address the other,
    /// and every file dial a fresh one.
    #[test]
    fn member_traffic_never_shares_a_circuit_with_an_external_service() {
        let service = vor_test_fixtures::onion_address(3);
        let sync = TorDestination::Member(MemberDestination::new(service, ServicePort::Sync));
        let files = TorDestination::Member(MemberDestination::new(service, ServicePort::Files));
        let external = TorDestination::External(ExternalDestination::onion(
            service,
            ServicePort::Sync.number(),
        ));
        let scopes = CircuitIsolation::new();
        let cloned = scopes.clone();
        let other = CircuitIsolation::new();
        for destination in [sync, external] {
            assert_eq!(scopes.token(&destination), cloned.token(&destination));
            assert_ne!(scopes.token(&destination), other.token(&destination));
        }
        assert_ne!(scopes.token(&sync), scopes.token(&external));
        for scope in [&scopes, &other] {
            assert_ne!(scope.token(&files), scope.token(&sync));
            assert_ne!(scope.token(&files), scope.token(&external));
        }
    }

    /// Every download dials on a circuit of its own, apart from the sync
    /// to the same member and from every other download.
    #[test]
    fn every_file_dial_isolates() {
        let service = vor_test_fixtures::onion_address(3);
        let files = TorDestination::Member(MemberDestination::new(service, ServicePort::Files));
        let scopes = CircuitIsolation::new();
        let tokens: std::collections::BTreeSet<_> = (0..8).map(|_| scopes.token(&files)).collect();
        assert_eq!(tokens.len(), 8);
    }
}

#[cfg(test)]
mod bridge_tests {
    use super::*;
    use crate::bridges::{tests::*, TorEntry};
    use tor_guardmgr::GuardMgrConfig;

    /// Configured bridges are the client's only way in: Arti then reaches
    /// relays through them alone and never through a direct guard.
    #[test]
    fn a_config_with_bridges_contains_them_and_uses_only_them() {
        let directory = tempfile::tempdir().unwrap();
        let entry = TorEntry::parse(&format!("{OBFS4}\n{SNOWFLAKE}\n{PLAIN}"), PROGRAMS).unwrap();
        let config = tor_config(directory.path(), &entry).unwrap();
        assert!(config.bridges_enabled());
        let built: &[tor_guardmgr::bridge::BridgeConfig] = config.as_ref();
        let expected: Vec<String> = [OBFS4, SNOWFLAKE, PLAIN]
            .iter()
            .map(|line| {
                line.parse::<arti_client::config::BridgeConfigBuilder>()
                    .unwrap()
                    .build()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(
            built.iter().map(ToString::to_string).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn a_direct_config_has_no_bridges() {
        let directory = tempfile::tempdir().unwrap();
        let config = tor_config(directory.path(), &TorEntry::Direct).unwrap();
        assert!(!config.bridges_enabled());
        let built: &[tor_guardmgr::bridge::BridgeConfig] = config.as_ref();
        assert_eq!(built.len(), 0);
    }
}

#[cfg(test)]
mod vanguard_tests {
    use super::*;

    /// Long-lived onion services and the circuits that reach them pin their
    /// middle hops, so an adversary cannot walk a service back to its guard.
    #[test]
    fn onion_circuits_use_full_vanguards() {
        let directory = tempfile::tempdir().unwrap();
        let config = tor_config(directory.path(), &crate::bridges::TorEntry::Direct).unwrap();
        let vanguards: &arti_client::config::vanguards::VanguardConfig = config.as_ref();
        assert_eq!(vanguards.mode(), tor_guardmgr::VanguardMode::Full);
    }

    /// Every hosted service asks its introduction points to pass on at most
    /// what a full vault of members pulling once per pace window sends, and
    /// asks for proof of work under load.
    #[test]
    fn every_service_limits_introductions_and_asks_for_proof_of_work() {
        let member = vor_crypto::onion::DiscoverySecret::from_seed(&[7; 32]).public();
        for discovery in [Discovery::Open, Discovery::Restricted([member].into())] {
            let config = service_config("s1", &discovery).unwrap();
            assert_eq!(
                config.rate_limit_at_intro(),
                &Some(tor_hsservice::config::TokenBucketConfig::new(7, 159))
            );
            assert!(config.enable_pow());
        }
    }
}
