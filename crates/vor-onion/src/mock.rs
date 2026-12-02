//! The simulated onion network: every simulated port of every device comes
//! from one `MockNetwork`, and every network fault is a rule on it.
//!
//! Each device is a numbered node. `host_port(node)` registers services at
//! their secrets' addresses, reachable after the configured publication
//! delay; `dial_port(node)` reaches the sync port of a service whose
//! discovery admits the caller; `egress(node)` reaches file ports. Every
//! connection is a pair of in-order byte links between the two nodes, and a
//! sync connection runs the production message framing over them, so
//! faults on bytes reach the stall rule exactly as Tor's do.
//!
//! Rules apply to [`Links`]: one or both directions between two nodes, for
//! sync traffic, file traffic, or both. A cut holds bytes until healed;
//! a delay holds each chunk for a seeded time while keeping stream order;
//! a throughput limit releases bytes cell by cell at a fixed rate in
//! controlled time; a break cuts a connection inside its next chunk, which is
//! how a reliable transport shows a lost or repeated cell; a sever closes the
//! connections open now. Nodes and services fail too: a host can refuse to
//! launch, a running service can fail after it published, and a node or the
//! whole network can die.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use rand::{Rng, RngExt, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use vor_crypto::onion::{Discovery, DiscoverySecret, HostedKey};
use vor_ids::OnionAddress;

use crate::egress::{EgressUnavailable, OutboundStream, TorDestination, TorEgressPort};
use crate::host::{DialPort, HostError, Hosted, Ingress, OnionHostPort, Ports, Reach};
use crate::{ServicePort, TransportError};

/// The bytes a throttled link releases at a time: one Tor cell's payload.
const CELL: usize = 498;
/// What a Tor stream lets its sender have in flight: 500 cells.
const STREAM_WINDOW: usize = 500 * CELL;
/// The most bytes a link reads in one chunk, and all a writer can hand it
/// before the link takes them: what the network has taken from a writer is
/// what it sent.
const CHUNK: usize = 1 << 12;
/// Bytes one direction of a link holds for its reader.
const LINK_BUFFER: usize = 1 << 14;
/// Chunks waiting inside one direction of a link, so that a held link takes
/// no more from its writer than a Tor stream window.
const IN_FLIGHT: usize = (STREAM_WINDOW - LINK_BUFFER - CHUNK) / CHUNK;

/// What a connection carries.
#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
pub enum Traffic {
    Sync,
    Files,
}

/// Which way a link carries a connection: from its dialer, or back to it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Flow {
    Call,
    Answer,
}

/// One direction of traffic between two nodes.
#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
struct Lane {
    from: u64,
    to: u64,
    traffic: Traffic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Directions {
    Both,
    Forward,
}

/// The links a rule applies to: one or both directions between two nodes,
/// for one kind of traffic or all of it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Links {
    a: u64,
    b: u64,
    directions: Directions,
    traffic: Option<Traffic>,
}

/// The start of a one-way [`Links`].
#[derive(Clone, Copy, Debug)]
pub struct From(u64);

impl From {
    #[must_use]
    pub const fn to(self, to: u64) -> Links {
        Links {
            a: self.0,
            b: to,
            directions: Directions::Forward,
            traffic: None,
        }
    }
}

impl Links {
    /// Both directions between `a` and `b`.
    #[must_use]
    pub const fn between(a: u64, b: u64) -> Self {
        Self {
            a,
            b,
            directions: Directions::Both,
            traffic: None,
        }
    }

    /// Traffic sent by `from` only.
    #[must_use]
    pub const fn from(from: u64) -> From {
        From(from)
    }

    /// Only sync connections.
    #[must_use]
    pub const fn sync(self) -> Self {
        Self {
            traffic: Some(Traffic::Sync),
            ..self
        }
    }

    /// Only file downloads.
    #[must_use]
    pub const fn files(self) -> Self {
        Self {
            traffic: Some(Traffic::Files),
            ..self
        }
    }

    fn lanes(self) -> Vec<Lane> {
        let pairs: &[(u64, u64)] = match self.directions {
            Directions::Both => &[(self.a, self.b), (self.b, self.a)],
            Directions::Forward => &[(self.a, self.b)],
        };
        let traffics: &[Traffic] = match &self.traffic {
            Some(traffic) => std::slice::from_ref(traffic),
            None => &[Traffic::Sync, Traffic::Files],
        };
        pairs
            .iter()
            .flat_map(|&(from, to)| {
                traffics
                    .iter()
                    .map(move |&traffic| Lane { from, to, traffic })
            })
            .collect()
    }
}

#[derive(Clone, Copy)]
struct DelayRange {
    min: Duration,
    max: Duration,
}

#[derive(Debug, thiserror::Error)]
#[error("minimum delay exceeds maximum delay")]
pub struct InvalidDelayRange;

struct Service {
    ingress: Arc<Ingress>,
    discovery: Discovery,
    /// When its descriptor is published and dialers can reach it.
    dialable: Instant,
    node: u64,
    /// Which launch of the address this is: its introduction points.
    launch: u64,
}

/// One open connection's link tasks, which closing it aborts.
struct Connection {
    near: u64,
    far: u64,
    traffic: Traffic,
    tasks: Vec<tokio::task::AbortHandle>,
}

impl Connection {
    fn joins(&self, lane: &Lane) -> bool {
        self.traffic == lane.traffic
            && ((self.near, self.far) == (lane.from, lane.to)
                || (self.far, self.near) == (lane.from, lane.to))
    }

    fn close(&self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[derive(Default)]
struct State {
    services: BTreeMap<OnionAddress, Service>,
    launches: u64,
    /// Each node's current life; ports made in an earlier life are dead.
    lives: BTreeMap<u64, watch::Sender<u64>>,
    /// Bytes each `(responder, dialer, traffic)` delivered to the dialer.
    answered: HashMap<(u64, u64, Traffic), u64>,
    /// Bytes each `(sender, receiver, traffic)` handed to the network.
    sent: HashMap<(u64, u64, Traffic), u64>,
    connections: Vec<Connection>,
    held: HashSet<Lane>,
    delays: HashMap<Lane, DelayRange>,
    throughput: HashMap<Lane, NonZeroU64>,
    /// When each lane finishes its queued transmissions.
    busy_until: HashMap<Lane, Instant>,
    /// Bytes each armed lane still carries before its connection is cut.
    breaking: HashMap<Lane, usize>,
    /// Bytes each armed lane still carries before it is held.
    holding: HashMap<Lane, usize>,
    /// Connections opened by each `(dialer, responder, traffic)`.
    opened: HashMap<(u64, u64, Traffic), usize>,
    refused: HashSet<Launches>,
    asked: Vec<(OnionAddress, Discovery)>,
}

impl State {
    fn life(&mut self, node: u64) -> &watch::Sender<u64> {
        self.lives
            .entry(node)
            .or_insert_with(|| watch::channel(0).0)
    }

    fn alive(&mut self, node: u64, life: u64) -> bool {
        *self.life(node).borrow() == life
    }

    fn close(&mut self, closes: impl Fn(&Connection) -> bool) {
        self.connections.retain(|connection| {
            let finished = connection
                .tasks
                .iter()
                .all(tokio::task::AbortHandle::is_finished);
            if !finished && closes(connection) {
                connection.close();
                return false;
            }
            !finished
        });
    }
}

/// Builds the one simulated network of a test.
pub struct MockNetworkBuilder {
    publication: Duration,
    status_lag: Duration,
    propagation: DelayRange,
    lookup: Duration,
    entropy: Box<dyn Rng + Send>,
}

impl MockNetworkBuilder {
    /// Services become reachable `publication` after they are hosted, as an
    /// onion descriptor does.
    #[must_use]
    pub fn publication(mut self, publication: Duration) -> Self {
        self.publication = publication;
        self
    }

    /// Services report themselves reachable `lag` after they become
    /// dialable, as Arti's status does.
    #[must_use]
    pub fn status_lag(mut self, lag: Duration) -> Self {
        self.status_lag = lag;
        self
    }

    /// Each launch becomes dialable a seeded time in `[min, max]` after it
    /// reports itself reachable, as a new onion descriptor spreads to the
    /// directories its dialers ask; until then dialing it fails.
    ///
    /// # Errors
    /// Returns `InvalidDelayRange` if `min` exceeds `max`.
    pub fn propagation(mut self, min: Duration, max: Duration) -> Result<Self, InvalidDelayRange> {
        if min > max {
            return Err(InvalidDelayRange);
        }
        self.propagation = DelayRange { min, max };
        Ok(self)
    }

    /// A dial finding no usable descriptor fails only `lookup` after it
    /// started, as a Tor client asks several directories before it gives up.
    #[must_use]
    pub fn missing_descriptor(mut self, lookup: Duration) -> Self {
        self.lookup = lookup;
        self
    }

    /// The entropy delays are drawn from.
    #[must_use]
    pub fn entropy(mut self, entropy: impl Rng + Send + 'static) -> Self {
        self.entropy = Box::new(entropy);
        self
    }

    #[must_use]
    pub fn build(self) -> Arc<MockNetwork> {
        Arc::new(MockNetwork {
            state: StdMutex::new(State::default()),
            entropy: StdMutex::new(self.entropy),
            publication: self.publication,
            status_lag: self.status_lag,
            propagation: self.propagation,
            lookup: self.lookup,
            changed: watch::channel(0).0,
        })
    }
}

/// One simulated network shared by every device of a test.
pub struct MockNetwork {
    state: StdMutex<State>,
    entropy: StdMutex<Box<dyn Rng + Send>>,
    publication: Duration,
    status_lag: Duration,
    propagation: DelayRange,
    lookup: Duration,
    /// Bumped on every rule change, so held links look again.
    changed: watch::Sender<u64>,
}

impl MockNetwork {
    #[must_use]
    pub fn builder() -> MockNetworkBuilder {
        MockNetworkBuilder {
            publication: Duration::ZERO,
            status_lag: Duration::ZERO,
            propagation: DelayRange {
                min: Duration::ZERO,
                max: Duration::ZERO,
            },
            lookup: Duration::ZERO,
            entropy: Box::new(rand::rngs::StdRng::seed_from_u64(0)),
        }
    }

    /// A network with no publication delay and no faults.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::builder().build()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn life(&self, node: u64) -> (u64, watch::Receiver<u64>) {
        let mut state = self.lock();
        let life = state.life(node);
        let current = *life.borrow();
        (current, life.subscribe())
    }

    fn rules_changed(&self) {
        self.changed
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// A host port that registers services as `node`.
    #[must_use]
    pub fn host_port(self: &Arc<Self>, node: u64) -> Arc<MockHost> {
        Arc::new(MockHost {
            port: self.port(node),
        })
    }

    /// A dial port for `node`.
    #[must_use]
    pub fn dial_port(self: &Arc<Self>, node: u64) -> Arc<MockDial> {
        Arc::new(MockDial {
            port: self.port(node),
        })
    }

    /// Streams from `node` to destinations outside the vault. The simulated
    /// network has none, so every one is unavailable.
    #[must_use]
    pub fn egress(self: &Arc<Self>, _node: u64) -> Arc<dyn TorEgressPort> {
        Arc::new(MockEgress)
    }

    fn port(self: &Arc<Self>, node: u64) -> Port {
        let (life, lives) = self.life(node);
        Port {
            network: self.clone(),
            node,
            life,
            lives,
        }
    }

    /// Every address hosted now, by anyone.
    #[must_use]
    pub fn hosted(&self) -> Vec<OnionAddress> {
        let mut hosted: Vec<_> = self.lock().services.keys().copied().collect();
        hosted.sort();
        hosted
    }

    /// Every address hosted by `node`, reachable or not.
    #[must_use]
    pub fn hosted_by(&self, node: u64) -> Vec<OnionAddress> {
        let mut hosted: Vec<_> = self
            .lock()
            .services
            .iter()
            .filter(|(_, service)| service.node == node)
            .map(|(address, _)| *address)
            .collect();
        hosted.sort();
        hosted
    }

    /// Hold bytes on `links` until they are healed.
    pub fn cut(&self, links: Links) {
        self.lock().held.extend(links.lanes());
        self.rules_changed();
    }

    /// Release bytes held on `links`, in order, and let them flow.
    pub fn heal(&self, links: Links) {
        let mut state = self.lock();
        for lane in links.lanes() {
            state.held.remove(&lane);
            state.holding.remove(&lane);
        }
        drop(state);
        self.rules_changed();
    }

    /// Hold each chunk on `links` for a uniformly drawn time in `[min, max]`.
    /// A stream keeps its order: a chunk never overtakes an earlier one.
    ///
    /// # Errors
    /// Returns `InvalidDelayRange` if `min` exceeds `max`; existing rules stay unchanged.
    pub fn delay(
        &self,
        links: Links,
        min: Duration,
        max: Duration,
    ) -> Result<(), InvalidDelayRange> {
        if min > max {
            return Err(InvalidDelayRange);
        }
        let mut state = self.lock();
        for lane in links.lanes() {
            state.delays.insert(lane, DelayRange { min, max });
        }
        Ok(())
    }

    /// Release bytes on each lane of `links` at `bytes_per_second`, one cell
    /// at a time, across all of the lane's connections.
    pub fn throttle(&self, links: Links, bytes_per_second: NonZeroU64) {
        let mut state = self.lock();
        for lane in links.lanes() {
            state.throughput.insert(lane, bytes_per_second);
        }
    }

    /// The connections carrying bytes on `links` next deliver `bytes` more
    /// on each lane, and are cut the moment they have more to carry. This is
    /// how a reliable transport shows a lost or repeated cell: the receiver
    /// sees part of a frame, then the whole connection closes.
    pub fn break_after(&self, links: Links, bytes: usize) {
        let mut state = self.lock();
        for lane in links.lanes() {
            state.breaking.insert(lane, bytes);
        }
    }

    /// Each lane of `links` carries `bytes` more, then holds everything after
    /// them as a cut does, until healed: a transfer stopped mid-stream.
    pub fn cut_after(&self, links: Links, bytes: usize) {
        let mut state = self.lock();
        for lane in links.lanes() {
            state.holding.insert(lane, bytes);
        }
    }

    /// How many connections `dialer` has opened to `responder` for `traffic`.
    #[must_use]
    pub fn opened(&self, dialer: u64, responder: u64, traffic: Traffic) -> usize {
        self.lock()
            .opened
            .get(&(dialer, responder, traffic))
            .copied()
            .unwrap_or(0)
    }

    /// Close every connection open on `links` now, losing the bytes they
    /// hold. Later connections are unaffected.
    pub fn sever(&self, links: Links) {
        let lanes = links.lanes();
        self.lock()
            .close(|connection| lanes.iter().any(|lane| connection.joins(lane)));
    }

    /// Make `launches` fail until [`Self::admit`].
    pub fn refuse(&self, launches: Launches) {
        self.lock().refused.insert(launches);
    }

    pub fn admit(&self, launches: Launches) {
        self.lock().refused.remove(&launches);
    }

    /// The service at `address` stops working after it published: it reports
    /// failure and nobody reaches it until it is launched again.
    pub fn fail_service(&self, address: OnionAddress) {
        if let Some(service) = self.lock().services.remove(&address) {
            service.ingress.reach(Reach::Failed);
        }
    }

    /// Report publication recovery even though existing descriptors still let
    /// members reach the service. Directory status can lag successful traffic.
    pub fn lag_service_recovery(&self, address: OnionAddress) {
        if let Some(service) = self.lock().services.get(&address) {
            service.ingress.reach(Reach::Recovering);
        }
    }

    /// Temporarily lose reachability while the same publisher repairs itself.
    pub fn recover_service(&self, address: OnionAddress, duration: Duration) {
        if let Some(service) = self.lock().services.get_mut(&address) {
            service.dialable = Instant::now() + duration;
            service.ingress.reach(Reach::Recovering);
            let ingress = service.ingress.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = tokio::time::sleep(duration) => ingress.reach(Reach::Reachable),
                    () = ingress.withdrawn() => {}
                }
            });
        }
    }

    /// `node` dies: its services fail, its connections close, and every port
    /// made for it so far reports its network closed. Ports made afterwards
    /// belong to the restarted node.
    pub fn kill(&self, node: u64) {
        let mut state = self.lock();
        let failed: Vec<_> = state
            .services
            .iter()
            .filter(|(_, service)| service.node == node)
            .map(|(address, _)| *address)
            .collect();
        for address in failed {
            if let Some(service) = state.services.remove(&address) {
                service.ingress.reach(Reach::Failed);
            }
        }
        state.close(|connection| connection.near == node || connection.far == node);
        state
            .life(node)
            .send_modify(|life| *life = life.wrapping_add(1));
    }

    /// Every node dies at once.
    pub fn kill_all(&self) {
        let nodes: Vec<u64> = self.lock().lives.keys().copied().collect();
        for node in nodes {
            self.kill(node);
        }
    }

    /// Remove every link rule and host refusal. Open connections keep their
    /// queued bytes, which now flow.
    pub fn heal_all(&self) {
        let mut state = self.lock();
        state.held.clear();
        state.delays.clear();
        state.throughput.clear();
        state.busy_until.clear();
        state.breaking.clear();
        state.holding.clear();
        state.refused.clear();
        drop(state);
        self.rules_changed();
    }

    fn sample_delay(&self, lane: Lane) -> Duration {
        let Some(range) = self.lock().delays.get(&lane).copied() else {
            return Duration::ZERO;
        };
        self.draw(range)
    }

    /// A seeded time in `range`.
    fn draw(&self, range: DelayRange) -> Duration {
        if range.min == range.max {
            return range.min;
        }
        let nanos = self
            .entropy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .random_range(range.min.as_nanos()..=range.max.as_nanos());
        duration_from_nanos(nanos)
    }

    /// Wait while `lane` is cut.
    async fn released(&self, lane: Lane) {
        let mut changed = self.changed.subscribe();
        while self.lock().held.contains(&lane) {
            if changed.changed().await.is_err() {
                return;
            }
        }
    }

    /// Reserve `lane` for `bytes` and return when they have crossed.
    fn transmit(&self, lane: Lane, bytes: usize) -> Option<Instant> {
        let mut state = self.lock();
        let rate = *state.throughput.get(&lane)?;
        let nanos = (bytes as u128 * 1_000_000_000).div_ceil(u128::from(rate.get()));
        let now = Instant::now();
        let start = state
            .busy_until
            .get(&lane)
            .copied()
            .map_or(now, |busy| busy.max(now));
        let done = start + duration_from_nanos(nanos);
        state.busy_until.insert(lane, done);
        Some(done)
    }

    /// Every byte `responder` has delivered to `dialer` on `traffic`
    /// connections `dialer` opened.
    #[must_use]
    pub fn answered(&self, responder: u64, dialer: u64, traffic: Traffic) -> u64 {
        self.lock()
            .answered
            .get(&(responder, dialer, traffic))
            .copied()
            .unwrap_or(0)
    }

    /// Every byte `sender` has handed the network for `receiver` on
    /// `traffic`, delivered or still in flight.
    #[must_use]
    pub fn sent(&self, sender: u64, receiver: u64, traffic: Traffic) -> u64 {
        self.lock()
            .sent
            .get(&(sender, receiver, traffic))
            .copied()
            .unwrap_or(0)
    }

    fn taken(&self, lane: Lane, bytes: usize) {
        *self
            .lock()
            .sent
            .entry((lane.from, lane.to, lane.traffic))
            .or_default() += bytes as u64;
    }

    fn delivered(&self, lane: Lane, flow: Flow, bytes: usize) {
        if flow == Flow::Answer {
            *self
                .lock()
                .answered
                .entry((lane.from, lane.to, lane.traffic))
                .or_default() += bytes as u64;
        }
    }

    fn throttled(&self, lane: Lane) -> bool {
        self.lock().throughput.contains_key(&lane)
    }

    /// How much of a `len`-byte piece `lane` may deliver before it is held,
    /// if it is armed to be held within it; the lane is then cut.
    fn take_hold(&self, lane: Lane, len: usize) -> Option<usize> {
        let mut state = self.lock();
        let left = state.holding.get_mut(&lane)?;
        if len <= *left {
            *left -= len;
            return None;
        }
        let allowed = *left;
        state.holding.remove(&lane);
        state.held.insert(lane);
        Some(allowed)
    }

    /// How much of a `len`-byte piece `lane` may deliver before its
    /// connection is cut, if it is armed to break within it.
    fn take_break(&self, lane: Lane, len: usize) -> Option<usize> {
        let mut state = self.lock();
        let left = state.breaking.get_mut(&lane)?;
        if len <= *left {
            *left -= len;
            return None;
        }
        let allowed = *left;
        state.breaking.remove(&lane);
        Some(allowed)
    }

    /// A connection from `near` to `far`: the near and far byte ends.
    fn connect(self: &Arc<Self>, near: u64, far: u64, traffic: Traffic) -> (End, End) {
        let (near_writer, outbound) = tokio::io::duplex(CHUNK);
        let (inbound, far_reader) = tokio::io::duplex(LINK_BUFFER);
        let (far_writer, returning) = tokio::io::duplex(CHUNK);
        let (returned, near_reader) = tokio::io::duplex(LINK_BUFFER);
        let forward = Lane {
            from: near,
            to: far,
            traffic,
        };
        let backward = Lane {
            from: far,
            to: near,
            traffic,
        };
        let cut = watch::channel(false).0;
        let tasks = vec![
            tokio::spawn(carry(
                self.clone(),
                forward,
                Flow::Call,
                cut.clone(),
                outbound,
                inbound,
            ))
            .abort_handle(),
            tokio::spawn(carry(
                self.clone(),
                backward,
                Flow::Answer,
                cut,
                returning,
                returned,
            ))
            .abort_handle(),
        ];
        let mut state = self.lock();
        state.close(|_| false);
        *state.opened.entry((near, far, traffic)).or_default() += 1;
        state.connections.push(Connection {
            near,
            far,
            traffic,
            tasks,
        });
        (
            End {
                read: near_reader,
                write: near_writer,
            },
            End {
                read: far_reader,
                write: far_writer,
            },
        )
    }

    /// The descriptor of the service at `address`, if it is published and
    /// its discovery admits `discovery`.
    ///
    /// # Errors
    /// Returns `PeerNotFound` if the service is absent, its descriptor has not
    /// propagated yet, or its discovery policy refuses the supplied key.
    pub fn descriptor(
        &self,
        address: OnionAddress,
        discovery: &DiscoverySecret,
    ) -> Result<MockDescriptor, TransportError> {
        self.descriptor_for(address, crate::ClientDiscovery::Restricted(discovery))
    }

    fn descriptor_for(
        &self,
        address: OnionAddress,
        discovery: crate::ClientDiscovery<'_>,
    ) -> Result<MockDescriptor, TransportError> {
        let state = self.lock();
        let service = state
            .services
            .get(&address)
            .filter(|service| Instant::now() >= service.dialable)
            .filter(|service| discovery.admitted_by(&service.discovery))
            .ok_or(TransportError::PeerNotFound)?;
        Ok(MockDescriptor {
            address,
            launch: service.launch,
        })
    }

    /// Open a stream from `node` to `port` of the launch `descriptor` names,
    /// if it still runs and answers that port.
    ///
    /// # Errors
    /// Returns `PeerNotFound` if the named launch no longer exists, the port
    /// is unavailable, or its arrival queue has no room.
    pub fn introduce(
        self: &Arc<Self>,
        node: u64,
        descriptor: &MockDescriptor,
        port: ServicePort,
    ) -> Result<OutboundStream, TransportError> {
        let state = self.lock();
        let service = state
            .services
            .get(&descriptor.address)
            .filter(|service| service.launch == descriptor.launch)
            .ok_or(TransportError::PeerNotFound)?;
        let host = service.node;
        match port {
            ServicePort::Sync => {
                let permit = service.ingress.sync().ok_or(TransportError::PeerNotFound)?;
                drop(state);
                let (near, far) = self.connect(node, host, Traffic::Sync);
                permit.send(far.arriving());
                Ok(near.bytes())
            }
            ServicePort::Files => {
                let permit = service
                    .ingress
                    .files()
                    .ok_or(TransportError::PeerNotFound)?;
                drop(state);
                let (near, far) = self.connect(node, host, Traffic::Files);
                permit.send(far.bytes());
                Ok(near.bytes())
            }
        }
    }

    /// Who may discover the service at `address` now, as its descriptor
    /// lists them.
    #[must_use]
    pub fn discovery(&self, address: OnionAddress) -> Option<Discovery> {
        self.lock()
            .services
            .get(&address)
            .map(|service| service.discovery.clone())
    }

    /// Every launch asked of this network so far, refused ones included, in
    /// order: the address and the discovery it was asked with.
    #[must_use]
    pub fn launches(&self) -> Vec<(OnionAddress, Discovery)> {
        self.lock().asked.clone()
    }
}

/// What a dialer learns from a service's descriptor: how to introduce
/// itself to one launch of the service. A relaunch at the same address has
/// fresh introduction points, so an older descriptor reaches nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MockDescriptor {
    address: OnionAddress,
    launch: u64,
}

/// Which launches a host refuses.
#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
pub enum Launches {
    /// Every launch on one node.
    On(u64),
    /// Every launch of one address.
    At(OnionAddress),
}

/// The text of a refused launch, which names a local path as Arti's
/// errors do, so tests can check it never reaches a log.
pub const REFUSED_LAUNCH: &str = "/mock-private/tor/state/hss/s1: launch refused";

fn duration_from_nanos(nanos: u128) -> Duration {
    Duration::new(
        u64::try_from(nanos / 1_000_000_000).unwrap_or(u64::MAX),
        u32::try_from(nanos % 1_000_000_000).unwrap_or(0),
    )
}

/// One end of a connection's byte links.
struct End {
    read: DuplexStream,
    write: DuplexStream,
}

impl End {
    fn arriving(self) -> crate::Arrival {
        crate::framing::arriving(self.bytes())
    }

    fn bytes(self) -> OutboundStream {
        Box::new(tokio::io::join(self.read, self.write))
    }
}

/// Carry one direction of a connection under `lane`'s rules: chunks queue
/// with their release time as they are written, and leave in order.
async fn carry(
    network: Arc<MockNetwork>,
    lane: Lane,
    flow: Flow,
    cut: watch::Sender<bool>,
    mut input: DuplexStream,
    mut output: DuplexStream,
) {
    let (queued, mut queue) = mpsc::channel::<(Vec<u8>, Instant)>(IN_FLIGHT);
    let sampler = network.clone();
    let reading = async move {
        let mut last = Instant::now();
        loop {
            let mut chunk = vec![0; CHUNK];
            match input.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(read) => {
                    chunk.truncate(read);
                    sampler.taken(lane, read);
                }
            }
            last = last.max(Instant::now() + sampler.sample_delay(lane));
            if queued.send((chunk, last)).await.is_err() {
                return;
            }
        }
    };
    let delivering = async {
        while let Some((chunk, due)) = queue.recv().await {
            network.released(lane).await;
            if due > Instant::now() {
                tokio::time::sleep_until(due).await;
            }
            let cell = if network.throttled(lane) { CELL } else { CHUNK };
            let mut pieces: std::collections::VecDeque<&[u8]> = chunk.chunks(cell).collect();
            while let Some(mut piece) = pieces.pop_front() {
                network.released(lane).await;
                if let Some(allowed) = network.take_hold(lane, piece.len()) {
                    let (now, later) = piece.split_at(allowed);
                    pieces.push_front(later);
                    piece = now;
                }
                if let Some(allowed) = network.take_break(lane, piece.len()) {
                    let part = &piece[..allowed];
                    if output.write_all(part).await.is_ok() {
                        network.delivered(lane, flow, part.len());
                    }
                    cut.send_replace(true);
                    return;
                }
                if let Some(arrival) = network.transmit(lane, piece.len()) {
                    tokio::time::sleep_until(arrival).await;
                }
                if output.write_all(piece).await.is_err() {
                    return;
                }
                network.delivered(lane, flow, piece.len());
            }
        }
        let _ = output.shutdown().await;
    };
    // Reading ends at the writer's end of stream, which closes the queue,
    // and delivering then drains it. A delivery that ends early ends the
    // connection's direction at once.
    let mut broken = cut.subscribe();
    let carried = async {
        tokio::pin!(delivering);
        tokio::select! {
            biased;
            () = &mut delivering => return,
            () = reading => {}
        }
        delivering.await;
    };
    // A break in either direction cuts the whole connection.
    tokio::select! {
        biased;
        () = carried => {}
        _ = broken.wait_for(|broken| *broken) => {}
    }
}

/// What every port of one node holds: the network and the node's life the
/// port was made in.
struct Port {
    network: Arc<MockNetwork>,
    node: u64,
    life: u64,
    lives: watch::Receiver<u64>,
}

impl Port {
    fn alive(&self) -> bool {
        self.network.lock().alive(self.node, self.life)
    }

    async fn closed(&self) {
        let mut lives = self.lives.clone();
        let _ = lives.wait_for(|life| *life != self.life).await;
    }
}

/// Unregisters a mock service when its `Hosted` is dropped.
struct Registration {
    network: Arc<MockNetwork>,
    address: OnionAddress,
    launch: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut state = self.network.lock();
        if state
            .services
            .get(&self.address)
            .is_some_and(|service| service.launch == self.launch)
        {
            state.services.remove(&self.address);
        }
    }
}

pub struct MockHost {
    port: Port,
}

impl OnionHostPort for MockHost {
    fn host(
        &self,
        secret: &HostedKey,
        ports: Ports,
        discovery: &Discovery,
    ) -> Result<Hosted, HostError> {
        let network = &self.port.network;
        let address = secret.address();
        let mut state = network.lock();
        if !state.alive(self.port.node, self.port.life) {
            return Err(HostError::Stopped);
        }
        state.asked.push((address, discovery.clone()));
        if state.refused.contains(&Launches::On(self.port.node))
            || state.refused.contains(&Launches::At(address))
        {
            return Err(HostError::Io(std::io::Error::other(REFUSED_LAUNCH)));
        }
        if state.services.contains_key(&address) {
            return Err(HostError::AlreadyHosted);
        }
        let launch = state.launches;
        state.launches = state.launches.wrapping_add(1);
        let rediscovered = network.clone();
        let (hosted, ingress) = Hosted::new(
            address,
            ports,
            Registration {
                network: network.clone(),
                address,
                launch,
            },
            move |discovery: &Discovery| {
                if let Some(service) = rediscovered
                    .lock()
                    .services
                    .get_mut(&address)
                    .filter(|service| service.launch == launch)
                {
                    service.discovery = discovery.clone();
                }
                Ok(())
            },
        );
        let ingress = Arc::new(ingress);
        let reported = network.publication + network.status_lag;
        if reported.is_zero() {
            ingress.reach(Reach::Reachable);
        } else {
            let publishing = ingress.clone();
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    () = tokio::time::sleep(reported) => publishing.reach(Reach::Reachable),
                    () = publishing.withdrawn() => {}
                }
            });
        }
        state.services.insert(
            address,
            Service {
                ingress,
                discovery: discovery.clone(),
                dialable: Instant::now() + network.publication + network.draw(network.propagation),
                node: self.port.node,
                launch,
            },
        );
        Ok(hosted)
    }
}

pub struct MockDial {
    port: Port,
}

#[async_trait]
impl DialPort for MockDial {
    async fn open(
        &self,
        peer: OnionAddress,
        port: ServicePort,
        discovery: crate::ClientDiscovery<'_>,
    ) -> Result<OutboundStream, TransportError> {
        if !self.port.alive() {
            return Err(TransportError::PeerNotFound);
        }
        let network = &self.port.network;
        match network.descriptor_for(peer, discovery) {
            Ok(descriptor) => network.introduce(self.port.node, &descriptor, port),
            Err(error) => {
                tokio::time::sleep(network.lookup).await;
                Err(error)
            }
        }
    }

    async fn closed(&self) {
        self.port.closed().await;
    }
}

/// The simulated network's way out, which leads nowhere.
struct MockEgress;

#[async_trait]
impl TorEgressPort for MockEgress {
    async fn connect(
        &self,
        _destination: TorDestination,
    ) -> Result<OutboundStream, EgressUnavailable> {
        Err(EgressUnavailable)
    }
}
