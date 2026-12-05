//! The sync world: real engines, MLS, Noise, durable stores, service sets,
//! listeners and pull goals on one paused current-thread runtime, over the
//! simulated network. A seeded schedule writes, starts Sync, moves time,
//! skews clocks, cuts, slows, breaks and severs links, fails services,
//! refuses launches, kills and restarts devices, removes a member and admits
//! joiners through invitations. Then everything heals and every member runs
//! Sync until it finishes.
//!
//! Each device's provider clock moves only with `tokio::time`, a second at a
//! time, so the two agree whenever a step ends, apart from a device's skew.
//!
//! After every step: no goal ends in an error, no device that applied a
//! removal sends the removed device anything more, every Sync goal dials one
//! peer at a time and nothing once it ended, and a goal that completed made
//! no attempt after its last needed exchange. After the final heal:
//! every goal finishes, every current member holds every current member's
//! entries at the owner's epoch, and every running device hosts exactly
//! its plan.
//! Failures shrink to regressions under `tests/regressions/`.
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    sync::{Mutex, Notify},
    task::JoinHandle,
};
use vor_core::{vault::EntryValue, EpochId};
use vor_crypto::pairing::{DispatchWindow, JoinAttempt};
use vor_gossip::{
    goal::{self, GoalEnd, Target},
    listen,
    services::{run as reconcile, ServiceSet},
    Capacities,
};
use vor_ids::{DeviceKey, GroupId};
use vor_onion::{Launches, Links, MockNetwork, Reconnect, StallRule, Traffic};
use vor_sim::{regression::Regressions, replay, run, Clock, Seed, StateDigest};
use vor_test_fixtures::{connect, test_master_key_arc, RevealAllForTest};
use vor_vault::local::LocalVault;

const WORLD: &str = "sync";
const FOUNDERS: usize = 4;
const MOST_DEVICES: u8 = 6;
#[path = "support/stall.rs"]
mod stall;
use stall::STALL;
/// The furthest any device's clock strays: members whose clocks are hours
/// apart still sync.
const MOST_SKEW: i64 = 6 * 3600;
/// The longest the final heal waits for every goal, in virtual time.
const SETTLE: Duration = Duration::from_hours(6);

/// One scheduled decision.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
enum Action {
    /// Move every clock and `tokio::time` forward together.
    Advance {
        seconds: u16,
    },
    /// Move one device's clock alone.
    Skew {
        device: u8,
        seconds: i16,
    },
    Write {
        device: u8,
        bytes: u16,
    },
    /// Press Sync: one goal, which completes once it exchanged with two
    /// distinct peers, or with every other member when there are fewer.
    Sync {
        device: u8,
    },
    Cut {
        a: u8,
        b: u8,
    },
    CutOneWay {
        from: u8,
        to: u8,
    },
    Heal {
        a: u8,
        b: u8,
    },
    Sever {
        a: u8,
        b: u8,
    },
    Delay {
        a: u8,
        b: u8,
        millis: u32,
    },
    Throttle {
        a: u8,
        b: u8,
        bytes_per_second: u32,
    },
    /// Cut the next connection between them after `bytes` more cross.
    Break {
        a: u8,
        b: u8,
        bytes: u16,
    },
    /// Cut only file traffic between them.
    EgressCut {
        a: u8,
        b: u8,
    },
    /// The device's current service fails after it published.
    KillService {
        device: u8,
    },
    /// The device's host refuses every launch until the final heal.
    RefuseHost {
        device: u8,
    },
    /// The device's process dies, and restarts from its store.
    Restart {
        device: u8,
    },
    /// The owner removes a member.
    Remove {
        device: u8,
    },
    /// A new device joins through a fresh invitation of the owner's.
    Join,
    /// Heal every fault and run Sync everywhere until it finishes.
    Settle,
}

/// An invariant identity and its witness.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Violation {
    GoalFailed {
        device: usize,
    },
    SentToRemoved {
        sender: usize,
        removed: usize,
    },
    Unsettled {
        device: usize,
    },
    /// Every goal finished, and the members still differ.
    NotConverged,
    Diverged {
        device: usize,
    },
    NotPlanned {
        device: usize,
    },
    /// One Sync goal had two dials in flight at once.
    OverlappingDials {
        device: usize,
    },
    /// A Sync goal dialed after it ended.
    DialedAfterGoal {
        device: usize,
    },
    /// A Sync goal attempted more after it had its two completed exchanges.
    GoalOverran {
        device: usize,
    },
}

/// Whether a goal that ended `round` stopped at its last needed exchange:
/// at most two completed, and a complete goal's last attempt completed.
fn kept_its_goal(round: &goal::RoundOutcome) -> bool {
    let (attempts, complete) = match round {
        goal::RoundOutcome::NoPeer => return true,
        goal::RoundOutcome::Complete(attempts) => (attempts, true),
        goal::RoundOutcome::Partial(attempts) | goal::RoundOutcome::Unreached(attempts) => {
            (attempts, false)
        }
    };
    let finished = attempts
        .iter()
        .filter(|(_, end)| *end == goal::PeerEnd::Finished)
        .count();
    let last = attempts.iter().last().map(|(_, end)| *end);
    finished <= vor_overlay::PEERS && (!complete || last == Some(goal::PeerEnd::Finished))
}

/// One Sync goal's dial port, watched by the oracle: every dial it makes,
/// how many are in flight, and whether its goal ended.
struct Watched {
    port: Arc<dyn vor_onion::DialPort>,
    in_flight: std::sync::atomic::AtomicUsize,
    overlapped: std::sync::atomic::AtomicBool,
    ended: std::sync::atomic::AtomicBool,
    after_end: std::sync::atomic::AtomicBool,
    dials: std::sync::Mutex<Vec<(tokio::time::Instant, vor_ids::OnionAddress)>>,
}

impl Watched {
    fn new(port: Arc<dyn vor_onion::DialPort>) -> Arc<Self> {
        Arc::new(Self {
            port,
            in_flight: std::sync::atomic::AtomicUsize::new(0),
            overlapped: std::sync::atomic::AtomicBool::new(false),
            ended: std::sync::atomic::AtomicBool::new(false),
            after_end: std::sync::atomic::AtomicBool::new(false),
            dials: std::sync::Mutex::new(Vec::new()),
        })
    }

    fn check(&self, device: usize) -> Result<(), Violation> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.overlapped.load(SeqCst) {
            return Err(Violation::OverlappingDials { device });
        }
        if self.after_end.load(SeqCst) {
            return Err(Violation::DialedAfterGoal { device });
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl vor_onion::DialPort for Watched {
    async fn open(
        &self,
        peer: vor_ids::OnionAddress,
        port: vor_onion::ServicePort,
        discovery: vor_onion::ClientDiscovery<'_>,
    ) -> Result<vor_onion::egress::OutboundStream, vor_onion::TransportError> {
        use std::sync::atomic::Ordering::SeqCst;
        /// One dial in flight, until it returns or its caller drops it.
        struct Flight<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for Flight<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, SeqCst);
            }
        }
        if self.ended.load(SeqCst) {
            self.after_end.store(true, SeqCst);
        }
        if self.in_flight.fetch_add(1, SeqCst) > 0 {
            self.overlapped.store(true, SeqCst);
        }
        let _flight = Flight(&self.in_flight);
        self.dials
            .lock()
            .unwrap()
            .push((tokio::time::Instant::now(), peer));
        self.port.open(peer, port, discovery).await
    }

    async fn closed(&self) {
        self.port.closed().await;
    }
}

enum Goal {
    Idle,
    Joining(JoinHandle<GoalEnd>),
    Running(JoinHandle<GoalEnd>),
    Ended(Result<GoalEnd, tokio::task::JoinError>),
}
impl Goal {
    fn live(&self) -> bool {
        match self {
            Self::Joining(task) | Self::Running(task) => !task.is_finished(),
            Self::Idle | Self::Ended(_) => false,
        }
    }
}

/// One device's running host: its services, reconcile task and listener.
struct Host {
    set: Arc<ServiceSet>,
    /// Wakes its reconcile, as a press of Sync does.
    changed: Arc<Notify>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Host {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.set.clear();
    }
}

struct Device {
    vault: Arc<Mutex<LocalVault>>,
    clock: Arc<Clock>,
    skew: i64,
    host: Option<Host>,
    goal: Goal,
    /// The last status its Sync goal reported.
    status: Arc<std::sync::Mutex<Option<goal::Status>>>,
    /// The dial port of each Sync goal it started.
    dials: Vec<Arc<Watched>>,
    restarts: u32,
    writes: u32,
}

struct Sim {
    seed: Seed,
    runtime: tokio::runtime::Runtime,
    directory: vor_test_fixtures::TemporaryStorageDir,
    network: Arc<MockNetwork>,
    devices: Vec<Device>,
    /// Each device's id, unknown for a joiner until it is admitted.
    ids: Vec<Option<DeviceKey>>,
    removal: Option<Removal>,
}

struct Removal {
    device: usize,
    epoch: EpochId,
    /// Bytes sent by each device when it first observed this removal.
    sent: BTreeMap<usize, u64>,
}

impl Removal {
    fn check_sends(&self, sends: impl Fn(usize, usize) -> u64) -> Result<(), Violation> {
        for (sender, before) in &self.sent {
            if sends(*sender, self.device) > *before {
                return Err(Violation::SentToRemoved {
                    sender: *sender,
                    removed: self.device,
                });
            }
        }
        Ok(())
    }
}

fn provider(seed: Seed, label: &str, clock: &Arc<Clock>) -> vor_crypto::Provider {
    vor_test_fixtures::provider(seed.0, label, clock)
}

impl Sim {
    fn new(seed: Seed) -> Self {
        Self::spreading(seed, Duration::ZERO, Duration::ZERO)
    }

    /// A world whose new addresses become dialable a seeded time in
    /// `[min, max]` after they report themselves reachable.
    fn spreading(seed: Seed, min: Duration, max: Duration) -> Self {
        let mut runtime_seed = [0; 32];
        seed.stream("runtime").fill(&mut runtime_seed);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .rng_seed(tokio::runtime::RngSeed::from_bytes(&runtime_seed))
            .enable_time()
            .start_paused(true)
            .build()
            .expect("a runtime");
        let directory = vor_test_fixtures::vault_directory();
        let clocks: Vec<_> = (0..FOUNDERS).map(|_| vor_test_fixtures::clock()).collect();
        let mut vaults = vor_test_fixtures::local_group(
            directory.path(),
            GroupId::from_bytes([97; 32]),
            FOUNDERS,
            |index, stream| provider(seed, &format!("device-{index}-{stream}"), &clocks[index]),
        );
        for a in 0..FOUNDERS {
            for b in a + 1..FOUNDERS {
                let [first, second] = vaults.get_disjoint_mut([a, b]).expect("two vaults");
                connect(
                    &mut first.state().member().expect("an engine"),
                    &mut second.state().member().expect("an engine"),
                )
                .expect("met");
            }
        }
        let ids = vaults
            .iter()
            .map(|vault| {
                vault
                    .view()
                    .member()
                    .expect("an engine")
                    .device_id()
                    .map(Some)
                    .expect("an id")
            })
            .collect();
        let network = MockNetwork::builder()
            .publication(Duration::from_secs(30))
            .propagation(min, max)
            .expect("an ordered range")
            .entropy(seed.stream("network"))
            .build();
        let devices = vaults
            .into_iter()
            .zip(clocks)
            .map(|(vault, clock)| Device {
                vault: Arc::new(Mutex::new(vault)),
                clock,
                skew: 0,
                host: None,
                goal: Goal::Idle,
                status: Arc::default(),
                dials: Vec::new(),
                restarts: 0,
                writes: 0,
            })
            .collect();
        let mut sim = Self {
            seed,
            runtime,
            directory,
            network,
            devices,
            ids,
            removal: None,
        };
        for index in 0..FOUNDERS {
            sim.start_host(index);
        }
        sim.settle_tasks();
        sim
    }

    fn device(&self, index: u8) -> Option<usize> {
        let index = usize::from(index);
        (index < self.devices.len()).then_some(index)
    }

    fn start_host(&mut self, index: usize) {
        let _entered = self.runtime.enter();
        let vault = self.devices[index].vault.clone();
        let set = ServiceSet::new(
            self.network.host_port(index as u64),
            tokio::runtime::Handle::current(),
        );
        let changed = Arc::new(Notify::new());
        vault.blocking_lock().on_services_changed({
            let changed = changed.clone();
            Arc::new(move || changed.notify_one())
        });
        let tasks = vec![
            tokio::spawn({
                let (vault, set, changed) = (vault.clone(), set.clone(), changed.clone());
                async move {
                    let _ = reconcile(vault, set, changed).await;
                }
            }),
            tokio::spawn({
                let set = set.clone();
                async move {
                    let _ = listen(vault, set, StallRule::new(STALL), Capacities::default()).await;
                }
            }),
        ];
        self.devices[index].host = Some(Host {
            set,
            changed,
            tasks,
        });
    }

    /// Run every ready task until the runtime is idle.
    fn settle_tasks(&self) {
        self.runtime
            .block_on(async { tokio::time::sleep(Duration::from_nanos(1)).await });
    }

    /// Move time a second at a time: each device's clock, then the runtime,
    /// which fires every timer due within that second in order.
    fn advance(&mut self, total: Duration) {
        for _ in 0..total.as_secs() {
            for device in &self.devices {
                assert!(device.clock.advance(Duration::from_secs(1)));
            }
            self.runtime
                .block_on(async { tokio::time::sleep(Duration::from_secs(1)).await });
            self.collect_goals();
        }
    }

    fn collect_goals(&mut self) {
        for device in &mut self.devices {
            if let Goal::Running(task) = &mut device.goal {
                if task.is_finished() {
                    device.goal = Goal::Ended(self.runtime.block_on(task));
                }
            }
        }
    }

    fn roster(&self, index: usize) -> BTreeSet<usize> {
        let vault = self.devices[index].vault.blocking_lock();
        let Some(engine) = vault.view().member() else {
            return BTreeSet::new();
        };
        let Ok(view) = engine.membership_view() else {
            return BTreeSet::new();
        };
        view.members
            .iter()
            .filter_map(|member| self.ids.iter().position(|id| *id == Some(member.device)))
            .filter(|other| *other != index)
            .collect()
    }

    fn is_member(&self, index: usize) -> bool {
        !matches!(self.devices[index].goal, Goal::Joining(_))
            && self.devices[index]
                .vault
                .blocking_lock()
                .view()
                .member()
                .is_some()
    }

    /// One person's Sync uses the same sampled driver as the app.
    fn sync(&mut self, index: usize) {
        self.start_round(index, Target::Members);
    }

    fn sync_peer(&mut self, from: usize, to: usize) {
        self.start_round(from, Target::Member(self.ids[to].unwrap()));
    }

    fn start_round(&mut self, index: usize, target: Target) {
        if !self.is_member(index) || self.devices[index].goal.live() {
            return;
        }
        // A press of Sync also retries a failed service launch (Brief 17 owns this).
        if let Some(host) = &self.devices[index].host {
            host.changed.notify_one();
        }
        let _entered = self.runtime.enter();
        let vault = self.devices[index].vault.clone();
        let dial = Watched::new(self.network.dial_port(index as u64));
        self.devices[index].dials.push(dial.clone());
        let status = self.devices[index].status.clone();
        let task = tokio::spawn(async move {
            let end = goal::run(
                &vault,
                dial.as_ref(),
                target,
                Reconnect::new(StallRule::new(STALL)),
                &move |reported| *status.lock().unwrap() = Some(reported),
                std::future::pending(),
            )
            .await;
            dial.ended.store(true, std::sync::atomic::Ordering::SeqCst);
            end
        });
        self.devices[index].goal = Goal::Running(task);
    }

    /// Every dial device `index`'s Sync goals made, and when.
    fn dialed(&self, index: usize) -> Vec<(tokio::time::Instant, vor_ids::OnionAddress)> {
        self.devices[index]
            .dials
            .iter()
            .flat_map(|watched| watched.dials.lock().unwrap().clone())
            .collect()
    }

    fn skew(&mut self, index: usize, seconds: i64) {
        let device = &mut self.devices[index];
        let target = (device.skew + seconds).clamp(-MOST_SKEW, MOST_SKEW);
        let change = target - device.skew;
        let moved = if change >= 0 {
            device
                .clock
                .advance(Duration::from_secs(change.unsigned_abs()))
        } else {
            device
                .clock
                .rewind(Duration::from_secs(change.unsigned_abs()))
        };
        assert!(moved);
        device.skew = target;
    }

    fn write(&mut self, index: usize, bytes: u16) {
        if !self.is_member(index) {
            return;
        }
        let device = &mut self.devices[index];
        let name = format!("device-{index}-{}", device.writes);
        let written = device
            .vault
            .blocking_lock()
            .state()
            .member()
            .ok_or(vor_vault::local::LocalVaultError::SessionExpired)
            .map_err(|_| ())
            .and_then(|mut engine| {
                engine
                    .write(
                        &vor_core::vault::EntryPath::new(name).expect("a canonical name"),
                        vor_core::vault::EntryContent::Value(
                            EntryValue::new(vec![7; usize::from(bytes)]).expect("a value"),
                        ),
                        &BTreeSet::default(),
                    )
                    .map_err(|_| ())
            });
        if written.is_ok() {
            device.writes += 1;
        }
    }

    /// The device's process dies and starts again from its store: its node,
    /// services and goals go, and its vault reopens.
    fn restart(&mut self, index: usize) {
        if !self.is_member(index) {
            return;
        }
        self.network.kill(index as u64);
        let device = &mut self.devices[index];
        device.host = None;
        if let Goal::Running(task) | Goal::Joining(task) = &device.goal {
            task.abort();
        }
        device.goal = Goal::Idle;
        device.restarts += 1;
        let label = format!("device-{index}-restart-{}", device.restarts);
        let unlocked = {
            let mut vault = device.vault.blocking_lock();
            vault.lock();
            vault.state().locked().unwrap().unlock(
                test_master_key_arc(),
                provider(self.seed, &label, &device.clock),
            )
        };
        unlocked.expect("a vault reopens from its store");
        self.settle_tasks();
        self.start_host(index);
    }

    fn remove(&mut self, index: usize) {
        if index == 0 || self.removal.is_some() || !self.is_member(index) {
            return;
        }
        let Some(device) = self.ids[index] else {
            return;
        };
        let epoch = {
            let mut owner = self.devices[0].vault.blocking_lock();
            let Some(mut engine) = owner.state().member() else {
                return;
            };
            let Ok(request) = engine.request_removal(device) else {
                return;
            };
            if vor_test_fixtures::approve_in(
                &mut engine,
                &[vor_vault::approve::Ask::Removal(request)],
            )
            .is_err()
            {
                return;
            }
            engine.epoch()
        };
        self.removal = Some(Removal {
            device: index,
            epoch,
            sent: BTreeMap::new(),
        });
    }

    fn join(&mut self) {
        self.join_up_to(usize::from(MOST_DEVICES));
    }

    fn join_up_to(&mut self, limit: usize) {
        if self.devices.len() >= limit || !self.is_member(0) {
            return;
        }
        let invitation = {
            let mut owner = self.devices[0].vault.blocking_lock();
            let Some(mut engine) = owner.state().member() else {
                return;
            };
            let Ok(invitation) = engine.create_invitation(&vor_test_fixtures::policy(
                vor_core::vault::MemberAccess::ReadWrite,
            )) else {
                return;
            };
            invitation
        };
        let index = self.devices.len();
        let clock = Arc::new(Clock::new(self.devices[0].clock.now()));
        let vault = LocalVault::from_join_attempt(
            &self.directory.path().join(format!("{index}.db")),
            test_master_key_arc(),
            JoinAttempt::from_invitation(
                &invitation,
                DispatchWindow::IMMEDIATE,
                vor_test_fixtures::test_master_key(),
                provider(self.seed, &format!("device-{index}"), &clock),
            )
            .expect("an attempt"),
        )
        .expect("a joining vault");
        let vault = Arc::new(Mutex::new(vault));
        let joining = {
            let _entered = self.runtime.enter();
            let vault = vault.clone();
            let dial = self.network.dial_port(index as u64);
            tokio::spawn(async move {
                goal::run(
                    &vault,
                    dial.as_ref(),
                    Target::Admission,
                    Reconnect::new(StallRule::new(STALL)),
                    &|_| {},
                    std::future::pending(),
                )
                .await
            })
        };
        self.devices.push(Device {
            vault,
            clock,
            skew: 0,
            host: None,
            goal: Goal::Joining(joining),
            status: Arc::default(),
            dials: Vec::new(),
            restarts: 0,
            writes: 0,
        });
        // Its id is known once it joins.
        self.ids.push(None);
    }

    /// A joiner that was granted access becomes a member with services.
    fn admit_joiners(&mut self) {
        for index in 0..self.devices.len() {
            // The simulated owner is a person approving the code, not an
            // automatic-admission path in the protocol. Only requests that
            // actually reached the owner can be approved.
            if matches!(&self.devices[index].goal, Goal::Joining(_)) {
                let joiner = self.devices[index].vault.blocking_lock();
                if let Some(pending) = joiner.view().joining() {
                    let mut owner = self.devices[0].vault.blocking_lock();
                    if let Some(mut engine) = owner.state().member() {
                        let held = engine
                            .access()
                            .unwrap()
                            .open_invitations()
                            .unwrap()
                            .into_iter()
                            .find(|row| row.id == pending.request().invitation().id())
                            .and_then(|row| row.held);
                        if let Some(device) = held {
                            assert_eq!(
                                engine
                                    .access()
                                    .unwrap()
                                    .join_verification(device)
                                    .unwrap()
                                    .unwrap()
                                    .code,
                                pending.join_code().unwrap()
                            );
                            vor_test_fixtures::verify_join(&mut engine, device).unwrap();
                        }
                    };
                }
            }
            let finished =
                matches!(&self.devices[index].goal, Goal::Joining(task) if task.is_finished());
            if !finished {
                continue;
            }
            let Goal::Joining(task) = std::mem::replace(&mut self.devices[index].goal, Goal::Idle)
            else {
                unreachable!("finished join checked above");
            };
            let end = self.runtime.block_on(task);
            let admitted = matches!(&end, Ok(GoalEnd::Finished(_)));
            self.devices[index].goal = Goal::Ended(end);
            if !admitted {
                continue;
            }
            let id = self.devices[index]
                .vault
                .blocking_lock()
                .view()
                .member()
                .and_then(|engine| engine.device_id().ok());
            if let Some(id) = id {
                self.ids[index] = Some(id);
                self.start_host(index);
            }
        }
    }

    fn links(&self, a: u8, b: u8) -> Option<Links> {
        let (a, b) = (self.device(a)?, self.device(b)?);
        (a != b).then(|| Links::between(a as u64, b as u64))
    }

    fn one_way(&self, from: u8, to: u8) -> Option<Links> {
        let (from, to) = (self.device(from)?, self.device(to)?);
        (from != to).then(|| Links::from(from as u64).to(to as u64))
    }

    /// The live members: in the owner's roster, or the owner.
    fn members(&self) -> Vec<usize> {
        let mut members: Vec<_> = self.roster(0).into_iter().collect();
        members.insert(0, 0);
        members
    }

    fn settle(&mut self) -> Result<(), Violation> {
        self.settle_every(Duration::from_secs(60), SETTLE)
    }

    fn settle_every(
        &mut self,
        request_interval: Duration,
        limit: Duration,
    ) -> Result<(), Violation> {
        self.network.heal_all();
        let mut waited = Duration::ZERO;
        loop {
            self.admit_joiners();
            let members = self.members();
            for index in &members {
                if self.devices[*index].host.is_none() {
                    self.start_host(*index);
                }
            }
            let joining = self
                .devices
                .iter()
                .any(|device| matches!(device.goal, Goal::Joining(_)));
            let converged = !joining && self.converged(&members);
            if converged {
                break;
            }
            // This phase measures durable convergence. The same final minute
            // below drains rounds and checks service plans; a new round near
            // convergence must not redefine the roster-convergence deadline.
            for index in &members {
                self.sync(*index);
            }
            if waited >= limit {
                let stuck = members
                    .iter()
                    .find(|index| self.devices[**index].goal.live());
                return Err(match stuck {
                    Some(device) => Violation::Unsettled { device: *device },
                    None => Violation::NotConverged,
                });
            }
            self.advance(request_interval);
            waited += request_interval;
        }
        // Keep both original deadlines: durable convergence by `limit`,
        // completed rounds and reconciled services by `limit + 60 seconds`.
        // Check useful work during that allowance instead of blindly sleeping.
        loop {
            let members = self.members();
            let live = members
                .iter()
                .find(|index| self.devices[**index].goal.live());
            let unplanned = members.iter().find(|index| !self.hosts_its_plan(**index));
            if live.is_none() && unplanned.is_none() {
                return if self.converged(&members) {
                    Ok(())
                } else {
                    Err(Violation::NotConverged)
                };
            }
            if waited >= limit + Duration::from_secs(60) {
                return Err(match (live, unplanned) {
                    (Some(device), _) => Violation::Unsettled { device: *device },
                    (_, Some(device)) => Violation::NotPlanned { device: *device },
                    (None, None) => unreachable!("already settled"),
                });
            }
            self.advance(Duration::from_secs(1));
            waited += Duration::from_secs(1);
        }
    }

    fn entries(&self, index: usize) -> BTreeSet<String> {
        let mut vault = self.devices[index].vault.blocking_lock();
        let Some(engine) = vault.state().member() else {
            return BTreeSet::new();
        };
        engine
            .access()
            .and_then(|access| access.reveal_all_for_test())
            .map(|entries| {
                entries
                    .into_iter()
                    .map(|entry| entry.name().as_str().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn epoch(&self, index: usize) -> Option<u64> {
        self.devices[index]
            .vault
            .blocking_lock()
            .view()
            .member()
            .map(|vault| vault.epoch().get())
    }

    /// Every member is at the owner's epoch, and every member's roster names
    /// every member.
    fn converged(&self, members: &[usize]) -> bool {
        let epoch = self.epoch(0);
        let all: BTreeSet<_> = members.iter().copied().collect();
        members.iter().all(|index| {
            let mut roster = self.roster(*index);
            roster.insert(*index);
            self.epoch(*index) == epoch && roster == all
        }) && members
            .iter()
            .all(|index| self.entries(*index) == self.entries(0))
    }

    fn hosts_its_plan(&self, index: usize) -> bool {
        let Some(host) = &self.devices[index].host else {
            return false;
        };
        let planned: Option<BTreeSet<_>> = self.devices[index]
            .vault
            .blocking_lock()
            .view()
            .member()
            .and_then(|engine| engine.access().and_then(|grant| grant.service_plan()).ok())
            .map(|plan| {
                plan.services()
                    .into_iter()
                    .map(|service| service.secret().address())
                    .collect()
            });
        planned == Some(host.set.running().into_iter().collect())
    }

    fn check_goals(&self) -> Result<(), Violation> {
        for (device, state) in self.devices.iter().enumerate() {
            // The removed device learns of its removal and stops; that is
            // the removal working.
            if self
                .removal
                .as_ref()
                .is_some_and(|removal| removal.device == device)
            {
                continue;
            }
            if matches!(
                &state.goal,
                Goal::Ended(
                    Err(_)
                        | Ok(GoalEnd::SessionEnded(_)
                            | GoalEnd::Full
                            | GoalEnd::Ended
                            | GoalEnd::LocalFailure)
                )
            ) {
                return Err(Violation::GoalFailed { device });
            }
            if let Goal::Ended(Ok(GoalEnd::Finished(done))) = &state.goal {
                if !kept_its_goal(done.round()) {
                    return Err(Violation::GoalOverran { device });
                }
            }
        }
        Ok(())
    }

    /// Every byte `sender` has handed the network for `receiver`. Bytes in
    /// flight when a removal applies still arrive later, as on Tor; what
    /// counts is that the sender sends nothing more.
    fn sends(&self, sender: usize, receiver: usize) -> u64 {
        [Traffic::Sync, Traffic::Files]
            .into_iter()
            .map(|traffic| self.network.sent(sender as u64, receiver as u64, traffic))
            .sum()
    }

    /// Note which devices applied the removal, and what they had sent the
    /// removed device by then.
    fn note_removal(&mut self) {
        let Some(mut removal) = self.removal.take() else {
            return;
        };
        for index in 0..self.devices.len() {
            if index == removal.device || removal.sent.contains_key(&index) {
                continue;
            }
            let applied = self
                .epoch(index)
                .is_some_and(|epoch| epoch >= removal.epoch.get())
                && !self.roster(index).contains(&removal.device);
            if applied {
                removal
                    .sent
                    .insert(index, self.sends(index, removal.device));
            }
        }
        self.removal = Some(removal);
    }
    /// Apply an action that is not a link fault.
    fn act(&mut self, action: &Action) -> Result<(), Violation> {
        match *action {
            Action::Advance { seconds } => self.advance(Duration::from_secs(u64::from(seconds))),
            Action::Skew { device, seconds } => {
                if let Some(index) = self.device(device) {
                    self.skew(index, i64::from(seconds));
                }
            }
            Action::Write { device, bytes } => {
                if let Some(index) = self.device(device) {
                    self.write(index, bytes);
                }
            }
            Action::Sync { device } => {
                if let Some(index) = self.device(device) {
                    self.sync(index);
                }
            }
            Action::KillService { device } => {
                if let Some(index) = self.device(device) {
                    let current = self.devices[index]
                        .vault
                        .blocking_lock()
                        .view()
                        .member()
                        .and_then(|engine| {
                            engine.access().and_then(|grant| grant.service_plan()).ok()
                        })
                        .map(|plan| plan.current().address());
                    if let Some(address) = current {
                        self.network.fail_service(address);
                    }
                }
            }
            Action::RefuseHost { device } => {
                if let Some(index) = self.device(device) {
                    self.network.refuse(Launches::On(index as u64));
                }
            }
            Action::Restart { device } => {
                if let Some(index) = self.device(device) {
                    self.restart(index);
                }
            }
            Action::Remove { device } => {
                if let Some(index) = self.device(device) {
                    self.remove(index);
                }
            }
            Action::Join => self.join(),
            Action::Settle => {
                self.settle_tasks();
                self.collect_goals();
                self.check_goals()?;
                self.settle()?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Apply a link fault; whether `action` was one.
    fn fault_links(&self, action: &Action) -> bool {
        let (links, apply): (Option<Links>, &dyn Fn(Links)) = match *action {
            Action::Cut { a, b } => (self.links(a, b), &|links| self.network.cut(links)),
            Action::CutOneWay { from, to } => {
                (self.one_way(from, to), &|links| self.network.cut(links))
            }
            Action::Heal { a, b } => (self.links(a, b), &|links| self.network.heal(links)),
            Action::Sever { a, b } => (self.links(a, b), &|links| self.network.sever(links)),
            Action::Delay { a, b, millis } => (self.links(a, b), &move |links| {
                let most = Duration::from_millis(u64::from(millis));
                self.network
                    .delay(links, Duration::ZERO, most)
                    .expect("a valid range");
            }),
            Action::Throttle {
                a,
                b,
                bytes_per_second,
            } => (
                self.links(a, b).filter(|_| bytes_per_second > 0),
                &move |links| {
                    if let Some(rate) = NonZeroU64::new(u64::from(bytes_per_second)) {
                        self.network.throttle(links, rate);
                    }
                },
            ),
            Action::Break { a, b, bytes } => (self.links(a, b), &move |links| {
                self.network.break_after(links, usize::from(bytes));
            }),
            Action::EgressCut { a, b } => {
                (self.links(a, b), &|links| self.network.cut(links.files()))
            }
            _ => return false,
        };
        if let Some(links) = links {
            apply(links);
        }
        true
    }
}

impl vor_sim::World for Sim {
    type Action = Action;
    type Violation = Violation;

    fn step(&mut self, action: &Action) -> Result<(), Violation> {
        if !self.fault_links(action) {
            self.act(action)?;
        }
        self.settle_tasks();
        self.admit_joiners();
        self.collect_goals();
        self.note_removal();
        Ok(())
    }

    fn check(&self) -> Result<(), Violation> {
        self.check_goals()?;
        for (device, state) in self.devices.iter().enumerate() {
            for watched in &state.dials {
                watched.check(device)?;
            }
        }
        if let Some(removal) = &self.removal {
            removal.check_sends(|sender, receiver| self.sends(sender, receiver))?;
        }
        if let Some(device) = self.members().into_iter().find(|index| {
            self.epoch(*index)
                .is_some_and(|epoch| Some(epoch) > self.epoch(0))
        }) {
            return Err(Violation::Diverged { device });
        }
        Ok(())
    }

    fn observe(&self) -> StateDigest {
        let mut hash = Sha256::new();
        hash.update(b"vor-gossip.sync-world.v1\0");
        for (index, device) in self.devices.iter().enumerate() {
            hash.update((index as u64).to_le_bytes());
            hash.update(device.clock.now().as_secs().to_le_bytes());
            hash.update(self.epoch(index).unwrap_or(u64::MAX).to_le_bytes());
            for name in self.entries(index) {
                hash.update(name.as_bytes());
                hash.update([0]);
            }
            hash.update(match &device.goal {
                Goal::Idle => [0],
                Goal::Running(_) | Goal::Joining(_) if device.goal.live() => [1],
                Goal::Running(_) | Goal::Joining(_) => [2],
                Goal::Ended(Ok(GoalEnd::Finished(_))) => [3],
                Goal::Ended(Ok(GoalEnd::Stopped)) => [4],
                Goal::Ended(
                    Ok(
                        GoalEnd::SessionEnded(_)
                        | GoalEnd::Full
                        | GoalEnd::Ended
                        | GoalEnd::LocalFailure,
                    )
                    | Err(_),
                ) => [5],
            });
            hash.update([u8::from(device.host.is_some())]);
        }
        for address in self.network.hosted() {
            hash.update(address.to_string().as_bytes());
        }
        StateDigest::new(hash.finalize().into())
    }
}

fn pair(rng: &mut rand_chacha::ChaCha20Rng) -> (u8, u8) {
    let a = rng.random_range(0..MOST_DEVICES);
    let b = (a + rng.random_range(1..MOST_DEVICES)) % MOST_DEVICES;
    (a, b)
}

fn draw(rng: &mut rand_chacha::ChaCha20Rng) -> Action {
    let device = rng.random_range(0..MOST_DEVICES);
    let (a, b) = pair(rng);
    match rng.random_range(0..100) {
        0..=17 => Action::Advance {
            seconds: rng.random_range(1..120),
        },
        18..=21 => Action::Skew {
            device,
            seconds: rng.random_range(-3600..=3600),
        },
        22..=31 => Action::Write {
            device,
            bytes: if rng.random_bool(0.2) { 48 * 1024 } else { 64 },
        },
        32..=47 => Action::Sync { device },
        48..=52 => Action::Cut { a, b },
        53..=55 => Action::CutOneWay { from: a, to: b },
        56..=61 => Action::Heal { a, b },
        62..=65 => Action::Sever { a, b },
        66..=69 => Action::Delay {
            a,
            b,
            millis: rng.random_range(0..30_000),
        },
        70..=73 => Action::Throttle {
            a,
            b,
            bytes_per_second: rng.random_range(500..20_000),
        },
        74..=77 => Action::Break {
            a,
            b,
            bytes: rng.random_range(0..4096),
        },
        78..=79 => Action::EgressCut { a, b },
        80..=83 => Action::KillService { device },
        84..=85 => Action::RefuseHost { device },
        86..=89 => Action::Restart { device },
        90..=92 => Action::Remove { device },
        _ => Action::Join,
    }
}

fn schedule(seed: Seed, length: usize) -> Vec<Action> {
    let mut actions = seed.generate(length, draw);
    actions.push(Action::Settle);
    actions
}

const SEEDS: u64 = 8;
const STEPS: usize = 40;

fn regressions() -> Regressions {
    Regressions::new(
        WORLD,
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/regressions"),
    )
    .expect("a valid world name")
}

/// `VOR_SIM_LOG` takes a tracing filter, such as `vor_network=info`.
fn log() {
    if let Ok(filter) = std::env::var("VOR_SIM_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_test_writer()
            .try_init();
    }
}

#[test]
fn seeded_sync_world_settles_under_faults() {
    log();
    if let Err(error) = regressions().explore(SEEDS, |seed| schedule(seed, STEPS), &Sim::new) {
        panic!("{error}");
    }
}

#[test]
fn committed_regressions_replay() {
    log();
    if let Err(error) = regressions().replay_committed(&Sim::new) {
        panic!("{error}");
    }
}

/// Twenty invitations overlap in one minute. Admissions use the real protocol,
/// then sampled data rounds must reunite the complete vault after removal too.
#[test]
fn twenty_joins_in_one_minute_converge_with_sampled_rounds() {
    let mut sim = Sim::new(Seed(0xb0757));
    let total = FOUNDERS + 20;
    sim.write(0, 64);
    for _ in 0..20 {
        sim.join_up_to(total);
        sim.advance(Duration::from_secs(3));
        sim.admit_joiners();
        for member in sim.members() {
            sim.sync(member);
        }
    }
    assert_eq!(sim.devices.len(), total);
    let started = {
        let _entered = sim.runtime.enter();
        tokio::time::Instant::now()
    };
    // Keep one request queued, as automatic sync does. The production caller
    // still owns the dial window; requesting work cannot bypass its pacing.
    sim.settle_every(Duration::from_secs(1), Duration::from_secs(180))
        .expect("the admission burst settles");
    let elapsed = {
        let _entered = sim.runtime.enter();
        tokio::time::Instant::now() - started
    };
    // The browser allows three minutes for roster convergence; settle also
    // spends one final minute checking that service plans caught up.
    assert!(
        elapsed <= Duration::from_secs(240),
        "membership catch-up took {elapsed:?}"
    );
    assert_eq!(sim.members().len(), total, "no joiner silently left behind");
    assert!(sim.ids.iter().all(Option::is_some));
    for member in 0..total {
        sim.write(member, 64);
    }
    sim.settle()
        .expect("every author's state reaches the vault");
    assert_eq!(sim.entries(0).len(), total + 1);
    sim.remove(1);
    sim.settle()
        .expect("the remaining members catch up after removal");
    assert_eq!(sim.members().len(), total - 1);
    let removed = sim.entries(1);
    sim.write(0, 64);
    sim.sync(1);
    sim.settle().expect("post-removal data converges");
    assert_eq!(
        sim.entries(1),
        removed,
        "removed device receives no new state"
    );
}

/// The scenario the old fixed test pinned, as one schedule: a removal and
/// two admissions while a member is down, a member restarting after its
/// commits, and the removed device dialing everything it knows.
#[test]
fn membership_changes_reach_every_member_and_never_the_removed_device() {
    let actions = [
        Action::Write {
            device: 0,
            bytes: 64,
        },
        Action::Write {
            device: 1,
            bytes: 64,
        },
        Action::Write {
            device: 3,
            bytes: 64,
        },
        Action::Cut { a: 2, b: 0 },
        Action::Cut { a: 2, b: 1 },
        Action::Remove { device: 3 },
        Action::Join,
        Action::Advance { seconds: 120 },
        Action::Join,
        Action::Advance { seconds: 120 },
        Action::Sync { device: 1 },
        Action::Sync { device: 3 },
        Action::Advance { seconds: 120 },
        Action::Restart { device: 1 },
        Action::Sync { device: 3 },
        Action::Advance { seconds: 600 },
        Action::Settle,
    ];
    let trace = run(Seed(0xed00), &actions, &Sim::new);
    assert!(
        trace.is_ok(),
        "{:?}",
        trace.err().map(|failing| failing.violation().clone())
    );
    replay(&trace, &Sim::new).expect("trace replays exactly");
}

/// Over public Tor a new address reports itself reachable well before every
/// dialer finds it: the Kind gate saw 9 to 330 seconds. An admission widens
/// every current address's discovery while publication lags, and every
/// member and the joiner still converge, with no Sync goal ended by a
/// timeout.
#[test]
fn an_admission_converges_while_new_addresses_spread_slowly() {
    let world = |seed| Sim::spreading(seed, Duration::from_secs(9), Duration::from_secs(330));
    let actions = [
        Action::Write {
            device: 0,
            bytes: 64,
        },
        Action::Write {
            device: 1,
            bytes: 64,
        },
        Action::Join,
        Action::Advance { seconds: 60 },
        Action::Sync { device: 1 },
        Action::Sync { device: 2 },
        Action::Sync { device: 3 },
        Action::Advance { seconds: 120 },
        Action::Write {
            device: 4,
            bytes: 64,
        },
        Action::Sync { device: 4 },
        Action::Advance { seconds: 600 },
        Action::Settle,
    ];
    for seed in 0..4 {
        let trace = run(Seed(0x5bad + seed), &actions, &world);
        assert!(
            trace.is_ok(),
            "seed {seed}: {:?}",
            trace.err().map(|failing| failing.violation().clone())
        );
    }
}

/// Tor can buffer a complete frame before the receiver has consumed it.
/// Continuous delivery must not make the sender retire that healthy circuit.
#[test]
fn a_buffered_slow_exchange_finishes_without_redialing() {
    log();
    let mut sim = Sim::new(Seed(0x9040));
    sim.advance(Duration::from_secs(60));
    sim.write(0, 48 * 1024);
    sim.network
        .throttle(sim.links(0, 1).unwrap(), NonZeroU64::new(1024).unwrap());
    let before = sim.network.opened(1, 0, Traffic::Sync);
    sim.sync_peer(1, 0);
    sim.wait_round(1);
    assert!(
        sim.synced(1),
        "continuous delivery must not be mistaken for a dead connection"
    );
    assert_eq!(sim.network.opened(1, 0, Traffic::Sync), before + 1);
    assert_eq!(sim.entries(1), sim.entries(0));
}

/// A later paced round resumes acknowledged progress after disconnection.
#[test]
fn later_round_resumes_after_a_peer_disappears_mid_sweep() {
    log();
    for seed in 0..4 {
        let mut sim = Sim::new(Seed(0x9040 + seed));
        sim.advance(Duration::from_secs(60));
        sim.write(0, 48 * 1024);
        let links = sim.links(0, 1).unwrap();
        sim.network.throttle(links, NonZeroU64::new(1024).unwrap());
        sim.sync_peer(1, 0);
        // The first message and the reply take about 20 s at this rate.
        sim.advance(Duration::from_secs(30));
        assert!(
            sim.sends(0, 1) > vor_crypto::noise::REPLY_BYTES as u64 + 1024,
            "the sweep started sending"
        );
        assert!(sim.devices[1].goal.live(), "the sweep is incomplete");
        sim.network.sever(links);
        sim.network.cut(links);
        sim.advance(Duration::from_secs(120));
        assert!(!sim.devices[1].goal.live(), "a failed round must yield");
        assert!(!sim.synced(1), "an interrupted sweep is not finished");
        sim.network.heal(links);
        sim.finish_peer_rounds(1, 0);
        assert!(sim.synced(1));
        assert!(matches!(
            &sim.devices[1].goal,
            Goal::Ended(Ok(GoalEnd::Finished(_)))
        ));
        assert_eq!(sim.entries(1), sim.entries(0));
        assert_eq!(sim.entries(1).len(), 1);
        let entries = sim.devices[1]
            .vault
            .blocking_lock()
            .state()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .reveal_all_for_test()
            .unwrap();
        assert_eq!(
            entries[0].content().value().unwrap().as_bytes(),
            vec![7; 48 * 1024]
        );
    }
}

#[test]
fn later_round_connects_after_address_publication() {
    for seed in 0..4 {
        let mut sim = Sim::spreading(
            Seed(0x9050 + seed),
            Duration::from_secs(330),
            Duration::from_secs(330),
        );
        sim.write(0, 64);
        sim.sync_peer(1, 0);
        sim.advance(Duration::from_secs(120));
        assert!(!sim.devices[1].goal.live());
        assert!(!sim.synced(1));
        sim.advance(Duration::from_secs(600));
        sim.finish_peer_rounds(1, 0);
        assert!(sim.synced(1));
        assert!(matches!(
            &sim.devices[1].goal,
            Goal::Ended(Ok(GoalEnd::Finished(_)))
        ));
        assert_eq!(sim.entries(1), sim.entries(0));
        assert_eq!(sim.entries(1).len(), 1);
        let entries = sim.devices[1]
            .vault
            .blocking_lock()
            .state()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .reveal_all_for_test()
            .unwrap();
        assert_eq!(
            entries[0].content().value().unwrap().as_bytes(),
            vec![7; 64]
        );
    }
}

#[test]
fn a_member_behind_an_admission_has_not_applied_its_removal() {
    use vor_sim::World;
    let mut sim = Sim::new(Seed(42));
    for action in [
        Action::Join,
        Action::Advance { seconds: 101 },
        Action::Advance { seconds: 65 },
        Action::Remove { device: 4 },
    ] {
        sim.step(&action).unwrap();
        sim.check().unwrap();
    }
    assert!(sim.epoch(3).unwrap() < sim.epoch(0).unwrap());
    assert!(!sim.roster(3).contains(&4));
    assert!(
        !sim.removal.as_ref().unwrap().sent.contains_key(&3),
        "device 3 at epoch {:?} has not applied removal at epoch {:?}",
        sim.epoch(3),
        sim.epoch(0),
    );
    sim.step(&Action::Settle).unwrap();
    sim.check().unwrap();
    let removal = sim.removal.as_ref().unwrap();
    assert!(sim.epoch(3).unwrap() >= removal.epoch.get());
    assert!(!sim.roster(3).contains(&removal.device));
    assert_eq!(removal.sent[&3], sim.sends(3, removal.device));

    // Increase the observed send counter by one byte after actual removal.
    let result = removal
        .check_sends(|sender, receiver| sim.sends(sender, receiver) + u64::from(sender == 3));
    assert!(matches!(
        result,
        Err(Violation::SentToRemoved {
            sender: 3,
            removed: 4
        })
    ));
}

impl Sim {
    /// Nobody can dial `index` any more: its services fail and its host
    /// refuses every launch. It still dials out.
    fn undialable(&self, index: usize) {
        self.network.refuse(Launches::On(index as u64));
        for address in self.network.hosted_by(index as u64) {
            self.network.fail_service(address);
        }
    }

    /// How many of the device's members its Sync goal still pulls from.
    fn pulling(&self, index: usize) -> usize {
        match &*self.devices[index].status.lock().unwrap() {
            Some(goal::Status::Pulling { member, .. }) => {
                usize::from(matches!(member.state, goal::MemberState::Pulling(_)))
            }
            other => panic!("the goal is not pulling: {other:?}"),
        }
    }

    /// The device's goal finished with every member it pulled Finished, and
    /// its last report counts no member waiting.
    fn synced(&self, index: usize) -> bool {
        let finished = matches!(
            &self.devices[index].goal,
            Goal::Ended(Ok(GoalEnd::Finished(done)))
                if done.members().iter().all(|end| *end == goal::PeerEnd::Finished)
        );
        finished
            && matches!(
                &*self.devices[index].status.lock().unwrap(),
                Some(goal::Status::Done(GoalEnd::Finished(_)))
            )
    }

    /// After faults heal, a stable peer must finish within one traversal of
    /// its candidate addresses. Each candidate still costs a separate round.
    fn finish_peer_rounds(&mut self, from: usize, to: usize) {
        let candidates = self.devices[from]
            .vault
            .blocking_lock()
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .dial_candidates(self.ids[to].unwrap())
            .unwrap()
            .len();
        for _ in 0..candidates {
            self.sync_peer(from, to);
            self.wait_round(from);
            if self.synced(from) {
                return;
            }
        }
        panic!("device {from} did not finish with {to} after {candidates} address attempts");
    }

    /// Observe the already-started round under a finite virtual deadline.
    fn wait_round(&mut self, index: usize) {
        for _ in 0..600 {
            if !self.devices[index].goal.live() {
                return;
            }
            self.advance(Duration::from_secs(1));
        }
        panic!("device {index}'s Sync did not end");
    }
}

/// An incoming authenticated exchange can satisfy a round waiting on pacing,
/// without an extra outbound connection to an undialable member.
#[test]
fn an_answered_exchange_finishes_the_owners_pull_of_an_undialable_member() {
    for seed in 0..4 {
        let mut sim = Sim::new(Seed(0x9060 + seed));
        sim.advance(Duration::from_secs(60));
        sim.write(1, 64);
        sim.undialable(1);
        sim.sync_peer(0, 1);
        sim.wait_round(0);
        assert!(!sim.synced(0));
        sim.sync_peer(0, 1);
        sim.settle_tasks();
        assert_eq!(sim.pulling(0), 1);
        sim.sync_peer(1, 0);
        sim.wait_round(1);
        sim.advance(Duration::from_secs(1));
        assert!(sim.synced(0), "the member's exchange reached the owner");
        assert_eq!(sim.network.opened(0, 1, Traffic::Sync), 0);
        assert!(sim.entries(0).contains("device-1-0"));
    }
}

/// An exchange finished before this round began cannot satisfy it.
#[test]
fn an_exchange_finished_before_the_sync_started_does_not_count() {
    for seed in 0..4 {
        let mut sim = Sim::new(Seed(0x9070 + seed));
        sim.advance(Duration::from_secs(60));
        sim.undialable(1);
        sim.sync_peer(1, 0);
        sim.wait_round(1);
        assert!(sim.synced(1));
        sim.sync_peer(0, 1);
        sim.wait_round(0);
        assert!(!sim.synced(0), "an earlier exchange counted");
    }
}

/// Partial incoming bytes never count as a completed exchange. Later rounds
/// recover after the link heals, preserving the original content assertion.
#[test]
fn an_answered_exchange_that_stalls_midway_does_not_count() {
    for seed in 0..4 {
        let mut sim = Sim::new(Seed(0x9080 + seed));
        sim.advance(Duration::from_secs(60));
        sim.write(0, 48 * 1024);
        sim.undialable(1);
        sim.sync_peer(0, 1);
        sim.wait_round(0);
        sim.sync_peer(0, 1);
        let links = sim.links(0, 1).unwrap();
        // Past the handshake, inside the 48 KiB entry.
        sim.network.cut_after(links, 32 * 1024);
        sim.sync_peer(1, 0);
        sim.advance(Duration::from_secs(120));
        assert!(
            sim.sends(0, 1) > vor_crypto::noise::REPLY_BYTES as u64 + 1024,
            "the exchange started"
        );
        assert!(!sim.devices[1].goal.live(), "the stalled round must yield");
        assert!(!sim.synced(1));
        assert!(!sim.synced(0), "a stalled exchange counted");
        assert!(
            sim.entries(1).is_empty(),
            "partial payload receipts are not durable entries"
        );
        sim.network.heal(links);
        sim.finish_peer_rounds(1, 0);
        assert!(sim.synced(1));
        assert_eq!(sim.entries(1), sim.entries(0));
    }
}

/// Whether every gap between consecutive `moments` is one rest of a vault
/// of `devices` devices, with a second for the stepped clock.
fn rested(moments: &[tokio::time::Instant], devices: usize) -> bool {
    let pace = vor_vault::pacing::Pace::of(devices);
    let rest = pace.shortest()..=pace.longest() + Duration::from_secs(1);
    moments
        .windows(2)
        .all(|pair| rest.contains(&(pair[1] - pair[0])))
}

/// With every peer offline, a Sync tries each other member once, up to
/// three, one dial at a time and a rest apart, and then ends unreached,
/// and nothing dials after it.
#[test]
fn a_goal_no_peer_answers_tries_each_peer_once_rested_and_ends() {
    struct Offline(std::sync::Mutex<Vec<(tokio::time::Instant, vor_ids::OnionAddress)>>);
    #[async_trait::async_trait]
    impl vor_onion::DialPort for Offline {
        async fn open(
            &self,
            peer: vor_ids::OnionAddress,
            _: vor_onion::ServicePort,
            _: vor_onion::ClientDiscovery<'_>,
        ) -> Result<vor_onion::egress::OutboundStream, vor_onion::TransportError> {
            self.0
                .lock()
                .unwrap()
                .push((tokio::time::Instant::now(), peer));
            Err(vor_onion::TransportError::PeerNotFound)
        }
        async fn closed(&self) {
            std::future::pending::<()>().await;
        }
    }
    for seed in 0..4 {
        let mut sim = Sim::new(Seed(0x9090 + seed));
        sim.advance(Duration::from_secs(60));
        let dial = Arc::new(Offline(std::sync::Mutex::new(Vec::new())));
        let local = sim.devices[0].vault.clone();
        let task = sim.runtime.spawn({
            let dial = dial.clone();
            async move {
                goal::run(
                    &local,
                    dial.as_ref(),
                    Target::Members,
                    Reconnect::new(StallRule::new(STALL)),
                    &|_| {},
                    std::future::pending(),
                )
                .await
            }
        });
        sim.devices[0].goal = Goal::Running(task);
        sim.wait_round(0);
        let dials = dial.0.lock().unwrap().clone();
        assert_eq!(
            dials.len(),
            FOUNDERS - 1,
            "seed {seed}: one attempt per other member"
        );
        let peers: BTreeSet<_> = dials.iter().map(|(_, peer)| *peer).collect();
        assert_eq!(peers.len(), dials.len(), "seed {seed}: no peer twice");
        let moments: Vec<_> = dials.iter().map(|(at, _)| *at).collect();
        assert!(rested(&moments, FOUNDERS), "seed {seed}: {moments:?}");
        assert!(
            matches!(&sim.devices[0].goal, Goal::Ended(Ok(GoalEnd::Finished(done)))
                if matches!(done.round(), goal::RoundOutcome::Unreached(_))
                    && done.members().iter().all(|end| *end == goal::PeerEnd::Deferred)),
            "seed {seed}: the goal ends unreached"
        );
        sim.advance(Duration::from_secs(600));
        assert_eq!(dial.0.lock().unwrap().len(), FOUNDERS - 1, "seed {seed}");
    }
}

/// With the committer offline, a member's Sync tries the committer first,
/// then completes with two other peers: three attempts, one at a time and a
/// rest apart, each to a different peer.
#[test]
fn a_sync_with_its_committer_offline_completes_with_two_other_peers() {
    for seed in 0..4 {
        let mut sim = Sim::new(Seed(0x90d0 + seed));
        sim.advance(Duration::from_secs(60));
        sim.write(2, 64);
        sim.write(3, 64);
        sim.undialable(0);
        sim.sync(1);
        sim.wait_round(1);
        assert!(
            matches!(&sim.devices[1].goal, Goal::Ended(Ok(GoalEnd::Finished(done)))
            if matches!(done.round(), goal::RoundOutcome::Complete(_))
                && done.members() == [
                goal::PeerEnd::Deferred,
                goal::PeerEnd::Finished,
                goal::PeerEnd::Finished,
            ]),
            "seed {seed}: the committer first, then two completed exchanges"
        );
        let dials = sim.dialed(1);
        let peers: BTreeSet<_> = dials.iter().map(|(_, peer)| *peer).collect();
        assert_eq!(peers.len(), dials.len(), "seed {seed}: no peer twice");
        let moments: Vec<_> = dials.iter().map(|(at, _)| *at).collect();
        assert!(rested(&moments, FOUNDERS), "seed {seed}: {moments:?}");
        for peer in [2, 3] {
            assert_eq!(sim.network.opened(1, peer, Traffic::Sync), 1, "seed {seed}");
        }
        assert!(sim.entries(1).contains("device-2-0"));
        assert!(sim.entries(1).contains("device-3-0"));
        vor_sim::World::check(&sim).unwrap();
    }
}

/// A person's Sync with every peer answering completes after exchanges with
/// two distinct peers, and dials nothing more.
#[test]
fn a_sync_completes_after_two_distinct_peers_and_dials_no_more() {
    for seed in 0..4 {
        let mut sim = Sim::new(Seed(0x90e0 + seed));
        sim.advance(Duration::from_secs(60));
        for device in 0..FOUNDERS {
            sim.sync(device);
            sim.wait_round(device);
            assert!(
                matches!(&sim.devices[device].goal, Goal::Ended(Ok(GoalEnd::Finished(done)))
                    if matches!(done.round(), goal::RoundOutcome::Complete(_))
                        && done.members() == [goal::PeerEnd::Finished, goal::PeerEnd::Finished]),
                "seed {seed}, device {device}"
            );
            let dials = sim.dialed(device);
            let peers: BTreeSet<_> = dials.iter().map(|(_, peer)| *peer).collect();
            assert_eq!(dials.len(), 2, "seed {seed}, device {device}");
            assert_eq!(peers.len(), 2, "seed {seed}, device {device}");
        }
        sim.advance(Duration::from_secs(600));
        for device in 0..FOUNDERS {
            assert_eq!(sim.dialed(device).len(), 2, "seed {seed}, device {device}");
        }
        vor_sim::World::check(&sim).unwrap();
    }
}

/// A fixed roster is covered without replacement. The per-round bound is
/// checked separately from coverage, so a full fanout cannot pass this test.
#[test]
fn sampled_rounds_cover_the_roster_without_fanout() {
    let mut sim = Sim::new(Seed(0x9091));
    sim.advance(Duration::from_secs(60));
    let mut previous = vec![0; FOUNDERS - 1];
    for round in 1..FOUNDERS {
        sim.sync(0);
        sim.advance(Duration::from_secs(60));
        let counts: Vec<_> = (1..FOUNDERS)
            .map(|peer| sim.network.opened(0, peer as u64, Traffic::Sync))
            .collect();
        assert_eq!(
            counts.iter().sum::<usize>(),
            round * 2,
            "two attempts per round"
        );
        assert!(
            counts
                .iter()
                .zip(&previous)
                .all(|(now, before)| now - before <= 1),
            "the two selections must be distinct"
        );
        assert_eq!(
            counts.iter().filter(|count| **count > 0).count(),
            (round * 2).min(FOUNDERS - 1),
            "fair coverage across deck boundaries"
        );
        assert!(!sim.devices[0].goal.live());
        previous = counts;
    }
}

/// One silent member must not monopolize retries or prevent honest members
/// from learning each other's changes through different selected peers.
#[test]
fn sampled_rounds_converge_around_a_withholding_peer() {
    for seed in 0..4 {
        let mut sim = Sim::new(Seed(0x90a0 + seed));
        sim.advance(Duration::from_secs(60));
        sim.write(0, 64);
        sim.write(2, 64);
        for peer in [0_u64, 2, 3] {
            sim.network.cut(Links::between(1, peer));
        }
        for _ in 0..8 {
            for peer in [0, 2, 3] {
                sim.sync(peer);
            }
            sim.advance(Duration::from_secs(60));
        }
        for peer in [2, 3] {
            assert_eq!(
                sim.entries(peer),
                sim.entries(0),
                "seed {seed}, peer {peer}"
            );
            assert_eq!(sim.epoch(peer), sim.epoch(0));
        }
        sim.settle().unwrap();
        assert!(sim.converged(&sim.members()));
    }
}

/// Local membership work goes straight to its authority, even when the next
/// shuffled data peer would be someone else.
#[test]
fn sampled_round_routes_pending_membership_directly_to_owner() {
    for seed in 0..4 {
        let mut sim = Sim::new(Seed(0x90b0 + seed));
        sim.advance(Duration::from_secs(60));
        let target = sim.ids[3].unwrap();
        sim.devices[2]
            .vault
            .blocking_lock()
            .state()
            .member()
            .unwrap()
            .request_removal(target)
            .unwrap();
        sim.sync(2);
        sim.advance(Duration::from_secs(60));
        assert_eq!(
            sim.network.opened(2, 0, Traffic::Sync),
            1,
            "seed {seed}: membership progress must reach the owner directly"
        );
        assert_eq!(
            sim.network.opened(2, 1, Traffic::Sync) + sim.network.opened(2, 3, Traffic::Sync),
            1,
            "membership work leaves exactly one paced data selection"
        );
    }
}

/// Authority checks are ordinary paced rounds even when the local roster
/// knows of no pending change. Adding a request must not add connections or
/// change that schedule; data turns still traverse every other member.
#[test]
fn membership_checks_have_the_same_bounded_cadence_with_or_without_pending_work() {
    let mut schedules = Vec::new();
    for pending in [false, true] {
        let mut sim = Sim::new(Seed(0x90c1));
        sim.advance(Duration::from_secs(60));
        if pending {
            let target = sim.ids[3].unwrap();
            sim.devices[1]
                .vault
                .blocking_lock()
                .state()
                .member()
                .unwrap()
                .request_removal(target)
                .unwrap();
        }
        let mut schedule = Vec::new();
        let mut previous = vec![0; FOUNDERS];
        for round in 0..2 * (FOUNDERS - 1) {
            sim.sync(1);
            sim.advance(Duration::from_secs(60));
            let counts: Vec<_> = (0..FOUNDERS)
                .map(|peer| sim.network.opened(1, peer as u64, Traffic::Sync))
                .collect();
            assert_eq!(counts.iter().sum::<usize>(), 2 * (round + 1));
            let selected = counts
                .iter()
                .zip(&previous)
                .enumerate()
                .find_map(|(peer, (now, before))| (peer != 0 && now > before).then_some(peer))
                .unwrap();
            assert_eq!(
                counts[0],
                round + 1,
                "one authority selection in every round"
            );
            assert!(counts
                .iter()
                .zip(&previous)
                .all(|(now, before)| now - before <= 1));
            schedule.push(selected);
            previous = counts;
        }
        assert!(previous
            .iter()
            .enumerate()
            .all(|(peer, count)| peer == 1 || *count > 0));
        schedules.push(schedule);
    }
    assert_eq!(
        schedules[0], schedules[1],
        "pending work must not alter the dial schedule"
    );
}

#[test]
fn sampled_rounds_pending_membership_does_not_starve_data_when_owner_is_offline() {
    let mut sim = Sim::new(Seed(0x90c0));
    sim.advance(Duration::from_secs(60));
    sim.write(2, 64);
    let target = sim.ids[3].unwrap();
    sim.devices[1]
        .vault
        .blocking_lock()
        .state()
        .member()
        .unwrap()
        .request_removal(target)
        .unwrap();
    sim.undialable(0);
    for _ in 0..(2 * (FOUNDERS - 1)) {
        sim.sync(1);
        sim.advance(Duration::from_secs(60));
    }
    assert!(
        sim.entries(1).contains("device-2-0"),
        "waiting for membership authority must preserve data traversal"
    );
}

/// A broken local clock is not an offline peer. It must not leave a user's
/// Sync spinning indefinitely or consume Tor connections while retrying.
#[test]
fn an_unreadable_clock_ends_the_round_and_recovers_after_repair() {
    for seed in [Seed(8701), Seed(8702)] {
        let mut sim = Sim::new(seed);
        sim.advance(Duration::from_secs(60));
        sim.devices[1].clock.set_readable(false);
        sim.sync(1);
        sim.advance(Duration::from_secs(1));
        assert!(
            matches!(sim.devices[1].goal, Goal::Ended(Ok(GoalEnd::LocalFailure))),
            "seed {seed:?}: a local fault must end the round, not retry forever"
        );
        for peer in [0, 2, 3] {
            assert_eq!(sim.network.opened(1, peer, Traffic::Sync), 0);
        }
        sim.devices[1].clock.set_readable(true);
        // The service-plan worker also fails closed when it cannot read time.
        // Repairing the clock does not revive a terminated network lifetime;
        // reopen it as the person would after correcting their device.
        sim.restart(1);
        sim.write(0, 512);
        sim.settle()
            .expect("repair lets ordinary sampled rounds converge");
        sim.check_goals().expect("repaired goals succeed");
        assert!(sim.converged(&sim.members()));
    }
}

/// Peers that learned the same state through other devices should discover
/// equality in constant wire space, including on their first mutual exchange.
/// A per-peer saved checkpoint alone cannot provide this property.
#[test]
fn equal_state_learned_transitively_needs_no_per_entry_inventory() {
    let exchange_bytes = |entries| {
        let mut sim = Sim::new(Seed(8801));
        sim.advance(Duration::from_secs(60));
        for _ in 0..entries {
            sim.write(0, 64);
        }
        sim.finish_peer_rounds(1, 0);
        sim.finish_peer_rounds(2, 0);
        assert_eq!(sim.entries(1), sim.entries(2));
        assert_eq!(sim.entries(1).len(), entries);
        let before = sim.sends(1, 2) + sim.sends(2, 1);
        sim.finish_peer_rounds(1, 2);
        sim.sends(1, 2) + sim.sends(2, 1) - before
    };
    let small = exchange_bytes(1);
    let large = exchange_bytes(32);
    assert!(
        large <= small + 256,
        "equal inventories must cost a bounded summary, not one query per entry: {small} vs {large} bytes"
    );
}
