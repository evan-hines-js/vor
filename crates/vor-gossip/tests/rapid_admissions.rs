//! Admissions in quick succession over a network whose descriptors take
//! seconds to minutes to publish: every device stays reachable at an
//! address its peers compute, the owner's catch-up addresses do not churn,
//! and every member converges without the owner pressing Sync.
#[path = "support/approval.rs"]
mod approval;

use std::{sync::Arc, time::Duration};
use tokio::sync::{Mutex, Notify};
use vor_crypto::{onion::Discovery, onion::HostedKey};
use vor_gossip::{
    goal::{self, GoalEnd, PeerEnd, Target},
    listen,
    pairing::{poll_access, PollOutcome},
    services::{run, ServiceSet},
    Capacities,
};
use vor_ids::OnionAddress;
use vor_ids::{DeviceKey, GroupId};
use vor_onion::{HostError, Hosted, MockNetwork, OnionHostPort, Ports, Reconnect, StallRule};
use vor_test_fixtures::test_master_key_arc;
use vor_vault::local::LocalVault;

#[path = "support/stall.rs"]
mod stall;
use stall::STALL;
fn group() -> GroupId {
    GroupId::from_bytes([84; 32])
}
const SEED: u64 = 0x0a11;
/// Descriptor publication over Tor, as the Kind gate measured it.
const PUBLICATION: (Duration, Duration) = (Duration::from_secs(9), Duration::from_secs(330));
const JOINERS: usize = 4;

/// The pace of this world's vault: the owner and its joiners.
fn pace() -> vor_vault::pacing::Pace {
    vor_vault::pacing::Pace::of(JOINERS + 1)
}

/// Hosts on the test network and records every launch's address.
struct Counting {
    host: Arc<dyn OnionHostPort>,
    launches: std::sync::Mutex<Vec<(OnionAddress, bool)>>,
}
impl OnionHostPort for Counting {
    fn host(
        &self,
        secret: &HostedKey,
        ports: Ports,
        discovery: &Discovery,
    ) -> Result<Hosted, HostError> {
        self.launches.lock().unwrap().push((
            secret.address(),
            matches!(discovery, Discovery::Restricted(_)),
        ));
        self.host.host(secret, ports, discovery)
    }
}

struct Device {
    vault: Arc<Mutex<LocalVault>>,
    id: DeviceKey,
}

struct World {
    directory: vor_test_fixtures::TemporaryStorageDir,
    clock: Arc<vor_sim::Clock>,
    network: Arc<MockNetwork>,
    devices: Vec<Device>,
    owner_host: Arc<Counting>,
}

impl World {
    /// The owner's vault alone on `network`, serving through a counting
    /// host, with the vault's clock following the test's.
    async fn founded(network: Arc<MockNetwork>) -> Self {
        let clock = vor_test_fixtures::clock();
        let directory = vor_test_fixtures::vault_directory();
        let owner = vor_test_fixtures::local_group(directory.path(), group(), 1, |_, stream| {
            vor_test_fixtures::provider(SEED, &format!("owner-{stream}"), &clock)
        })
        .pop()
        .unwrap();
        let id = owner.view().member().unwrap().device_id().unwrap();
        let owner_host = Arc::new(Counting {
            host: network.host_port(0),
            launches: std::sync::Mutex::new(Vec::new()),
        });
        let world = World {
            directory,
            clock: clock.clone(),
            network,
            devices: vec![Device {
                vault: Arc::new(Mutex::new(owner)),
                id,
            }],
            owner_host: owner_host.clone(),
        };
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                clock.advance(Duration::from_secs(1));
            }
        });
        world.serve(0, owner_host).await;
        world
    }

    fn provider(&self, label: &str) -> vor_crypto::Provider {
        vor_test_fixtures::provider(SEED, label, &self.clock)
    }

    /// Host device `index`'s plan and answer it for the rest of the test.
    async fn serve(&self, index: usize, host: Arc<dyn OnionHostPort>) {
        let vault = &self.devices[index].vault;
        let set = ServiceSet::new(host, tokio::runtime::Handle::current());
        let changed = Arc::new(Notify::new());
        vault.lock().await.on_services_changed({
            let changed = changed.clone();
            Arc::new(move || changed.notify_one())
        });
        tokio::spawn(run(vault.clone(), set.clone(), changed));
        tokio::spawn(listen(
            vault.clone(),
            set,
            StallRule::new(STALL),
            Capacities::default(),
        ));
        tokio::task::yield_now().await;
    }

    /// One Sync goal from device `from` to device `to`, run to its end.
    fn pull(&self, from: usize, to: usize) -> tokio::task::JoinHandle<PeerEnd> {
        let (vault, target, network) = (
            self.devices[from].vault.clone(),
            self.devices[to].id,
            self.network.clone(),
        );
        tokio::spawn(async move {
            let end = goal::run(
                &vault,
                network.dial_port(from as u64).as_ref(),
                Target::Member(target),
                Reconnect::new(StallRule::new(STALL)),
                &|_| {},
                std::future::pending(),
            )
            .await;
            let GoalEnd::Finished(done) = end else {
                panic!("{end:?}")
            };
            done.members()[0]
        })
    }

    /// Simulate subsequent user/automatic rounds while publication and
    /// membership settle. Every call to pull still spends exactly one attempt.
    async fn finish(&self, from: usize, to: usize) {
        let rounds = PUBLICATION.1.as_secs() / pace().shortest().as_secs() + JOINERS as u64 + 2;
        for _ in 0..rounds {
            match self.pull(from, to).await.unwrap() {
                PeerEnd::Finished => return,
                PeerEnd::Retry
                | PeerEnd::Yielded
                | PeerEnd::ReceivedChanges(_)
                | PeerEnd::Deferred => {}
                other => panic!("{from} pulling {to}: {other:?}"),
            }
        }
        panic!("{from} did not finish with {to} within {rounds} paced rounds");
    }

    /// A new device joins through a fresh invitation from the owner.
    async fn join(&mut self, label: &str) {
        let invitation = self.devices[0]
            .vault
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .create_invitation(&vor_test_fixtures::policy(
                vor_core::vault::MemberAccess::ReadWrite,
            ))
            .unwrap();
        let vault = Arc::new(Mutex::new(
            LocalVault::from_join_attempt(
                &self.directory.path().join(format!("{label}.db")),
                test_master_key_arc(),
                vor_crypto::pairing::JoinAttempt::from_invitation(
                    &invitation,
                    vor_crypto::pairing::DispatchWindow::IMMEDIATE,
                    vor_test_fixtures::test_master_key(),
                    self.provider(label),
                )
                .unwrap(),
            )
            .unwrap(),
        ));
        // Bound publication plus request/grant delivery in simulated time;
        // a missing test-person approval must fail instead of polling forever.
        let deadline = tokio::time::Instant::now() + 2 * PUBLICATION.1 + 2 * STALL;
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{label}: admission did not finish"
            );
            let node = self.devices.len() as u64;
            match poll_access(
                &vault,
                self.network.dial_port(node).as_ref(),
                StallRule::new(STALL),
            )
            .await
            {
                Ok(PollOutcome::Joined) => break,
                Ok(PollOutcome::AwaitingVerification) => {
                    approval::approve_join(&self.devices[0].vault, &vault).await;
                }
                _ => tokio::time::sleep(Duration::from_secs(5)).await,
            }
        }
        let id = vault
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .device_id()
            .unwrap();
        self.devices.push(Device { vault, id });
        let index = self.devices.len() - 1;
        self.serve(index, self.network.host_port(index as u64))
            .await;
    }

    async fn epoch(&self, index: usize) -> u64 {
        self.devices[index]
            .vault
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .epoch()
            .get()
    }

    /// Whether `from` can find `to` now at one of the addresses it would
    /// dial: a published descriptor its discovery key opens.
    async fn finds(&self, from: usize, to: usize) -> bool {
        let (candidates, key) = {
            let vault = self.devices[from].vault.lock().await;
            let engine = vault.view().member().unwrap();
            (
                engine
                    .access()
                    .unwrap()
                    .dial_candidates(self.devices[to].id)
                    .unwrap(),
                engine.discovery_secret().clone(),
            )
        };
        candidates
            .iter()
            .any(|contact: &vor_crypto::device::Contact| {
                self.network.descriptor(contact.address(), &key).is_ok()
            })
    }

    fn hosted(&self, index: usize) -> Vec<OnionAddress> {
        self.network.hosted_by(index as u64)
    }
}

/// Four devices join 60 to 90 seconds apart while every descriptor takes 9
/// to 330 seconds to publish. Throughout, every member, joiners included,
/// finds a published address of the owner that it computes, members only
/// press Sync, and everyone converges at the owner's epoch. The owner
/// launches one new address per admission and keeps every earlier one
/// answering in place.
#[tokio::test(start_paused = true)]
async fn rapid_admissions_keep_every_device_reachable_while_descriptors_publish() {
    let network = MockNetwork::builder()
        .propagation(PUBLICATION.0, PUBLICATION.1)
        .unwrap()
        .entropy(vor_sim::Seed(SEED).stream("propagation"))
        .build();
    let mut world = World::founded(network).await;
    tokio::time::sleep(PUBLICATION.1).await;

    let mut goals = Vec::new();
    let mut samples = 0;
    let mut lost = Vec::new();
    for (joined, spacing) in [60u64, 75, 90, 70].into_iter().enumerate() {
        world.join(&format!("joiner-{joined}")).await;
        // Every member presses Sync towards the owner after each admission.
        for member in 1..world.devices.len() {
            goals.push(world.pull(member, 0));
        }
        let until = tokio::time::Instant::now() + Duration::from_secs(spacing);
        while tokio::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_secs(5)).await;
            for member in 1..world.devices.len() {
                samples += 1;
                if !world.finds(member, 0).await {
                    lost.push((member, tokio::time::Instant::now()));
                }
            }
        }
    }
    assert_eq!(world.devices.len(), JOINERS + 1);
    for goal in goals {
        assert!(matches!(
            goal.await.unwrap(),
            PeerEnd::Finished
                | PeerEnd::Retry
                | PeerEnd::Yielded
                | PeerEnd::ReceivedChanges(_)
                | PeerEnd::Deferred
        ));
    }
    for member in 1..world.devices.len() {
        world.finish(member, 0).await;
    }
    // Once everyone has applied the last admission, each member syncs with
    // every other; nobody presses Sync on the owner.
    let mut finals = Vec::new();
    for from in 1..world.devices.len() {
        for to in 0..world.devices.len() {
            if from != to {
                finals.push((from, to, world.pull(from, to)));
            }
        }
    }
    for (from, to, goal) in finals {
        match goal.await.unwrap() {
            PeerEnd::Finished => {}
            PeerEnd::Retry | PeerEnd::Yielded | PeerEnd::ReceivedChanges(_) | PeerEnd::Deferred => {
                world.finish(from, to).await;
            }
            other => panic!("{from} pulling {to}: {other:?}"),
        }
    }
    for member in 1..world.devices.len() {
        assert_eq!(world.epoch(member).await, world.epoch(0).await);
    }
    assert!(samples > 100);
    assert!(
        lost.is_empty(),
        "members found no published owner address they compute: {lost:?}"
    );
    // Alone, the owner hosts no member address. It launches one open
    // invitation address per admission, and its one member address when the
    // first member arrives: every later admission keeps the generation, so
    // that address only widens its discovery list in place.
    let launches = world.owner_host.launches.lock().unwrap().clone();
    let open = launches
        .iter()
        .filter(|(_, restricted)| !restricted)
        .count();
    let restricted = launches.len() - open;
    assert_eq!(open, JOINERS, "{launches:?}");
    assert_eq!(restricted, 1, "{launches:?}");
    assert!(!world.hosted(0).is_empty());
}

/// Right after an admission, a member's newest address for the owner is not
/// dialable yet, and over Tor a lookup that finds no descriptor takes tens
/// of seconds to fail. Reuse the working route for the first round at the
/// new generation, then probe the new address in a later ordinary round.
#[tokio::test(start_paused = true)]
async fn a_new_generation_reuses_the_working_route_then_probes_the_newest() {
    const SPREAD: Duration = Duration::from_secs(120);
    const FAILED_LOOKUP: Duration = Duration::from_secs(20);
    let network = MockNetwork::builder()
        .propagation(SPREAD, SPREAD)
        .unwrap()
        .missing_descriptor(FAILED_LOOKUP)
        .entropy(vor_sim::Seed(SEED).stream("propagation"))
        .build();
    let mut world = World::founded(network).await;
    tokio::time::sleep(SPREAD).await;
    world.join("member").await;
    tokio::time::sleep(SPREAD * 2).await;
    assert_eq!(world.pull(1, 0).await.unwrap(), PeerEnd::Finished);
    // A second admission starts a new address the member computes once it
    // applies the commit, and that address is not dialable for `SPREAD`.
    world.join("second").await;
    let before = world.epoch(1).await;
    assert!(matches!(
        world.pull(1, 0).await.unwrap(),
        PeerEnd::ReceivedChanges(_)
    ));
    assert!(
        world.epoch(1).await > before,
        "the received commit advanced membership"
    );
    assert_eq!(world.epoch(1).await, world.epoch(0).await);
    // Past the owner's pace window, only a lookup could hold the Sync.
    tokio::time::sleep(pace().longest() + Duration::from_secs(1)).await;
    let began = tokio::time::Instant::now();
    assert_eq!(world.pull(1, 0).await.unwrap(), PeerEnd::Finished);
    assert!(
        began.elapsed() < FAILED_LOOKUP / 4,
        "the Sync waited {:?} on an address that was not dialable",
        began.elapsed()
    );
    // Reuse cannot pin a member to an old address forever. The next reserved
    // attempt probes the newest allowed endpoint; no second dial was added to
    // the preceding round to discover whether it was ready.
    tokio::time::sleep(SPREAD).await;
    let mut vault = world.devices[1].vault.lock().await;
    let mut engine = vault.state().member().unwrap();
    let owner = world.devices[0].id;
    let newest = engine.access().unwrap().dial_candidates(owner).unwrap()[0].address();
    let vor_vault::pacing::PullReservation::Ready(attempt) = engine
        .reserve_pull(owner, tokio::time::Instant::now().into_std())
        .unwrap()
    else {
        panic!("a rested round must reserve one attempt");
    };
    let (contact, discovery) = attempt.into_parts();
    assert_eq!(contact.address(), newest);
    assert!(world.network.descriptor(newest, &discovery).is_ok());
}
