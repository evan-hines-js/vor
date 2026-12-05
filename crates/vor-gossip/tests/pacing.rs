//! Sync pacing through the production goal, listener and handshake on the
//! mock network, in controlled time: a member dialing as fast as it can is
//! answered once per window and never counted for it, honest members are
//! never refused, a lagging member still catches up at once, and a restart
//! of either end costs at most one refused connection.
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{Mutex, Notify},
    time::Instant,
};
use vor_gossip::{
    goal::{self, GoalEnd, PeerEnd, Target},
    listen,
    services::{run, ServiceSet},
    Capacities,
};
use vor_ids::{DeviceKey, GroupId};
use vor_onion::{MockNetwork, Reconnect, StallRule, SyncDial};
use vor_vault::local::LocalVault;

#[path = "support/stall.rs"]
mod stall;
use stall::STALL;
const GROUP: GroupId = GroupId::from_bytes([87; 32]);

struct World {
    directory: vor_test_fixtures::TemporaryStorageDir,
    vaults: Vec<Arc<Mutex<LocalVault>>>,
    devices: Vec<DeviceKey>,
    network: Arc<MockNetwork>,
}

impl World {
    fn new(members: usize) -> Self {
        let directory = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        let vaults =
            vor_test_fixtures::local_group(directory.path(), GROUP, members, |index, stream| {
                vor_test_fixtures::provider(0x9ace, &format!("member-{index}-{stream}"), &clock)
            });
        let devices = vaults
            .iter()
            .map(|vault| vault.view().member().unwrap().device_id().unwrap())
            .collect();
        Self {
            directory,
            vaults: vaults
                .into_iter()
                .map(|vault| Arc::new(Mutex::new(vault)))
                .collect(),
            devices,
            network: MockNetwork::new(),
        }
    }

    /// Device `index`'s process dies and starts again: its services go, and
    /// its vault opens afresh from its store.
    async fn restart(&self, index: usize) {
        self.network.kill(index as u64);
        let mut vault = self.vaults[index].lock().await;
        vault.lock();
        *vault = LocalVault::at(&self.directory.path().join(format!("{index}.db")), GROUP);
        vault
            .state()
            .locked()
            .unwrap()
            .unlock(
                vor_test_fixtures::test_master_key_arc(),
                vor_test_fixtures::provider(
                    0x9ace,
                    &format!("member-{index}-restart"),
                    &vor_test_fixtures::clock(),
                ),
            )
            .unwrap();
    }

    async fn serve(&self, index: usize) {
        let set = ServiceSet::new(
            self.network.host_port(index as u64),
            tokio::runtime::Handle::current(),
        );
        let changed = Arc::new(Notify::new());
        self.vaults[index].lock().await.on_services_changed({
            let changed = changed.clone();
            Arc::new(move || changed.notify_one())
        });
        tokio::spawn(run(self.vaults[index].clone(), set.clone(), changed));
        tokio::spawn(listen(
            self.vaults[index].clone(),
            set,
            StallRule::new(STALL),
            Capacities::default(),
        ));
        tokio::task::yield_now().await;
    }

    async fn pull(&self, from: usize, to: usize) -> PeerEnd {
        let end = goal::run(
            &self.vaults[from],
            self.network.dial_port(from as u64).as_ref(),
            Target::Member(self.devices[to]),
            Reconnect::new(StallRule::new(STALL)),
            &|_| {},
            std::future::pending(),
        )
        .await;
        let GoalEnd::Finished(done) = end else {
            panic!("{end:?}")
        };
        done.members()[0]
    }

    /// Whether device `at` holds no evidence against device `from`.
    async fn clean(&self, at: usize, from: usize) -> bool {
        self.vaults[at]
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .evidence(self.devices[from])
            .unwrap()
            .is_empty()
    }

    /// Connections device `from` opened to device `to`.
    fn opened(&self, from: usize, to: usize) -> usize {
        self.network
            .opened(from as u64, to as u64, vor_onion::Traffic::Sync)
    }

    /// One handshake from `from` to `to`'s current address that skips every
    /// pacing step a caller takes: whether `to` replied.
    async fn dial_raw(&self, from: usize, to: usize) -> bool {
        let contact = self.vaults[from]
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .dial_candidates(self.devices[to])
            .unwrap()[0]
            .clone();
        let discovery = self.vaults[from]
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .discovery_secret()
            .clone();
        let Ok(mut stream) = self
            .network
            .dial_port(from as u64)
            .sync(contact.address(), &discovery)
            .await
        else {
            return false;
        };
        let (first, _dialing) = self.vaults[from]
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .initiate(contact)
            .unwrap();
        stream.send(first).await.unwrap();
        matches!(
            tokio::time::timeout(Duration::from_millis(500), stream.recv()).await,
            Ok(Ok(_))
        )
    }
}

/// A modified member that dials twice a second for ten minutes is answered
/// at most once per window, and the refusals are not counted against it:
/// Tor's introduction limits already bound what the dials cost.
#[tokio::test(start_paused = true)]
async fn a_member_dialing_as_fast_as_it_can_is_refused_and_never_counted() {
    let world = World::new(2);
    world.serve(0).await;
    let (mut answered, mut dials) = (0u64, 0u64);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(600) {
        dials += 1;
        if world.dial_raw(1, 0).await {
            answered += 1;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    // At most one answer per hold of this two-device vault, and at least
    // five in six of those once dials are a half second apart.
    let most = 600 / vor_vault::pacing::Pace::of(2).held().as_secs();
    assert!(
        (most * 5 / 6..=most).contains(&answered),
        "{answered} of {dials} answered"
    );
    assert!(world.clean(0, 1).await);
}

/// Members that pull from each other back to back, both ways, are never
/// refused: every pull opens one connection, and each pull of the same
/// member waits out its window.
#[tokio::test(start_paused = true)]
async fn honest_members_pulling_back_to_back_are_never_refused() {
    let world = World::new(3);
    for index in 0..3 {
        world.serve(index).await;
    }
    let pairs = [(1, 0), (2, 0), (0, 1), (1, 2)];
    let mut finished = Vec::new();
    for round in 0..6 {
        for (from, to) in pairs {
            assert_eq!(
                world.pull(from, to).await,
                PeerEnd::Finished,
                "round {round}"
            );
        }
        finished.push(Instant::now());
    }
    for (from, to) in pairs {
        assert_eq!(world.opened(from, to), 6, "{from} dialed {to}");
    }
    for pair in finished.windows(2) {
        assert!(
            pair[1] - pair[0] >= vor_vault::pacing::Pace::of(3).shortest(),
            "{:?}",
            pair[1] - pair[0]
        );
    }
}

/// A member behind several commits catches up in bounded rounds, with one
/// connection per round and the same rest window as ordinary data pulls.
#[tokio::test(start_paused = true)]
async fn a_lagging_member_catches_up_in_paced_single_attempt_rounds() {
    let world = World::new(4);
    world.serve(0).await;
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
    for removed in [2, 3] {
        let mut owner = world.vaults[0].lock().await;
        vor_test_fixtures::remove(&mut owner.state().member().unwrap(), world.devices[removed]);
    }
    let owner_epoch = world.vaults[0]
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .epoch();
    tokio::time::sleep(Duration::from_secs(40)).await;
    let start = Instant::now();
    let mut finished = false;
    let mut previous = start;
    for round in 0..3 {
        let opened = world.opened(1, 0);
        let before = world.vaults[1]
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .epoch();
        let outcome = world.pull(1, 0).await;
        assert_eq!(world.opened(1, 0), opened + 1);
        if round > 0 {
            assert!(previous.elapsed() >= vor_vault::pacing::Pace::of(4).shortest());
        }
        previous = Instant::now();
        match outcome {
            PeerEnd::Finished => {
                finished = true;
                break;
            }
            PeerEnd::Retry => {}
            PeerEnd::ReceivedChanges(_) => {
                // A committed catch-up is now reported separately from Retry.
                // It must actually advance membership, not claim completion.
                let after = world.vaults[1]
                    .lock()
                    .await
                    .view()
                    .member()
                    .unwrap()
                    .epoch();
                assert!(
                    after > before,
                    "a receive report must reflect committed catch-up"
                );
            }
            other => panic!("catch-up round {round}: {other:?}"),
        }
    }
    assert!(finished, "catch-up did not finish in three rounds");
    assert_eq!(
        world.vaults[1]
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .epoch(),
        owner_epoch
    );
    assert!(world.clean(0, 1).await);
}

/// A member that syncs, restarts its app and syncs again at once forgot
/// the window it dialed in: it is refused once, quietly and uncounted, and
/// its Sync finishes at its next window.
#[tokio::test(start_paused = true)]
async fn a_restarted_caller_is_refused_once_and_syncs_at_its_next_window() {
    let world = World::new(2);
    world.serve(0).await;
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
    let synced = Instant::now();
    world.restart(1).await;
    assert_eq!(world.pull(1, 0).await, PeerEnd::Deferred);
    assert_eq!(world.opened(1, 0), 2, "no retry inside the refused round");
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
    let pace = vor_vault::pacing::Pace::of(2);
    assert!(
        (pace.shortest()..=pace.longest() + Duration::from_secs(5)).contains(&synced.elapsed()),
        "{:?}",
        synced.elapsed()
    );
    assert_eq!(world.opened(1, 0), 3);
    assert!(world.clean(0, 1).await);
}

/// A responder that restarts forgot every window: a member it answered just
/// before is answered again at once.
#[tokio::test(start_paused = true)]
async fn a_restarted_responder_answers_a_member_at_once() {
    let world = World::new(2);
    world.serve(0).await;
    assert!(world.dial_raw(1, 0).await);
    assert!(!world.dial_raw(1, 0).await);
    world.restart(0).await;
    world.serve(0).await;
    assert!(world.dial_raw(1, 0).await);
    assert!(!world.dial_raw(1, 0).await);
    assert!(world.clean(0, 1).await);
}
