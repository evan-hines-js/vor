//! Each device hosts exactly its vault's service plan, and every stream is
//! answered as the service it arrived on.
#[path = "support/approval.rs"]
mod approval;

use std::{sync::Arc, time::Duration};
use tokio::sync::{Mutex, Notify};
use vor_gossip::{
    goal::{self, GoalEnd, PeerEnd, Target},
    listen,
    pairing::{poll_access, PollOutcome},
    services::{run, PublishAttempt, ServiceClass, ServiceSet, ServiceStatus},
    Capacities,
};
use vor_ids::{DeviceKey, GroupId};
use vor_onion::{Launches, MockNetwork, Reconnect, StallRule, SyncDial};
use vor_test_fixtures::test_master_key_arc;
use vor_vault::local::LocalVault;

#[path = "support/stall.rs"]
mod stall;
use stall::STALL;

struct World {
    directory: vor_test_fixtures::TemporaryStorageDir,
    vaults: Vec<Arc<Mutex<LocalVault>>>,
    devices: Vec<DeviceKey>,
    network: Arc<MockNetwork>,
}

impl World {
    /// An owner and `members - 1` members at one epoch.
    fn new(members: usize) -> Self {
        Self::on(members, MockNetwork::new())
    }

    /// As `new`, on `network`.
    fn on(members: usize, network: Arc<MockNetwork>) -> Self {
        let directory = vor_test_fixtures::vault_directory();
        let vaults = vor_test_fixtures::local_group(
            directory.path(),
            GroupId::from_bytes([83; 32]),
            members,
            |index, stream| {
                vor_test_fixtures::provider(
                    0x5e41,
                    &format!("member-{index}-{stream}"),
                    &vor_test_fixtures::clock(),
                )
            },
        );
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
            network,
        }
    }

    /// Host vault `index`'s plan and answer it, for as long as the test runs.
    async fn serve(&self, index: usize) -> Arc<ServiceSet> {
        self.serve_watched(index).await.0
    }

    /// As `serve`, with the reconcile task, which follows the vault lease.
    async fn serve_watched(
        &self,
        index: usize,
    ) -> (
        Arc<ServiceSet>,
        tokio::task::JoinHandle<Result<(), vor_vault::local::LocalVaultError>>,
    ) {
        let set = ServiceSet::new(
            self.network.host_port(index as u64),
            tokio::runtime::Handle::current(),
        );
        let changed = Arc::new(Notify::new());
        self.vaults[index].lock().await.on_services_changed({
            let changed = changed.clone();
            Arc::new(move || changed.notify_one())
        });
        let reconcile = tokio::spawn(run(self.vaults[index].clone(), set.clone(), changed));
        tokio::spawn(listen(
            self.vaults[index].clone(),
            set.clone(),
            StallRule::new(STALL),
            Capacities::default(),
        ));
        tokio::task::yield_now().await;
        (set, reconcile)
    }

    /// How many launches were asked at this device's current address.
    async fn current_launches(&self, index: usize) -> usize {
        let current = self.current_address(index).await;
        self.network
            .launches()
            .iter()
            .filter(|(address, _)| *address == current)
            .count()
    }

    async fn current_address(&self, index: usize) -> vor_ids::OnionAddress {
        self.vaults[index]
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .service_plan()
            .unwrap()
            .current()
            .address()
    }

    async fn epoch(&self, index: usize) -> u64 {
        self.vaults[index]
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .epoch()
            .get()
    }

    async fn discovery(&self, index: usize) -> vor_crypto::onion::DiscoverySecret {
        self.vaults[index]
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .discovery_secret()
            .clone()
    }

    /// The owner removes device `index`.
    async fn remove(&self, index: usize) {
        let mut owner = self.vaults[0].lock().await;
        vor_test_fixtures::remove(&mut owner.state().member().unwrap(), self.devices[index]);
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
        assert_eq!(done.members().len(), 1);
        done.members()[0]
    }
}

#[tokio::test(start_paused = true)]
async fn a_member_hello_at_an_invitation_address_gets_no_answer() {
    let world = World::new(2);
    let invitation = world.vaults[0]
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let set = world.serve(0).await;
    assert_eq!(world.network.hosted_by(0), {
        let mut hosted = vec![
            world.current_address(0).await,
            invitation.committer().address(),
        ];
        hosted.sort();
        hosted
    });
    assert_eq!(set.reachable_invitations().len(), 1);
    let owner = world.vaults[1]
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .dial_candidates(world.devices[0])
        .unwrap()[0]
        .clone();
    let mut stream = world
        .network
        .dial_port(0)
        .sync(invitation.committer().address(), &world.discovery(1).await)
        .await
        .unwrap();
    let (first, _dialing) = world.vaults[1]
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .initiate(owner)
        .unwrap();
    stream.send(first).await.unwrap();
    let reply = tokio::time::timeout(2 * STALL, stream.recv()).await;
    assert!(
        !matches!(reply, Ok(Ok(_))),
        "the invitation service answered a member hello"
    );
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
}

#[tokio::test(start_paused = true)]
async fn an_invitation_address_ends_once_its_joiner_is_admitted() {
    let world = World::new(1);
    let invitation = world.vaults[0]
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let set = world.serve(0).await;
    let joiner = Arc::new(Mutex::new(
        LocalVault::from_join_attempt(
            &world.directory.path().join("joiner.db"),
            test_master_key_arc(),
            vor_crypto::pairing::JoinAttempt::from_invitation(
                &invitation,
                vor_crypto::pairing::DispatchWindow::IMMEDIATE,
                vor_test_fixtures::test_master_key(),
                vor_test_fixtures::provider(0x5e41, "member-9", &vor_test_fixtures::clock()),
            )
            .unwrap(),
        )
        .unwrap(),
    ));
    let outcome = poll_access(
        &joiner,
        world.network.dial_port(0).as_ref(),
        StallRule::new(STALL),
    )
    .await
    .unwrap();
    assert_eq!(outcome, PollOutcome::AwaitingVerification);
    approval::approve_join(&world.vaults[0], &joiner).await;
    assert_eq!(
        poll_access(
            &joiner,
            world.network.dial_port(0).as_ref(),
            StallRule::new(STALL)
        )
        .await
        .unwrap(),
        PollOutcome::Joined
    );
    // The invitation stays answerable until its joiner is admitted as a
    // member, so a lost grant can be fetched again.
    assert_eq!(set.reachable_invitations().len(), 1);
    let end = goal::run(
        &joiner,
        world.network.dial_port(0).as_ref(),
        Target::Member(world.devices[0]),
        Reconnect::new(StallRule::new(STALL)),
        &|_| {},
        std::future::pending(),
    )
    .await;
    assert!(matches!(end, GoalEnd::Finished(ref done) if done.members() == [PeerEnd::Finished]));
    tokio::task::yield_now().await;
    assert!(set.reachable_invitations().is_empty());
    assert_eq!(
        world.network.hosted_by(0),
        vec![world.current_address(0).await]
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_callers_of_one_class_leave_the_others_answered() {
    let world = World::new(2);
    let invitation = world.vaults[0]
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    world.serve(0).await;
    let caller = world.discovery(1).await;
    let mut stalled = Vec::new();
    for _ in 0..Capacities::default().get(ServiceClass::Invitation) {
        stalled.push(
            world
                .network
                .dial_port(0)
                .sync(invitation.committer().address(), &caller)
                .await
                .unwrap(),
        );
    }
    let began = tokio::time::Instant::now();
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
    assert!(began.elapsed() < STALL);
}

#[tokio::test(start_paused = true)]
async fn a_removed_device_cannot_find_the_address_kept_for_a_lagging_member() {
    let world = World::new(3);
    let previous = world.current_address(0).await;
    {
        let mut owner = world.vaults[0].lock().await;
        vor_test_fixtures::remove(&mut owner.state().member().unwrap(), world.devices[2]);
    }
    assert!(world.epoch(1).await < world.epoch(0).await, "member 1 lags");
    world.serve(0).await;
    assert!(world.network.hosted_by(0).contains(&previous));
    // The removed device still computes the owner's previous address.
    let candidates = world.vaults[2]
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .dial_candidates(world.devices[0])
        .unwrap();
    assert_eq!(candidates[0].address(), previous);
    assert_eq!(
        world
            .network
            .dial_port(0)
            .sync(previous, &world.discovery(2).await)
            .await
            .unwrap_err(),
        vor_onion::TransportError::PeerNotFound
    );
    // The lagging member it was kept for finds it and catches up; the
    // address stays the owner's previous one, for members of both
    // generations only, until the owner's new one is reached.
    world.pull(1, 0).await;
    assert_eq!(world.epoch(1).await, world.epoch(0).await);
    tokio::task::yield_now().await;
    assert!(world
        .network
        .descriptor(previous, &world.discovery(2).await)
        .is_err());
}

/// A device removed while it was itself lagging was authorised to find the
/// owner's previous address and may still hold its descriptor. The removal
/// relaunches that service with fresh introduction points at the same
/// address, so the old descriptor reaches nothing, while the lagging member
/// it is still kept for finds it again.
#[tokio::test(start_paused = true)]
async fn a_removal_relaunches_previous_services_so_an_old_descriptor_reaches_nothing() {
    let world = World::new(4);
    let previous = world.current_address(0).await;
    world.serve(0).await;
    // The current address becomes a previous one at the same address, and
    // the new one starts beside it.
    world.remove(2).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let hosted = world.network.hosted_by(0);
    assert_eq!(hosted.len(), 2);
    assert!(hosted.contains(&previous));
    assert!(hosted.contains(&world.current_address(0).await));
    // Devices 1 and 3 lag, so they may discover the previous address.
    assert!(world.epoch(1).await < world.epoch(0).await);
    assert!(world.epoch(3).await < world.epoch(0).await);
    let held = world
        .network
        .descriptor(previous, &world.discovery(3).await)
        .unwrap();
    world.remove(3).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        world.network.hosted_by(0).contains(&previous),
        "the address stays for the member still lagging"
    );
    assert_eq!(
        world
            .network
            .introduce(1, &held, vor_onion::ServicePort::Sync)
            .err()
            .unwrap(),
        vor_onion::TransportError::PeerNotFound,
        "a descriptor from before the removal reaches nothing"
    );
    assert_eq!(
        world
            .network
            .descriptor(previous, &world.discovery(3).await)
            .unwrap_err(),
        vor_onion::TransportError::PeerNotFound
    );
    world.pull(1, 0).await;
    assert_eq!(world.epoch(1).await, world.epoch(0).await);
}

/// Collects everything a subscriber writes.
#[derive(Clone, Default)]
struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A service that cannot start is logged by what failed, never by the
/// adapter's error text, which can name local state paths.
#[tokio::test(start_paused = true)]
async fn a_failed_launch_is_logged_without_the_adapter_text() {
    let world = World::new(2);
    let current = world.current_address(0).await;
    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _default = tracing::subscriber::set_default(subscriber);
    world.network.refuse(Launches::At(current));
    let set = ServiceSet::new(
        world.network.host_port(0),
        tokio::runtime::Handle::current(),
    );
    let reconcile = tokio::spawn(run(world.vaults[0].clone(), set, Arc::new(Notify::new())));
    tokio::time::sleep(Duration::from_secs(1)).await;
    reconcile.abort();
    let output = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        output.contains("a planned service could not start"),
        "{output}"
    );
    assert!(!output.contains(vor_onion::REFUSED_LAUNCH), "{output}");
    assert!(!output.contains("mock-private"), "{output}");
}

/// One service failing to launch leaves every other planned service running.
#[tokio::test(start_paused = true)]
async fn a_service_that_cannot_launch_leaves_the_others_running() {
    let world = World::new(2);
    let invitation = world.vaults[0]
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap()
        .committer()
        .address();
    let current = world.current_address(0).await;
    let plan = world.vaults[0]
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .service_plan()
        .unwrap();
    for (node, (refused, running)) in [(current, invitation), (invitation, current)]
        .into_iter()
        .enumerate()
    {
        world.network.refuse(Launches::At(refused));
        let set = ServiceSet::new(
            world.network.host_port(node as u64),
            tokio::runtime::Handle::current(),
        );
        assert!(set.reconcile(&plan).is_err());
        let expected = if refused == current {
            ServiceStatus::Unavailable
        } else {
            ServiceStatus::Reachable
        };
        assert_eq!(set.status(), expected, "node {node}");
        assert_eq!(set.running(), vec![running]);
        world.network.admit(Launches::At(refused));
        set.clear();
    }
}

/// A member that applies a removal hosts its new address beside its
/// previous one, and relaunches the previous one with fresh introduction
/// points, since the removed device could discover it: once it publishes the
/// owner reaches the member there or at the new address, and the removed
/// device finds neither.
#[tokio::test(start_paused = true)]
async fn a_removal_relaunches_the_previous_address_and_members_still_meet() {
    let world = World::on(
        3,
        MockNetwork::builder()
            .publication(Duration::from_secs(30))
            .build(),
    );
    world.serve(0).await;
    world.serve(1).await;
    tokio::time::sleep(Duration::from_secs(31)).await;
    // The owner last reached the member at its current address, which the
    // member therefore keeps for it once the removal moves it on.
    assert_eq!(world.pull(0, 1).await, PeerEnd::Finished);
    let previous = world.current_address(1).await;
    let launches = world.network.launches().len();
    world.remove(2).await;
    // Publication and epoch catch-up can each consume a bounded round. Keep
    // the security assertions below, but explicitly request later rounds:
    // one per window while the new address publishes, then six.
    let rounds = 30 / vor_vault::pacing::Pace::of(3).shortest().as_secs() + 6;
    tokio::time::timeout(Duration::from_secs(300), async {
        for _ in 0..rounds {
            match world.pull(1, 0).await {
                PeerEnd::Finished => return,
                PeerEnd::Deferred
                | PeerEnd::Yielded
                | PeerEnd::ReceivedChanges(_)
                | PeerEnd::Retry => {}
                end => panic!("remaining member cannot catch up: {end:?}"),
            }
        }
        panic!("remaining member did not finish within {rounds} paced rounds");
    })
    .await
    .expect("catch-up must finish within the virtual deadline");
    assert_eq!(world.epoch(1).await, world.epoch(0).await);
    tokio::task::yield_now().await;
    let current = world.current_address(1).await;
    assert_ne!(current, previous);
    let hosted = world.network.hosted_by(1);
    assert_eq!(hosted.len(), 2);
    assert!(hosted.contains(&previous) && hosted.contains(&current));
    assert!(
        world.network.launches()[launches..]
            .iter()
            .any(|(address, _)| *address == previous),
        "the previous address relaunched"
    );
    tokio::time::sleep(Duration::from_secs(31)).await;
    world
        .network
        .descriptor(previous, &world.discovery(0).await)
        .unwrap();
    assert_eq!(
        world
            .network
            .descriptor(previous, &world.discovery(2).await)
            .unwrap_err(),
        vor_onion::TransportError::PeerNotFound
    );
    assert_eq!(world.pull(0, 1).await, PeerEnd::Finished);
}

#[tokio::test(start_paused = true)]
async fn the_first_member_admitted_at_the_current_address_proves_it_reachable() {
    let world = World::on(
        2,
        MockNetwork::builder()
            .status_lag(Duration::from_secs(3600))
            .build(),
    );
    let set = world.serve(0).await;
    assert_eq!(
        set.status(),
        ServiceStatus::Publishing(PublishAttempt::First)
    );
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
    assert_eq!(set.status(), ServiceStatus::Reachable);
}

/// A goal that tried every other member retains every outcome. A silent
/// member must not erase the answering member's evidence or be counted as
/// a completed exchange.
#[tokio::test(start_paused = true)]
async fn sampled_goals_report_both_peers_without_claiming_the_silent_one_finished() {
    use goal::{MemberState, Status};
    let world = World::new(3);
    world.serve(1).await;
    let roster = world.vaults[0]
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .membership_view()
        .unwrap()
        .members;
    let place = |device| {
        roster
            .iter()
            .position(|member| member.device == device)
            .unwrap()
            + 1
    };
    let dial = world.network.dial_port(0);
    let latest = std::sync::Mutex::new(std::collections::BTreeMap::new());
    let status = |status| {
        if let Status::Pulling { member, .. } = status {
            latest
                .lock()
                .unwrap()
                .insert(member.member.get(), member.state);
        }
    };
    let end = tokio::time::timeout(
        Duration::from_secs(300),
        goal::run(
            &world.vaults[0],
            dial.as_ref(),
            Target::Members,
            Reconnect::new(StallRule::new(STALL)),
            &status,
            std::future::pending(),
        ),
    )
    .await
    .expect("a sampled round must yield even when its peer is silent");
    let GoalEnd::Finished(done) = end else {
        panic!("{end:?}")
    };
    let observed = latest.into_inner().unwrap();
    let goal::RoundOutcome::Partial(attempts) = done.round() else {
        panic!("one answered, the other did not: {done:?}");
    };
    let attempts: Vec<_> = attempts.iter().collect();
    assert_eq!(attempts.len(), 2, "every other member once");
    for (member, end) in attempts {
        assert_eq!(observed[&member.get()], MemberState::Done(*end));
    }
    assert_eq!(observed.len(), 2);
    assert_eq!(
        observed[&place(world.devices[1])],
        MemberState::Done(PeerEnd::Finished)
    );
    assert_eq!(
        observed[&place(world.devices[2])],
        MemberState::Done(PeerEnd::Deferred)
    );
}

/// In a two-member vault one completed exchange completes a Sync: the goal
/// needs every other member when there are fewer than two.
#[tokio::test(start_paused = true)]
async fn a_two_member_sync_completes_after_one_exchange() {
    for (from, to) in [(0, 1), (1, 0)] {
        let world = World::new(2);
        world.serve(to).await;
        let dial = world.network.dial_port(from as u64);
        let end = goal::run(
            &world.vaults[from],
            dial.as_ref(),
            Target::Members,
            Reconnect::new(StallRule::new(STALL)),
            &|_| {},
            std::future::pending(),
        )
        .await;
        assert!(
            matches!(end, GoalEnd::Finished(ref done) if done.members() == [PeerEnd::Finished]),
            "{end:?}"
        );
        assert_eq!(
            world
                .network
                .opened(from as u64, to as u64, vor_onion::Traffic::Sync),
            1
        );
    }
}

/// Every member service is restricted to exactly the current members who
/// can compute its address, so its descriptor stays small enough for every
/// directory to accept. The current address turns previous in place; a
/// removal that shuts a device out relaunches.
#[tokio::test(start_paused = true)]
async fn every_restricted_launch_authorizes_exactly_its_members() {
    let world = World::new(4);
    let previous = world.current_address(0).await;
    world.serve(0).await;
    // Every launch after the first `from`, with its address; each one is
    // restricted.
    let restricted = |network: &MockNetwork, from: usize| {
        network.launches()[from..]
            .iter()
            .map(|(address, discovery)| match discovery {
                vor_crypto::onion::Discovery::Restricted(keys) => (*address, keys.clone()),
                vor_crypto::onion::Discovery::Open => panic!("an open member service"),
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let keys_at = |address| match world.network.discovery(address) {
        Some(vor_crypto::onion::Discovery::Restricted(keys)) => keys,
        other => panic!("{other:?}"),
    };
    let lagging_1 = world.discovery(1).await.public();
    let lagging_2 = world.discovery(2).await.public();
    let lagging_3 = world.discovery(3).await.public();
    assert_eq!(
        restricted(&world.network, 0),
        [(previous, [lagging_1, lagging_2, lagging_3].into())].into()
    );
    // The removed device could discover the current address, so it
    // relaunches as a previous one for the members of its generation.
    let before = world.network.launches().len();
    world.remove(2).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let current = world.current_address(0).await;
    assert_eq!(
        restricted(&world.network, before),
        [
            (previous, [lagging_1, lagging_3].into()),
            (current, [lagging_1, lagging_3].into())
        ]
        .into()
    );
    assert_eq!(keys_at(previous), [lagging_1, lagging_3].into());
    // Device 1 still lags, now behind two generations; device 3 is gone.
    let before = world.network.launches().len();
    world.remove(3).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let launched = restricted(&world.network, before);
    assert_eq!(launched.len(), 3);
    for (_, keys) in &launched {
        assert_eq!(*keys, [lagging_1].into());
    }
    assert!(
        launched.iter().any(|(address, _)| *address == previous),
        "the previous address relaunched"
    );
}

/// A current address whose launch is refused reads unavailable, and the
/// reconcile task tries it again at a paced interval on its own, without
/// any other notice, until it runs.
#[tokio::test(start_paused = true)]
async fn an_unstarted_service_is_tried_again_until_it_runs() {
    let world = World::new(2);
    let current = world.current_address(0).await;
    world.network.refuse(Launches::At(current));
    let set = world.serve(0).await;
    assert_eq!(set.status(), ServiceStatus::Unavailable);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(set.status(), ServiceStatus::Unavailable);
    world.network.admit(Launches::At(current));
    tokio::time::sleep(Duration::from_secs(130)).await;
    assert_eq!(world.network.hosted_by(0), vec![current]);
    assert_eq!(set.status(), ServiceStatus::Reachable);
}

/// A service that keeps failing is relaunched at a paced interval, not as
/// fast as it fails: over two minutes of failing every time it starts, it
/// launches a handful of times, and the pacing resets only once it is
/// reachable again.
#[tokio::test(start_paused = true)]
async fn a_service_that_keeps_failing_relaunches_at_a_paced_interval() {
    let world = World::new(2);
    let _set = world.serve(0).await;
    let current = world.current_address(0).await;
    let launches = |network: &MockNetwork| {
        network
            .launches()
            .iter()
            .filter(|(address, _)| *address == current)
            .count()
    };
    let before = launches(&world.network);
    for _ in 0..120 {
        world.network.fail_service(current);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let relaunches = launches(&world.network) - before;
    assert!(
        relaunches <= 8,
        "{relaunches} relaunches in two minutes of failures"
    );
}

/// A service that fails after it published is launched again at its
/// address, and members reach it there.
#[tokio::test(start_paused = true)]
async fn a_service_that_fails_after_publishing_is_launched_again() {
    let world = World::new(2);
    let set = world.serve(0).await;
    let current = world.current_address(0).await;
    assert_eq!(set.status(), ServiceStatus::Reachable);
    world.network.fail_service(current);
    assert_eq!(
        set.status(),
        ServiceStatus::Unavailable,
        "a failed service is unavailable until its replacement starts"
    );
    // Relaunches are paced; the first comes after the first pause.
    tokio::time::sleep(vor_onion::Reconnect::FIRST_PAUSE * 2).await;
    assert_eq!(world.network.hosted_by(0), vec![current]);
    assert_eq!(set.status(), ServiceStatus::Reachable);
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
}

const DAY: Duration = Duration::from_hours(24);
/// Slow Tor publication keeps its introduction points and publisher alive.
#[tokio::test(start_paused = true)]
async fn slow_publication_waits_for_tor_instead_of_restarting_on_a_timer() {
    let world = World::on(
        2,
        MockNetwork::builder()
            .publication(Duration::from_mins(16))
            .build(),
    );
    let (set, reconcile) = world.serve_watched(0).await;
    tokio::time::sleep(Duration::from_mins(15)).await;
    assert_eq!(
        world.current_launches(0).await,
        1,
        "publishing is not a terminal failure"
    );
    assert!(!reconcile.is_finished());
    tokio::time::sleep(Duration::from_mins(2)).await;
    assert_eq!(set.status(), ServiceStatus::Reachable);
    assert_eq!(world.current_launches(0).await, 1);
}

const MINUTE: Duration = Duration::from_secs(60);

/// A descriptor a directory accepts at minute four ends the watchdog: no
/// relaunch and no restart follow.
#[tokio::test(start_paused = true)]
async fn an_address_published_at_minute_four_is_never_relaunched_or_restarted() {
    let world = World::on(2, MockNetwork::builder().publication(4 * MINUTE).build());
    let (set, reconcile) = world.serve_watched(0).await;
    tokio::time::sleep(4 * MINUTE + Duration::from_secs(1)).await;
    assert_eq!(set.status(), ServiceStatus::Reachable);
    tokio::time::sleep(20 * MINUTE).await;
    assert_eq!(world.current_launches(0).await, 1);
    assert!(!reconcile.is_finished());
    assert_eq!(set.status(), ServiceStatus::Reachable);
}

/// A member arriving at the current address proves it published, whatever
/// Tor reports, so the watchdog leaves it alone.
#[tokio::test(start_paused = true)]
async fn a_reached_service_is_never_relaunched_by_the_watchdog() {
    let world = World::on(2, MockNetwork::builder().status_lag(DAY).build());
    let (set, reconcile) = world.serve_watched(0).await;
    tokio::time::sleep(MINUTE).await;
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
    assert_eq!(set.status(), ServiceStatus::Reachable);
    tokio::time::sleep(20 * MINUTE).await;
    assert_eq!(world.current_launches(0).await, 1);
    assert!(!reconcile.is_finished());
}

/// The current address is discoverable only by the current other members:
/// a stranger's discovery key finds no descriptor, a member's does, and a
/// device the owner admits finds the owner's same current address at once.
#[tokio::test(start_paused = true)]
async fn only_current_members_discover_the_current_address() {
    let world = World::new(3);
    world.serve(0).await;
    let current = world.current_address(0).await;
    assert_eq!(
        world.network.discovery(current),
        Some(vor_crypto::onion::Discovery::Restricted(
            [
                world.discovery(1).await.public(),
                world.discovery(2).await.public()
            ]
            .into()
        ))
    );
    let stranger = vor_crypto::onion::DiscoverySecret::from_seed(&[0x77; 32]);
    assert!(world.network.descriptor(current, &stranger).is_err());
    assert!(world
        .network
        .descriptor(current, &world.discovery(1).await)
        .is_ok());
    let joined = {
        let mut owner = world.vaults[0].lock().await;
        let joined = vor_test_fixtures::join_local(
            &mut owner.state().member().unwrap(),
            vor_core::vault::MemberAccess::ReadWrite,
            &world.directory.path().join("joined.db"),
            vor_test_fixtures::provider(0x5e41, "joined", &vor_test_fixtures::clock()),
        );
        joined
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(world.current_address(0).await, current);
    let key = joined.view().member().unwrap().discovery_secret().clone();
    assert!(world.network.descriptor(current, &key).is_ok());
    assert!(world.network.descriptor(current, &stranger).is_err());
}

/// A join keeps every address: the owner, as it admits the device, and a
/// member, as it applies the add, widen their current address's discovery
/// to the joiner in place, and no member address launches again. The one
/// launch the join adds is the invitation's own address.
#[tokio::test(start_paused = true)]
async fn a_join_relaunches_nothing() {
    let world = World::new(2);
    world.serve(0).await;
    world.serve(1).await;
    let before = [
        world.current_address(0).await,
        world.current_address(1).await,
    ];
    let member_launches = || {
        world
            .network
            .launches()
            .iter()
            .filter(|(address, _)| before.contains(address))
            .count()
    };
    let launches = member_launches();
    let joined = {
        let mut owner = world.vaults[0].lock().await;
        let joined = vor_test_fixtures::join_local(
            &mut owner.state().member().unwrap(),
            vor_core::vault::MemberAccess::ReadWrite,
            &world.directory.path().join("joined.db"),
            vor_test_fixtures::provider(0x5e41, "joined", &vor_test_fixtures::clock()),
        );
        joined
    };
    tokio::time::timeout(Duration::from_secs(300), async {
        for _ in 0..6 {
            if world.epoch(1).await == world.epoch(0).await {
                return;
            }
            match world.pull(1, 0).await {
                PeerEnd::Finished
                | PeerEnd::Deferred
                | PeerEnd::Yielded
                | PeerEnd::ReceivedChanges(_)
                | PeerEnd::Retry => {}
                end => panic!("the member cannot take the add: {end:?}"),
            }
        }
        panic!("the member did not take the add within six rounds");
    })
    .await
    .expect("the add must arrive within the virtual deadline");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        [
            world.current_address(0).await,
            world.current_address(1).await
        ],
        before
    );
    assert_eq!(member_launches(), launches, "a join relaunched");
    let key = joined.view().member().unwrap().discovery_secret().clone();
    for address in before {
        assert!(world.network.descriptor(address, &key).is_ok());
    }
}

/// A device alone in its vault has no one to be discovered by, so it hosts
/// no member address at all.
#[tokio::test(start_paused = true)]
async fn a_device_alone_in_its_vault_hosts_no_member_address() {
    let world = World::new(1);
    let set = world.serve(0).await;
    assert_eq!(world.network.hosted_by(0).len(), 0);
    assert_eq!(set.status(), ServiceStatus::Alone);
}

/// Read `expected.len()` bytes `dialed` writes on the stream `accepted`.
async fn carried(
    dialed: &mut vor_onion::egress::OutboundStream,
    accepted: &mut vor_onion::egress::OutboundStream,
    expected: &[u8],
) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    dialed.write_all(expected).await.unwrap();
    let mut bytes = vec![0; expected.len()];
    accepted.read_exact(&mut bytes).await.unwrap();
    bytes
}

/// The file layer's one listener answers downloads at the current address,
/// and keeps answering at the new one once a removal moves it: each
/// download waits only in its service's own queue, and a download at the
/// address the device moved away from finds no file port.
#[tokio::test(start_paused = true)]
async fn the_file_listener_follows_the_current_address_through_a_removal() {
    use vor_onion::{DialPort, ServicePort};
    let world = World::new(3);
    let set = world.serve(0).await;
    let files = set.files();
    let discovery = world.discovery(1).await;
    let dial = world.network.dial_port(1);
    let first = world.current_address(0).await;
    let mut dialed = dial
        .open(
            first,
            ServicePort::Files,
            vor_onion::ClientDiscovery::Restricted(&discovery),
        )
        .await
        .unwrap();
    let mut accepted = files.accept().await.unwrap();
    assert_eq!(
        carried(&mut dialed, &mut accepted, b"first").await,
        b"first"
    );
    world.remove(2).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let next = world.current_address(0).await;
    assert_ne!(next, first);
    let mut dialed = dial
        .open(
            next,
            ServicePort::Files,
            vor_onion::ClientDiscovery::Restricted(&discovery),
        )
        .await
        .unwrap();
    let mut accepted = files.accept().await.unwrap();
    assert_eq!(carried(&mut dialed, &mut accepted, b"next").await, b"next");
    assert!(
        dial.open(
            first,
            ServicePort::Files,
            vor_onion::ClientDiscovery::Restricted(&discovery)
        )
        .await
        .is_err(),
        "the earlier address answers sync only"
    );
}

/// A previous successful exchange cannot hide Tor losing reachability.
#[tokio::test(start_paused = true)]
async fn a_recovering_service_is_not_online_and_is_not_restarted() {
    let world = World::new(2);
    let (set, reconcile) = world.serve_watched(0).await;
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
    assert_eq!(set.status(), ServiceStatus::Reachable);
    let address = world.current_address(0).await;
    world.network.recover_service(address, 16 * MINUTE);
    assert_eq!(
        set.status(),
        ServiceStatus::Publishing(PublishAttempt::First)
    );
    tokio::time::sleep(15 * MINUTE).await;
    assert_eq!(world.current_launches(0).await, 1);
    assert!(!reconcile.is_finished());
    tokio::time::sleep(2 * MINUTE).await;
    assert_eq!(set.status(), ServiceStatus::Reachable);
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
}

/// An owner's first invitation still needs its onion published.
#[tokio::test(start_paused = true)]
async fn an_owner_waits_for_the_invitation_address_before_showing_online() {
    let world = World::on(1, MockNetwork::builder().publication(4 * MINUTE).build());
    world.vaults[0]
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let set = world.serve(0).await;
    assert_eq!(
        set.status(),
        ServiceStatus::Publishing(PublishAttempt::First)
    );
    tokio::time::sleep(5 * MINUTE).await;
    assert_eq!(set.status(), ServiceStatus::Reachable);
}

/// A quiet vault must retire old listeners at the deadline without a Sync,
/// membership update, or another UI action waking the service watcher.
#[tokio::test(start_paused = true)]
async fn old_onions_close_on_the_timer_without_other_activity() {
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let vaults = vor_test_fixtures::local_group(
        directory.path(),
        GroupId::from_bytes([84; 32]),
        3,
        |index, stream| vor_test_fixtures::provider(3319, &format!("{index}-{stream}"), &clock),
    );
    let devices = vaults
        .iter()
        .map(|vault| vault.view().member().unwrap().device_id().unwrap())
        .collect();
    let world = World {
        directory,
        devices,
        vaults: vaults
            .into_iter()
            .map(|vault| Arc::new(Mutex::new(vault)))
            .collect(),
        network: MockNetwork::new(),
    };
    vor_test_fixtures::approve_in(
        &mut world.vaults[0].lock().await.state().member().unwrap(),
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::OnionRetention(
                vor_crypto::OnionRetention::Days(std::num::NonZeroU16::new(1).unwrap()),
            ),
        )],
    )
    .unwrap();
    let old = world.current_address(0).await;
    world.remove(2).await;
    let (_set, reconcile) = world.serve_watched(0).await;
    assert!(world.network.hosted_by(0).contains(&old));
    assert!(clock.advance(Duration::from_hours(24)));
    tokio::time::sleep(Duration::from_secs(86401)).await;
    assert!(!world.network.hosted_by(0).contains(&old));
    assert_eq!(
        world.network.hosted_by(0),
        vec![world.current_address(0).await]
    );
    assert!(!reconcile.is_finished());
}

/// Catch-up reachability is useful evidence, but never proves the new address.
#[tokio::test(start_paused = true)]
async fn a_working_previous_address_is_a_distinct_transition_state() {
    let world = World::new(3);
    let set = world.serve(0).await;
    let previous = world.current_address(0).await;
    world.remove(2).await;
    tokio::task::yield_now().await;
    let current = world.current_address(0).await;
    assert_ne!(previous, current);
    assert_eq!(set.status(), ServiceStatus::Reachable);
    world.network.recover_service(current, 5 * MINUTE);
    assert_eq!(set.status(), ServiceStatus::Updating);
    world.network.recover_service(previous, 10 * MINUTE);
    assert_eq!(
        set.status(),
        ServiceStatus::Publishing(PublishAttempt::First)
    );
    tokio::time::sleep(6 * MINUTE).await;
    assert_eq!(set.status(), ServiceStatus::Reachable);
}

/// Fresh incoming traffic overrides older publication trouble, never vice versa.
#[tokio::test(start_paused = true)]
async fn a_new_member_exchange_proves_reachability_after_publication_trouble() {
    let world = World::new(2);
    let set = world.serve(0).await;
    let address = world.current_address(0).await;
    world.network.lag_service_recovery(address);
    assert_eq!(
        set.status(),
        ServiceStatus::Publishing(PublishAttempt::First)
    );
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
    assert_eq!(set.status(), ServiceStatus::Reachable);
    // A later real outage must invalidate that success, even when Tor repeats
    // the same recovery state it reported before the successful exchange.
    world.network.recover_service(address, 5 * MINUTE);
    assert_eq!(
        set.status(),
        ServiceStatus::Publishing(PublishAttempt::First)
    );
    tokio::time::sleep(6 * MINUTE).await;
    assert_eq!(set.status(), ServiceStatus::Reachable);
    let generation = world.vaults[0]
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .current()
        .generation();
    world.network.fail_service(address);
    set.admitted(vor_vault::plan::Served::Generation(generation));
    assert_eq!(
        set.status(),
        ServiceStatus::Unavailable,
        "a late handler cannot revive a terminally failed service"
    );
}

/// Entry deletion and timed-out callers must leave the same onion serving.
/// Publication status can lag while an existing member still reaches it.
#[tokio::test(start_paused = true)]
async fn deleting_an_entry_after_stalled_callers_syncs_without_restarting_the_onion() {
    use vor_core::vault::{EntryContent, EntryValue};

    let world = World::on(2, MockNetwork::builder().status_lag(60 * MINUTE).build());
    let (set, reconcile) = world.serve_watched(0).await;
    let address = world.current_address(0).await;
    let epoch = world.epoch(0).await;
    let name = vor_test_fixtures::clock::path("key to delete");
    let revision = world.vaults[0]
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &name,
            EntryContent::Value(EntryValue::new(vec![7; 32]).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);

    // Fill the current service's handlers with callers that send no bytes.
    let mut stalled = Vec::new();
    for _ in 0..Capacities::default().get(ServiceClass::Current) {
        stalled.push(
            world
                .network
                .dial_port(1)
                .sync(address, &world.discovery(1).await)
                .await
                .unwrap(),
        );
    }
    tokio::time::sleep(2 * STALL).await;
    for mut stream in stalled {
        assert!(stream.recv().await.is_err());
    }
    assert!(!reconcile.is_finished());

    let deletion = world.vaults[0]
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(&name, EntryContent::Tombstone, &[revision].into())
        .unwrap();
    assert_eq!(world.pull(1, 0).await, PeerEnd::Finished);
    let receiver = world.vaults[1].lock().await;
    let access = receiver.view().member().unwrap().access().unwrap();
    let directory = access.directory().unwrap();
    let entry = directory
        .iter()
        .find(|entry| entry.name() == &name)
        .unwrap();
    assert_eq!(entry.revisions(), [deletion].into());
    assert!(entry.notice().is_some());
    assert_eq!(world.current_address(0).await, address);
    assert_eq!(world.current_launches(0).await, 1);
    assert_eq!(world.epoch(0).await, epoch);
    assert_eq!(set.status(), ServiceStatus::Reachable);
    assert!(!reconcile.is_finished());
}
