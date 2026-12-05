//! Goals use the real vault lifecycle and a seeded, paused transport world.
use std::{sync::Arc, task::Poll};
use tokio::sync::Mutex;
use vor_gossip::goal::{run, GoalEnd, SessionEnd, Target};
use vor_ids::GroupId;
use vor_onion::{egress::OutboundStream, DialPort, Reconnect, ServicePort, TransportError};
use vor_vault::local::LocalVault;

struct SilentDial;

struct FailThenAnswer {
    attempts: std::sync::atomic::AtomicUsize,
    remote: std::sync::Mutex<Option<tokio::io::DuplexStream>>,
}

#[async_trait::async_trait]
impl DialPort for FailThenAnswer {
    async fn open(
        &self,
        _: vor_ids::OnionAddress,
        _: ServicePort,
        _: vor_onion::ClientDiscovery<'_>,
    ) -> Result<OutboundStream, TransportError> {
        if self
            .attempts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            == 0
        {
            return Err(TransportError::PeerNotFound);
        }
        let (local, remote) = tokio::io::duplex(8192);
        *self.remote.lock().unwrap() = Some(remote);
        Ok(Box::new(local))
    }

    async fn closed(&self) {
        std::future::pending::<()>().await;
    }
}

#[tokio::test(start_paused = true)]
async fn only_an_authenticated_answer_clears_the_members_waiting_status() {
    use vor_gossip::goal::{MemberState, PeerStatus, Status};
    let directory = vor_test_fixtures::vault_directory();
    let (local, peer) = vault_pair(directory.path());
    let device = peer
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .device_id()
        .unwrap();
    let dial = FailThenAnswer {
        attempts: std::sync::atomic::AtomicUsize::new(0),
        remote: std::sync::Mutex::new(None),
    };
    let latest = std::sync::Mutex::new(None);
    let answered = std::sync::atomic::AtomicBool::new(false);
    let report = |status| {
        if let Status::Pulling { member, .. } = status {
            if member.state == MemberState::Pulling(PeerStatus::Exchanging) {
                answered.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            *latest.lock().unwrap() = Some(member.state);
        }
    };
    let first = run(
        &local,
        &dial,
        Target::Member(device),
        Reconnect::default(),
        &report,
        std::future::pending(),
    )
    .await;
    assert!(matches!(first, GoalEnd::Finished(ref done)
        if done.members() == [vor_gossip::goal::PeerEnd::Deferred]));
    assert!(!answered.load(std::sync::atomic::Ordering::SeqCst));
    let mut goal = Box::pin(run(
        &local,
        &dial,
        Target::Member(device),
        Reconnect::default(),
        &report,
        std::future::pending(),
    ));
    assert!(futures::poll!(&mut goal).is_pending());
    for _ in 0..60 {
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        assert!(futures::poll!(&mut goal).is_pending());
        if dial.remote.lock().unwrap().is_some() {
            break;
        }
    }
    assert!(
        dial.remote.lock().unwrap().is_some(),
        "the later round connected"
    );
    assert!(
        matches!(
            *latest.lock().unwrap(),
            Some(MemberState::Pulling(PeerStatus::Connecting { .. }))
        ),
        "opening a silent stream is not an authenticated answer"
    );
    assert!(!answered.load(std::sync::atomic::Ordering::SeqCst));
    let remote = dial.remote.lock().unwrap().take().unwrap();
    let served = vor_vault::plan::Served::Generation(
        peer.lock()
            .await
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .address_generation()
            .unwrap(),
    );
    let stream = vor_onion::framing::arriving(Box::new(remote));
    let (result, served) = tokio::join!(
        &mut goal,
        vor_gossip::serve(&peer, stream, served, vor_onion::StallRule::default())
    );
    assert!(matches!(result, GoalEnd::Finished(_)), "{result:?}");
    assert!(served.is_ok(), "{served:?}");
    assert!(
        answered.load(std::sync::atomic::Ordering::SeqCst),
        "the authenticated reply clears unanswered while exchanging"
    );
}

#[async_trait::async_trait]
impl DialPort for SilentDial {
    async fn open(
        &self,
        _: vor_ids::OnionAddress,
        _: ServicePort,
        _: vor_onion::ClientDiscovery<'_>,
    ) -> Result<OutboundStream, TransportError> {
        std::future::pending().await
    }
    async fn closed(&self) {
        std::future::pending::<()>().await;
    }
}

fn vault_pair(path: &std::path::Path) -> (Arc<Mutex<LocalVault>>, Arc<Mutex<LocalVault>>) {
    let clock = vor_test_fixtures::clock();
    let mut vaults =
        vor_test_fixtures::local_group(path, GroupId::from_bytes([91; 32]), 2, |index, stream| {
            vor_test_fixtures::provider(904, &format!("{index}-{stream}"), &clock)
        })
        .into_iter();
    let owner = vaults.next().unwrap();
    let peer = vaults.next().unwrap();
    (Arc::new(Mutex::new(owner)), Arc::new(Mutex::new(peer)))
}

fn pair(path: &std::path::Path) -> (Arc<Mutex<LocalVault>>, vor_ids::DeviceKey) {
    let (owner, peer) = vault_pair(path);
    let device = peer
        .try_lock()
        .unwrap()
        .view()
        .member()
        .unwrap()
        .device_id()
        .unwrap();
    (owner, device)
}

#[tokio::test(start_paused = true)]
async fn locking_a_goal_cancels_a_pending_dial_without_advancing_time() {
    let directory = vor_test_fixtures::vault_directory();
    let (local, device) = pair(directory.path());
    let mut goal = Box::pin(run(
        &local,
        &SilentDial,
        Target::Member(device),
        Reconnect::default(),
        &|_| {},
        std::future::pending(),
    ));
    let began = tokio::time::Instant::now();
    assert!(futures::poll!(&mut goal).is_pending());
    local.lock().await.lock();
    assert!(matches!(
        futures::poll!(&mut goal),
        Poll::Ready(GoalEnd::SessionEnded(SessionEnd::Locked))
    ));
    assert_eq!(tokio::time::Instant::now(), began);
}

#[tokio::test(start_paused = true)]
async fn stopping_a_goal_cancels_a_pending_dial_without_advancing_time() {
    let directory = vor_test_fixtures::vault_directory();
    let (local, device) = pair(directory.path());
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let mut goal = Box::pin(run(
        &local,
        &SilentDial,
        Target::Member(device),
        Reconnect::default(),
        &|_| {},
        async { stopped.await.unwrap() },
    ));
    let began = tokio::time::Instant::now();
    assert!(futures::poll!(&mut goal).is_pending());
    stop.send(()).unwrap();
    assert!(matches!(
        futures::poll!(&mut goal),
        Poll::Ready(GoalEnd::Stopped)
    ));
    assert_eq!(tokio::time::Instant::now(), began);
    assert_eq!(
        local.lock().await.status(),
        vor_vault::local::LocalVaultStatus::Unlocked
    );
}

#[tokio::test(start_paused = true)]
async fn replacing_a_lifetime_cannot_resume_an_old_goal() {
    let directory = vor_test_fixtures::vault_directory();
    let (local, device) = pair(directory.path());
    let mut goal = Box::pin(run(
        &local,
        &SilentDial,
        Target::Member(device),
        Reconnect::default(),
        &|_| {},
        std::future::pending(),
    ));
    assert!(futures::poll!(&mut goal).is_pending());
    local.lock().await.invalidate_async_work().unwrap();
    assert!(matches!(
        futures::poll!(&mut goal),
        Poll::Ready(GoalEnd::SessionEnded(SessionEnd::Replaced))
    ));
    assert_eq!(
        local.lock().await.status(),
        vor_vault::local::LocalVaultStatus::Unlocked
    );
}

/// An unfinished inbound transfer can deliver changes while the selected
/// outbound route stalls. Report that evidence without claiming completion.
#[tokio::test(start_paused = true)]
async fn an_interrupted_goal_reports_changes_received_from_its_selected_peer() {
    use vor_test_fixtures::link::{End, Ends, Link};
    use vor_vault::connection::{Payload, PeerFrame};
    let directory = vor_test_fixtures::vault_directory();
    let (local, peer) = vault_pair(directory.path());
    let device = peer
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .device_id()
        .unwrap();
    let mut goal = Box::pin(run(
        &local,
        &SilentDial,
        Target::Member(device),
        Reconnect::default(),
        &|_| {},
        std::future::pending(),
    ));
    assert!(futures::poll!(&mut goal).is_pending());
    {
        let mut sender = peer.lock().await;
        let mut receiver = local.lock().await;
        let mut sender = sender.state().member().unwrap();
        let mut receiver = receiver.state().member().unwrap();
        let revision = sender
            .write(
                &vor_test_fixtures::clock::path("arrived-before-disconnect"),
                vor_test_fixtures::value(7),
                &std::collections::BTreeSet::default(),
            )
            .unwrap();
        let entry = sender.access().unwrap().reveal(revision).unwrap();
        let mut link = Link::open(&mut sender, &mut receiver).unwrap();
        link.inject(
            &mut Ends {
                a: &mut sender,
                b: &mut receiver,
            },
            End::A,
            PeerFrame::Data(Payload::Entry(Box::new(entry.into_sealed()))),
        )
        .unwrap();
    }
    let ended = goal.await;
    assert!(
        matches!(ended, GoalEnd::Finished(ref done)
        if matches!(done.members().as_slice(), [vor_gossip::goal::PeerEnd::ReceivedChanges(_)])),
        "{ended:?}"
    );
}
