//! The simulated network: every fault a device's ports can meet, on
//! controlled time. Sync streams run the production framing over simulated
//! byte links, so a fault that cuts or slows bytes reaches the stall rule
//! exactly as Tor's would.
use rand::SeedableRng;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;
use vor_crypto::onion::{Discovery, DiscoverySecret, HostedKey};
use vor_onion::{
    DialPort, HostError, Hosted, Launches, Links, MockNetwork, OnionHostPort, Ports, Reach,
    ServicePort, StallRule, SyncDial, Traffic, TransportError, TransportStream,
};
use vor_test_fixtures::wire::{cell, cells, first, reply};

const ALICE: u64 = 0xAA;
const BOB: u64 = 0xBB;

fn secret(node: u64) -> HostedKey {
    HostedKey::for_tests(&[u8::try_from(node).expect("fixture node identifiers fit one byte"); 32])
}

fn caller() -> DiscoverySecret {
    DiscoverySecret::from_seed(&[0xCA; 32])
}

fn host(network: &Arc<MockNetwork>, node: u64, ports: Ports) -> Hosted {
    network
        .host_port(node)
        .host(&secret(node), ports, &Discovery::Open)
        .unwrap()
}

/// Alice dials Bob's service, Bob admits her after her first message and
/// replies; both ends of the one connection, which carries cells from
/// then on.
async fn connect(network: &Arc<MockNetwork>, bob: &Hosted) -> (TransportStream, TransportStream) {
    let mut near = network
        .dial_port(ALICE)
        .sync(secret(BOB).address(), &caller())
        .await
        .unwrap();
    near.send(first(1)).await.unwrap();
    let (received, far) = vor_test_fixtures::admit_arrival(bob.accept().await.unwrap()).await;
    assert_eq!(received, first(1));
    far.send(reply(2)).await.unwrap();
    assert_eq!(near.recv().await.unwrap(), reply(2));
    (near, far)
}

async fn download(
    network: &Arc<MockNetwork>,
    from: u64,
    service: u64,
    discovery: &DiscoverySecret,
) -> Result<vor_onion::egress::OutboundStream, TransportError> {
    network
        .dial_port(from)
        .open(
            secret(service).address(),
            ServicePort::Files,
            vor_onion::ClientDiscovery::Restricted(discovery),
        )
        .await
}

/// A download finds a restricted service only with a key it admits, like a
/// sync dial does.
#[tokio::test(start_paused = true)]
async fn a_download_from_a_restricted_service_needs_an_admitted_key() {
    let network = MockNetwork::new();
    let admitted = DiscoverySecret::from_seed(&[2; 32]);
    let bob = network
        .host_port(BOB)
        .host(
            &secret(BOB),
            Ports::SyncAndFiles,
            &Discovery::Restricted([admitted.public()].into()),
        )
        .unwrap();
    bob.reach().changed().await.unwrap();
    assert!(
        download(&network, ALICE, BOB, &caller()).await.is_err(),
        "a download reached a restricted service without its key"
    );
    download(&network, ALICE, BOB, &admitted).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_cut_holds_frames_and_a_heal_releases_them_in_order() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    let (near, mut far) = connect(&network, &bob).await;
    network.cut(Links::between(ALICE, BOB));
    near.send(cell(1)).await.unwrap();
    near.send(cell(2)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(600), far.recv())
            .await
            .is_err(),
        "a frame crossed a cut"
    );
    network.heal(Links::between(ALICE, BOB));
    near.send(cell(3)).await.unwrap();
    for expected in [cell(1), cell(2), cell(3)] {
        assert_eq!(far.recv().await.unwrap(), expected);
    }
}

#[tokio::test(start_paused = true)]
async fn a_one_way_cut_holds_only_its_direction() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    let (mut near, mut far) = connect(&network, &bob).await;
    network.cut(Links::from(BOB).to(ALICE));
    near.send(cell(1)).await.unwrap();
    assert_eq!(far.recv().await.unwrap(), cell(1));
    far.send(cell(2)).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(60), near.recv())
        .await
        .is_err());
    network.heal(Links::from(BOB).to(ALICE));
    assert_eq!(near.recv().await.unwrap(), cell(2));
}

/// Tor delivers a stream's bytes in order, so delayed frames keep their order
/// however their delays were drawn.
#[tokio::test(start_paused = true)]
async fn delayed_frames_arrive_in_send_order_no_sooner_than_the_least_delay() {
    let network = MockNetwork::builder()
        .entropy(rand::rngs::StdRng::seed_from_u64(11))
        .build();
    let bob = host(&network, BOB, Ports::Sync);
    let (near, mut far) = connect(&network, &bob).await;
    network
        .delay(
            Links::between(ALICE, BOB),
            Duration::from_millis(100),
            Duration::from_secs(30),
        )
        .unwrap();
    let started = Instant::now();
    for frame in 0..40u8 {
        near.send(cell(frame)).await.unwrap();
    }
    for frame in 0..40u8 {
        assert_eq!(far.recv().await.unwrap(), cell(frame));
    }
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert!(started.elapsed() <= Duration::from_secs(31));
    assert!(network
        .delay(
            Links::between(ALICE, BOB),
            Duration::from_secs(2),
            Duration::from_secs(1)
        )
        .is_err());
}

#[tokio::test(start_paused = true)]
async fn throughput_paces_each_direction_of_an_edge() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    let (mut near, mut far) = connect(&network, &bob).await;
    // Two cells a second each way.
    network.throttle(Links::between(ALICE, BOB), NonZeroU64::new(3984).unwrap());
    let started = Instant::now();
    for frame in 0..3u8 {
        near.send(cell(frame)).await.unwrap();
    }
    far.send(cells(4, 9)).await.unwrap();
    for frame in 0..3u8 {
        assert_eq!(far.recv().await.unwrap(), cell(frame));
        assert_eq!(
            started.elapsed(),
            Duration::from_millis(500) * (u32::from(frame) + 1),
            "cell {frame} left the schedule"
        );
    }
    for _ in 0..4 {
        assert_eq!(near.recv().await.unwrap(), cell(9));
    }
    // Four cells the other way take as long, to the link's millisecond.
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_secs(2) && elapsed <= Duration::from_millis(2002),
        "{elapsed:?}"
    );
}

/// A frame much slower than the stall window still moves bytes every tick,
/// so the stall rule never cuts it.
#[tokio::test(start_paused = true)]
async fn a_frame_slower_than_the_stall_window_keeps_both_ends_moving() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    let (near, mut far) = connect(&network, &bob).await;
    network.throttle(Links::between(ALICE, BOB), NonZeroU64::new(100).unwrap());
    let rule = StallRule::new(Duration::from_secs(10));
    let started = Instant::now();
    let (sender_progress, receiver_progress) = (near.progress(), far.progress());
    let (sent, received) = tokio::join!(
        rule.guard(&sender_progress, near.send(cell(7))),
        rule.guard(&receiver_progress, far.recv()),
    );
    sent.unwrap().unwrap();
    assert_eq!(received.unwrap().unwrap(), cell(7));
    assert!(started.elapsed() >= Duration::from_secs(19));
}

/// A connection that loses or repeats bytes is cut, as Tor cuts a circuit
/// whose cells fail authentication: some of the frame arrives, then the
/// connection closes.
#[tokio::test(start_paused = true)]
async fn a_break_cuts_the_connection_inside_the_next_frame() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    let (mut near, mut far) = connect(&network, &bob).await;
    network.throttle(Links::between(ALICE, BOB), NonZeroU64::new(1_000).unwrap());
    near.send(cell(1)).await.unwrap();
    assert_eq!(far.recv().await.unwrap(), cell(1));
    network.break_after(Links::from(ALICE).to(BOB), 1_000);
    let before = far.progress().last();
    let _ = near.send(cells(2, 1)).await;
    assert_eq!(far.recv().await, Err(TransportError::Closed));
    assert!(
        far.progress().last() > before,
        "no part of the frame arrived"
    );
    assert_eq!(near.recv().await, Err(TransportError::Closed));
    let (fresh, mut fresh_far) = connect(&network, &bob).await;
    fresh.send(cell(3)).await.unwrap();
    assert_eq!(fresh_far.recv().await.unwrap(), cell(3));
}

#[tokio::test(start_paused = true)]
async fn severing_closes_open_connections_and_spares_later_ones() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    let (mut old, mut old_far) = connect(&network, &bob).await;
    network.cut(Links::between(ALICE, BOB));
    old.send(cell(1)).await.unwrap();
    network.sever(Links::between(ALICE, BOB));
    network.heal(Links::between(ALICE, BOB));
    assert_eq!(old.recv().await, Err(TransportError::Closed));
    assert_eq!(
        old_far.recv().await,
        Err(TransportError::Closed),
        "a held frame survived"
    );
    let (fresh, mut fresh_far) = connect(&network, &bob).await;
    fresh.send(cell(2)).await.unwrap();
    assert_eq!(fresh_far.recv().await, Ok(cell(2)));
}

#[tokio::test(start_paused = true)]
async fn a_refusing_host_launches_nothing_until_it_admits_again() {
    let network = MockNetwork::new();
    network.refuse(Launches::On(BOB));
    assert!(matches!(
        network
            .host_port(BOB)
            .host(&secret(BOB), Ports::Sync, &Discovery::Open),
        Err(HostError::Io(_))
    ));
    assert_eq!(network.hosted().len(), 0);
    network.admit(Launches::On(BOB));
    let bob = host(&network, BOB, Ports::Sync);
    connect(&network, &bob).await;
}

/// A service that fails after publishing reports it, stops answering, and
/// can be launched again at its address.
#[tokio::test(start_paused = true)]
async fn a_failed_service_reports_failure_and_can_be_launched_again() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    let mut reach = bob.reach();
    assert_eq!(*reach.borrow_and_update(), Reach::Reachable);
    network.fail_service(secret(BOB).address());
    reach.changed().await.unwrap();
    assert_eq!(*reach.borrow(), Reach::Failed);
    assert_eq!(
        network
            .dial_port(ALICE)
            .sync(secret(BOB).address(), &caller())
            .await
            .unwrap_err(),
        TransportError::PeerNotFound
    );
    let again = host(&network, BOB, Ports::Sync);
    drop(bob);
    connect(&network, &again).await;
}

/// A node that dies takes its services and connections with it, and its
/// ports report the network closed; the restarted node's new ports work.
#[tokio::test(start_paused = true)]
async fn a_killed_node_closes_its_ports_services_and_connections() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    let alice_dial = network.dial_port(ALICE);
    let mut near = alice_dial
        .sync(secret(BOB).address(), &caller())
        .await
        .unwrap();
    let _far = bob.accept().await.unwrap();
    let bob_dial = network.dial_port(BOB);
    network.kill(BOB);
    bob_dial.closed().await;
    assert_eq!(near.recv().await, Err(TransportError::Closed));
    assert_eq!(*bob.reach().borrow(), Reach::Failed);
    assert_eq!(network.hosted().len(), 0);
    assert!(bob_dial
        .sync(secret(ALICE).address(), &caller())
        .await
        .is_err());
    assert!(
        tokio::time::timeout(Duration::from_secs(60), alice_dial.closed())
            .await
            .is_err()
    );
    let restarted = host(&network, BOB, Ports::Sync);
    connect(&network, &restarted).await;
}

#[tokio::test(start_paused = true)]
async fn killing_the_network_closes_every_node() {
    let network = MockNetwork::new();
    let dials = [network.dial_port(ALICE), network.dial_port(BOB)];
    let _bob = host(&network, BOB, Ports::Sync);
    network.kill_all();
    for dial in &dials {
        dial.closed().await;
    }
    assert_eq!(network.hosted().len(), 0);
}

#[tokio::test(start_paused = true)]
async fn file_streams_cross_the_same_links_and_their_own_faults() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::SyncAndFiles);
    let files = bob.files().unwrap();
    network.cut(Links::between(ALICE, BOB).files());
    let mut client = download(&network, ALICE, BOB, &caller()).await.unwrap();
    let mut server = files.accept().await.unwrap();
    client.write_all(b"request").await.unwrap();
    let mut byte = [0; 7];
    assert!(
        tokio::time::timeout(Duration::from_secs(60), server.read_exact(&mut byte))
            .await
            .is_err(),
        "a file stream crossed its cut"
    );
    let (sync, mut sync_far) = connect(&network, &bob).await;
    sync.send(cell(1)).await.unwrap();
    assert_eq!(sync_far.recv().await.unwrap(), cell(1));
    network.heal(Links::between(ALICE, BOB).files());
    server.read_exact(&mut byte).await.unwrap();
    assert_eq!(&byte, b"request");

    network.throttle(
        Links::between(ALICE, BOB).files(),
        NonZeroU64::new(1_000).unwrap(),
    );
    let started = Instant::now();
    server.write_all(&[3; 2_000]).await.unwrap();
    let mut body = vec![0; 2_000];
    client.read_exact(&mut body).await.unwrap();
    assert_eq!(started.elapsed(), Duration::from_secs(2));

    network.sever(Links::between(ALICE, BOB).files());
    assert_eq!(client.read(&mut body).await.unwrap_or(0), 0);
    sync.send(cell(2)).await.unwrap();
    assert_eq!(sync_far.recv().await.unwrap(), cell(2));
}

#[tokio::test(start_paused = true)]
async fn healing_everything_restores_a_clean_network() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    network.cut(Links::between(ALICE, BOB));
    network.throttle(Links::between(ALICE, BOB), NonZeroU64::new(1).unwrap());
    network
        .delay(
            Links::between(ALICE, BOB),
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .unwrap();
    network.refuse(Launches::On(ALICE));
    network.heal_all();
    let started = Instant::now();
    let (near, mut far) = connect(&network, &bob).await;
    near.send(cell(5)).await.unwrap();
    assert_eq!(far.recv().await.unwrap(), cell(5));
    assert_eq!(started.elapsed(), Duration::ZERO);
    host(&network, ALICE, Ports::Sync);
}

/// A transfer stopped mid-stream: some bytes cross, the rest wait for the
/// heal, and the network counts the connections and the answers.
#[tokio::test(start_paused = true)]
async fn a_cut_after_some_bytes_holds_the_rest_until_healed() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::SyncAndFiles);
    let files = bob.files().unwrap();
    network.cut_after(Links::from(BOB).to(ALICE).files(), 1_000);
    let mut client = download(&network, ALICE, BOB, &caller()).await.unwrap();
    let mut server = files.accept().await.unwrap();
    server.write_all(&[4; 3_000]).await.unwrap();
    let mut body = vec![0; 3_000];
    client.read_exact(&mut body[..1_000]).await.unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_secs(600),
            client.read_exact(&mut body[1_000..])
        )
        .await
        .is_err(),
        "bytes crossed after the cut"
    );
    assert_eq!(network.answered(BOB, ALICE, Traffic::Files), 1_000);
    network.heal(Links::from(BOB).to(ALICE).files());
    client.read_exact(&mut body[1_000..]).await.unwrap();
    assert_eq!(body, vec![4; 3_000]);
    assert_eq!(network.answered(BOB, ALICE, Traffic::Files), 3_000);
    assert_eq!(network.opened(ALICE, BOB, Traffic::Files), 1);
    assert_eq!(network.opened(ALICE, BOB, Traffic::Sync), 0);
}

/// A new address reports itself reachable before its descriptor has spread:
/// dials fail until a seeded time after the report, then succeed.
#[tokio::test(start_paused = true)]
async fn a_launch_is_dialable_only_after_its_descriptor_spreads() {
    let network = MockNetwork::builder()
        .publication(Duration::from_secs(30))
        .propagation(Duration::from_secs(9), Duration::from_secs(330))
        .unwrap()
        .entropy(rand::rngs::StdRng::seed_from_u64(5))
        .build();
    let bob = host(&network, BOB, Ports::Sync);
    let mut reach = bob.reach();
    reach.changed().await.unwrap();
    assert_eq!(*reach.borrow(), Reach::Reachable);
    let reported = Instant::now();
    let dial = network.dial_port(ALICE);
    while dial.sync(secret(BOB).address(), &caller()).await.is_err() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let lag = reported.elapsed();
    assert!(lag >= Duration::from_secs(9), "{lag:?}");
    assert!(lag <= Duration::from_secs(331), "{lag:?}");
    assert!(MockNetwork::builder()
        .propagation(Duration::from_secs(2), Duration::from_secs(1))
        .is_err());
}

#[tokio::test(start_paused = true)]
async fn healing_disarms_a_cut_before_its_byte_budget_is_spent() {
    let network = MockNetwork::new();
    let bob = host(&network, BOB, Ports::Sync);
    let (near, mut far) = connect(&network, &bob).await;
    let links = Links::from(ALICE).to(BOB);
    network.cut_after(links, 3 * vor_crypto::noise::CELL_BYTES);
    near.send(cell(1)).await.unwrap();
    assert_eq!(far.recv().await.unwrap(), cell(1));
    network.heal(links);
    near.send(cells(2, 2)).await.unwrap();
    for _ in 0..2 {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), far.recv()).await,
            Ok(Ok(cell(2))),
            "a healed fault must not fire later"
        );
    }
}
