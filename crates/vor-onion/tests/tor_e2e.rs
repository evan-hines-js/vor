//! Public Tor gate for one device's onion services: vault sync frames and a
//! raw download cross public Tor to one service on their own ports, and a
//! second service on the same client is found only by the discovery key it
//! admits. Keys come from memory. Application authorization has its own
//! contracts.
#![cfg(feature = "tor")]

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vor_crypto::onion::{Discovery, DiscoverySecret, HostedKey};
use vor_onion::{
    real::tor_state_dir, DialPort, OnionHostPort, Ports, Reach, ServicePort, SyncDial,
};

async fn reachable(hosted: &vor_onion::Hosted) {
    let mut reach = hosted.reach();
    while *reach.borrow_and_update() != Reach::Reachable {
        reach.changed().await.expect("the service is running");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "publishes onion services and transfers synthetic bytes over public Tor"]
async fn sync_and_download_streams_reach_hosted_services_over_public_tor() {
    tokio::time::timeout(Duration::from_mins(15), transport_round_trip())
        .await
        .expect("public Tor transport gate exceeded its 15-minute deadline");
}

async fn transport_round_trip() {
    let owner_dir = tempfile::tempdir().unwrap();
    let recipient_dir = tempfile::tempdir().unwrap();
    let payload = [7u8; 4096]; // Synthetic transport bytes, never user data.
    let seed: [u8; 32] = rand::random();
    let current = HostedKey::for_tests(&seed);
    let previous = HostedKey::for_tests(&rand::random());
    let recipient_key = DiscoverySecret::from_seed(&rand::random());
    let stranger = DiscoverySecret::from_seed(&rand::random());
    let (owner_tor, recipient_tor) = (
        tor_state_dir(owner_dir.path()),
        tor_state_dir(recipient_dir.path()),
    );
    let clients = vor_onion::real::TorClients::default();
    let unsealed = vor_onion::RelayChoices::default();
    let (owner, recipient) = tokio::try_join!(
        clients.bootstrap(&owner_tor, &vor_onion::bridges::TorEntry::Direct, &unsealed),
        clients.bootstrap(
            &recipient_tor,
            &vor_onion::bridges::TorEntry::Direct,
            &unsealed
        ),
    )
    .expect("Tor bootstrap");
    let service = owner
        .host(&current, Ports::SyncAndFiles, &Discovery::Open)
        .expect("host");
    let restricted = owner
        .host(
            &previous,
            Ports::Sync,
            &Discovery::Restricted([recipient_key.public()].into()),
        )
        .expect("host restricted");
    reachable(&service).await;
    reachable(&restricted).await;

    // A published descriptor can take a while to reach the directories the
    // dialer asks; keep dialing the same address, never another route.
    let outgoing = loop {
        if let Ok(stream) = recipient.sync_public(current.address()).await {
            break stream;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    let incoming = service.accept().await.expect("accept sync");
    outgoing.send(b"synthetic hello".to_vec()).await.unwrap();
    let (first, _) = incoming
        .first_message(vor_onion::StallRule::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, b"synthetic hello");

    let admitted = loop {
        if let Ok(stream) = recipient.sync(previous.address(), &recipient_key).await {
            break stream;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    };
    let kept = restricted.accept().await.expect("accept restricted");
    admitted.send(b"synthetic catch-up".to_vec()).await.unwrap();
    let (first, _) = kept
        .first_message(vor_onion::StallRule::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, b"synthetic catch-up");
    assert!(
        recipient.sync(previous.address(), &stranger).await.is_err(),
        "a restricted descriptor opened without its key"
    );

    let mut download = recipient
        .open(
            current.address(),
            ServicePort::Files,
            vor_onion::ClientDiscovery::Open,
        )
        .await
        .expect("download dial");
    let files = service.files().expect("a file port");
    let mut served = files.accept().await.expect("accept download");
    served.write_all(&payload).await.expect("send download");
    served.shutdown().await.expect("finish download");
    let mut received = [0u8; 4096];
    download
        .read_exact(&mut received)
        .await
        .expect("download payload");
    assert_eq!(received, payload);
}
