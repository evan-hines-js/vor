//! Public Tor gates for what a running vault network leaves on disk: Arti
//! keeps everything in memory and the vault seals its relay choices, so a
//! vault's state directory holds no Tor file while a service is published,
//! and a bridged start leaves its transport's state directory empty.
#![cfg(feature = "tor")]

use std::time::Duration;

use vor_crypto::onion::{Discovery, HostedKey};
use vor_onion::{
    bridges::TorEntry,
    real::{tor_state_dir, TorClients},
    OnionHostPort, Ports, Reach, RelayChoices,
};

/// How long a published service runs before the directory is checked: past
/// Arti's first introduction-point and descriptor rounds.
const PUBLISHED_FOR: Duration = Duration::from_secs(180);

/// Every file under `root`.
fn files(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "publishes an onion service over public Tor for minutes"]
async fn a_published_service_leaves_no_tor_file_on_disk() {
    let vault_state = tempfile::tempdir().unwrap();
    let tor = tor_state_dir(vault_state.path());
    let clients = TorClients::default();
    let egress = clients
        .bootstrap(&tor, &TorEntry::Direct, &RelayChoices::default())
        .await
        .unwrap();
    let hosted = egress
        .host(
            &HostedKey::for_tests(&rand::random()),
            Ports::SyncAndFiles,
            &Discovery::Open,
        )
        .unwrap();
    let mut reach = hosted.reach();
    reach
        .wait_for(|reach| *reach != Reach::Publishing)
        .await
        .unwrap();
    assert_eq!(*reach.borrow(), Reach::Reachable);
    tokio::time::sleep(PUBLISHED_FOR).await;
    assert!(
        egress.relay_choices().borrow().clone() != RelayChoices::default(),
        "the client chose relays for the vault to seal"
    );
    let running = files(vault_state.path());
    drop(hosted);
    clients.rest(&tor).unwrap();
    let rested = files(vault_state.path());
    assert!(running.is_empty(), "while published: {running:?}");
    assert!(rested.is_empty(), "after resting: {rested:?}");
}

/// A bridged start through the bridge in `VOR_TEST_BRIDGE`, whose transport
/// is the program in `VOR_TEST_TRANSPORT` (for example
/// `obfs4 /usr/local/bin/lyrebird`). The transport's state directory, if it
/// makes one, holds no file while the client runs, and is gone once the
/// client rests.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "bootstraps through a pluggable-transport bridge over public Tor"]
async fn a_bridged_start_leaves_its_transport_state_empty() {
    let bridge = std::env::var("VOR_TEST_BRIDGE").expect("VOR_TEST_BRIDGE names a bridge line");
    let transport =
        std::env::var("VOR_TEST_TRANSPORT").expect("VOR_TEST_TRANSPORT names the transport");
    let entry = TorEntry::parse(&bridge, &transport).unwrap();
    let vault_state = tempfile::tempdir().unwrap();
    let tor = tor_state_dir(vault_state.path());
    let clients = TorClients::default();
    let egress = clients
        .bootstrap(&tor, &entry, &RelayChoices::default())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    let running = files(vault_state.path());
    drop(egress);
    clients.rest(&tor).unwrap();
    assert!(running.is_empty(), "the transport wrote: {running:?}");
    assert!(!tor.exists(), "transport state outlived the rest");
}
