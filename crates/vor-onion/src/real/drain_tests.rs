//! Controlled late writers stand in for publisher/IPT tasks. No Tor network.
use super::*;
use futures::FutureExt;

fn claim(clients: &TorClients, path: &std::path::Path) -> Claimed {
    clients
        .claim(path, &TorEntry::Direct, &RelayChoices::default())
        .unwrap()
}

#[tokio::test]
async fn restart_waits_for_every_old_writer_and_clears_its_last_write() {
    let directory = tempfile::tempdir().unwrap();
    let path = tor_state_dir(directory.path());
    let clients = TorClients::default();
    let old = clients
        .unbootstrapped(&path, &TorEntry::Direct)
        .await
        .unwrap();
    let publisher = tor_hsservice::KeyWriterScope::default();
    let intro = publisher.clone();
    old.track_writer(publisher.shutdown());
    clients.rest(&path).unwrap();
    let next = claim(&clients, &path);
    assert!(next.egress.drained.clone().now_or_never().is_none());
    drop(publisher);
    assert!(next.egress.drained.clone().now_or_never().is_none());
    // A worker already holding key material can complete a write after rest.
    let address = HostedKey::for_tests(&[81; 32]).address();
    old.client
        .insert_service_discovery_key(
            arti_client::KeystoreSelector::Primary,
            hsid(address),
            tor_hscrypto::pk::HsClientDescEncSecretKey::from(
                tor_llcrypto::pk::curve25519::StaticSecret::from([82; 32]),
            ),
        )
        .unwrap();
    assert!(!old.client.keymgr().unwrap().list().unwrap().is_empty());
    drop(intro);
    next.drained().await.unwrap();
    assert!(old.client.keymgr().unwrap().list().unwrap().is_empty());
}

#[tokio::test]
async fn rest_cancels_a_restart_waiting_for_partial_launch_cleanup() {
    let directory = tempfile::tempdir().unwrap();
    let path = tor_state_dir(directory.path());
    let clients = TorClients::default();
    let old = clients
        .unbootstrapped(&path, &TorEntry::Direct)
        .await
        .unwrap();
    // Registered before launch, so an error with no returned service is covered.
    let partial_launch = tor_hsservice::KeyWriterScope::default();
    old.track_writer(partial_launch.shutdown());
    let next = claim(&clients, &path);
    let lease = next.egress.lease.clone();
    let waiting = next.drained();
    tokio::pin!(waiting);
    assert!(futures::poll!(&mut waiting).is_pending());
    clients.rest(&path).unwrap();
    assert!(matches!(waiting.await, Err(TorTransportError::Stopped)));
    drop(partial_launch);
    // Cancelling a waiter must not cancel eventual key cleanup.
    let drain = clients
        .started
        .lock()
        .unwrap()
        .get(&path)
        .unwrap()
        .egress
        .drained
        .clone();
    drain.await.unwrap();
    assert!(old.client.keymgr().unwrap().list().unwrap().is_empty());
    assert!(lease.permit().is_err());
}

/// The identity the latest service `egress` hosted runs under: what Arti
/// reads from the keystore for its nickname.
fn latest_identity(egress: &TorEgress) -> Option<tor_hscrypto::pk::HsId> {
    let nickname = format!("s{}", egress.nicknames.load(Ordering::SeqCst));
    let spec = tor_hsservice::HsIdPublicKeySpecifier::new(HsNickname::new(nickname).unwrap());
    egress
        .client
        .keymgr()
        .unwrap()
        .get::<tor_hscrypto::pk::HsIdKey>(&spec)
        .unwrap()
        .map(|key| key.id())
}

/// An earlier start's key cleanup empties the whole keystore once its last
/// writer stops. A restart hosts only after that, so the cleanup never takes
/// the identity the restart's service runs under.
#[tokio::test]
async fn a_late_cleanup_of_an_earlier_start_keeps_a_restarts_identity() {
    let directory = tempfile::tempdir().unwrap();
    let path = tor_state_dir(directory.path());
    let clients = TorClients::default();
    let old = clients
        .unbootstrapped(&path, &TorEntry::Direct)
        .await
        .unwrap();
    let late_writer = tor_hsservice::KeyWriterScope::default();
    old.track_writer(late_writer.shutdown());
    let ready = claim(&clients, &path).drained();
    tokio::pin!(ready);
    assert!(
        futures::poll!(&mut ready).is_pending(),
        "a restart is usable while an earlier start's writer can still write"
    );
    drop(late_writer);
    let next = ready.await.unwrap();
    let key = HostedKey::for_tests(&[83; 32]);
    let hosted = next.host(&key, Ports::Sync, &Discovery::Open).unwrap();
    let drain = next.drained.clone();
    drain.await.unwrap();
    assert_eq!(
        latest_identity(&next).as_ref().map(AsRef::as_ref),
        Some(key.address().key())
    );
    drop(hosted);
}
