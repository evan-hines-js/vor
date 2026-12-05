//! A caller proves nothing until its first message is complete, so trickled
//! bytes of that message are not progress: it gets one stall window for the
//! whole message and cannot hold a listener slot by dripping bytes.
use std::{num::NonZeroU64, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use vor_crypto::{
    noise,
    onion::{Discovery, HostedKey},
};
use vor_gossip::{
    services::{ServiceClass, ServiceSet},
    vault::ExchangeError,
    ServeError,
};
use vor_onion::{Links, MockNetwork, OnionHostPort, Ports, StallRule, SyncDial};
use vor_test_fixtures::test_master_key_arc;
use vor_vault::{local::LocalVault, plan::Served};

#[tokio::test(start_paused = true)]
async fn a_caller_dripping_its_first_message_loses_its_slot_after_one_window() {
    let directory = vor_test_fixtures::vault_directory();
    let vault = Arc::new(Mutex::new(
        LocalVault::create(
            &directory.path().join("v.db"),
            test_master_key_arc(),
            vor_test_fixtures::authority_root(),
            vor_test_fixtures::provider(3401, "owner", &vor_test_fixtures::clock()),
        )
        .unwrap(),
    ));
    let network = MockNetwork::new();
    let secret = HostedKey::for_tests(&[1; 32]);
    let hosted = network
        .host_port(1)
        .host(&secret, Ports::Sync, &Discovery::Open)
        .unwrap();
    let caller = network
        .dial_port(2)
        .sync(secret.address(), &vor_test_fixtures::caller())
        .await
        .unwrap();
    let incoming = hosted.accept().await.unwrap();
    let generation = vault
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .address_generation()
        .unwrap();
    let rule = StallRule::new(Duration::from_secs(2));
    // A relay cell arrives every 1.2 s: always moving, never finishing in time.
    network.throttle(Links::from(2).to(1), NonZeroU64::new(415).unwrap());
    let drip = tokio::spawn(async move { caller.send(vor_test_fixtures::wire::first(0)).await });
    let started = tokio::time::Instant::now();
    let served = vor_gossip::serve(&vault, incoming, Served::Generation(generation), rule).await;
    let elapsed = started.elapsed();
    drip.abort();
    assert!(
        matches!(served, Err(ServeError::Exchange(ExchangeError::Stalled(_)))),
        "{served:?} after {elapsed:?}"
    );
    assert_eq!(elapsed, rule.window(), "the slot was held for {elapsed:?}");
}

/// An invitation holder proves only its invitation until its whole access
/// request has arrived, so trickled bytes of that request are not progress
/// either: the request gets one window.
#[tokio::test(start_paused = true)]
async fn a_joiner_dripping_its_access_request_loses_its_slot_after_one_window() {
    let directory = vor_test_fixtures::vault_directory();
    let key = test_master_key_arc();
    let mut owner = LocalVault::create(
        &directory.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(3401, "drip-owner", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let invitation = owner
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let attempt = vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(3401, "drip-joiner", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let hello = attempt.hello();
    let ephemeral = attempt.random_array().unwrap();
    let seed = attempt.random_array().unwrap();
    let coordinator = attempt.coordinator().clone();
    let discovery = vor_crypto::onion::DiscoverySecret::from_seed(&attempt.random_array().unwrap());
    let _joiner =
        LocalVault::from_join_attempt(&directory.path().join("joiner.db"), key, attempt).unwrap();
    let owner = Arc::new(Mutex::new(owner));
    let network = vor_onion::MockNetwork::new();
    let set = ServiceSet::new(network.host_port(1), tokio::runtime::Handle::current());
    set.reconcile(
        &owner
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .service_plan()
            .unwrap(),
    )
    .unwrap();
    let mut caller = network
        .dial_port(0)
        .sync(coordinator.address(), &discovery)
        .await
        .unwrap();
    let (incoming, served) = set.accept(ServiceClass::Invitation).await.unwrap();
    let rule = StallRule::new(Duration::from_secs(2));
    let throttled = network.clone();
    let drip = tokio::spawn(async move {
        let (first, initiation) = noise::initiate(
            &noise::NoiseKey::from_secret(&ephemeral),
            coordinator.noise(),
            coordinator.responder(),
            &hello,
            seed,
        )
        .unwrap();
        caller.send(first).await.unwrap();
        let reply = caller.recv().await.unwrap();
        let (_, mut channel) = initiation.complete(&reply).unwrap();
        // A cell arrives every 1.2 s: always moving, never finishing in time.
        throttled.throttle(Links::from(0).to(1), NonZeroU64::new(415).unwrap());
        let request = channel.sender().seal(&[0; 6_000]).unwrap();
        let _ = caller.send(request).await;
    });
    let started = tokio::time::Instant::now();
    let served = vor_gossip::serve(&owner, incoming, served, rule).await;
    let elapsed = started.elapsed();
    drip.abort();
    assert!(
        matches!(served, Err(ServeError::Exchange(ExchangeError::Stalled(_)))),
        "{served:?} after {elapsed:?}"
    );
    assert!(
        elapsed < rule.window() * 2,
        "the slot was held for {elapsed:?}"
    );
}
