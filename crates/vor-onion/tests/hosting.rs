//! A hosted service is reachable once its descriptor would be published,
//! discoverable only by the keys it admits, and gone when dropped.
use std::time::Duration;
use vor_crypto::onion::{Discovery, DiscoverySecret, HostedKey};
use vor_onion::{MockNetwork, OnionHostPort, Ports, Reach, SyncDial, TransportError};

#[tokio::test(start_paused = true)]
async fn a_hosted_service_is_reachable_after_publication_and_gone_when_dropped() {
    let network = MockNetwork::builder()
        .publication(Duration::from_secs(30))
        .build();
    let host = network.host_port(1);
    let dial = network.dial_port(0);
    let caller = DiscoverySecret::from_seed(&[1; 32]);
    let secret = HostedKey::for_tests(&[7; 32]);
    let hosted = host.host(&secret, Ports::Sync, &Discovery::Open).unwrap();
    assert_eq!(hosted.address(), secret.address());
    assert!(hosted.files().is_none());
    assert_eq!(*hosted.reach().borrow(), Reach::Publishing);
    assert_eq!(
        dial.sync(secret.address(), &caller).await.unwrap_err(),
        TransportError::PeerNotFound
    );
    assert!(matches!(
        host.host(&secret, Ports::Sync, &Discovery::Open),
        Err(vor_onion::HostError::AlreadyHosted)
    ));
    let mut reach = hosted.reach();
    reach.changed().await.unwrap();
    assert_eq!(*reach.borrow(), Reach::Reachable);
    let outgoing = dial.sync(secret.address(), &caller).await.unwrap();
    let incoming = hosted.accept().await.unwrap();
    outgoing
        .send(vor_test_fixtures::wire::first(5))
        .await
        .unwrap();
    assert_eq!(
        vor_test_fixtures::admit_arrival(incoming).await.0,
        vor_test_fixtures::wire::first(5)
    );

    // A restricted service is discoverable only by the keys it admits.
    let restricted = HostedKey::for_tests(&[8; 32]);
    let admitted = DiscoverySecret::from_seed(&[2; 32]);
    let service = host
        .host(
            &restricted,
            Ports::SyncAndFiles,
            &Discovery::Restricted([admitted.public()].into()),
        )
        .unwrap();
    assert!(service.files().is_some());
    service.reach().changed().await.unwrap();
    assert!(dial.sync(restricted.address(), &caller).await.is_err());
    dial.sync(restricted.address(), &admitted).await.unwrap();

    drop(hosted);
    assert_eq!(
        dial.sync(secret.address(), &caller).await.unwrap_err(),
        TransportError::PeerNotFound
    );
    assert_eq!(network.hosted_by(1), vec![restricted.address()]);
}

/// Changing who may discover a running service keeps its address and its
/// introduction points: whoever may still discover it reaches it at once,
/// with no new publication, and a descriptor fetched before still reaches
/// the same introduction points.
#[tokio::test(start_paused = true)]
async fn a_running_service_changes_who_may_discover_it_in_place() {
    let network = MockNetwork::builder()
        .publication(Duration::from_secs(30))
        .build();
    let host = network.host_port(1);
    let dial = network.dial_port(0);
    let member = DiscoverySecret::from_seed(&[1; 32]);
    let other = DiscoverySecret::from_seed(&[2; 32]);
    let secret = HostedKey::for_tests(&[7; 32]);
    let hosted = host.host(&secret, Ports::Sync, &Discovery::Open).unwrap();
    hosted.reach().changed().await.unwrap();
    let held = network.descriptor(secret.address(), &other).unwrap();
    hosted
        .rediscover(&Discovery::Restricted([member.public()].into()))
        .unwrap();
    assert_eq!(*hosted.reach().borrow(), Reach::Reachable);
    dial.sync(secret.address(), &member).await.unwrap();
    assert_eq!(
        dial.sync(secret.address(), &other).await.unwrap_err(),
        TransportError::PeerNotFound
    );
    network
        .introduce(0, &held, vor_onion::ServicePort::Sync)
        .unwrap();
    hosted.rediscover(&Discovery::Open).unwrap();
    dial.sync(secret.address(), &other).await.unwrap();
}
