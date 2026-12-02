//! Stream invariants the gossip layer relies on.

use std::time::Duration;

use vor_crypto::onion::Discovery;
use vor_onion::{MockNetwork, OnionHostPort, Ports, SyncDial, TransportError};
use vor_test_fixtures::{
    admit_arrival, caller, host, hosted_key,
    wire::{cell, first, reply},
};

#[tokio::test(start_paused = true)]
async fn open_to_unregistered_peer_returns_peer_not_found() {
    let net = MockNetwork::new();
    let err = net
        .dial_port(0)
        .sync(hosted_key(0xFE).address(), &caller())
        .await
        .expect_err("unregistered peer must not be openable");
    assert_eq!(err, TransportError::PeerNotFound);
}

#[tokio::test(start_paused = true)]
async fn dropping_remote_stream_closes_local_recv() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x03);

    let mut alice_stream = net
        .dial_port(0)
        .sync(hosted_key(0x03).address(), &caller())
        .await
        .expect("open");
    let bob_stream = bob.accept().await.expect("accept");
    drop(bob_stream);

    let err = alice_stream.recv().await.expect_err("recv after drop");
    assert_eq!(err, TransportError::Closed);
}

#[tokio::test(start_paused = true)]
async fn dropping_remote_stream_closes_local_send() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x05);

    let alice_stream = net
        .dial_port(0)
        .sync(hosted_key(0x05).address(), &caller())
        .await
        .expect("open");
    let bob_stream = bob.accept().await.expect("accept");
    drop(bob_stream);

    // Fill any in-flight buffer first so the next send actually hits a
    // closed channel rather than being absorbed by mpsc's capacity.
    for _ in 0..200 {
        if alice_stream.send(cell(1)).await.is_err() {
            return;
        }
    }
    panic!("send must eventually error after the remote drops the stream");
}

#[tokio::test(start_paused = true)]
async fn frame_order_is_preserved_within_a_stream() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x07);

    let alice_stream = net
        .dial_port(0)
        .sync(hosted_key(0x07).address(), &caller())
        .await
        .expect("open");
    let bob_in = bob.accept().await.expect("accept");

    alice_stream.send(first(0)).await.expect("send");
    for i in 1u8..16 {
        alice_stream.send(cell(i)).await.expect("send");
    }
    let (received, mut bob_stream) = admit_arrival(bob_in).await;
    assert_eq!(received, first(0));
    for i in 1u8..16 {
        let frame = bob_stream.recv().await.expect("recv");
        assert_eq!(frame, cell(i));
    }
}

#[tokio::test(start_paused = true)]
async fn split_allows_concurrent_send_and_recv() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x09);

    let alice_stream = net
        .dial_port(0)
        .sync(hosted_key(0x09).address(), &caller())
        .await
        .expect("open");
    let bob_in = bob.accept().await.expect("accept");
    alice_stream.send(first(1)).await.expect("first");
    let (_, bob_stream) = admit_arrival(bob_in).await;
    bob_stream.send(reply(2)).await.expect("reply");
    let (alice_send, mut alice_recv) = alice_stream.split();
    assert_eq!(alice_recv.recv().await.expect("the reply"), reply(2));
    let (bob_send, mut bob_recv) = bob_stream.split();

    // Bob loops as an echo server in its own task.
    let echo = tokio::spawn(async move {
        for _ in 0..8 {
            let frame = bob_recv.recv().await.expect("bob recv");
            bob_send.send(frame).await.expect("bob send");
        }
    });

    for i in 0u8..8 {
        alice_send.send(cell(i)).await.expect("alice send");
        let echoed = alice_recv.recv().await.expect("alice recv");
        assert_eq!(echoed, cell(i));
    }
    echo.await.expect("echo task");
}

#[tokio::test(start_paused = true)]
async fn multi_peer_concurrent_connections() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x11);
    let carol = host(&net, 0x12);

    let to_bob = net
        .dial_port(0)
        .sync(hosted_key(0x11).address(), &caller())
        .await
        .expect("open b");
    let to_carol = net
        .dial_port(0)
        .sync(hosted_key(0x12).address(), &caller())
        .await
        .expect("open c");
    let bob_in = bob.accept().await.expect("bob accept");
    let carol_in = carol.accept().await.expect("carol accept");

    to_bob.send(first(0xB)).await.expect("send b");
    to_carol.send(first(0xC)).await.expect("send c");

    let (from_alice_at_bob, _) = admit_arrival(bob_in).await;
    let (from_alice_at_carol, _) = admit_arrival(carol_in).await;
    assert_eq!(from_alice_at_bob, first(0xB));
    assert_eq!(from_alice_at_carol, first(0xC));
}

#[tokio::test(start_paused = true)]
async fn two_streams_to_the_same_peer_are_independent() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x21);

    let stream_one = net
        .dial_port(0)
        .sync(hosted_key(0x21).address(), &caller())
        .await
        .expect("open 1");
    let stream_two = net
        .dial_port(0)
        .sync(hosted_key(0x21).address(), &caller())
        .await
        .expect("open 2");
    let bob_in_one = bob.accept().await.expect("accept 1");
    let bob_in_two = bob.accept().await.expect("accept 2");

    stream_one.send(first(1)).await.expect("s1 send");
    stream_two.send(first(2)).await.expect("s2 send");

    let (f1, _) = admit_arrival(bob_in_one).await;
    let (f2, _) = admit_arrival(bob_in_two).await;
    assert_eq!(f1, first(1));
    assert_eq!(f2, first(2));
}

#[tokio::test(start_paused = true)]
async fn accept_blocks_until_inbound_arrives() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x31);

    // accept() without any pending inbound should block; assert it
    // hasn't completed after a short wait.
    let bob_accept = tokio::spawn(async move { bob.accept().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !bob_accept.is_finished(),
        "accept must block until an inbound connection arrives"
    );

    // Now alice opens — accept should resolve.
    let _alice_stream = net
        .dial_port(0)
        .sync(hosted_key(0x31).address(), &caller())
        .await
        .expect("alice open");
    let _bob_stream = tokio::time::timeout(Duration::from_millis(500), bob_accept)
        .await
        .expect("accept resolved")
        .expect("join")
        .expect("accept ok");
}

#[tokio::test(start_paused = true)]
async fn a_withdrawn_address_can_be_hosted_again() {
    let net = MockNetwork::new();
    let first = host(&net, 0x41);
    assert!(net
        .host_port(0x41)
        .host(&hosted_key(0x41), Ports::Sync, &Discovery::Open)
        .is_err());
    drop(first);
    let second = host(&net, 0x41);
    let _alice_stream = net
        .dial_port(0)
        .sync(hosted_key(0x41).address(), &caller())
        .await
        .expect("open");
    let _stream = tokio::time::timeout(Duration::from_millis(500), second.accept())
        .await
        .expect("accept resolved")
        .expect("accept ok");
}

/// Public invitation polls need no credential; this does not bypass member discovery.
#[tokio::test(start_paused = true)]
async fn public_dial_carries_no_key_and_cannot_discover_restricted_services() {
    let net = MockNetwork::new();
    let host = net.host_port(1);
    let public_key = hosted_key(0xE1);
    let private_key = hosted_key(0xE2);
    let credential = caller();
    let public = host
        .host(&public_key, Ports::Sync, &Discovery::Open)
        .unwrap();
    let restricted = host
        .host(
            &private_key,
            Ports::Sync,
            &Discovery::Restricted([credential.public()].into()),
        )
        .unwrap();
    let dial = net.dial_port(2);
    for _ in 0..3 {
        let stream = dial.sync_public(public.address()).await.unwrap();
        let incoming = public.accept().await.unwrap();
        stream.send(first(9)).await.unwrap();
        assert_eq!(admit_arrival(incoming).await.0, first(9));
        assert_eq!(
            dial.sync_public(restricted.address()).await.unwrap_err(),
            TransportError::PeerNotFound,
        );
    }
    let _authenticated = dial.sync(restricted.address(), &credential).await.unwrap();
    let _incoming = restricted.accept().await.unwrap();
}
