//! A `MockNetwork` carries messages between a dialer and a hosted service
//! in both directions.

use vor_onion::{MockNetwork, SyncDial};
use vor_test_fixtures::{
    admit_arrival, caller, host, hosted_key,
    wire::{cell, first, reply},
};

#[tokio::test(start_paused = true)]
async fn mock_transport_carries_frames_in_both_directions() {
    let net = MockNetwork::new();
    let bob = host(&net, 0xBB);

    let mut alice_to_bob = net
        .dial_port(0)
        .sync(hosted_key(0xBB).address(), &caller())
        .await
        .expect("alice opens to bob");
    let arrival = bob.accept().await.expect("bob accepts");

    alice_to_bob.send(first(1)).await.expect("a -> b send");
    let (received, bob_from_alice) = admit_arrival(arrival).await;
    assert_eq!(received, first(1));

    bob_from_alice.send(reply(2)).await.expect("b -> a send");
    assert_eq!(alice_to_bob.recv().await.expect("a recv"), reply(2));
    alice_to_bob.send(cell(3)).await.expect("a -> b cell");
    bob_from_alice.send(cell(4)).await.expect("b -> a cell");
    let mut bob_from_alice = bob_from_alice;
    assert_eq!(bob_from_alice.recv().await.unwrap(), cell(3));
    assert_eq!(alice_to_bob.recv().await.unwrap(), cell(4));
}
