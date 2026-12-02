//! A caller has proven nothing until the responder admits it after its
//! first message. Until then its stream holds one first message of its one size,
//! and that message must arrive within one window from the stream's arrival
//! at the service, time spent queued included.
use std::time::Duration;
use tokio::time::Instant;
use vor_crypto::noise::{CELL_BYTES, FIRST_MESSAGE_BYTES, MAX_SEALED_BYTES, REPLY_BYTES};
use vor_onion::{MockNetwork, StallRule, Stalled, SyncDial, TransportError};
use vor_test_fixtures::{caller, host, hosted_key};

const RULE: StallRule = StallRule::new(Duration::from_secs(60));

#[tokio::test(start_paused = true)]
async fn a_stream_queued_past_its_window_is_dropped_unread() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x51);
    let mut alice = net
        .dial_port(0)
        .sync(hosted_key(0x51).address(), &caller())
        .await
        .unwrap();
    alice.send(vec![1; FIRST_MESSAGE_BYTES]).await.unwrap();
    // The stream waits in the service's queue for its whole window.
    tokio::time::sleep(RULE.window()).await;
    let queued = bob.accept().await.unwrap();
    let dequeued = Instant::now();
    assert!(matches!(queued.first_message(RULE).await, Err(Stalled)));
    assert_eq!(dequeued.elapsed(), Duration::ZERO);
    assert_eq!(alice.recv().await, Err(TransportError::Closed));
}

#[tokio::test(start_paused = true)]
async fn a_caller_within_its_window_is_admitted_and_then_sends_cells() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x52);
    let mut alice = net
        .dial_port(0)
        .sync(hosted_key(0x52).address(), &caller())
        .await
        .unwrap();
    alice.send(vec![1; FIRST_MESSAGE_BYTES]).await.unwrap();
    tokio::time::sleep(RULE.window().saturating_sub(Duration::from_secs(1))).await;
    let queued = bob.accept().await.unwrap();
    let (first, unadmitted) = queued.first_message(RULE).await.unwrap().unwrap();
    assert_eq!(first, vec![1; FIRST_MESSAGE_BYTES]);
    let mut bob_stream = unadmitted.admit();
    let (sent, received) = tokio::join!(alice.send(vec![2; MAX_SEALED_BYTES]), async {
        let mut cells = Vec::new();
        while cells.len() < MAX_SEALED_BYTES {
            cells.extend(bob_stream.recv().await.unwrap());
        }
        cells
    });
    sent.unwrap();
    assert_eq!(received, vec![2; MAX_SEALED_BYTES]);
    let (sent, received) = tokio::join!(bob_stream.send(vec![3; REPLY_BYTES]), alice.recv());
    sent.unwrap();
    assert_eq!(received.unwrap(), vec![3; REPLY_BYTES]);
    let (sent, received) = tokio::join!(bob_stream.send(vec![4; CELL_BYTES]), alice.recv());
    sent.unwrap();
    assert_eq!(received.unwrap(), vec![4; CELL_BYTES]);
}

#[tokio::test(start_paused = true)]
async fn a_first_message_of_another_size_closes_the_connection() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x53);
    let mut alice = net
        .dial_port(0)
        .sync(hosted_key(0x53).address(), &caller())
        .await
        .unwrap();
    let incoming = bob.accept().await.unwrap();
    let (_, answered) = tokio::join!(
        alice.send(vec![1; FIRST_MESSAGE_BYTES + 1]),
        incoming.first_message(RULE)
    );
    assert!(matches!(answered, Ok(Err(TransportError::Closed))));
    assert_eq!(alice.recv().await, Err(TransportError::Closed));
}

/// The first message's window does not grow with trickled bytes: a caller
/// still sending when its window ends is cut then.
#[tokio::test(start_paused = true)]
async fn a_first_message_still_arriving_when_its_window_ends_is_cut() {
    let net = MockNetwork::new();
    let bob = host(&net, 0x54);
    let alice = net
        .dial_port(0)
        .sync(hosted_key(0x54).address(), &caller())
        .await
        .unwrap();
    let incoming = bob.accept().await.unwrap();
    let arrived = Instant::now();
    net.throttle(
        vor_onion::Links::from(0).to(0x54),
        std::num::NonZeroU64::new(100).unwrap(),
    );
    let drip = tokio::spawn(async move { alice.send(vec![1; FIRST_MESSAGE_BYTES]).await });
    assert!(matches!(incoming.first_message(RULE).await, Err(Stalled)));
    assert_eq!(arrived.elapsed(), RULE.window());
    drip.abort();
}
