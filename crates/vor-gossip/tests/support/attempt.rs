//! One attempt of the production pull goal over a stream the test opened.
use std::sync::Arc;
use tokio::{sync::Mutex, time::Instant};
use vor_gossip::goal::{run, GoalEnd, PeerEnd, SessionEnd, Target};
use vor_ids::DeviceKey;
use vor_onion::{
    egress::OutboundStream, DialPort, Reconnect, StallRule, TransportError, TransportStream,
};
use vor_vault::local::{LocalVault, LocalVaultError};

/// How the goal's first attempt ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Attempt {
    /// The sweep finished.
    Finished,
    /// The sweep finished asking to reconnect at a new epoch.
    Retry,
    /// Authenticated state arrived without a completed data exchange.
    ReceivedChanges(vor_vault::exchanges::ReceivedChanges),
    /// The attempt failed at `at`; the goal began reconnecting.
    Failed { at: Instant },
    /// The member left this device's roster.
    Departed,
}

/// Hands out one stream, then never opens another.
struct Once {
    stream: std::sync::Mutex<Option<OutboundStream>>,
}

#[async_trait::async_trait]
impl DialPort for Once {
    async fn open(
        &self,
        _: vor_ids::OnionAddress,
        _: vor_onion::ServicePort,
        _: vor_onion::ClientDiscovery<'_>,
    ) -> Result<OutboundStream, TransportError> {
        let stream = self.stream.lock().unwrap().take();
        if let Some(stream) = stream {
            return Ok(stream);
        }
        panic!("one reserved round reopened the transport");
    }

    /// The test's one stream outlives the attempt; this port never stops.
    async fn closed(&self) {
        std::future::pending::<()>().await;
    }
}

/// `vault` pulls from `device` over `stream`, through `vor_gossip::goal::run`,
/// until its first attempt ends. The goal's own error, such as an expired
/// lease, is returned as is.
pub async fn attempt(
    vault: &Arc<Mutex<LocalVault>>,
    stream: TransportStream,
    device: DeviceKey,
    rule: StallRule,
) -> Result<Attempt, LocalVaultError> {
    let dial = Once {
        stream: std::sync::Mutex::new(Some(bytes_of(stream))),
    };
    match run(
        vault,
        &dial,
        Target::Member(device),
        Reconnect::new(rule),
        &|_| {},
        std::future::pending(),
    )
    .await
    {
        GoalEnd::Finished(done) => Ok(match done.members().as_slice() {
            [PeerEnd::Finished] => Attempt::Finished,
            [PeerEnd::Retry] => Attempt::Retry,
            [PeerEnd::ReceivedChanges(received)] => Attempt::ReceivedChanges(*received),
            [PeerEnd::Deferred | PeerEnd::Yielded] => Attempt::Failed { at: Instant::now() },
            [] | [PeerEnd::Departed] => Attempt::Departed,
            other => panic!("unexpected peers: {other:?}"),
        }),
        GoalEnd::SessionEnded(SessionEnd::Locked) => Err(LocalVaultError::Locked),
        GoalEnd::SessionEnded(SessionEnd::Copied) => Err(LocalVaultError::Copied),
        GoalEnd::SessionEnded(SessionEnd::Replaced) => Err(LocalVaultError::SessionExpired),
        other => panic!("unexpected goal end: {other:?}"),
    }
}

/// The test's framed `stream` as the byte stream a dial port opens:
/// messages cross a local byte pipe in the production framing, both ways,
/// until either end closes. The far end of the pipe reads what the dialer
/// writes as a hosted service does: one first message, then cells.
fn bytes_of(stream: TransportStream) -> OutboundStream {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let arrival = vor_onion::framing::arriving(Box::new(far));
    tokio::spawn(async move {
        let Ok(Ok((first, unadmitted))) =
            arrival.first_message(vor_onion::StallRule::default()).await
        else {
            return;
        };
        let relay = unadmitted.admit();
        let (to_relay, mut from_relay) = relay.split();
        let (to_test, mut from_test) = stream.split();
        if to_test.send(first).await.is_err() {
            return;
        }
        tokio::select! {
            () = async {
                while let Ok(frame) = from_relay.recv().await {
                    if to_test.send(frame).await.is_err() {
                        break;
                    }
                }
            } => {}
            () = async {
                while let Ok(frame) = from_test.recv().await {
                    if to_relay.send(frame).await.is_err() {
                        break;
                    }
                }
            } => {}
        }
    });
    Box::new(near)
}
