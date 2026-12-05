//! Several members pulling from one responder at the same moment.
use vor_core::vault::EntryValue;
use vor_ids::GroupId;
#[path = "support/attempt.rs"]
mod support;
use std::{sync::Arc, time::Duration};
use support::{attempt, Attempt};
use tokio::sync::Mutex;
use vor_crypto::connection::ExchangeOutcome;
use vor_gossip::ServeOutcome;
use vor_onion::{Links, MockNetwork, StallRule};
use vor_test_fixtures::{connect, pipe, RevealAllForTest};
use vor_vault::local::LocalVault;

struct Trio {
    _directory: vor_test_fixtures::TemporaryStorageDir,
    vaults: Vec<Arc<Mutex<LocalVault>>>,
    owner: vor_ids::DeviceKey,
}

impl Trio {
    fn new() -> Self {
        let directory = vor_test_fixtures::vault_directory();
        let mut vaults = vor_test_fixtures::local_group(
            directory.path(),
            GroupId::from_bytes([93; 32]),
            3,
            |index, stream| {
                vor_test_fixtures::provider(
                    8301,
                    &format!("concurrent-{index}-{stream}"),
                    &vor_test_fixtures::clock(),
                )
            },
        );
        for member in 1..3 {
            let [member, owner] = vaults.get_disjoint_mut([member, 0]).unwrap();
            connect(
                &mut member.state().member().unwrap(),
                &mut owner.state().member().unwrap(),
            )
            .unwrap();
        }
        let owner = vaults[0].view().member().unwrap().device_id().unwrap();
        Self {
            _directory: directory,
            vaults: vaults
                .into_iter()
                .map(|vault| Arc::new(Mutex::new(vault)))
                .collect(),
            owner,
        }
    }

    async fn write(&self, index: usize, name: &str, value: &[u8]) {
        self.vaults[index]
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .write(
                &vor_test_fixtures::clock::path(name),
                vor_core::vault::EntryContent::Value(EntryValue::new(value.to_vec()).unwrap()),
                &std::collections::BTreeSet::default(),
            )
            .unwrap();
    }

    async fn entry_count(&self, index: usize) -> usize {
        self.vaults[index]
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .reveal_all_for_test()
            .unwrap()
            .len()
    }
}

/// Fixed per-edge latencies keep each stream in order while shifting how the
/// two sweeps interleave at the owner.
const LATENCIES_MS: [(u64, u64); 6] = [(0, 0), (1, 0), (0, 1), (3, 7), (7, 3), (20, 1)];

#[tokio::test(start_paused = true)]
async fn concurrent_pulls_converge_with_bounded_paced_continuations() {
    for (first_ms, second_ms) in LATENCIES_MS {
        concurrent_pulls(first_ms, second_ms).await;
    }
}

async fn concurrent_pulls(first_ms: u64, second_ms: u64) {
    let trio = Trio::new();
    for (index, name) in ["owner", "first", "second"].into_iter().enumerate() {
        for version in 0..3u8 {
            trio.write(index, &format!("{name}-{version}"), &[version; 64])
                .await;
        }
    }
    let network = MockNetwork::builder()
        .entropy(vor_sim::Seed(8302).stream("chaos"))
        .build();
    for (peer, ms) in [(2, first_ms), (3, second_ms)] {
        let delay = Duration::from_millis(ms);
        network
            .delay(Links::between(1, peer), delay, delay)
            .unwrap();
    }
    let rule = StallRule::default();
    // Each member reaches the owner at the service it can discover.
    let (first_served, second_served) = {
        let owner = trio.vaults[0].lock().await;
        let owner = owner.view().member().unwrap();
        let (first, second) = (trio.vaults[1].lock().await, trio.vaults[2].lock().await);
        (
            vor_test_fixtures::reach(first.view().member().unwrap(), owner).unwrap(),
            vor_test_fixtures::reach(second.view().member().unwrap(), owner).unwrap(),
        )
    };
    let (first_out, first_in) = pipe(&network, network.dial_port(2).as_ref(), 1).await;
    let (second_out, second_in) = pipe(&network, network.dial_port(3).as_ref(), 1).await;
    let (first_pull, first_serve, second_pull, second_serve) = tokio::join!(
        attempt(&trio.vaults[1], first_out, trio.owner, rule),
        vor_gossip::serve(&trio.vaults[0], first_in, first_served, rule),
        attempt(&trio.vaults[2], second_out, trio.owner, rule),
        vor_gossip::serve(&trio.vaults[0], second_in, second_served, rule),
    );
    let context = format!(
        "latencies {first_ms}ms/{second_ms}ms; first served: {first_serve:?}; second served: {second_serve:?}"
    );
    check_round(&first_pull.unwrap(), &first_serve, &context);
    check_round(&second_pull.unwrap(), &second_serve, &context);
    assert_eq!(trio.entry_count(0).await, 9, "{context}");
    // Concurrent arrivals can invalidate an inventory snapshot and consume
    // the nonproductive-work allowance. Each later round still opens only
    // one connection, after the ordinary pacing window, and resumes progress.
    for _ in 0..3 {
        if trio.entry_count(1).await == 9 && trio.entry_count(2).await == 9 {
            break;
        }
        tokio::time::sleep(vor_vault::pacing::Pace::of(3).longest()).await;
        for (index, served) in [(1u8, first_served), (2u8, second_served)] {
            let (outgoing, incoming) = pipe(
                &network,
                network.dial_port(u64::from(index) + 1).as_ref(),
                1,
            )
            .await;
            let (pulled, answered) = tokio::join!(
                attempt(&trio.vaults[usize::from(index)], outgoing, trio.owner, rule),
                vor_gossip::serve(&trio.vaults[0], incoming, served, rule),
            );
            check_round(&pulled.unwrap(), &answered, &context);
        }
    }
    assert_eq!(trio.entry_count(1).await, 9, "{context}");
    assert_eq!(trio.entry_count(2).await, 9, "{context}");
}

fn check_round(
    pulled: &Attempt,
    answered: &Result<ServeOutcome, vor_gossip::ServeError>,
    context: &str,
) {
    use vor_gossip::{vault::ExchangeError, ServeError};
    use vor_onion::TransportError;
    use vor_vault::connection::PeerError;

    assert!(
        matches!(
            (pulled, answered),
            (
                Attempt::Finished,
                Ok(ServeOutcome::Exchange(ExchangeOutcome::Finished))
            ) | (
                Attempt::Failed { .. },
                Err(ServeError::Exchange(
                    ExchangeError::Transport(TransportError::Closed)
                        | ExchangeError::Peer(PeerError::Yielded)
                ))
            )
        ),
        "{context}: pull {pulled:?}, serve {answered:?}"
    );
}
