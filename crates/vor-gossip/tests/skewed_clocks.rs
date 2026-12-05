//! Members sync whatever their clocks read: the Noise handshake, not a
//! timestamp, decides whether a first message is answered.
use vor_ids::GroupId;
#[path = "support/attempt.rs"]
mod support;
use std::sync::Arc;
use support::{attempt, Attempt};
use tokio::sync::Mutex;
use vor_onion::{MockNetwork, StallRule};
use vor_test_fixtures::{connect, pipe};
use vor_vault::local::LocalVault;

const HOURS: std::time::Duration = std::time::Duration::from_hours(6);

struct Pair {
    _directory: vor_test_fixtures::TemporaryStorageDir,
    a: Arc<Mutex<LocalVault>>,
    b: Arc<Mutex<LocalVault>>,
    a_clock: Arc<vor_sim::Clock>,
    network: Arc<MockNetwork>,
}

impl Pair {
    fn new() -> Self {
        let directory = vor_test_fixtures::vault_directory();
        let clocks = [0, 1].map(|_| vor_test_fixtures::clock());
        let mut vaults = vor_test_fixtures::local_group(
            directory.path(),
            GroupId::from_bytes([93; 32]),
            2,
            |index, stream| {
                vor_test_fixtures::provider(
                    8301,
                    &format!("clock-{index}-{stream}"),
                    &clocks[index],
                )
            },
        )
        .into_iter();
        let (mut a, mut b) = (vaults.next().unwrap(), vaults.next().unwrap());
        connect(
            &mut a.state().member().unwrap(),
            &mut b.state().member().unwrap(),
        )
        .unwrap();
        let network = MockNetwork::new();
        let [a_clock, _] = clocks;
        Self {
            _directory: directory,
            a: Arc::new(Mutex::new(a)),
            b: Arc::new(Mutex::new(b)),
            a_clock,
            network,
        }
    }

    /// The service of `to` that `from` reaches.
    async fn served(
        from: &Arc<Mutex<LocalVault>>,
        to: &Arc<Mutex<LocalVault>>,
    ) -> vor_vault::plan::Served {
        let (from, to) = (from.lock().await, to.lock().await);
        vor_test_fixtures::reach(from.view().member().unwrap(), to.view().member().unwrap())
            .unwrap()
    }

    /// How `vault` dials the other member of the pair.
    async fn route_to(vault: &Arc<Mutex<LocalVault>>) -> vor_crypto::device::Contact {
        let local = vault.lock().await;
        let engine = local.view().member().unwrap();
        let view = engine.membership_view().unwrap();
        let other = view
            .members
            .iter()
            .find(|member| member.device != view.local)
            .unwrap()
            .device;
        engine.access().unwrap().dial_candidates(other).unwrap()[0].clone()
    }

    /// `from` pulls once from the other member, which serves it.
    async fn pull(&self, from: &Arc<Mutex<LocalVault>>, to: &Arc<Mutex<LocalVault>>) -> Attempt {
        let route = Self::route_to(from).await;
        let (outgoing, incoming) = pipe(&self.network, self.network.dial_port(0).as_ref(), 1).await;
        let served = Self::served(from, to).await;
        let rule = StallRule::default();
        let (pulled, _) = tokio::join!(
            attempt(from, outgoing, route.device(), rule),
            vor_gossip::serve(to, incoming, served, rule),
        );
        pulled.unwrap()
    }
}

#[tokio::test(start_paused = true)]
async fn members_whose_clocks_are_hours_apart_sync_both_ways() {
    let pair = Pair::new();
    assert!(pair.a_clock.advance(HOURS));
    assert_eq!(pair.pull(&pair.a, &pair.b).await, Attempt::Finished);
    assert_eq!(pair.pull(&pair.b, &pair.a).await, Attempt::Finished);
}

/// The owner's clock reads before its last key refresh, which it therefore
/// cannot date: it refreshes again as its first exchange finishes. The
/// other member catches up on that commit in a membership-only meeting,
/// then both sync both ways at one epoch, and the clock causes no further
/// refresh.
#[tokio::test(start_paused = true)]
async fn a_member_whose_clock_is_hours_behind_syncs_both_ways() {
    let pair = Pair::new();
    let epoch = |vault: &Arc<Mutex<LocalVault>>| {
        let vault = vault.clone();
        async move { vault.lock().await.view().member().unwrap().epoch().get() }
    };
    let before = epoch(&pair.a).await;
    assert!(pair.a_clock.rewind(HOURS));
    assert_eq!(pair.pull(&pair.a, &pair.b).await, Attempt::Finished);
    assert_eq!(epoch(&pair.a).await, before + 1, "the owner refreshed");
    assert!(matches!(
        pair.pull(&pair.b, &pair.a).await,
        Attempt::ReceivedChanges(_)
    ));
    assert_eq!(epoch(&pair.b).await, before + 1);
    for _ in 0..2 {
        assert_eq!(pair.pull(&pair.b, &pair.a).await, Attempt::Finished);
        assert_eq!(pair.pull(&pair.a, &pair.b).await, Attempt::Finished);
    }
    assert_eq!(epoch(&pair.a).await, before + 1);
    assert_eq!(epoch(&pair.b).await, before + 1);
}
