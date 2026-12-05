//! Real authenticated peers, controlled scheduling and no public network.
use super::*;
use std::time::Duration;
use vor_core::vault::EntryValue;
use vor_gossip::services::ServiceClass;
use vor_onion::{Arrival, MockNetwork};
use vor_vault::{
    connection::{PeerFrame, Responded},
    plan::Served,
    sweep::Output,
};

/// A member that completes the Noise handshake and admission, then answers
/// with endless valid inventory queries inside the channel.
async fn keep_querying(local: Arc<Mutex<LocalVault>>, stream: Arrival) {
    let lease = local.lock().await.lease().unwrap();
    let (first, mut stream) = vor_test_fixtures::admit_arrival(stream).await;
    let (mut sweep, mut outbound, mut inbound) = {
        let mut local = local.lock().await;
        let mut vault = local.engine_for(&lease).unwrap();
        let served = Served::Generation(vault.access().unwrap().address_generation().unwrap());
        let Ok(Responded::Member { reply, connection }) =
            vault.respond(&first, served, vor_test_fixtures::unpaced_moment())
        else {
            panic!("a member arrival")
        };
        stream.send(reply.release().unwrap()).await.unwrap();
        vault.sweep(connection).unwrap()
    };
    // The query this member's real sweep offers first.
    let query = loop {
        let output = sweep
            .poll(&mut local.lock().await.engine_for(&lease).unwrap())
            .unwrap();
        if let Some(Output::Frame(frame)) = output {
            if matches!(*frame, PeerFrame::InventorySummary(_)) {
                break *frame;
            }
        }
    };
    // Authenticated inventory traffic is progress, so the stall rule never ends
    // this exchange. This is deliberately a malicious protocol participant.
    loop {
        let message = outbound
            .seal(&vor_test_fixtures::link::copy(&query))
            .unwrap()
            .release()
            .unwrap();
        if stream.send(message).await.is_err() {
            return;
        }
        loop {
            let Some(received) = vor_test_fixtures::received(&mut stream, &mut inbound).await
            else {
                return;
            };
            match received.frame().unwrap() {
                PeerFrame::InventoryAgreement(_) => break,
                PeerFrame::End { .. } | PeerFrame::InventorySummary(_) => {}
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// The owner and `count` read/write peers, every one synchronized with it
/// and sorted by device.
fn owner_and_peers(directory: &std::path::Path, count: usize) -> (LocalVault, Vec<LocalVault>) {
    let clock = vor_test_fixtures::clock();
    let provider =
        |index: usize| vor_test_fixtures::provider(8212, &format!("peer-{index}"), &clock);
    let mut owner = LocalVault::create(
        &directory.join("owner.db"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::authority_root(),
        provider(0),
    )
    .unwrap();
    // Each peer meets the owner once it joins, which finishes its
    // invitation, so more peers join than invitations stay open at once.
    let mut peers = (1..=count)
        .map(|index| {
            let mut peer = vor_test_fixtures::join_local(
                &mut owner.state().member_for_command().unwrap(),
                vor_core::vault::MemberAccess::ReadWrite,
                &directory.join(format!("peer-{index}.db")),
                provider(index),
            );
            vor_test_fixtures::sync(
                &mut peer.state().member_for_command().unwrap(),
                &mut owner.state().member_for_command().unwrap(),
            )
            .unwrap();
            peer
        })
        .collect::<Vec<_>>();
    for peer in &mut peers {
        vor_test_fixtures::sync(
            &mut peer.state().member_for_command().unwrap(),
            &mut owner.state().member_for_command().unwrap(),
        )
        .unwrap();
    }
    peers.sort_by_key(|peer| {
        peer.view()
            .member_for_command()
            .unwrap()
            .device_id()
            .unwrap()
    });
    (owner, peers)
}

/// The healthy peer answers one pull, and with `repeat` writes another
/// update and answers the next.
async fn serve_healthy(
    local: &Arc<Mutex<LocalVault>>,
    set: &ServiceSet,
    stream: Arrival,
    served: vor_vault::plan::Served,
    repeat: bool,
) {
    vor_gossip::serve(local, stream, served, vor_onion::StallRule::default())
        .await
        .unwrap();
    if repeat {
        local
            .lock()
            .await
            .state()
            .member_for_command()
            .unwrap()
            .write(
                &vor_test_fixtures::clock::path("healthy-next"),
                vor_core::vault::EntryContent::Value(EntryValue::new(b"8".to_vec()).unwrap()),
                &std::collections::BTreeSet::default(),
            )
            .unwrap();
        let (stream, served) = set.accept(ServiceClass::Current).await.unwrap();
        vor_gossip::serve(local, stream, served, vor_onion::StallRule::default())
            .await
            .unwrap();
    }
}

async fn assert_healthy_peer_progress(hostile_count: usize, repeat: bool) {
    let directory = vor_test_fixtures::vault_directory();
    let (owner, peers) = owner_and_peers(directory.path(), hostile_count + 1);
    let owner = Arc::new(Mutex::new(owner));
    let network = MockNetwork::new();
    let client = network.dial_port(0);
    let mut servers = tokio::task::JoinSet::new();
    for (index, mut local) in peers.into_iter().enumerate() {
        // A real admission teaches the owner this peer's route.
        vor_test_fixtures::connect(
            &mut owner.lock().await.state().member_for_command().unwrap(),
            &mut local.state().member_for_command().unwrap(),
        )
        .unwrap();
        local
            .state()
            .member_for_command()
            .unwrap()
            .write(
                &vor_test_fixtures::clock::path(if index == hostile_count {
                    "healthy"
                } else {
                    "bait"
                }),
                vor_core::vault::EntryContent::Value(EntryValue::new(b"7".to_vec()).unwrap()),
                &std::collections::BTreeSet::default(),
            )
            .unwrap();
        let set = ServiceSet::new(network.host_port(index as u64 + 2), Handle::current());
        set.reconcile(
            &local
                .view()
                .member_for_command()
                .unwrap()
                .access()
                .unwrap()
                .service_plan()
                .unwrap(),
        )
        .unwrap();
        let local = Arc::new(Mutex::new(local));
        servers.spawn(async move {
            let (stream, served) = set.accept(ServiceClass::Current).await.unwrap();
            if index < hostile_count {
                keep_querying(local, stream).await;
            } else {
                serve_healthy(&local, &set, stream, served, repeat).await;
            }
        });
    }
    let monitor = async {
        while let Some(result) = servers.join_next().await {
            result.unwrap();
        }
        std::future::pending::<()>().await;
    };
    // Independent bounded rounds must reach the healthy peer even after one
    // selects a peer sending endless authenticated but unproductive queries.
    let pulls = async {
        for wanted in if repeat {
            &["healthy", "healthy-next"][..]
        } else {
            &["healthy"][..]
        } {
            loop {
                let reached = async {
                    while !owner
                        .lock()
                        .await
                        .view()
                        .member_for_command()
                        .unwrap()
                        .access()
                        .unwrap()
                        .directory()
                        .unwrap()
                        .iter()
                        .any(|row| row.name() == *wanted)
                    {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                };
                tokio::select! {
                    biased;
                    () = reached => break,
                    report = goal::run(&owner, client.as_ref(), Target::Members, Reconnect::default(), &|_| {}, std::future::pending()) => {
                        assert!(matches!(report, goal::GoalEnd::Finished(_)), "{report:?}");
                    }
                }
            }
        }
    };
    tokio::select! {
        result = tokio::time::timeout(Duration::from_mins(10), pulls) => {
            result.expect("unproductive peers must yield to later sampled rounds");
        }
        () = monitor => panic!("peer task ended"),
    }
}

#[tokio::test(start_paused = true)]
async fn one_busy_peer_does_not_delay_another_peer() {
    assert_healthy_peer_progress(1, false).await;
}

#[tokio::test(start_paused = true)]
async fn busy_peers_cannot_permanently_occupy_every_worker() {
    assert_healthy_peer_progress(8, false).await;
}

#[tokio::test(start_paused = true)]
async fn busy_peer_does_not_delay_the_next_exchange_with_a_healthy_peer() {
    assert_healthy_peer_progress(1, true).await;
}

use crate::error::CommandPhase;
