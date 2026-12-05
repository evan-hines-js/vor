#[path = "support/attempt.rs"]
mod support;
use std::sync::Arc;
use support::{attempt, Attempt};
use tokio::sync::Mutex;
use vor_core::vault::EntryValue;
use vor_crypto::connection::ExchangeOutcome;
use vor_crypto::device::Contact;
use vor_crypto::noise::{CELL_BYTES, FIRST_MESSAGE_BYTES, FLOOR_CELLS, REPLY_BYTES};
use vor_gossip::vault::ExchangeError;
use vor_gossip::{ServeError, ServeOutcome};
use vor_ids::GroupId;
use vor_onion::{Arrival, Links, MockDial, MockNetwork, StallRule, TransportStream};
use vor_test_fixtures::connect;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_test_fixtures::link::{copy, End, Ends, Link};
use vor_test_fixtures::pipe;
use vor_test_fixtures::test_master_key_arc;
use vor_test_fixtures::RevealAllForTest;
use vor_vault::local::{LocalVault, LocalVaultError};
use vor_vault::plan::Served;
use vor_vault::{
    connection::{
        channel::{Inbound, Outbound},
        PeerError, PeerFrame,
    },
    sweep::{Output, Sweep},
};

/// A responder refused or ended the connection as malformed.
fn protocol(result: &Result<ServeOutcome, ServeError>) -> bool {
    matches!(
        result,
        Err(ServeError::Exchange(
            ExchangeError::Protocol | ExchangeError::Peer(PeerError::Protocol)
        ))
    )
}

/// The outcome a finished attempt reports.
fn finished(attempt: Result<Attempt, LocalVaultError>) -> ExchangeOutcome {
    match attempt.unwrap() {
        Attempt::Finished => ExchangeOutcome::Finished,
        Attempt::Retry => ExchangeOutcome::Retry,
        other => panic!("the attempt did not finish: {other:?}"),
    }
}

/// The attempt failed and its goal began reconnecting.
fn failed(attempt: &Result<Attempt, LocalVaultError>) -> bool {
    matches!(attempt, Ok(Attempt::Failed { .. }))
}

/// These fixtures have control frames smaller than 4 KiB. A full encrypted
/// payload fragment is larger; trailing fragments are forwarded unchanged.
/// Count full fragments, not logical entry bodies.
const BODY_BYTES: usize = 8 * 1024;
/// The cell of a's direction, counted from its first after the handshake,
/// where the first entry body of a sweep that sends one starts: the sweep
/// sends its inventory summary and the entry's query first, one cell each.
const FIRST_BODY_CELL: usize = 2;

struct Pair {
    directory: vor_test_fixtures::TemporaryStorageDir,
    a: Arc<Mutex<LocalVault>>,
    b: Arc<Mutex<LocalVault>>,
    /// How a dials, as network user 1; b hosts as network user 2.
    a_dial: Arc<MockDial>,
    key: Arc<vor_keys::MasterKey>,
    network: Arc<MockNetwork>,
    third_device: vor_ids::DeviceKey,
    /// Every device's clock.
    clock: Arc<vor_sim::Clock>,
    /// How a reaches b, and how b reaches a: learned by a real admission.
    b_route: Contact,
    a_route: Contact,
    /// a's member hello as its session first issued it.
    a_hello: Vec<u8>,
}
impl Pair {
    fn new() -> Self {
        let directory = vor_test_fixtures::vault_directory();
        let key = test_master_key_arc();
        let clock = vor_test_fixtures::clock();
        let group = GroupId::from_bytes([91; 32]);
        let mut vaults =
            vor_test_fixtures::local_group(directory.path(), group, 3, |index, stream| {
                vor_test_fixtures::provider(8201, &format!("connection-{index}-{stream}"), &clock)
            })
            .into_iter();
        let (mut a, mut b, third) = (
            vaults.next().unwrap(),
            vaults.next().unwrap(),
            vaults.next().unwrap(),
        );
        // The owner's own member hello, as its stored session signs it.
        let a_hello = vor_test_fixtures::faults::stored_session(
            directory.path().join("0.db"),
            &key,
            group,
            vor_test_fixtures::provider(8201, "connection-0-hello", &clock),
        )
        .unwrap()
        .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
        .unwrap();
        let third = third.view().member().unwrap().device_id().unwrap();
        connect(
            &mut a.state().member().unwrap(),
            &mut b.state().member().unwrap(),
        )
        .unwrap();
        let b_route = a
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .dial_candidates(b.view().member().unwrap().device_id().unwrap())
            .unwrap()[0]
            .clone();
        let a_route = b
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .dial_candidates(a.view().member().unwrap().device_id().unwrap())
            .unwrap()[0]
            .clone();
        let network = MockNetwork::builder()
            .entropy(vor_sim::Seed(0x5eed).stream("chaos"))
            .build();
        Self {
            directory,
            a: Arc::new(Mutex::new(a)),
            b: Arc::new(Mutex::new(b)),
            a_dial: network.dial_port(1),
            key,
            third_device: third,
            clock,
            b_route,
            a_route,
            a_hello,
            network,
        }
    }
    /// The current service of `vault`, where its members arrive.
    async fn at(&self, vault: &Arc<Mutex<LocalVault>>) -> Served {
        Served::Generation(
            vault
                .lock()
                .await
                .view()
                .member()
                .unwrap()
                .access()
                .unwrap()
                .address_generation()
                .unwrap(),
        )
    }

    async fn sync(&self) -> (ExchangeOutcome, ExchangeOutcome) {
        let (outgoing, incoming) = pipe(&self.network, &self.a_dial, 2).await;
        let (a, b) = self.a_to_b(outgoing, incoming, StallRule::default()).await;
        let ServeOutcome::Exchange(b) = b.unwrap() else {
            panic!("vault hello dispatched to admission");
        };
        (finished(a), b)
    }
    /// a's pull goal makes one attempt at b over the given streams; b
    /// answers as a listener would.
    async fn a_to_b(
        &self,
        outgoing: TransportStream,
        incoming: Arrival,
        rule: StallRule,
    ) -> (
        Result<Attempt, LocalVaultError>,
        Result<ServeOutcome, ServeError>,
    ) {
        tokio::join!(
            attempt(&self.a, outgoing, self.b_route.device(), rule),
            vor_gossip::serve(&self.b, incoming, self.at(&self.b).await, rule),
        )
    }
}

#[derive(Clone, Copy)]
enum InventoryFault {
    None,
    /// Stop carrying a's cells once b holds this many entries.
    DropAfter(usize),
    /// Revoke b once it holds its first entry, before its receipt for it
    /// reaches a.
    RevokeAfterFirstBody,
}

/// How a counted exchange went: its result, the entries b holds after
/// it, the cells a sent b, and the cells a sent b after revoking it. The
/// relay between them sees only cells, as Tor does; what crossed is read
/// from b's vault.
struct Counted {
    result: Result<Attempt, LocalVaultError>,
    held: usize,
    cells: usize,
    after_revocation: usize,
}

/// How many entries `local` holds.
async fn held_by(local: &Arc<Mutex<LocalVault>>) -> usize {
    local
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .len()
}

async fn counted_exchange(pair: &Pair, fault: InventoryFault) -> Counted {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let (outgoing, from_a) = pipe(&pair.network, &pair.a_dial, 3).await;
    let (to_b, incoming) = pipe(&pair.network, pair.network.dial_port(0).as_ref(), 2).await;
    let (to_b, mut from_b) = to_b.split();
    let (to_a_tx, to_a_rx) = tokio::sync::oneshot::channel();
    let cells = Arc::new(AtomicUsize::new(0));
    let counted = cells.clone();
    let after = Arc::new(AtomicUsize::new(0));
    let crossed = after.clone();
    let revoked = Arc::new(AtomicBool::new(false));
    let revoking = revoked.clone();
    let owner = pair.a.clone();
    let receiver = pair.b.clone();
    let watched = pair.b.clone();
    let recipient = pair
        .b
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .device_id()
        .unwrap();
    let forward = tokio::spawn(async move {
        let (first, to_a, mut from_a) = relay_end(from_a).await;
        to_a_tx.send(to_a).unwrap();
        if to_b.send(first).await.is_err() {
            return;
        }
        while let Ok(bytes) = from_a.recv().await {
            if matches!(fault, InventoryFault::DropAfter(limit) if held_by(&receiver).await >= limit)
            {
                break;
            }
            if revoked.load(Ordering::SeqCst) {
                crossed.fetch_add(1, Ordering::SeqCst);
            }
            counted.fetch_add(1, Ordering::SeqCst);
            if to_b.send(bytes).await.is_err() {
                break;
            }
        }
    });
    let reverse = tokio::spawn(async move {
        let to_a = to_a_rx.await.unwrap();
        while let Ok(bytes) = from_b.recv().await {
            if matches!(fault, InventoryFault::RevokeAfterFirstBody)
                && !revoking.load(Ordering::SeqCst)
                && held_by(&watched).await >= 1
            {
                let mut local = owner.lock().await;
                vor_test_fixtures::remove(&mut local.state().member().unwrap(), recipient);
                revoking.store(true, Ordering::SeqCst);
            }
            if to_a.send(bytes).await.is_err() {
                break;
            }
        }
    });
    let (result, _) = pair
        .a_to_b(outgoing, incoming, vor_onion::StallRule::default())
        .await;
    forward.abort();
    reverse.abort();
    Counted {
        result,
        held: held_by(&pair.b).await,
        cells: cells.load(Ordering::SeqCst),
        after_revocation: after.load(Ordering::SeqCst),
    }
}

#[tokio::test(start_paused = true)]
async fn revocation_during_inventory_delivery_stops_remaining_prepared_bodies() {
    let pair = Pair::new();
    for index in 0..8 {
        pair.a
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .write(
                &vor_test_fixtures::clock::path(&format!("secret-{index}")),
                vor_core::vault::EntryContent::Value(
                    EntryValue::new(vec![index; BODY_BYTES]).unwrap(),
                ),
                &std::collections::BTreeSet::default(),
            )
            .unwrap();
    }
    let counted = counted_exchange(&pair, InventoryFault::RevokeAfterFirstBody).await;
    assert!(
        matches!(
            counted.result,
            Ok(Attempt::Departed | Attempt::Failed { .. })
        ),
        "{:?}",
        counted.result
    );
    assert_eq!(
        counted.held, 1,
        "prepared inventory released another body after revocation"
    );
    // No data exchange across a membership-generation change: the receipt
    // a got after the commit landed releases nothing more.
    assert_eq!(
        counted.after_revocation, 0,
        "a kept sending after the change"
    );
}

#[tokio::test(start_paused = true)]
async fn known_inventory_does_not_require_one_round_trip_per_entry() {
    let pair = Pair::new();
    for index in 0..17 {
        pair.a
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .write(
                &vor_test_fixtures::clock::path(&format!("known-{index}")),
                vor_core::vault::EntryContent::Value(EntryValue::new(vec![index]).unwrap()),
                &std::collections::BTreeSet::default(),
            )
            .unwrap();
    }
    pair.sync().await;
    assert_eq!(
        pair.sync().await,
        (ExchangeOutcome::Finished, ExchangeOutcome::Finished)
    );
    let latency = std::time::Duration::from_secs(3);
    pair.network
        .delay(Links::between(1, 2), latency, latency)
        .unwrap();
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(90), pair.sync())
        .await
        .expect("unchanged inventory must not consume a separate round trip per entry");
    assert_eq!(
        outcome,
        (ExchangeOutcome::Finished, ExchangeOutcome::Finished)
    );
    pair.a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("new-after-reconnect"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![42]).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let received = async {
            loop {
                let count = pair
                    .b
                    .lock()
                    .await
                    .view()
                    .member()
                    .unwrap()
                    .access()
                    .unwrap()
                    .directory()
                    .unwrap()
                    .len();
                if count == 18 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        };
        let synchronize = async {
            loop {
                pair.sync().await;
            }
        };
        tokio::select! { () = received => {}, () = synchronize => unreachable!() }
    })
    .await
    .expect("known revisions must not delay the new write past the recovery deadline");
}

#[tokio::test(start_paused = true)]
async fn interrupted_snapshot_reopens_and_sends_only_missing_entry_bodies() {
    let pair = Pair::new();
    for index in 0..4 {
        pair.a
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .write(
                &vor_test_fixtures::clock::path(&format!("entry-{index}")),
                vor_core::vault::EntryContent::Value(
                    EntryValue::new(vec![index; 32 * 1024]).unwrap(),
                ),
                &std::collections::BTreeSet::default(),
            )
            .unwrap();
    }
    let Counted {
        result: interrupted,
        held,
        ..
    } = counted_exchange(&pair, InventoryFault::DropAfter(2)).await;
    assert!(failed(&interrupted), "{interrupted:?}");
    assert_eq!(held, 2);
    {
        let mut receiver = pair.b.lock().await;
        receiver.lock();
        receiver
            .state()
            .locked()
            .unwrap()
            .unlock(
                pair.key.clone(),
                vor_test_fixtures::provider(8201, "connection-4", &pair.clock),
            )
            .unwrap();
        assert_eq!(
            receiver
                .view()
                .member()
                .unwrap()
                .access()
                .unwrap()
                .directory()
                .unwrap()
                .len(),
            2
        );
    }
    // Each 32 KiB body takes at least 17 cells, so the bodies of all four
    // take at least 68.
    let Counted { result, cells, .. } = counted_exchange(&pair, InventoryFault::None).await;
    assert_eq!(result.unwrap(), Attempt::Finished);
    assert!(
        cells < 4 * 17,
        "reconnect retransmitted already durable entry bodies: {cells} cells"
    );
    assert_eq!(
        pair.b
            .lock()
            .await
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .directory()
            .unwrap()
            .len(),
        4
    );
    let Counted { result, cells, .. } = counted_exchange(&pair, InventoryFault::None).await;
    assert_eq!(result.unwrap(), Attempt::Finished);
    assert_eq!(
        cells as u64,
        vor_crypto::noise::FLOOR_CELLS.get(),
        "unchanged vault must not retransmit entry bodies"
    );
}

#[tokio::test(start_paused = true)]
async fn queued_request_requires_authority_approval_and_receipt_returns_over_real_exchange() {
    let pair = Pair::new();
    let (request, epoch) = {
        let mut member = pair.b.lock().await;
        let mut vault = member.state().member().unwrap();
        let epoch = vault.epoch().get();
        let request = vault.request_removal(pair.third_device).unwrap();
        (request, epoch)
    };
    // An incoming queue item changes the snapshot generation mid-sweep; the
    // sweep continues from the new snapshot within the same exchange.
    assert_eq!(
        pair.sync().await,
        (ExchangeOutcome::Finished, ExchangeOutcome::Finished)
    );
    {
        let mut owner = pair.a.lock().await;
        let mut vault = owner.state().member().unwrap();
        assert_eq!(vault.epoch().get(), epoch, "delivery is not approval");
        let pending = vault.access().unwrap().pending_membership().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].id(),
            vor_crypto::membership::MembershipRequestId::Removal(request)
        );
        vor_test_fixtures::approve_in(&mut vault, &[vor_vault::approve::Ask::Removal(request)])
            .unwrap();
        assert_eq!(vault.epoch().get(), epoch + 1);
    }
    // The member is behind on membership: this meeting carries only the
    // commit, and the receipt follows once both are at one epoch.
    assert_eq!(
        pair.sync().await,
        (ExchangeOutcome::Retry, ExchangeOutcome::Retry)
    );
    assert_eq!(
        pair.b.lock().await.view().member().unwrap().epoch().get(),
        epoch + 1
    );
    assert_eq!(
        pair.sync().await,
        (ExchangeOutcome::Finished, ExchangeOutcome::Finished)
    );
    assert!(pair
        .b
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    // Completed requests stay completed when the same receipt is sent again.
    assert_eq!(
        pair.sync().await,
        (ExchangeOutcome::Finished, ExchangeOutcome::Finished)
    );
}

/// A day after joining, the member queues its key refresh as its exchange
/// with the owner starts, so the refresh travels in that exchange, and the
/// owner commits it as the exchange finishes. The member catches up at its
/// next meeting and receives the receipt at the one after; nothing more is
/// due until another day passes.
#[tokio::test(start_paused = true)]
async fn an_exchange_with_the_owner_carries_a_daily_refresh_and_its_commit() {
    let pair = Pair::new();
    let epoch = pair.a.lock().await.view().member().unwrap().epoch().get();
    assert_eq!(
        pair.sync().await,
        (ExchangeOutcome::Finished, ExchangeOutcome::Finished)
    );
    assert_eq!(
        pair.a.lock().await.view().member().unwrap().epoch().get(),
        epoch
    );
    assert!(pair.clock.advance(std::time::Duration::from_secs(
        vor_vault::refresh::KEY_REFRESH_INTERVAL_SECONDS
    )));
    assert_eq!(
        pair.sync().await,
        (ExchangeOutcome::Finished, ExchangeOutcome::Finished)
    );
    {
        let owner = pair.a.lock().await;
        let owner = owner.view().member().unwrap();
        assert_eq!(
            owner.epoch().get(),
            epoch + 1,
            "the owner committed its batch"
        );
        assert!(owner
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()
            .is_empty());
    }
    assert!(!pair
        .b
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    assert_eq!(
        pair.sync().await,
        (ExchangeOutcome::Retry, ExchangeOutcome::Retry)
    );
    assert_eq!(
        pair.b.lock().await.view().member().unwrap().epoch().get(),
        epoch + 1
    );
    for _ in 0..2 {
        assert_eq!(
            pair.sync().await,
            (ExchangeOutcome::Finished, ExchangeOutcome::Finished)
        );
    }
    assert!(pair
        .b
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    assert_eq!(
        pair.a.lock().await.view().member().unwrap().epoch().get(),
        epoch + 1
    );
}

/// A member restored from a backup older than a membership change it had
/// already proved, with no key refresh of its leaf since, still holds every
/// key it needs: the owner catches it up from its own epoch, past what its
/// record says the device proved, and it syncs again.
#[tokio::test(start_paused = true)]
async fn a_member_restored_from_before_a_membership_change_catches_up_from_its_own_epoch() {
    let pair = Pair::new();
    let path = pair.b.lock().await.path().to_owned();
    let backup = path.with_extension("backup");
    let restore = |from: std::path::PathBuf, to: std::path::PathBuf, seed: usize| {
        let pair = &pair;
        async move {
            let mut member = pair.b.lock().await;
            member.lock();
            std::fs::copy(from, to).unwrap();
            member
                .state()
                .locked()
                .unwrap()
                .unlock(
                    pair.key.clone(),
                    vor_test_fixtures::provider(8201, &format!("connection-{seed}"), &pair.clock),
                )
                .unwrap();
        }
    };
    restore(path.clone(), backup.clone(), 20).await;
    let request = pair
        .b
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .request_removal(pair.third_device)
        .unwrap();
    Box::pin(pair.sync()).await;
    vor_test_fixtures::approve_in(
        &mut pair.a.lock().await.state().member().unwrap(),
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    for _ in 0..2 {
        Box::pin(pair.sync()).await;
    }
    let caught_up = pair.b.lock().await.view().member().unwrap().epoch().get();
    restore(backup, path, 21).await;
    let restored = pair.b.lock().await.view().member().unwrap().epoch().get();
    assert!(restored < caught_up);
    pair.a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("after restore"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"owner value".to_vec()).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
    for _ in 0..3 {
        Box::pin(pair.sync()).await;
    }
    let member = pair.b.lock().await;
    assert_eq!(member.view().member().unwrap().epoch().get(), caught_up);
    let access = member.view().member().unwrap().access().unwrap();
    assert!(access
        .directory()
        .unwrap()
        .iter()
        .any(|row| row.name() == "after restore"));
}

#[tokio::test(start_paused = true)]
async fn real_stream_adapter_catches_up_membership_and_preserves_offline_conflicts() {
    let pair = Pair::new();
    let first = pair
        .a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("credential"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"base".to_vec()).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
    pair.sync().await;
    pair.a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("credential"),
            vor_core::vault::EntryContent::Tombstone,
            &[first].into(),
        )
        .unwrap();
    pair.b
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("credential"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"offline".to_vec()).unwrap()),
            &[first].into(),
        )
        .unwrap();
    let request = pair
        .a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .request_removal(pair.third_device)
        .unwrap();
    vor_test_fixtures::approve_in(
        &mut pair.a.lock().await.state().member().unwrap(),
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    let first_round = pair.sync().await;
    assert_eq!(
        first_round,
        (ExchangeOutcome::Retry, ExchangeOutcome::Retry)
    );
    // A subsequent connection freshly authenticates the new epoch and exports
    // the offline member's locally retained edit under current keys.
    for _ in 0..3 {
        pair.sync().await;
    }
    let a = pair
        .a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap();
    let b = pair
        .b
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap();
    assert_eq!(a.len(), 2);
    assert_eq!(
        a.iter()
            .map(vor_core::vault::EntryVersion::revision)
            .collect::<Vec<_>>(),
        b.iter()
            .map(vor_core::vault::EntryVersion::revision)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        a.iter().filter(|e| e.content().value().is_none()).count(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn an_incomplete_handshake_stalls_one_window_later_without_real_sleep() {
    let pair = Pair::new();
    let (outgoing, _silent_remote) = pipe(&pair.network, &pair.a_dial, 2).await;
    let started = tokio::time::Instant::now();
    let result = attempt(
        &pair.a,
        outgoing,
        pair.b_route.device(),
        StallRule::default(),
    )
    .await;
    let Ok(Attempt::Failed { at }) = result else {
        panic!("{result:?}")
    };
    assert_eq!(at - started, StallRule::default().window());
}

#[tokio::test(start_paused = true)]
async fn malformed_first_frame_cannot_reach_vault_ingestion() {
    let pair = Pair::new();
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    let mut outgoing = outgoing;
    outgoing
        .send(vor_test_fixtures::wire::first(255))
        .await
        .unwrap();
    let result = vor_gossip::serve(
        &pair.b,
        incoming,
        pair.at(&pair.b).await,
        StallRule::default(),
    )
    .await;
    assert!(protocol(&result), "{result:?}");
    assert!(
        outgoing.recv().await.is_err(),
        "responder replied to garbage"
    );
    assert!(pair
        .b
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap()
        .is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_partition_stalls_then_a_fresh_authenticated_connection_recovers() {
    let pair = Pair::new();
    pair.a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("key"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![7]).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
    let (a_id, b_id) = (1, 2);
    pair.network.cut(Links::between(a_id, b_id));
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, b_id).await;
    let (a, b) = pair.a_to_b(outgoing, incoming, StallRule::default()).await;
    assert!(failed(&a), "{a:?}");
    assert!(
        matches!(b, Err(ServeError::Exchange(ExchangeError::Stalled(_)))),
        "{b:?}"
    );
    assert!(pair
        .b
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap()
        .is_empty());
    pair.network.heal(Links::between(a_id, b_id));
    pair.sync().await;
    assert_eq!(
        pair.b
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .reveal_all_for_test()
            .unwrap()
            .len(),
        1
    );
}

fn write_entry(vault: &Arc<Mutex<LocalVault>>, name: &str, bytes: usize) {
    vault
        .try_lock()
        .unwrap()
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path(name),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![7; bytes]).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
}

/// Relay `from` to `to`, recording the size of every transport message.
/// The relay's end of the stream `a` dialed to it, admitted once a's first
/// message arrives: that message and the stream's halves.
async fn relay_end(
    arrival: Arrival,
) -> (
    Vec<u8>,
    vor_onion::TransportSender,
    vor_onion::TransportReceiver,
) {
    let (first, stream) = vor_test_fixtures::admit_arrival(arrival).await;
    let (sender, receiver) = stream.split();
    (first, sender, receiver)
}

fn measured(
    mut from: vor_onion::TransportReceiver,
    to: vor_onion::TransportSender,
) -> tokio::task::JoinHandle<Vec<usize>> {
    tokio::spawn(async move {
        let mut sizes = Vec::new();
        while let Ok(bytes) = from.recv().await {
            sizes.push(bytes.len());
            if to.send(bytes).await.is_err() {
                break;
            }
        }
        sizes
    })
}

/// After its handshake message, each direction of a sweep is whole cells,
/// and an idle sweep's direction totals the floor of cells, its summaries,
/// answers, End and acknowledgement included.
#[tokio::test(start_paused = true)]
async fn each_direction_of_a_sweep_is_whole_cells_and_totals_its_bucket() {
    let pair = Pair::new();
    let (outgoing, from_a) = pipe(&pair.network, &pair.a_dial, 3).await;
    let (to_b, incoming) = pipe(&pair.network, pair.network.dial_port(0).as_ref(), 2).await;
    let (to_b, from_b) = to_b.split();
    let (to_a_tx, to_a_rx) = tokio::sync::oneshot::channel();
    let forward = tokio::spawn(async move {
        let (first, to_a, from_a) = relay_end(from_a).await;
        to_a_tx.send(to_a).unwrap();
        let mut sizes = vec![first.len()];
        to_b.send(first).await.unwrap();
        sizes.extend(measured(from_a, to_b).await.unwrap());
        sizes
    });
    let reverse =
        tokio::spawn(async move { measured(from_b, to_a_rx.await.unwrap()).await.unwrap() });
    let (a, b) = pair.a_to_b(outgoing, incoming, StallRule::default()).await;
    assert!(matches!(a, Ok(Attempt::Finished)), "{a:?}");
    assert!(
        matches!(b, Ok(ServeOutcome::Exchange(ExchangeOutcome::Finished))),
        "{b:?}"
    );
    for (direction, handshake) in [(forward, FIRST_MESSAGE_BYTES), (reverse, REPLY_BYTES)] {
        let sizes = direction.await.unwrap();
        assert_eq!(sizes[0], handshake, "{sizes:?}");
        let cells = &sizes[1..];
        assert!(cells.iter().all(|size| *size == CELL_BYTES), "{sizes:?}");
        assert_eq!(cells.len() as u64, FLOOR_CELLS.get(), "{sizes:?}");
    }
}

/// Every cell must open in its place: a cell altered on the way, or one
/// sent again, ends the connection.
#[tokio::test(start_paused = true)]
async fn a_cell_that_does_not_open_in_its_place_ends_the_connection() {
    for repeated in [false, true] {
        let pair = Pair::new();
        let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
        let service = pair.at(&pair.b).await;
        let responder = tokio::spawn({
            let b = pair.b.clone();
            async move { vor_gossip::serve(&b, incoming, service, StallRule::default()).await }
        });
        let mut hostile = hostile_initiator(&pair.a, pair.b_route, outgoing).await;
        // A valid inventory query can be sent in either direction. The
        // channel, not its semantic contents, must refuse the cell.
        let query = hostile.receive().await;
        assert!(matches!(query, PeerFrame::InventorySummary(_)));
        let mut message = sealed(&mut hostile.outbound, &query);
        if repeated {
            let again = message.clone();
            hostile.stream.send(message).await.unwrap();
            message = again;
        } else {
            message[3] ^= 1;
        }
        hostile.stream.send(message).await.unwrap();
        let result = responder.await.unwrap();
        assert!(protocol(&result), "{result:?}");
    }
}

/// A sweep finishes at the peer's last frame, with nothing after it. A
/// connection cut before the peer's last frame fails the exchange.
#[tokio::test(start_paused = true)]
async fn a_sweep_finishes_at_the_peers_last_frame_and_fails_when_cut_before_it() {
    for cut in [false, true] {
        let pair = Pair::new();
        let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
        let service = pair.at(&pair.b).await;
        let responder = tokio::spawn({
            let b = pair.b.clone();
            async move { vor_gossip::serve(&b, incoming, service, StallRule::default()).await }
        });
        let hostile = hostile_initiator(&pair.a, pair.b_route, outgoing).await;
        // a's own sweep runs honestly; only whether its last frame leaves is
        // chosen here.
        hostile.run(&pair.a, cut).await;
        let result = responder.await.unwrap();
        if cut {
            assert!(result.is_err(), "{result:?}");
        } else {
            assert_eq!(
                result.unwrap(),
                ServeOutcome::Exchange(ExchangeOutcome::Finished)
            );
        }
    }
}

/// A slow circuit's send rate delivers b's largest entry as a steady sequence
/// of chunks, each well inside the stall window. b's receipt for that body
/// returns only after the whole body crosses and a's receipt travels back,
/// more than one stall window after b sent it, while a's own body reached b.
#[tokio::test(start_paused = true)]
async fn a_body_slower_than_the_stall_window_finishes_while_the_peer_makes_progress() {
    let pair = Pair::new();
    write_entry(&pair.a, "from-a", 64);
    write_entry(&pair.b, "from-b", vor_core::vault::MAX_VALUE_BYTES);
    let (a_id, b_id) = (1, 2);
    let latency = std::time::Duration::from_secs(8);
    pair.network
        .delay(Links::between(a_id, b_id), latency, latency)
        .unwrap();
    // 64 KiB crosses in 18 s.
    pair.network.throttle(
        Links::between(a_id, b_id),
        std::num::NonZeroU64::new(65_535 / 18).unwrap(),
    );
    let rule = StallRule::new(std::time::Duration::from_secs(30));
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, b_id).await;
    let started = tokio::time::Instant::now();
    let (a, b) = pair.a_to_b(outgoing, incoming, rule).await;
    let elapsed = started.elapsed();
    assert!(
        matches!(
            (&a, &b),
            (
                Ok(Attempt::Finished),
                Ok(ServeOutcome::Exchange(ExchangeOutcome::Finished))
            )
        ),
        "a: {a:?}, b: {b:?} after {elapsed:?}"
    );
    assert!(elapsed > rule.window(), "exchange took {elapsed:?}");
    for vault in [&pair.a, &pair.b] {
        assert_eq!(
            vault
                .lock()
                .await
                .state()
                .member()
                .unwrap()
                .access()
                .unwrap()
                .reveal_all_for_test()
                .unwrap()
                .len(),
            2
        );
    }
}

/// A peer that stops mid-frame stalls one window after its last byte,
/// however much of the frame is still owed.
#[tokio::test(start_paused = true)]
async fn a_peer_silent_mid_frame_stalls_one_window_after_its_last_byte() {
    let pair = Pair::new();
    write_entry(&pair.a, "large", 32 * 1024);
    // A real entry body is one large message.
    let frame = data_frame(&pair).await;
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    let rule = StallRule::default();
    let served = pair.at(&pair.b).await;
    let serving = tokio::spawn({
        let b = pair.b.clone();
        async move { vor_gossip::serve(&b, incoming, served, rule).await }
    });
    let mut hostile = hostile_initiator(&pair.a, pair.b_route, outgoing).await;
    let body = sealed(&mut hostile.outbound, &frame);
    let stream = hostile.stream;
    // Only the first part of the body's message crosses.
    pair.network.cut_after(Links::between(1, 2), 1024);
    stream.send(body).await.unwrap();
    let silent = tokio::time::Instant::now();
    let result = serving.await.unwrap();
    assert!(
        matches!(result, Err(ServeError::Exchange(ExchangeError::Stalled(_)))),
        "{result:?}"
    );
    assert_eq!(silent.elapsed(), rule.window());
    drop(stream);
}

#[tokio::test(start_paused = true)]
async fn failed_receiver_storage_cannot_be_acknowledged_as_a_successful_exchange() {
    let pair = Pair::new();
    pair.a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("key"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![7]).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
    let fault = raw_store(
        pair.directory.path().join("1.db"),
        &pair.key,
        vor_ids::GroupId::from_bytes([91; 32]),
    )
    .unwrap();
    FaultPoint::EntryInsert.arm(&fault).unwrap();
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    let (a, b) = pair.a_to_b(outgoing, incoming, StallRule::default()).await;
    assert!(
        failed(&a),
        "sender must not report success before durable receipt: {a:?}"
    );
    assert!(matches!(
        b,
        Err(ServeError::Exchange(ExchangeError::Peer(_)))
    ));
    assert!(pair
        .b
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap()
        .is_empty());
    FaultPoint::EntryInsert.disarm(&fault).unwrap();
    pair.sync().await;
    assert_eq!(
        pair.b
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .reveal_all_for_test()
            .unwrap()
            .len(),
        1
    );
}

#[derive(Clone, Copy, Debug)]
enum DeliveryFault {
    Reorder,
    Drop,
}
enum RelayState {
    First,
    Holding(Vec<u8>),
    Done,
}

#[tokio::test(start_paused = true)]
async fn withheld_or_missing_frames_cannot_produce_success_and_retry_heals() {
    for fault in [DeliveryFault::Reorder, DeliveryFault::Drop] {
        let pair = Pair::new();
        for name in ["first", "second"] {
            pair.a
                .lock()
                .await
                .state()
                .member()
                .unwrap()
                .write(
                    &vor_test_fixtures::clock::path(name),
                    vor_core::vault::EntryContent::Value(
                        EntryValue::new(vec![7; BODY_BYTES]).unwrap(),
                    ),
                    &std::collections::BTreeSet::default(),
                )
                .unwrap();
        }
        let (outgoing, from_a) = pipe(&pair.network, &pair.a_dial, 3).await;
        let (to_b, incoming) = pipe(&pair.network, pair.network.dial_port(0).as_ref(), 2).await;
        let (to_b, mut from_b) = to_b.split();
        let (to_a_tx, to_a_rx) = tokio::sync::oneshot::channel();
        let forward = tokio::spawn(async move {
            let (first, to_a, mut from_a) = relay_end(from_a).await;
            to_a_tx.send(to_a).unwrap();
            if to_b.send(first).await.is_err() {
                return;
            }
            let (mut state, mut cell) = (RelayState::First, 0);
            while let Ok(bytes) = from_a.recv().await {
                cell += 1;
                if cell > FIRST_BODY_CELL {
                    match state {
                        RelayState::First => {
                            state = match fault {
                                DeliveryFault::Reorder => RelayState::Holding(bytes),
                                DeliveryFault::Drop => RelayState::Done,
                            };
                            continue;
                        }
                        RelayState::Holding(held) => {
                            if to_b.send(bytes).await.is_err() {
                                break;
                            }
                            if to_b.send(held).await.is_err() {
                                break;
                            }
                            state = RelayState::Done;
                            continue;
                        }
                        RelayState::Done => {}
                    }
                }
                if to_b.send(bytes).await.is_err() {
                    break;
                }
            }
        });
        let reverse = tokio::spawn(async move {
            let to_a = to_a_rx.await.unwrap();
            while let Ok(bytes) = from_b.recv().await {
                if to_a.send(bytes).await.is_err() {
                    break;
                }
            }
        });
        let (a, b) = pair.a_to_b(outgoing, incoming, StallRule::default()).await;
        forward.abort();
        reverse.abort();
        assert!(
            failed(&a),
            "missing or reordered data must not be acknowledged: {a:?}"
        );
        // Stop-and-wait progress means withholding the first data frame cannot
        // expose a second one to reorder: the connection stalls, or the next
        // frame either side sends on the channel arrives out of sequence.
        assert!(
            matches!(
                b,
                Err(ServeError::Exchange(
                    ExchangeError::Stalled(_)
                        | ExchangeError::Peer(vor_vault::connection::PeerError::Protocol)
                ))
            ),
            "{fault:?} {:?}",
            b.as_ref().map(|_| ())
        );
        pair.sync().await;
        assert_eq!(
            pair.b
                .lock()
                .await
                .state()
                .member()
                .unwrap()
                .access()
                .unwrap()
                .reveal_all_for_test()
                .unwrap()
                .len(),
            2
        );
    }
}

#[tokio::test(start_paused = true)]
async fn valid_encrypted_data_before_authentication_is_rejected() {
    let pair = Pair::new();
    write_entry(&pair.a, "secret", 1);
    let frame = data_frame(&pair).await;
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    let mut outgoing = outgoing;
    let mut bytes = frame.encode().unwrap().to_vec();
    bytes.resize(vor_crypto::noise::FIRST_MESSAGE_BYTES, 0);
    outgoing.send(bytes).await.unwrap();
    let result = vor_gossip::serve(
        &pair.b,
        incoming,
        pair.at(&pair.b).await,
        StallRule::default(),
    )
    .await;
    assert!(protocol(&result), "{result:?}");
    assert!(
        outgoing.recv().await.is_err(),
        "responder replied before a Noise handshake"
    );
    assert!(pair
        .b
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap()
        .is_empty());
}

#[tokio::test(start_paused = true)]
async fn locking_and_reopening_during_handshake_expires_the_old_connection() {
    let pair = Pair::new();
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    let (result, ()) = tokio::join!(
        attempt(
            &pair.a,
            outgoing,
            pair.b_route.device(),
            StallRule::default()
        ),
        async {
            let (first, incoming) = vor_test_fixtures::admit_arrival(incoming).await;
            let served = pair.at(&pair.b).await;
            let Ok(vor_vault::connection::Responded::Member { reply, .. }) =
                pair.b.lock().await.state().member().unwrap().respond(
                    &first,
                    served,
                    vor_test_fixtures::unpaced_moment(),
                )
            else {
                panic!("a member arrival")
            };
            let reply = reply.release().unwrap();
            {
                let mut local = pair.a.lock().await;
                local.lock();
                local
                    .state()
                    .locked()
                    .unwrap()
                    .unlock(
                        pair.key.clone(),
                        vor_test_fixtures::provider(8201, "connection-5", &pair.clock),
                    )
                    .unwrap();
            }
            incoming.send(reply).await.unwrap();
        },
    );
    assert!(
        matches!(result, Err(LocalVaultError::SessionExpired)),
        "{result:?}"
    );
    // A new connection must still succeed after the old one is invalidated.
    pair.sync().await;
}

/// `pair.a`'s version of the reordered key holding `byte`, replacing
/// `expected`.
async fn write_reordered(
    pair: &Pair,
    byte: u8,
    expected: std::collections::BTreeSet<vor_core::vault::RevisionId>,
) -> vor_core::vault::RevisionId {
    pair.a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("reordered"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![byte; BODY_BYTES]).unwrap()),
            &expected,
        )
        .unwrap()
}

/// Every current version `local` shows.
async fn current_of(local: &Arc<Mutex<LocalVault>>) -> Vec<vor_core::vault::EntryVersion> {
    local
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reveal_all_for_test()
        .unwrap()
}

// Reorder application data across two authenticated exchanges. A single
// stop-and-wait exchange cannot expose its second body while the first is held.
#[tokio::test(start_paused = true)]
async fn delayed_authenticated_snapshot_cannot_roll_back_newer_delivery() {
    let pair = Pair::new();
    let old = write_reordered(&pair, 1, std::collections::BTreeSet::default()).await;
    let (outgoing, from_a) = pipe(&pair.network, &pair.a_dial, 3).await;
    let (to_b, incoming) = pipe(&pair.network, pair.network.dial_port(0).as_ref(), 2).await;
    let (to_b, mut from_b) = to_b.split();
    let (to_a_tx, to_a_rx) = tokio::sync::oneshot::channel();
    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    // Once the held body is released, the receiver's only reply is its receipt.
    let released = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let release_seen = released.clone();
    let forward = tokio::spawn(async move {
        let (first, to_a, mut from_a) = relay_end(from_a).await;
        to_a_tx.send(to_a).unwrap();
        to_b.send(first).await.unwrap();
        let mut gate = Some((held_tx, release_rx));
        let mut cell = 0;
        while let Ok(bytes) = from_a.recv().await {
            cell += 1;
            if cell > FIRST_BODY_CELL {
                if let Some((held, release)) = gate.take() {
                    held.send(()).unwrap();
                    release.await.unwrap();
                    release_seen.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
            if to_b.send(bytes).await.is_err() {
                break;
            }
        }
        assert!(gate.is_none(), "the relay must actually delay a data frame");
    });
    let receipts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = receipts.clone();
    let reverse = tokio::spawn(async move {
        let to_a = to_a_rx.await.unwrap();
        while let Ok(bytes) = from_b.recv().await {
            if released.load(std::sync::atomic::Ordering::SeqCst) {
                observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            if to_a.send(bytes).await.is_err() {
                break;
            }
        }
    });
    let sender = tokio::spawn({
        let (a, b) = (pair.a.clone(), pair.b_route.device());
        async move { attempt(&a, outgoing, b, StallRule::default()).await }
    });
    let served = pair.at(&pair.b).await;
    let receiving = tokio::spawn({
        let b = pair.b.clone();
        async move { vor_gossip::serve(&b, incoming, served, StallRule::default()).await }
    });
    held_rx.await.unwrap();
    let newer = write_reordered(&pair, 2, std::iter::once(old).collect()).await;
    pair.sync().await;
    {
        let entries = current_of(&pair.b).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].revision(), newer);
    }
    release_tx.send(()).unwrap();
    let sent = sender.await.unwrap();
    let received = receiving.await.unwrap();
    // The delayed sweep's snapshot was replaced by the newer write; it
    // continues from the fresh snapshot instead of failing the connection.
    assert_eq!(sent.unwrap(), Attempt::Finished);
    assert_eq!(
        received.unwrap(),
        ServeOutcome::Exchange(ExchangeOutcome::Finished)
    );
    assert!(
        receipts.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "receiver must acknowledge the delayed body after ingestion"
    );
    forward.abort();
    reverse.abort();
    let entries = current_of(&pair.b).await;
    assert_eq!(
        entries.len(),
        1,
        "late older data must not resurrect a version"
    );
    assert_eq!(entries[0].revision(), newer);
    assert_eq!(
        entries[0].content().value().map(EntryValue::as_bytes),
        Some(&[2u8; BODY_BYTES][..])
    );
}

#[tokio::test(start_paused = true)]
async fn responder_sends_nothing_to_a_caller_holding_only_a_member_hello() {
    let pair = Pair::new();
    // A captured member hello is not possession of that member's Noise key:
    // the handshake authenticates a different static key, so admission fails.
    let (first, _) = vor_crypto::noise::initiate(
        &vor_crypto::noise::NoiseKey::from_secret(&[77; 32]),
        pair.b_route.noise(),
        pair.b_route.responder(),
        &pair.a_hello,
        [78; 32],
    )
    .unwrap();
    let (mut attacker, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    attacker.send(first).await.unwrap();
    let result = vor_gossip::serve(
        &pair.b,
        incoming,
        pair.at(&pair.b).await,
        StallRule::default(),
    )
    .await;
    assert!(
        matches!(
            result,
            Err(ServeError::Exchange(ExchangeError::Peer(
                PeerError::Authentication(_)
            )))
        ),
        "{result:?}"
    );
    assert!(
        attacker.recv().await.is_err(),
        "responder disclosed itself to an unauthenticated caller"
    );
}

#[tokio::test(start_paused = true)]
async fn responder_sends_nothing_to_a_caller_addressing_another_noise_key() {
    let pair = Pair::new();
    // Another member's contact dialed at b's address: b cannot decrypt.
    let stale = pair
        .a
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .dial_candidates(pair.third_device)
        .unwrap()[0]
        .clone();
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    let (a, b) = tokio::join!(
        attempt(&pair.a, outgoing, stale.device(), StallRule::default()),
        vor_gossip::serve(
            &pair.b,
            incoming,
            pair.at(&pair.b).await,
            StallRule::default()
        ),
    );
    assert!(protocol(&b), "{b:?}");
    assert!(failed(&a), "{a:?}");
}

#[tokio::test(start_paused = true)]
async fn replayed_first_message_yields_a_reply_only_the_genuine_caller_can_read() {
    let pair = Pair::new();
    // An observer replays a member's genuine first message. The responder's
    // reply is bound to the original ephemeral key, so its hello stays sealed.
    let (first, _dialing) = pair
        .a
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .initiate(pair.b_route.clone())
        .unwrap();
    let (mut attacker, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    attacker.send(first).await.unwrap();
    let served = pair.at(&pair.b).await;
    let serving = tokio::spawn({
        let b = pair.b.clone();
        async move { vor_gossip::serve(&b, incoming, served, StallRule::default()).await }
    });
    let reply = attacker.recv().await.unwrap();
    assert!(
        !reply
            .windows(b"vor.member".len())
            .any(|window| window == b"vor.member"),
        "responder hello travelled in plaintext"
    );
    attacker
        .send(vor_test_fixtures::wire::cell(0))
        .await
        .unwrap();
    assert!(serving.await.unwrap().is_err());
}

/// An authenticated member whose frames the test writes by hand, through
/// the production handshake and channel.
struct Hostile {
    stream: TransportStream,
    sweep: Sweep,
    outbound: Outbound,
    inbound: Inbound,
}

/// The transport bytes of `frame`, sealed as one message.
fn sealed(outbound: &mut Outbound, frame: &PeerFrame) -> Vec<u8> {
    outbound.seal(frame).unwrap().release().unwrap()
}

/// Dial `route` as `vault` and admit its reply, as a hostile but
/// authenticated member.
async fn hostile_initiator(
    vault: &Arc<Mutex<LocalVault>>,
    route: Contact,
    mut stream: TransportStream,
) -> Hostile {
    let (first, dialing) = vault
        .lock()
        .await
        .view()
        .member()
        .unwrap()
        .initiate(route)
        .unwrap();
    stream.send(first).await.unwrap();
    let reply = stream.recv().await.unwrap();
    let mut local = vault.lock().await;
    let mut engine = local.state().member().unwrap();
    let connection = dialing.complete(&mut engine, &reply).unwrap();
    let (sweep, outbound, inbound) = engine.sweep(connection).unwrap();
    Hostile {
        stream,
        sweep,
        outbound,
        inbound,
    }
}

impl Hostile {
    async fn receive(&mut self) -> PeerFrame {
        vor_test_fixtures::received(&mut self.stream, &mut self.inbound)
            .await
            .unwrap()
            .frame()
            .unwrap()
    }

    /// Run this side's real sweep to its end. Cut, the connection drops in
    /// place of this side's last frame.
    async fn run(self, vault: &Arc<Mutex<LocalVault>>, cut: bool) {
        let Self {
            mut stream,
            mut sweep,
            outbound,
            inbound,
        } = self;
        let (mut outbound, mut inbound) = (Some(outbound), inbound);
        loop {
            let output = sweep
                .poll(&mut vault.lock().await.state().member().unwrap())
                .unwrap();
            match output {
                Some(Output::Frame(frame)) => {
                    let message = sealed(outbound.as_mut().unwrap(), &frame);
                    stream.send(message).await.unwrap();
                }
                Some(Output::Last(frame)) => {
                    if cut {
                        return;
                    }
                    for message in outbound.take().unwrap().close(&frame).unwrap() {
                        stream
                            .send(message.unwrap().release().unwrap())
                            .await
                            .unwrap();
                    }
                }
                Some(Output::Finish) => {
                    sweep
                        .closed(&mut vault.lock().await.state().member().unwrap())
                        .unwrap();
                    return;
                }
                None => {
                    let frame = vor_test_fixtures::received(&mut stream, &mut inbound)
                        .await
                        .unwrap();
                    vault
                        .lock()
                        .await
                        .state()
                        .member()
                        .unwrap()
                        .receive(&mut sweep, frame)
                        .unwrap();
                }
            }
        }
    }
}

/// An entry body a sends b in a real sweep, taken before it leaves.
async fn data_frame(pair: &Pair) -> PeerFrame {
    let (mut a, mut b) = (pair.a.lock().await, pair.b.lock().await);
    let (mut a, mut b) = (a.state().member().unwrap(), b.state().member().unwrap());
    let mut link = Link::open(&mut a, &mut b).unwrap();
    link.intercept(
        &mut Ends {
            a: &mut a,
            b: &mut b,
        },
        End::A,
        |frame| matches!(frame, PeerFrame::Data(_) | PeerFrame::Fragment(_)),
    )
    .unwrap()
    .expect("a sends an entry body")
}

// Honest crossed inventory windows must reach their first durable checkpoint.
#[tokio::test(start_paused = true)]
async fn full_crossed_inventory_windows_make_progress_without_yielding() {
    for (count, delay) in [(7, 0), (8, 1), (9, 0), (16, 1), (32, 5)] {
        let pair = Pair::new();
        pair.network
            .delay(
                Links::between(1, 2),
                std::time::Duration::from_millis(delay),
                std::time::Duration::from_millis(delay),
            )
            .unwrap();
        for (label, local) in [("a", &pair.a), ("b", &pair.b)] {
            let mut local = local.lock().await;
            let mut vault = local.state().member().unwrap();
            for index in 0..count {
                vault
                    .write(
                        &vor_test_fixtures::clock::path(&format!("{label}-{index}")),
                        vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
                        &std::collections::BTreeSet::default(),
                    )
                    .unwrap();
            }
        }
        pair.sync().await;
        for local in [&pair.a, &pair.b] {
            assert_eq!(
                local
                    .lock()
                    .await
                    .view()
                    .member()
                    .unwrap()
                    .access()
                    .unwrap()
                    .directory()
                    .unwrap()
                    .len(),
                2 * count
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn repeated_inventory_without_transfer_progress_yields_the_connection() {
    let pair = Pair::new();
    pair.a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("bait"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    let rule = StallRule::new(std::time::Duration::from_secs(1));
    let served = pair.at(&pair.b).await;
    let serving = tokio::spawn({
        let b = pair.b.clone();
        async move { vor_gossip::serve(&b, incoming, served, rule).await }
    });
    let mut hostile = hostile_initiator(&pair.a, pair.b_route, outgoing).await;
    // The inventory summary a's real sweep offers first.
    let query = loop {
        let output = hostile
            .sweep
            .poll(&mut pair.a.lock().await.state().member().unwrap())
            .unwrap();
        if let Some(Output::Frame(frame)) = output {
            if matches!(*frame, PeerFrame::InventorySummary(_)) {
                break *frame;
            }
        }
    };
    // Bytes arrive inside every stall window, but replaying the same summary
    // does not advance either transfer and must not occupy a round forever.
    let cadence = rule.window() / 2;
    let hostile = tokio::spawn(async move {
        loop {
            let message = sealed(&mut hostile.outbound, &copy(&query));
            if hostile.stream.send(message).await.is_err() {
                return;
            }
            if hostile.stream.recv().await.is_err() {
                return;
            }
            tokio::time::sleep(cadence).await;
        }
    });
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), serving)
        .await
        .expect("nonproductive traffic must yield within bounded work")
        .unwrap();
    assert!(
        matches!(
            result,
            Err(ServeError::Exchange(ExchangeError::Peer(
                PeerError::Yielded
            )))
        ),
        "{result:?}"
    );
    hostile.abort();
}

/// A member that keeps sending queries and never reads the answers is
/// refused by the reply window or the nonproductive-work limit, whichever
/// fills first. The flood cannot accumulate an unbounded reply queue.
#[tokio::test(start_paused = true)]
async fn a_peer_that_never_reads_its_answers_is_refused() {
    let pair = Pair::new();
    pair.a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("bait"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
            &std::collections::BTreeSet::default(),
        )
        .unwrap();
    let (outgoing, incoming) = pipe(&pair.network, &pair.a_dial, 2).await;
    let rule = StallRule::new(std::time::Duration::from_secs(1));
    let service = pair.at(&pair.b).await;
    let server = tokio::spawn({
        let b = pair.b.clone();
        async move { vor_gossip::serve(&b, incoming, service, rule).await }
    });
    let mut hostile = hostile_initiator(&pair.a, pair.b_route, outgoing).await;
    let query = loop {
        let output = hostile
            .sweep
            .poll(&mut pair.a.lock().await.state().member().unwrap())
            .unwrap();
        if let Some(Output::Frame(frame)) = output {
            if matches!(*frame, PeerFrame::InventorySummary(_)) {
                break *frame;
            }
        }
    };
    let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let flood = tokio::spawn({
        let sent = sent.clone();
        async move {
            for _ in 0..4096 {
                let message = sealed(&mut hostile.outbound, &copy(&query));
                if hostile.stream.send(message).await.is_err() {
                    return;
                }
                sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            std::future::pending::<()>().await;
        }
    });
    let result = server.await.unwrap();
    assert!(
        matches!(
            result,
            Err(ServeError::Exchange(ExchangeError::Peer(
                PeerError::RepliesOwed | PeerError::Yielded
            )))
        ),
        "{result:?} after {} queries",
        sent.load(std::sync::atomic::Ordering::Relaxed)
    );
    flood.abort();
}

/// Deliver `first` to `responder` on a fresh stream and report whether it
/// sent anything back before the caller hung up.
async fn replies_to(
    pair: &Pair,
    responder: &Arc<Mutex<LocalVault>>,
    node: u64,
    served: Served,
    first: Vec<u8>,
) -> bool {
    let (caller, incoming) = pipe(&pair.network, pair.network.dial_port(0).as_ref(), node).await;
    let mut caller = caller;
    caller.send(first).await.unwrap();
    let serving = vor_gossip::serve(
        responder,
        incoming,
        served,
        StallRule::new(std::time::Duration::from_secs(5)),
    );
    let (_, replied) = tokio::join!(serving, async {
        let replied = caller.recv().await.is_ok();
        drop(caller);
        replied
    });
    replied
}

fn join_first_message(hello: &[u8], responder: &Contact, seed: u8) -> Vec<u8> {
    vor_crypto::noise::initiate(
        &vor_crypto::noise::NoiseKey::from_secret(&[seed; 32]),
        responder.noise(),
        responder.responder(),
        hello,
        [seed.wrapping_add(1); 32],
    )
    .unwrap()
    .0
}

#[tokio::test(start_paused = true)]
async fn only_the_owner_holding_the_invitation_answers_a_join_hello() {
    let pair = Pair::new();
    let invite = |label: &str, index: usize| {
        let pair = &pair;
        let _label = label.to_owned();
        async move {
            vor_test_fixtures::invitation_attempt(
                &mut pair.a.lock().await.state().member().unwrap(),
                vor_test_fixtures::provider(8201, &format!("connection-{index}"), &pair.clock),
            )
        }
    };
    let holder = invite("Joiner", 10).await;
    let hello = holder.hello();
    let held = Served::Invitation(holder.request().invitation().id());
    // b is an ordinary member: it never answers joiners, even with a real invitation.
    let to_member = join_first_message(&hello, &pair.b_route, 31);
    assert!(
        !replies_to(&pair, &pair.b, 2, held, to_member).await,
        "a non-owner member answered a join hello"
    );
    // The owner answers a joiner holding its invitation.
    let to_owner = join_first_message(&hello, holder.coordinator(), 33);
    assert!(replies_to(&pair, &pair.a, 1, held, to_owner).await);
    // A revoked invitation is indistinguishable from one never issued.
    let revoked = invite("Revoked", 11).await;
    pair.a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .access_mut()
        .unwrap()
        .cancel_invitation(revoked.request().invitation().id())
        .unwrap();
    let to_owner = join_first_message(&revoked.hello(), revoked.coordinator(), 35);
    let ended = Served::Invitation(revoked.request().invitation().id());
    assert!(
        !replies_to(&pair, &pair.a, 1, ended, to_owner).await,
        "the owner answered a join hello without a matching invitation"
    );
}

#[tokio::test(start_paused = true)]
async fn an_answered_retry_does_not_count_as_a_completed_exchange() {
    let pair = Pair::new();
    let request = pair
        .a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .request_removal(pair.third_device)
        .unwrap();
    vor_test_fixtures::approve_in(
        &mut pair.a.lock().await.state().member().unwrap(),
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    let behind = pair.at(&pair.b).await;
    let before = pair
        .a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .exchange_mark();
    let b_to_a = |served| {
        let pair = &pair;
        async move {
            let (outgoing, incoming) =
                pipe(&pair.network, pair.network.dial_port(2).as_ref(), 1).await;
            tokio::join!(
                attempt(
                    &pair.b,
                    outgoing,
                    pair.a_route.device(),
                    StallRule::default()
                ),
                vor_gossip::serve(&pair.a, incoming, served, StallRule::default()),
            )
        }
    };
    let (member, owner) = b_to_a(behind).await;
    assert!(
        matches!(member, Ok(Attempt::ReceivedChanges(_))),
        "{member:?}"
    );
    assert_eq!(
        pair.b.lock().await.view().member().unwrap().epoch(),
        pair.a.lock().await.view().member().unwrap().epoch(),
        "the received membership commit must be applied"
    );
    assert!(
        matches!(owner, Ok(ServeOutcome::Exchange(ExchangeOutcome::Retry))),
        "{owner:?}"
    );
    assert!(
        !pair
            .a
            .lock()
            .await
            .state()
            .member()
            .unwrap()
            .finished_since(pair.b_route.device(), before),
        "Retry is not a completed data exchange"
    );
    let (member, owner) = b_to_a(pair.at(&pair.a).await).await;
    assert!(matches!(member, Ok(Attempt::Finished)), "{member:?}");
    assert!(
        matches!(owner, Ok(ServeOutcome::Exchange(ExchangeOutcome::Finished))),
        "{owner:?}"
    );
    assert!(pair
        .a
        .lock()
        .await
        .state()
        .member()
        .unwrap()
        .finished_since(pair.b_route.device(), before));
    assert_eq!(pair.network.opened(1, 2, vor_onion::Traffic::Sync), 0);
}
