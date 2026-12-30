//! Catch-up through the application and carried files, beyond one policy batch.
use super::*;

fn restart(
    desk: &mut Desk,
    network: &Arc<MockNetwork>,
    runtime: &tokio::runtime::Runtime,
    clock: &Arc<vor_sim::Clock>,
    device: u64,
    generation: u64,
) {
    desk.run(serde_json::json!({"kind": "lock"}));
    let host = NativeHost::new(
        desk.dir.path().join("home"),
        runtime.handle().clone(),
        Arc::new(support::Launcher::new(network, device)),
        vor_test_fixtures::provider(
            1900 + device + generation * 1000,
            "restarted application",
            clock,
        ),
    );
    drop(std::mem::replace(&mut desk.host, host));
    desk.run(serde_json::json!({"kind": "open", "password": *desk.password.borrow()}));
}

fn waiting(runtime: &tokio::runtime::Runtime, desk: &Desk) {
    syncing_until(runtime, desk, || {
        desk.membership()["awaiting_elsewhere"]
            .as_array()
            .is_some_and(|items| items.len() == 1)
    });
}

fn apply(desk: &Desk, bytes: &[u8]) -> serde_json::Value {
    let received = desk.receive(bytes, "policy parcel").unwrap();
    let row = only(&received, "inbox");
    desk.run(serde_json::json!({"kind": "apply_bundle", "bundle": row["bundle"]}));
    row
}

fn send(desk: &Desk) -> serde_json::Value {
    desk.run(serde_json::json!({"kind": "send_approval_requests", "shared": 0}));
    only(&desk.bundles(), "outbox")
}

/// Daily refreshes keep happening while the approval computer is away.
/// No test-only policy injection: both members exchange through the app.
fn age_policy(
    runtime: &tokio::runtime::Runtime,
    clock: &Arc<vor_sim::Clock>,
    networked: &Desk,
    peer: &Desk,
) {
    for _ in 0..260 {
        assert!(clock.advance(Duration::from_hours(24)));
        peer.sync();
        networked.sync();
        for _ in 0..25 {
            wait(runtime);
        }
    }
}

#[test]
fn offline_policy_catches_up_in_batches_across_restarts_and_lost_receipts() {
    let runtime = runtime();
    let network = MockNetwork::new();
    let clock = vor_test_fixtures::clock();
    let mut offline = Desk::new(&network, &runtime, &clock, 491);
    let mut networked = Desk::new(&network, &runtime, &clock, 492);
    let stranger = Desk::new(&network, &runtime, &clock, 493);
    stranger.create_home("stranger password");
    offline.create_home("offline password");
    offline
        .host
        .execute(ChangeRequest::Network(
            vor_app::NetworkChange::CreateShared {
                tor: vor_onion::bridges::TorEntry::Direct,
            },
        ))
        .unwrap();
    online::online(&runtime, &offline.host);
    split(&runtime, &offline, &networked, &stranger);

    let peer = Desk::new(&network, &runtime, &clock, 494);
    ask_to_join(&runtime, &peer, &invitation(&networked));
    waiting(&runtime, &networked);
    send(&networked);
    apply(&offline, &networked.carry_all()[0]);
    apply(&networked, &offline.carry_all()[0]);
    syncing_until(&runtime, &peer, || {
        peer.directory()["shared"][0]["status"] == "unlocked"
    });
    age_policy(&runtime, &clock, &networked, &peer);

    let joiner = Desk::new(&network, &runtime, &clock, 495);
    let code = ask_to_join(&runtime, &joiner, &invitation(&networked));
    waiting(&runtime, &networked);
    for generation in 0..2 {
        let first = send(&networked);
        assert_eq!(
            send(&networked),
            first,
            "repeated sending must not grow the outbox"
        );
        let history = networked.carry_all().remove(0);
        let received = offline.receive(&history, "history").unwrap();
        assert_eq!(received["inbox"].as_array().unwrap().len(), 0);
        assert_eq!(
            only(&received, "outbox")["meaning"],
            "Vault history received; return this receipt to continue, for networked desk."
        );
        assert_eq!(
            networked.members().len(),
            2,
            "catch-up cannot admit the joiner"
        );
        restart(&mut offline, &network, &runtime, &clock, 491, generation);
        assert_eq!(offline.bundles()["outbox"].as_array().unwrap().len(), 0);
        // Restart loses the uncarried receipt. Reissue the unacknowledged batch;
        // the durable checkpoint must accept it and regenerate one receipt.
        send(&networked);
        offline
            .receive(&networked.carry_all()[0], "history retry")
            .unwrap();
        let before = only(&offline.bundles(), "outbox");
        offline.receive(&history, "history duplicate").unwrap();
        assert_eq!(only(&offline.bundles(), "outbox"), before);
        let receipt = offline.carry_all().remove(0);
        restart(
            &mut networked,
            &network,
            &runtime,
            &clock,
            492,
            2 * generation,
        );
        networked.receive(&receipt, "receipt").unwrap();
        let before = only(&networked.bundles(), "outbox");
        networked.receive(&receipt, "receipt twice").unwrap();
        assert_eq!(only(&networked.bundles(), "outbox"), before);
        restart(
            &mut networked,
            &network,
            &runtime,
            &clock,
            492,
            2 * generation + 1,
        );
        send(&networked);
    }
    let row = apply(&offline, &networked.carry_all()[0]);
    assert_eq!(row["kind"], "approval_request");
    assert_eq!(row["code"], code);
    apply(&networked, &offline.carry_all()[0]);
    assert_eq!(networked.members().len(), 3);
    assert_eq!(networked.membership()["authority"], false);
    online::online(&runtime, &networked.host);
    syncing_until(&runtime, &joiner, || {
        joiner.directory()["shared"][0]["status"] == "unlocked"
    });
    for desk in [&offline, &networked, &stranger, &peer, &joiner] {
        desk.run(serde_json::json!({"kind": "lock"}));
    }
}
