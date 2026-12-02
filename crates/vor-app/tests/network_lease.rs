use vor_app::{network::Launched, Application, Request};

/// A network run with no Tor client behind it.
fn idle(_: std::sync::Arc<vor_app::NetworkBootstrap>) -> vor_app::network::NetworkRun {
    vor_app::network::NetworkRun::new(
        vor_test_fixtures::command_runtime().spawn(std::future::pending()),
        || {},
    )
}

/// Take the open vault online on an idle network run.
fn online(app: &mut Application) -> std::sync::Arc<vor_app::NetworkBootstrap> {
    app.go_online(vor_app::SharedRef::FIRST, idle).unwrap()
}

fn create(app: &mut Application, password: &str) {
    app.run(
        serde_json::from_value(serde_json::json!({"kind":"create", "password":password})).unwrap(),
    )
    .unwrap();
    app.run(serde_json::from_value(serde_json::json!({"kind": "create_shared"})).unwrap())
        .unwrap();
}

fn ports(network: &std::sync::Arc<vor_onion::MockNetwork>) -> Launched {
    Launched {
        dial: network.dial_port(1),
        host: network.host_port(1),

        relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
    }
}

#[test]
fn bootstrap_authority_expires_on_lock_and_vault_switch_but_storage_key_is_stable() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let network = vor_onion::MockNetwork::new();
    let home = tempfile::tempdir().unwrap();
    let mut app = Application::new(
        home.path().into(),
        vor_test_fixtures::provider(115, "lease", &vor_test_fixtures::clock()),
        runtime.handle().clone(),
    );
    assert!(app.go_online(vor_app::SharedRef::FIRST, idle).is_err());
    create(&mut app, "first vault password");
    let old = online(&mut app);
    assert!(app.network_is_current(&old));
    app.run(Request::Session(vor_app::SessionRequest::Lock {}))
        .unwrap();
    assert!(app.attach_network_for(&old, ports(&network)).is_err());
    assert!(!app.network_is_current(&old));
    assert!(app.go_online(vor_app::SharedRef::FIRST, idle).is_err());
    app.run(
        serde_json::from_value(
            serde_json::json!({"kind":"open", "password":"first vault password"}),
        )
        .unwrap(),
    )
    .unwrap();
    let reopened = online(&mut app);
    assert!(app.network_is_current(&reopened));
    assert!(!app.network_is_current(&old));
    assert_eq!(old.vault_state, reopened.vault_state);
    create(&mut app, "second vault password");
    let other = online(&mut app);
    assert!(app.network_is_current(&other));
    assert_ne!(other.vault_state, reopened.vault_state);
    for stale in [&old, &reopened] {
        assert!(!app.network_is_current(stale));
        assert!(app.attach_network_for(stale, ports(&network)).is_err());
        // The current attempt is untouched: it is still connecting.
        let reply = serde_json::to_value(
            app.run(Request::Read(vor_app::ReadRequest::List {
                since: vor_app::Since::new(),
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(reply["shared"][0]["connectivity"]["kind"], "connecting");
    }
    app.attach_network_for(&other, ports(&network)).unwrap();
    let reply = serde_json::to_value(
        app.run(Request::Read(vor_app::ReadRequest::List {
            since: vor_app::Since::new(),
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(reply["shared"][0]["connectivity"]["kind"], "ready");
}

#[test]
fn delayed_results_cannot_attach_after_disconnect_or_superseding_attempt() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let network = vor_onion::MockNetwork::new();
    let home = tempfile::tempdir().unwrap();
    let mut app = Application::new(
        home.path().into(),
        vor_test_fixtures::provider(116, "lease", &vor_test_fixtures::clock()),
        runtime.handle().clone(),
    );
    create(&mut app, "attempt password");
    for disconnect in [true, false] {
        let stale = online(&mut app);
        app.retry_network_for(&stale).unwrap();
        app.network_failed_for(&stale, vor_app::NetworkFailure::Lost)
            .unwrap();
        app.retry_network_for(&stale).unwrap();
        if disconnect {
            app.go_offline(vor_app::SharedRef::FIRST).unwrap();
        } else {
            online(&mut app);
        }
        assert!(!app.network_is_current(&stale));
        assert!(app.retry_network_for(&stale).is_err());
        assert!(app
            .network_failed_for(&stale, vor_app::NetworkFailure::Lost)
            .is_err());
        assert!(app.attach_network_for(&stale, ports(&network)).is_err());
        let reply = serde_json::to_value(
            app.run(Request::Read(vor_app::ReadRequest::List {
                since: vor_app::Since::new(),
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(reply["shared"][0]["status"], "unlocked");
        assert_eq!(reply["shared"][0]["file_hosting"], "offline");
    }
}
