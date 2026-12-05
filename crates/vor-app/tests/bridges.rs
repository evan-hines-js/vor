//! Bridges a person pastes are kept encrypted in the vault, on this device
//! only, and decide how the vault's next network start enters Tor.
use vor_app::{Application, Request};
use vor_onion::bridges::TorEntry;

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

const OBFS4: &str = "obfs4 192.0.2.55:38114 316E643333645F6D79216558614D3931657A5F5F cert=YXJlIGZyZXF1ZW50bHkgZnVsbCBvZiBsaXR0bGUgbWVzc2FnZXMgeW91IGNhbiBmaW5kLg iat-mode=0";

fn run(app: &mut Application, value: &serde_json::Value) -> Result<serde_json::Value, String> {
    let request: Request = vor_app::refusal::decode_value(value).map_err(|e| e.to_string())?;
    app.run(request)
        .map_err(|error| error.to_string())
        .map(|reply| serde_json::to_value(reply).unwrap())
}

#[test]
fn bridges_persist_encrypted_and_apply_on_the_next_start() {
    let home = vor_test_fixtures::vault_directory();
    let program = home.path().join("lyrebird");
    std::fs::write(&program, b"").unwrap();
    let programs = format!("obfs4 {}", program.display());
    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    run(
        &mut app,
        &serde_json::json!({"kind": "create", "password": "bridge password"}),
    )
    .unwrap();
    run(&mut app, &serde_json::json!({"kind": "create_shared"})).unwrap();
    assert_eq!(online(&mut app).tor, TorEntry::Direct);
    assert_eq!(
        run(
            &mut app,
            &serde_json::json!({"kind": "bridges", "shared": 0})
        )
        .unwrap(),
        serde_json::json!({"kind": "bridges", "bridges": "", "programs": ""})
    );
    let saved = run(
        &mut app,
        &serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": format!("\n{OBFS4}\n"), "programs": programs}),
    )
    .unwrap();
    assert_eq!(
        saved,
        serde_json::json!({"kind": "bridges", "bridges": OBFS4, "programs": programs})
    );
    run(&mut app, &serde_json::json!({"kind": "lock"})).unwrap();
    assert!(run(
        &mut app,
        &serde_json::json!({"kind": "bridges", "shared": 0})
    )
    .is_err());
    drop(app);

    for entry in walk(&home.path().join(".vor")) {
        let bytes = std::fs::read(entry).unwrap();
        assert!(!bytes.windows(20).any(|w| w == &OBFS4.as_bytes()[..20]));
    }

    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    run(
        &mut app,
        &serde_json::json!({"kind": "open", "password": "bridge password"}),
    )
    .unwrap();
    assert_eq!(
        online(&mut app).tor,
        TorEntry::parse(OBFS4, &programs).unwrap()
    );
    // The startup line says plainly that this start goes through the bridge.
    let bootstrap = online(&mut app);
    app.retry_network_for(&bootstrap).unwrap();
    assert_eq!(
        run(&mut app, &serde_json::json!({"kind": "list"})).unwrap()["shared"][0]["connectivity"],
        serde_json::json!({"kind": "connecting", "step": "bridge"})
    );
    run(
        &mut app,
        &serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": "", "programs": ""}),
    )
    .unwrap();
    assert_eq!(online(&mut app).tor, TorEntry::Direct);
}

#[test]
fn unusable_bridge_settings_are_refused_plainly_and_keep_the_saved_ones() {
    let home = vor_test_fixtures::vault_directory();
    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    run(
        &mut app,
        &serde_json::json!({"kind": "create", "password": "bridge password"}),
    )
    .unwrap();
    run(&mut app, &serde_json::json!({"kind": "create_shared"})).unwrap();
    let refused = |app: &mut Application, bridges: &str, programs: &str| {
        run(
            app,
            &serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": bridges, "programs": programs}),
        )
        .err()
        .unwrap()
    };
    assert_eq!(
        refused(&mut app, "hello there", ""),
        "Bridge line 1 is not a bridge Vor can use. Copy it exactly as you received it."
    );
    assert_eq!(
        refused(&mut app, OBFS4, ""),
        "Bridge line 1 uses obfs4. Add the program that runs obfs4."
    );
    let missing = home.path().join("not-here");
    assert_eq!(
        refused(&mut app, OBFS4, &format!("obfs4 {}", missing.display())),
        format!("No program was found at {}.", missing.display())
    );
    assert_eq!(online(&mut app).tor, TorEntry::Direct);
}

#[test]
fn bridges_given_with_a_new_shared_or_opened_vault_are_saved_with_it() {
    let home = vor_test_fixtures::vault_directory();
    let program = home.path().join("lyrebird");
    std::fs::write(&program, b"").unwrap();
    let programs = format!("obfs4 {}", program.display());
    let expected = TorEntry::parse(OBFS4, &programs).unwrap();
    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    run(
        &mut app,
        &serde_json::json!({"kind": "create", "password": "bridge password"}),
    )
    .unwrap();
    run(
        &mut app,
        &serde_json::json!({"kind": "create_shared", "bridges": OBFS4, "programs": programs}),
    )
    .unwrap();
    assert_eq!(online(&mut app).tor, expected);
    drop(app);

    // Opening keeps the saved bridges; setting them while offline replaces
    // them before the network starts, here with a direct start.
    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    run(
        &mut app,
        &serde_json::json!({"kind": "open", "password": "bridge password"}),
    )
    .unwrap();
    assert_eq!(online(&mut app).tor, expected);
    run(&mut app, &serde_json::json!({"kind": "lock"})).unwrap();
    run(
        &mut app,
        &serde_json::json!({"kind": "open", "password": "bridge password"}),
    )
    .unwrap();
    run(
        &mut app,
        &serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": "", "programs": ""}),
    )
    .unwrap();
    assert_eq!(online(&mut app).tor, TorEntry::Direct);
}

#[test]
fn refused_bridges_start_no_shared_vault_and_open_nothing() {
    let home = vor_test_fixtures::vault_directory();
    let owner = vor_test_fixtures::vault_directory();
    let mut vault = vor_vault::local::LocalVault::create(
        &owner.path().join("owner.db"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(3402, "owner", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let invitation = vault
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap()
        .encode()
        .unwrap()
        .to_string();
    let missing = home.path().join("not-here");
    let refusals = [
        (
            "hello there".to_owned(),
            String::new(),
            "Bridge line 1 is not a bridge Vor can use. Copy it exactly as you received it."
                .to_owned(),
        ),
        (
            OBFS4.to_owned(),
            format!("obfs4 {}", missing.display()),
            format!("No program was found at {}.", missing.display()),
        ),
    ];
    let mut app = Application::new(
        home.path().to_owned(),
        vor_test_fixtures::provider(1101, "application", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    run(
        &mut app,
        &serde_json::json!({"kind": "create", "password": "pw"}),
    )
    .unwrap();
    for (bridges, programs, refusal) in &refusals {
        for command in [
            serde_json::json!({"kind": "create_shared", "bridges": bridges, "programs": programs}),
            serde_json::json!({"kind": "join", "invitation": invitation, "bridges": bridges, "programs": programs}),
        ] {
            assert_eq!(run(&mut app, &command).err().as_ref(), Some(refusal));
            assert_eq!(
                run(&mut app, &serde_json::json!({"kind": "list"})).unwrap()["status"],
                "open"
            );
        }
    }
}

/// Every request that carries bridge settings decodes them whole: a request
/// whose settings this device cannot use never decodes, so nothing runs.
#[test]
fn unusable_bridge_settings_refuse_the_request_as_it_decodes() {
    let home = vor_test_fixtures::vault_directory();
    let missing = home.path().join("not-here");
    let program = home.path().join("lyrebird");
    std::fs::write(&program, b"").unwrap();
    let programs = format!("obfs4 {}", program.display());
    let decode = |command: serde_json::Value| {
        vor_app::refusal::decode_value(&command).map_err(|error| error.to_string())
    };
    for (bridges, programs, refusal) in [
        (
            "hello there".to_owned(),
            String::new(),
            "Bridge line 1 is not a bridge Vor can use. Copy it exactly as you received it."
                .to_owned(),
        ),
        (
            OBFS4.to_owned(),
            format!("obfs4 {}", missing.display()),
            format!("No program was found at {}.", missing.display()),
        ),
    ] {
        for command in [
            serde_json::json!({"kind": "create_shared", "bridges": bridges, "programs": programs}),
            serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": bridges, "programs": programs}),
        ] {
            assert_eq!(decode(command).err(), Some(refusal.clone()));
        }
    }
    let Request::Change(change) =
        decode(serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": OBFS4, "programs": programs}))
            .unwrap()
    else {
        panic!("expected a change");
    };
    let vor_app::ChangeRequest::Network(vor_app::NetworkChange::SetBridges { tor, .. }) = *change
    else {
        panic!("expected set_bridges");
    };
    assert_eq!(tor, TorEntry::parse(OBFS4, &programs).unwrap());
    // The settings' fields stay the only ones these requests take.
    assert!(decode(
        serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": "", "programs": "", "tor": ""})
    )
    .is_err());
    assert!(decode(serde_json::json!({"kind": "create_shared", "extra": 1})).is_err());
    assert!(
        decode(serde_json::json!({"kind": "create", "password": "pw", "bridges": OBFS4})).is_err(),
        "a home's own creation reaches no network, so it takes no bridges"
    );
}

fn walk(directory: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else {
            files.push(path);
        }
    }
    files
}
