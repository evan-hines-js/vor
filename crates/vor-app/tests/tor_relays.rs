//! The Tor client's guard and vanguard choices for a vault are sealed in the
//! vault on this device: no file holds them, they survive locking and
//! reopening, and the next network start begins from them.
use std::sync::Arc;
use vor_app::{network::Launched, Application};
use vor_onion::RelayChoices;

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

const MARKER: &str = "guard-marker-6f1d0c";

fn app(home: &std::path::Path, runtime: &tokio::runtime::Runtime) -> Application {
    Application::new(
        home.to_owned(),
        vor_test_fixtures::provider(1201, "relays", &vor_test_fixtures::clock()),
        runtime.handle().clone(),
    )
}

fn run(app: &mut Application, value: serde_json::Value) {
    app.run(serde_json::from_value(value).unwrap()).unwrap();
}

fn choices(guards: &str) -> RelayChoices {
    RelayChoices::decode(
        serde_json::to_vec(&serde_json::json!({"guards": guards, "vanguards": null}))
            .unwrap()
            .as_slice(),
    )
    .unwrap()
}

fn ports(
    network: &Arc<vor_onion::MockNetwork>,
    relays: tokio::sync::watch::Receiver<RelayChoices>,
) -> Launched {
    Launched {
        dial: network.dial_port(1),
        host: network.host_port(1),

        relays,
    }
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

#[test]
fn relay_choices_are_sealed_and_survive_lock_and_reopen() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let network = vor_onion::MockNetwork::new();
    let home = tempfile::tempdir().unwrap();
    let mut first = app(home.path(), &runtime);
    run(
        &mut first,
        serde_json::json!({"kind": "create", "password": "relay password"}),
    );
    run(&mut first, serde_json::json!({"kind": "create_shared"}));
    let bootstrap = online(&mut first);
    assert_eq!(bootstrap.relays, RelayChoices::default());

    // Attaching seals what the client holds at the start; a change is sealed
    // when the lifecycle reports it; locking seals the latest.
    let (relays, watched) = tokio::sync::watch::channel(choices(&format!("{MARKER}-start")));
    first
        .attach_network_for(&bootstrap, ports(&network, watched))
        .unwrap();
    assert_eq!(
        online(&mut first).relays,
        choices(&format!("{MARKER}-start"))
    );
    let bootstrap = online(&mut first);
    first
        .attach_network_for(&bootstrap, ports(&network, relays.subscribe()))
        .unwrap();
    relays.send_replace(choices(&format!("{MARKER}-changed")));
    first.seal_relays_for(&bootstrap).unwrap();
    assert_eq!(
        online(&mut first).relays,
        choices(&format!("{MARKER}-changed"))
    );
    let bootstrap = online(&mut first);
    first
        .attach_network_for(&bootstrap, ports(&network, relays.subscribe()))
        .unwrap();
    relays.send_replace(choices(&format!("{MARKER}-at-lock")));
    run(&mut first, serde_json::json!({"kind": "lock"}));

    // A change while locked waits in memory: it cannot be sealed.
    assert!(first.seal_relays_for(&bootstrap).is_err());
    drop(first);

    for file in walk(home.path()) {
        let bytes = std::fs::read(&file).unwrap();
        assert!(
            !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
            "{} holds relay choices in plaintext",
            file.display()
        );
    }

    let mut reopened = app(home.path(), &runtime);
    run(
        &mut reopened,
        serde_json::json!({"kind": "open", "password": "relay password"}),
    );
    assert_eq!(
        online(&mut reopened).relays,
        choices(&format!("{MARKER}-at-lock"))
    );
}
