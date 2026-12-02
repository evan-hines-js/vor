//! File publication and synchronization through the production host lifecycle.
#[path = "support/approval.rs"]
mod approval;
use async_trait::async_trait;
use std::{path::Path, sync::Arc};
use vor_app::{
    native_host::NativeHost,
    network::{Launched, NetworkLauncher, StepReporter},
    NetworkFailure,
};

struct Launcher {
    network: Arc<vor_onion::MockNetwork>,
    device: u64,
}
#[async_trait]
impl NetworkLauncher for Launcher {
    async fn launch(
        &self,
        _: &Path,
        _: &vor_onion::bridges::TorEntry,
        _: &vor_onion::RelayChoices,
        _: &StepReporter,
    ) -> Result<Launched, NetworkFailure> {
        Ok(Launched {
            dial: self.network.dial_port(self.device),
            host: self.network.host_port(self.device),
            relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
        })
    }
    fn rest(&self, _: &Path) {}
}
fn command(host: &NativeHost, value: serde_json::Value) -> serde_json::Value {
    serde_json::to_value(
        host.execute(serde_json::from_value::<vor_app::Request>(value).unwrap())
            .unwrap(),
    )
    .unwrap()
}
/// A new home on `host`, opened by `password`.
fn create_home(host: &NativeHost, password: &str) {
    command(
        host,
        serde_json::json!({"kind":"create", "password":password}),
    );
}

fn until(
    runtime: &tokio::runtime::Runtime,
    host: &NativeHost,
    predicate: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    // Long enough for a Sync banked inside one pace window.
    for _ in 0..6000 {
        runtime.block_on(async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        });
        let reply = command(host, serde_json::json!({"kind":"list"}));
        if predicate(&reply) {
            return reply;
        }
    }
    panic!(
        "host did not reach expected state: {}",
        command(host, serde_json::json!({"kind":"list"}))
    );
}
/// Let `seconds` of paused time pass, one second at a time.
fn advance(runtime: &tokio::runtime::Runtime, seconds: u64) {
    for _ in 0..seconds {
        runtime.block_on(async {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        });
    }
}

/// The sharing device already stores the file it shared as `key`, so it
/// never downloads it.
fn refuses_downloading_its_own(host: &NativeHost, key: &str) {
    let shared = command(host, serde_json::json!({"kind":"list"}));
    let row = shared["shared"][0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["key"] == key)
        .unwrap();
    let own = host.execute(
        serde_json::from_value::<vor_app::Request>(serde_json::json!({
            "kind":"download", "shared": 0,
            "revision":row["versions"][0]["revision"],
            "file":row["versions"][0]["files"][0]["id"],
        }))
        .unwrap(),
    );
    assert!(
        matches!(own, Err(vor_app::AppError::FileAlreadyStored)),
        "{:?}",
        own.err()
    );
}

#[test]
fn seeded_hosts_share_and_sync_files_through_the_production_lease() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        tokio::time::pause();
    });
    let network = vor_onion::MockNetwork::new();
    let owner_home = tempfile::tempdir().unwrap();
    let joiner_home = tempfile::tempdir().unwrap();
    let clock = Arc::new(vor_sim::Clock::new(
        vor_core::UnixSeconds::new(vor_test_fixtures::BASE_TIME).unwrap(),
    ));
    let host = |home: &tempfile::TempDir, device: u64, label: &str| {
        NativeHost::new(
            home.path().into(),
            runtime.handle().clone(),
            Arc::new(Launcher {
                network: network.clone(),
                device,
            }),
            vor_test_fixtures::provider(10 + device, label, &clock),
        )
    };
    let owner = host(&owner_home, 1, "owner");
    let joiner = host(&joiner_home, 2, "joiner");
    create_home(&owner, "owner password");
    command(&owner, serde_json::json!({"kind": "create_shared"}));
    command(&owner, serde_json::json!({"kind":"go_online", "shared": 0}));
    until(&runtime, &owner, |r| {
        r["shared"][0]["connectivity"]["kind"] == "ready"
    });
    let invitation = command(
        &owner,
        serde_json::json!({"kind":"share", "shared": 0,"access":"read_write"}),
    );
    create_home(&joiner, "joiner password");
    command(
        &joiner,
        serde_json::json!({"kind":"join", "invitation":invitation["invitation"]}),
    );
    command(&joiner, serde_json::json!({"kind":"sync", "shared": 0}));
    until(&runtime, &joiner, |_| {
        approval::compare_and_approve(&owner, vor_app::SharedRef::FIRST, &joiner, "owner password")
    });
    until(&runtime, &joiner, |r| {
        r["shared"][0]["status"] == "unlocked"
    });
    share_file(&runtime, &owner, &owner_home);
    verify_private_original(&owner);
    refuses_downloading_its_own(&owner, "Files/Shared");
    command(&joiner, serde_json::json!({"kind":"sync", "shared": 0}));
    let pulled = until(&runtime, &joiner, |r| {
        r["shared"][0]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["key"] == "Files/Shared")
    });
    let revision = pulled["shared"][0]["entries"][0]["versions"][0]["revision"].clone();
    // Requested while offline, the download waits for the network and
    // starts once the vault goes online.
    command(
        &joiner,
        serde_json::json!({"kind":"go_offline", "shared": 0}),
    );
    let requested = command(
        &joiner,
        serde_json::json!({"kind":"download", "shared": 0, "revision":revision, "file":pulled["shared"][0]["entries"][0]["versions"][0]["files"][0]["id"]}),
    );
    assert_eq!(
        requested["status"],
        serde_json::json!({"kind": "paused"}),
        "{requested}"
    );
    advance(&runtime, 100);
    let offline = command(&joiner, serde_json::json!({"kind":"list"}));
    assert_eq!(offline["shared"][0]["connectivity"]["kind"], "offline");
    assert_eq!(
        offline["shared"][0]["file_jobs"][0]["status"],
        serde_json::json!({"kind": "paused"})
    );
    // The request is kept: locked and opened again offline, the vault
    // starts it once it goes online.
    command(&joiner, serde_json::json!({"kind":"lock"}));
    let reopened = command(
        &joiner,
        serde_json::json!({"kind":"open", "password":"joiner password"}),
    );
    assert_eq!(reopened["shared"][0]["connectivity"]["kind"], "offline");
    command(
        &joiner,
        serde_json::json!({"kind":"go_online", "shared": 0}),
    );
    until(&runtime, &joiner, |r| {
        r["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["status"]["kind"] == "downloaded")
    });
    verify_private_retention(&owner, &joiner, owner_home.path());
}

/// `owner` shares a 70 000-byte file as `Files/Shared` in its first shared
/// vault and waits until it is shared.
fn share_file(runtime: &tokio::runtime::Runtime, owner: &NativeHost, home: &tempfile::TempDir) {
    let source = home.path().join("source.bin");
    std::fs::write(&source, vec![37; 70000]).unwrap();
    command(
        owner,
        serde_json::json!({"kind":"set_value", "vault": {"shared": 0}, "key": "Files/Shared", "value": vor_test_fixtures::entry::secret_text(&[]), "attach": [{"field": "file", "source": source}], "expected":[]}),
    );
    until(runtime, owner, |r| {
        r["shared"][0]["file_jobs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|j| j["status"]["kind"] == "shared")
    });
}

fn verify_private_original(owner: &NativeHost) {
    let own = command(owner, serde_json::json!({"kind":"list"}));
    assert_eq!(
        own["private"]["entries"].as_array().unwrap().len(),
        1,
        "sharing first keeps a private original"
    );
    assert_ne!(
        own["private"]["entries"][0]["versions"][0]["files"][0]["id"],
        own["shared"][0]["entries"][0]["versions"][0]["files"][0]["id"],
        "the serving copy has a fresh identity"
    );
}

fn verify_private_retention(owner: &NativeHost, joiner: &NativeHost, owner_home: &std::path::Path) {
    let received = command(joiner, serde_json::json!({"kind":"list"}));
    let private_entries = received["private"]["entries"].as_array().unwrap();
    assert_eq!(
        private_entries.len(),
        1,
        "a download creates one private entry"
    );
    assert!(private_entries[0]["key"]
        .as_str()
        .unwrap()
        .starts_with("Downloads/"));
    assert_eq!(
        private_entries[0]["versions"][0]["files"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let kept = received["private"]["entries"].clone();
    let shared = command(owner, serde_json::json!({"kind":"list"}));
    let original = shared["private"]["entries"].clone();
    let erased = command(
        owner,
        serde_json::json!({"kind":"delete", "vault":{"shared": 0}, "key":"Files/Shared", "expected":shared["shared"][0]["entries"][0]["revisions"]}),
    );
    assert_eq!(
        erased["private"]["entries"], original,
        "stopping sharing keeps the private original"
    );
    assert_eq!(
        blob_count(owner_home),
        1,
        "stopping sharing deletes only its serving copy"
    );
    let deleted = command(
        owner,
        serde_json::json!({"kind":"delete", "vault":"private",
        "key":original[0]["key"], "expected":original[0]["revisions"]}),
    );
    assert_eq!(
        blob_count(owner_home),
        1,
        "private history still names the original"
    );
    command(
        owner,
        serde_json::json!({"kind":"erase", "vault":"private",
        "key":original[0]["key"], "expected":deleted["private"]["entries"][0]["revisions"]}),
    );
    assert_eq!(
        blob_count(owner_home),
        0,
        "erasing the last private reference deletes its copy"
    );

    command(owner, serde_json::json!({"kind":"lock"}));
    command(joiner, serde_json::json!({"kind":"lock"}));
    let reopened = command(
        joiner,
        serde_json::json!({"kind":"open", "password":"joiner password"}),
    );
    assert_eq!(
        reopened["private"]["entries"], kept,
        "reopening keeps the download without duplicating it"
    );
}

/// How many copies the owner's home keeps the records of, in its private
/// and shared vaults' databases.
fn blob_count(home: &std::path::Path) -> usize {
    vor_test_fixtures::faults::stored_copy_count(
        &home.join(".vor"),
        &vor_keys::Password::new("owner password".into()).unwrap(),
    )
}

#[test]
fn application_failures_keep_their_typed_cause() {
    let home = tempfile::tempdir().unwrap();
    let mut app = vor_app::Application::new(
        home.path().into(),
        vor_test_fixtures::provider(113, "errors", &vor_test_fixtures::clock()),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    assert!(matches!(
        app.run(vor_app::Request::Read(vor_app::ReadRequest::Members {
            shared: vor_app::SharedRef::FIRST
        })),
        Err(vor_app::AppError::NoVault)
    ));
}
