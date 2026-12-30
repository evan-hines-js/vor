//! The desktop's home: one password opens a private vault that never
//! connects to anything and each of the home's shared vaults, and the
//! person copies entries across, knowingly.
use std::sync::Arc;
use vor_app::{AppError, Application, Request};
use vor_authenticator::software::{SoftwareKey, SoftwareKeys};

fn request(value: serde_json::Value) -> Request {
    serde_json::from_value(value).unwrap()
}

fn run(app: &mut Application, value: serde_json::Value) -> serde_json::Value {
    serde_json::to_value(app.run(request(value)).unwrap()).unwrap()
}

fn refused(app: &mut Application, value: serde_json::Value) -> AppError {
    app.run(request(value)).err().unwrap()
}

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(1701, label, &vor_test_fixtures::clock())
}

struct Desk {
    dir: tempfile::TempDir,
    app: Application,
    keys: Arc<SoftwareKeys>,
}

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let keys = Arc::new(SoftwareKeys::default());
        let mut app = Application::new(
            dir.path().join("home"),
            provider("desk"),
            vor_test_fixtures::command_runtime().handle().clone(),
        )
        .with_authenticator(keys.clone());
        run(
            &mut app,
            serde_json::json!({"kind": "create", "password": "pw"}),
        );
        Self { dir, app, keys }
    }

    fn run(&mut self, value: serde_json::Value) -> serde_json::Value {
        run(&mut self.app, value)
    }

    fn list(&mut self) -> serde_json::Value {
        self.run(serde_json::json!({"kind": "list"}))
    }

    fn save(&mut self, vault: &str, key: &str, value: &serde_json::Value) -> serde_json::Value {
        let expected = revisions(&self.list(), vault, key);
        self.run(serde_json::json!({
            "kind": "set_value", "vault": name(vault), "key": key,
            "value": vor_test_fixtures::entry::from_flat(value), "expected": expected,
        }))
    }

    fn reveal(&mut self, vault: &str, key: &str, field: &str) -> serde_json::Value {
        let revision = shown(&self.list(), vault, key);
        self.run(serde_json::json!({"kind": "reveal", "vault": name(vault), "revision": revision, "field": field}))
            ["value"]
            .clone()
    }

    #[cfg(feature = "networked")]
    fn lock_and_open(&mut self) -> serde_json::Value {
        self.run(serde_json::json!({"kind": "lock"}));
        self.run(serde_json::json!({"kind": "open", "password": "pw"}))
    }

    /// The final status of file job `job` of `vault`.
    fn finished(&mut self, vault: &str, job: &serde_json::Value) -> serde_json::Value {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "file job did not finish"
            );
            let status = self.run(serde_json::json!({
                "kind": "file_job_status", "vault": name(vault), "job": job,
            }))["status"]
                .clone();
            if !["starting", "running"].contains(&status["kind"].as_str().unwrap()) {
                return status;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

/// The number of the shared vault a test calls `shared` (the first) or
/// `shared N`.
fn shared_number(vault: &str) -> usize {
    vault
        .strip_prefix("shared")
        .map(str::trim)
        .map_or(0, |number| number.parse().unwrap_or(0))
}

/// `vault` as a request names it: `"private"`, or `{"shared": n}`.
fn name(vault: &str) -> serde_json::Value {
    match vault {
        "private" => serde_json::json!("private"),
        shared => serde_json::json!({"shared": shared_number(shared)}),
    }
}

/// The entries of `vault` in a directory reply.
fn entries<'a>(directory: &'a serde_json::Value, vault: &str) -> &'a Vec<serde_json::Value> {
    match vault {
        "private" => directory["private"]["entries"].as_array().unwrap(),
        shared => directory["shared"]
            .as_array()
            .unwrap()
            .iter()
            .find(|part| part["shared"] == shared_number(shared))
            .unwrap()["entries"]
            .as_array()
            .unwrap(),
    }
}

fn row<'a>(
    directory: &'a serde_json::Value,
    vault: &str,
    key: &str,
) -> Option<&'a serde_json::Value> {
    entries(directory, vault)
        .iter()
        .find(|row| row["key"] == key)
}

fn revisions(directory: &serde_json::Value, vault: &str, key: &str) -> serde_json::Value {
    row(directory, vault, key).map_or_else(|| serde_json::json!([]), |row| row["revisions"].clone())
}

fn shown(directory: &serde_json::Value, vault: &str, key: &str) -> serde_json::Value {
    row(directory, vault, key).unwrap()["versions"][0]["revision"].clone()
}

/// A new home holds its private vault alone; the person starts sharing
/// when they choose, and nothing they keep privately moves.
#[cfg(feature = "networked")]
#[test]
fn a_new_home_keeps_its_private_vault_and_shares_only_once_started() {
    let mut desk = Desk::new();
    let directory = desk.list();
    assert_eq!(directory["status"], "open");
    assert_eq!(directory["shared"], serde_json::json!([]));
    assert_eq!(directory["private"]["entries"], serde_json::json!([]));
    assert_eq!(directory["protection"]["unlock"], "password");
    assert_eq!(directory["auto_lock_minutes"], 10);
    desk.save(
        "private",
        "Bank",
        &serde_json::json!({"password": "only mine"}),
    );
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "share", "shared": 0, "access": "read_write"})
        ),
        AppError::NoSharedVault
    ));
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "go_online", "shared": 0})
        ),
        AppError::NoSharedVault
    ));
    let started = desk.run(serde_json::json!({"kind": "create_shared"}));
    assert_eq!(started["shared"][0]["status"], "unlocked");
    assert_eq!(started["shared"][0]["role"], "admin");
    assert_eq!(
        started["shared"][0]["connectivity"]["kind"], "offline",
        "starting goes nowhere"
    );
    assert_eq!(started["shared"][0]["entries"], serde_json::json!([]));
    assert_eq!(started["shared"][0]["shared"], 0);
    assert!(row(&started, "private", "Bank").is_some());
    desk.save(
        "shared",
        "Wifi",
        &serde_json::json!({"password": "for everyone"}),
    );
    let directory = desk.list();
    assert!(row(&directory, "shared", "Bank").is_none());
    assert!(row(&directory, "private", "Wifi").is_none());
}

/// Every command that reaches the network names exactly one shared vault
/// by its number, so none can name the private one.
#[cfg(feature = "networked")]
#[test]
fn a_private_vault_cannot_express_a_network_command() {
    let device =
        vor_ids::hex_id::encode_bytes(vor_test_fixtures::clock::fixture_device(1).as_bytes());
    let network = [
        serde_json::json!({"kind": "go_online", "shared": 0}),
        serde_json::json!({"kind": "go_offline", "shared": 0}),
        serde_json::json!({"kind": "sync", "shared": 0}),
        serde_json::json!({"kind": "cancel_sync", "shared": 0}),
        serde_json::json!({"kind": "share", "shared": 0, "access": "read_write"}),
        serde_json::json!({"kind": "join", "invitation": "{}"}),
        serde_json::json!({"kind": "members", "shared": 0}),
        serde_json::json!({"kind": "bridges", "shared": 0}),
        serde_json::json!({"kind": "set_bridges", "shared": 0, "bridges": "", "programs": ""}),
        serde_json::json!({"kind": "set_toggle", "shared": 0, "setting": "auto_sync", "on": true}),
        serde_json::json!({"kind": "download", "shared": 0, "revision": "00".repeat(32), "file": "00".repeat(32)}),
        serde_json::json!({"kind": "request_removal", "shared": 0, "device": device}),
        serde_json::json!({"kind": "mark_verified", "shared": 0, "device": device}),
        serde_json::json!({"kind": "cancel_invitation", "shared": 0, "invitation": "00".repeat(32)}),
    ];
    for command in network {
        let mut private = command.clone();
        private["vault"] = serde_json::json!("private");
        assert!(
            serde_json::from_value::<Request>(private).is_err(),
            "{command} names a vault"
        );
        if command.get("shared").is_some() {
            assert!(
                serde_json::from_value::<Request>(command.clone()).is_ok(),
                "{command} decodes"
            );
            for named in [
                serde_json::json!("private"),
                serde_json::json!({"shared": 0}),
                serde_json::json!(u64::from(u32::MAX) + 1),
            ] {
                let mut other = command.clone();
                other["shared"] = named.clone();
                assert!(
                    serde_json::from_value::<Request>(other).is_err(),
                    "{command} names {named}"
                );
            }
            let mut unnamed = command.clone();
            unnamed.as_object_mut().unwrap().remove("shared");
            assert!(
                serde_json::from_value::<Request>(unnamed).is_err(),
                "{command} names its shared vault"
            );
        }
    }

    let unnamed = serde_json::json!({"kind": "set_value", "key": "Bank", "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!("x"))]), "expected": []});
    assert!(
        serde_json::from_value::<Request>(unnamed).is_err(),
        "every entry command names its vault"
    );
}

/// One password opens both vaults, as does the password with a key or
/// with the recovery code.
#[cfg(feature = "networked")]
#[test]
fn one_unlock_opens_both_vaults_however_the_home_unlocks() {
    let mut desk = Desk::new();
    desk.run(serde_json::json!({"kind": "create_shared"}));
    desk.save(
        "private",
        "Bank",
        &serde_json::json!({"password": "only mine"}),
    );
    desk.save(
        "shared",
        "Wifi",
        &serde_json::json!({"password": "for everyone"}),
    );
    let both = |desk: &mut Desk| {
        assert_eq!(desk.reveal("private", "Bank", "password"), "only mine");
        assert_eq!(desk.reveal("shared", "Wifi", "password"), "for everyone");
    };
    let opened = desk.lock_and_open();
    assert_eq!(opened["shared"][0]["status"], "unlocked");
    both(&mut desk);

    for seed in [1, 2] {
        desk.keys.plug(SoftwareKey::new([seed; 32], None));
        desk.run(serde_json::json!({"kind": "add_security_key", "password": "pw", "name": format!("key {seed}")}));
    }
    let code = desk.run(serde_json::json!({"kind": "create_recovery_code", "password": "pw"}))
        ["recovery_code"]
        .clone();
    let found = desk.lock_and_open();
    assert_eq!(found["status"], "needs_factor");
    assert!(found.get("private").is_none(), "nothing is open yet");
    desk.keys.plug(SoftwareKey::new([2; 32], None));
    let opened = desk.run(serde_json::json!({"kind": "unlock_with_key"}));
    assert_eq!(opened["shared"][0]["status"], "unlocked");
    both(&mut desk);

    desk.keys.unplug();
    assert_eq!(desk.lock_and_open()["status"], "needs_factor");
    let opened =
        desk.run(serde_json::json!({"kind": "unlock_with_recovery_code", "recovery_code": code}));
    assert_eq!(opened["shared"][0]["status"], "unlocked");
    both(&mut desk);
}

/// Locking locks every vault of the home: nothing of any reads until the
/// home opens again.
#[cfg(feature = "networked")]
#[test]
fn locking_the_home_locks_every_vault() {
    let mut desk = Desk::new();
    desk.run(serde_json::json!({"kind": "create_shared"}));
    desk.run(serde_json::json!({"kind": "create_shared"}));
    desk.save(
        "private",
        "Bank",
        &serde_json::json!({"password": "only mine"}),
    );
    let revision = shown(&desk.list(), "private", "Bank");
    let locked = desk.run(serde_json::json!({"kind": "lock"}));
    assert_eq!(locked["status"], "locked");
    assert!(locked.get("private").is_none());
    assert!(locked.get("shared").is_none());
    for vault in ["private", "shared", "shared 1"] {
        assert!(matches!(
            refused(
                &mut desk.app,
                serde_json::json!({"kind": "reveal", "vault": name(vault), "revision": revision, "field": "notes"})
            ),
            AppError::NoVault
        ));
    }
    let opened = desk.lock_and_open();
    assert_eq!(opened["shared"].as_array().unwrap().len(), 2);
}

/// A home holds several shared vaults side by side. Each is named by its
/// own number and keeps its own entries and its own device; nothing of one
/// shows in another, and search answers one section per vault.
#[cfg(feature = "networked")]
#[test]
fn a_home_holds_several_shared_vaults_kept_apart() {
    let mut desk = Desk::new();
    desk.save(
        "private",
        "Diary",
        &serde_json::json!({"notes": "only mine"}),
    );
    desk.run(serde_json::json!({"kind": "create_shared"}));
    let both = desk.run(serde_json::json!({"kind": "create_shared"}));
    assert_eq!(both["shared"].as_array().unwrap().len(), 2);
    assert_eq!(both["shared"][0]["shared"], 0);
    assert_eq!(both["shared"][1]["shared"], 1);
    assert_eq!(both["shared"][1]["status"], "unlocked");
    assert_eq!(both["shared"][1]["entries"], serde_json::json!([]));
    desk.save(
        "shared",
        "Family/Wifi",
        &serde_json::json!({"password": "first vault"}),
    );
    desk.save(
        "shared 1",
        "Newsroom/Door",
        &serde_json::json!({"code": "second vault"}),
    );
    let directory = desk.list();
    assert!(row(&directory, "shared", "Newsroom/Door").is_none());
    assert!(row(&directory, "shared 1", "Family/Wifi").is_none());
    assert!(row(&directory, "private", "Family/Wifi").is_none());
    assert!(row(&directory, "private", "Newsroom/Door").is_none());
    assert_ne!(
        directory["shared"][0]["this_device"], directory["shared"][1]["this_device"],
        "each vault has its own device keys"
    );
    let door = shown(&directory, "shared 1", "Newsroom/Door");
    assert!(
        desk.app
            .run(request(serde_json::json!({
                "kind": "reveal", "vault": {"shared": 0}, "revision": door, "field": "code",
            })))
            .is_err(),
        "a version of one vault opens nothing in another"
    );
    assert_eq!(
        desk.reveal("shared 1", "Newsroom/Door", "code"),
        "second vault"
    );
    let first = desk.run(serde_json::json!({"kind": "members", "shared": 0}));
    let second = desk.run(serde_json::json!({"kind": "members", "shared": 1}));
    assert_ne!(first["membership"]["local"], second["membership"]["local"]);
    assert_eq!(
        desk.run(serde_json::json!({"kind": "search", "query": "r"}))["sections"],
        serde_json::json!([
            {"vault": "private", "keys": ["Diary"]},
            {"vault": {"shared": 0}, "keys": []},
            {"vault": {"shared": 1}, "keys": ["Newsroom/Door"]},
        ])
    );
    let opened = desk.lock_and_open();
    assert_eq!(opened["shared"].as_array().unwrap().len(), 2);
    assert_eq!(
        desk.reveal("shared", "Family/Wifi", "password"),
        "first vault"
    );
    assert_eq!(
        desk.reveal("shared 1", "Newsroom/Door", "code"),
        "second vault"
    );
}

/// A home holds at most `MAX_SHARED_VAULTS` shared vaults: one more is
/// refused in plain words, and the home keeps exactly what it had.
#[cfg(feature = "networked")]
#[test]
fn a_full_home_refuses_another_shared_vault_in_plain_words() {
    let mut desk = Desk::new();
    for index in 0..vor_vault::home::MAX_SHARED_VAULTS {
        let added = desk.run(serde_json::json!({"kind": "create_shared"}));
        assert_eq!(added["shared"][usize::from(index)]["shared"], index);
    }
    let error = refused(&mut desk.app, serde_json::json!({"kind": "create_shared"}));
    assert!(matches!(
        error,
        AppError::Location(vor_vault::location::LocationError::TooManySharedVaults)
    ));
    assert_eq!(
        error.to_string(),
        "This home already holds 8 shared vaults, the most one home keeps. Nothing was added."
    );
    assert_eq!(
        desk.list()["shared"].as_array().unwrap().len(),
        usize::from(vor_vault::home::MAX_SHARED_VAULTS)
    );
    // The active-vault limit is independent of the identity namespace.
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "sync", "shared": 8})
        ),
        AppError::NoSharedVault
    ));
    for invalid in [
        serde_json::json!(-1),
        serde_json::json!(u64::from(u32::MAX) + 1),
    ] {
        assert_eq!(
            vor_app::refusal::decode_value(&serde_json::json!({"kind": "sync", "shared": invalid}))
                .err(),
            Some(vor_app::refusal::Refusal::SharedVault)
        );
    }
}

/// A copy is an independent entry: the person's later edits to either
/// side stay on that side.
#[cfg(feature = "networked")]
#[test]
fn a_copy_across_is_an_independent_entry_both_ways() {
    let mut desk = Desk::new();
    desk.run(serde_json::json!({"kind": "create_shared"}));
    desk.save(
        "private",
        "Wifi",
        &serde_json::json!({"password": "hunter2"}),
    );
    let revision = shown(&desk.list(), "private", "Wifi");
    let copied = desk.run(serde_json::json!({
        "kind": "copy_entry", "from": "private", "to": {"shared": 0}, "revision": revision, "key": "Home/Wifi",
        "expected": [],
    }));
    assert!(row(&copied, "shared", "Home/Wifi").is_some());
    assert_eq!(desk.reveal("shared", "Home/Wifi", "password"), "hunter2");
    desk.save(
        "private",
        "Wifi",
        &serde_json::json!({"password": "changed privately"}),
    );
    assert_eq!(desk.reveal("shared", "Home/Wifi", "password"), "hunter2");
    let history = desk
        .run(serde_json::json!({"kind": "history", "vault": {"shared": 0}, "key": "Home/Wifi"}));
    assert_eq!(history["versions"].as_array().unwrap().len(), 1);

    desk.save("shared", "Door", &serde_json::json!({"code": "1234"}));
    let revision = shown(&desk.list(), "shared", "Door");
    desk.run(serde_json::json!({
        "kind": "copy_entry", "from": {"shared": 0}, "to": "private", "revision": revision, "key": "Door",
        "expected": [],
    }));
    desk.save("shared", "Door", &serde_json::json!({"code": "9999"}));
    assert_eq!(desk.reveal("private", "Door", "code"), "1234");

    let taken = refused(
        &mut desk.app,
        serde_json::json!({
            "kind": "copy_entry", "from": {"shared": 0}, "to": "private", "revision": revision, "key": "Door",
            "expected": [],
        }),
    );
    assert!(
        matches!(
            taken,
            AppError::Vault(vor_vault::VaultError::Storage(
                vor_vault::StoreError::Vault(vor_core::vault::VaultError::Conflict)
            ))
        ),
        "a copy onto an entry the person did not review is refused: {taken:?}"
    );
}

/// Re-sharing replaces precisely the saved revisions the person reviewed.
#[cfg(feature = "networked")]
#[test]
fn resharing_requires_reviewing_concurrent_shared_changes() {
    let mut desk = Desk::new();
    desk.run(serde_json::json!({"kind": "create_shared"}));
    desk.save("private", "Wifi", &serde_json::json!({"password": "first"}));
    let source = shown(&desk.list(), "private", "Wifi");
    desk.run(serde_json::json!({
        "kind": "copy_entry", "from": "private", "to": {"shared": 0}, "revision": source,
        "key": "Wifi", "expected": [],
    }));
    let reviewed = revisions(&desk.list(), "shared", "Wifi");
    desk.save(
        "private",
        "Wifi",
        &serde_json::json!({"password": "updated"}),
    );
    let source = shown(&desk.list(), "private", "Wifi");
    desk.save(
        "shared",
        "Wifi",
        &serde_json::json!({"password": "another member"}),
    );
    let error = refused(
        &mut desk.app,
        serde_json::json!({
            "kind": "copy_entry", "from": "private", "to": {"shared": 0}, "revision": source,
            "key": "Wifi", "expected": reviewed,
        }),
    );
    assert!(matches!(
        error,
        AppError::Vault(vor_vault::VaultError::Storage(
            vor_vault::StoreError::Vault(vor_core::vault::VaultError::Conflict)
        ))
    ));
    assert_eq!(desk.reveal("shared", "Wifi", "password"), "another member");
    let reviewed = revisions(&desk.list(), "shared", "Wifi");
    desk.run(serde_json::json!({
        "kind": "copy_entry", "from": "private", "to": {"shared": 0}, "revision": source,
        "key": "Wifi", "expected": reviewed,
    }));
    assert_eq!(desk.reveal("shared", "Wifi", "password"), "updated");
    assert_eq!(desk.reveal("private", "Wifi", "password"), "updated");
    let history =
        desk.run(serde_json::json!({"kind": "history", "vault": {"shared": 0}, "key": "Wifi"}));
    assert_eq!(history["versions"].as_array().unwrap().len(), 3);
}

/// A stored file copies across as a new file of the other vault: its
/// bytes re-encrypted there, readable through a saved copy.
#[cfg(feature = "networked")]
#[test]
fn a_stored_file_copies_across_both_ways() {
    let mut desk = Desk::new();
    desk.run(serde_json::json!({"kind": "create_shared"}));
    let source = desk.dir.path().join("report.txt");
    std::fs::write(&source, b"quarterly numbers").unwrap();
    let job = desk.run(serde_json::json!({
        "kind":"set_value", "vault": "private", "key": "Report", "value": vor_test_fixtures::entry::secret_text(&[]), "attach": [{"field": "file", "source": source}],
        "expected": [],
    }))["job"]
        .clone();
    assert_eq!(desk.finished("private", &job)["kind"], "shared");
    let revision = shown(&desk.list(), "private", "Report");
    let job = desk.run(serde_json::json!({
        "kind": "copy_entry", "from": "private", "to": {"shared": 0}, "revision": revision, "key": "Report",
        "expected": [],
    }))["job"]
        .clone();
    assert_eq!(desk.finished("shared", &job)["kind"], "shared");
    let directory = desk.list();
    let file = &row(&directory, "shared", "Report").unwrap()["versions"][0]["files"][0];
    assert_eq!(file["name"], "report.txt");
    assert_eq!(file["here"], "stored");
    assert!(file.get("price").is_none());

    let shared = shown(&directory, "shared", "Report");
    let job = desk.run(serde_json::json!({
        "kind": "copy_entry", "from": {"shared": 0}, "to": "private", "revision": shared, "key": "Report copy",
        "expected": [],
    }))["job"]
        .clone();
    assert_eq!(desk.finished("private", &job)["kind"], "shared");
    let saved = desk.dir.path().join("saved");
    std::fs::create_dir(&saved).unwrap();
    let listed = desk.list();
    let revision = shown(&listed, "private", "Report copy");
    let file =
        row(&listed, "private", "Report copy").unwrap()["versions"][0]["files"][0]["id"].clone();
    let job = desk.run(serde_json::json!({
        "kind": "save_copy", "vault": "private", "revision": revision, "file": file, "directory": saved,
    }))["job"]
        .clone();
    assert_eq!(desk.finished("private", &job)["kind"], "saved");
    assert_eq!(
        std::fs::read(saved.join("report.txt")).unwrap(),
        b"quarterly numbers"
    );
}

/// A server's home keeps its own private vault, as a desktop's does: one
/// application makes both, it reads and writes entries there, and only the
/// shared vault goes online.
#[cfg(feature = "networked")]
#[test]
fn a_server_home_keeps_its_own_private_vault() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = Application::new(
        dir.path().join("home"),
        provider("server"),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    let created = run(
        &mut app,
        serde_json::json!({"kind": "create", "password": "pw"}),
    );
    assert_eq!(created["status"], "open");
    assert_eq!(created["private"]["entries"], serde_json::json!([]));
    let saved = run(
        &mut app,
        serde_json::json!({"kind": "set_value", "vault": "private", "key": "Bank",
                           "value": vor_test_fixtures::entry::secret([("notes", serde_json::json!("x"))]), "expected": []}),
    );
    assert_eq!(saved["private"]["entries"][0]["key"], "Bank");
    let started = run(&mut app, serde_json::json!({"kind": "create_shared"}));
    assert_eq!(started["shared"][0]["status"], "unlocked");
    assert_eq!(started["private"]["entries"][0]["key"], "Bank");
    assert_eq!(started["shared"][0]["entries"], serde_json::json!([]));
}

/// A field left empty is never saved: the person fills only what an entry
/// needs, and the form's empty fields stay with the draft.
#[test]
fn a_save_drops_empty_fields() {
    let mut desk = Desk::new();
    desk.save(
        "private",
        "Mail",
        &serde_json::json!({"username": "", "password": "only this", "url": "", "notes": ""}),
    );
    let revision = shown(&desk.list(), "private", "Mail");
    let entry =
        desk.run(serde_json::json!({"kind": "entry", "vault": "private", "revision": revision}));
    let names: Vec<_> = entry["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field["name"].clone())
        .collect();
    assert_eq!(names, [serde_json::json!("password")]);
    assert_eq!(desk.reveal("private", "Mail", "password"), "only this");
}

/// The entry list's columns: each current entry's plain fields, and when
/// it was saved. A secret field never comes along.
#[test]
fn summaries_carry_plain_fields_and_never_secret_ones() {
    let mut desk = Desk::new();
    desk.save(
        "private",
        "Work/Mail",
        &serde_json::json!({"fields": [
            {"name": "Username", "kind": "plain", "value": "ada"},
            {"name": "Password", "kind": "secret", "value": "hunter2"},
            {"name": "Website", "kind": "plain", "value": "https://mail.example"},
            {"name": "Notes", "kind": "secret", "value": "pin 1234"},
        ], "files": []}),
    );
    desk.save(
        "private",
        "Spare key",
        &serde_json::json!({"text": "under the fern"}),
    );
    let reply = desk.run(serde_json::json!({"kind": "summaries", "vault": "private"}));
    assert_eq!(reply["kind"], "summaries");
    let entries = reply["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let mail = entries
        .iter()
        .find(|row| row["key"] == "Work/Mail")
        .unwrap();
    assert_eq!(
        mail["plain"],
        serde_json::json!([
            {"name": "Username", "value": "ada"},
            {"name": "Website", "value": "https://mail.example"},
        ])
    );
    assert!(mail["saved"].as_u64().unwrap() > 0);
    let spare = entries
        .iter()
        .find(|row| row["key"] == "Spare key")
        .unwrap();
    assert_eq!(spare["plain"], serde_json::json!([]));
    let text = reply.to_string();
    for secret in ["hunter2", "pin 1234", "under the fern"] {
        assert!(!text.contains(secret), "{secret}");
    }
}

/// A new entry's key is its folder and its title, joined in the app: the
/// person picks a folder and types a title, and never a key path.
#[test]
fn an_entry_key_is_its_folder_and_title() {
    let mut desk = Desk::new();
    assert_eq!(
        desk.run(
            serde_json::json!({"kind": "entry_key", "folder": "Work/Email", "title": "GitHub"})
        ),
        serde_json::json!({"kind": "entry_key", "key": "Work/Email/GitHub"})
    );
    assert_eq!(
        desk.run(serde_json::json!({"kind": "entry_key", "folder": "", "title": "  Bank  "}))
            ["key"],
        "Bank"
    );
    let long = "x".repeat(257);
    for (title, said) in [
        ("", "Type a name first."),
        ("   ", "Type a name first."),
        (
            "Work/GitHub",
            "A name can’t contain “/”. Type its folder in the Folder field.",
        ),
        (
            long.as_str(),
            "Keep the folder and title together to 256 bytes or fewer.",
        ),
    ] {
        let named = serde_json::json!({"kind": "entry_key", "folder": "Work", "title": title});
        let Err(refusal) = vor_app::refusal::decode_value(&named) else {
            panic!("{title:?} is refused")
        };
        assert_eq!(refusal.to_string(), said, "{title:?}");
    }
}

/// Removed commands are not accepted by any client, even with valid old inputs.
#[test]
fn removed_payment_commands_are_rejected() {
    for command in [
        serde_json::json!({"kind":"disable_payments"}),
        serde_json::json!({"kind":"configure_payments", "configuration":{}}),
        serde_json::json!({"kind":"put_up_for_sale", "title":"Old item", "price_xmr":"1", "text":"secret"}),
    ] {
        assert!(vor_app::refusal::decode_value(&command).is_err());
    }
}

#[test]
fn private_backup_exports_through_jobs_and_restores_at_a_new_location() {
    let mut desk = Desk::new();
    desk.save(
        "private",
        "Bank",
        &serde_json::json!({"password":"only mine"}),
    );
    let attachment = desk.dir.path().join("private.bin");
    let bytes = vec![42; 150_000];
    std::fs::write(&attachment, &bytes).unwrap();
    let job = desk.run(serde_json::json!({"kind":"set_value", "vault":"private", "key":"Attachment", "value":vor_test_fixtures::entry::secret_text(&[]), "attach":[{"field":"file", "source":attachment}], "expected":[]}))["job"].clone();
    assert_eq!(desk.finished("private", &job)["kind"], "shared");
    std::fs::remove_file(attachment).unwrap();
    #[cfg(feature = "networked")]
    {
        desk.run(serde_json::json!({"kind":"create_shared"}));
        desk.save(
            "shared",
            "Shared only",
            &serde_json::json!({"notes":"not in backup"}),
        );
    }
    let output = tempfile::tempdir().unwrap();
    let command = serde_json::json!({"kind":"backup", "password":"pw", "directory":output.path(), "name":"private.vor", "scope":{"include_vault_access": 0}});

    #[cfg(feature = "networked")]
    {
        let error = refused(&mut desk.app, command.clone());
        assert!(error.to_string().contains("ownership recovery"), "{error}");
        assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
    }
    let mut command = command;
    command["scope"] = serde_json::json!("private_only");
    command["password"] = serde_json::json!("wrong");
    refused(&mut desk.app, command.clone());
    assert_eq!(std::fs::read_dir(output.path()).unwrap().count(), 0);
    command["password"] = serde_json::json!("pw");
    let job = desk.run(command)["job"].clone();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let saved = loop {
        let status = desk
            .run(serde_json::json!({"kind":"file_job_status", "vault":"private", "job":job}))
            ["status"]
            .clone();
        if !["starting", "running"].contains(&status["kind"].as_str().unwrap()) {
            break status;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "backup job did not finish"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    assert_eq!(saved["kind"], "saved", "{saved}");
    let relocated = tempfile::tempdir().unwrap();
    let archive_path = relocated.path().join("renamed-backup");
    std::fs::rename(saved["path"].as_str().unwrap(), &archive_path).unwrap();
    drop(output);
    let destination = tempfile::tempdir().unwrap();
    let mut app = Application::new(
        destination.path().join("new-home"),
        provider("restored-app"),
        vor_test_fixtures::command_runtime().handle().clone(),
    );
    let opened = run(
        &mut app,
        serde_json::json!({"kind":"restore_backup", "password":"pw", "source":archive_path}),
    );
    assert_eq!(opened["status"], "open");
    assert!(row(&opened, "private", "Bank").is_some());
    assert!(row(&opened, "private", "Shared only").is_none());
    let revision = shown(&opened, "private", "Bank");
    assert_eq!(
        run(
            &mut app,
            serde_json::json!({"kind":"reveal", "vault":"private", "revision":revision, "field":"password"})
        )["value"],
        "only mine"
    );
    let revision = shown(&opened, "private", "Attachment");
    let file =
        row(&opened, "private", "Attachment").unwrap()["versions"][0]["files"][0]["id"].clone();
    let export = tempfile::tempdir().unwrap();
    let mut restored = Desk {
        dir: destination,
        app,
        keys: Arc::new(SoftwareKeys::default()),
    };
    let job = restored.run(serde_json::json!({"kind":"save_copy", "vault":"private", "revision":revision, "file":file, "directory":export.path()}))["job"].clone();
    let saved = restored.finished("private", &job);
    assert_eq!(saved["kind"], "saved");
    assert_eq!(
        std::fs::read(saved["path"].as_str().unwrap()).unwrap(),
        bytes
    );
}

#[test]
fn backup_restore_requires_the_archived_factor_and_lock_discards_the_challenge() {
    let mut desk = Desk::new();
    desk.save("private", "Bank", &serde_json::json!({"password":"mine"}));
    for seed in [1, 2] {
        desk.keys.plug(SoftwareKey::new([seed; 32], None));
        desk.run(serde_json::json!({"kind":"add_security_key", "password":"pw", "name":format!("key {seed}")}));
    }
    let output = tempfile::tempdir().unwrap();
    let job = desk.run(serde_json::json!({"kind":"backup", "password":"pw", "scope":"private_only", "directory":output.path(), "name":"backup.vor"}))["job"].clone();
    let saved = desk.finished("private", &job);
    assert_eq!(saved["kind"], "saved");
    let destination = tempfile::tempdir().unwrap();
    let keys = Arc::new(SoftwareKeys::default());
    let mut app = Application::new(
        destination.path().to_owned(),
        provider("factor-restore"),
        vor_test_fixtures::command_runtime().handle().clone(),
    )
    .with_authenticator(keys.clone());
    let restore =
        serde_json::json!({"kind":"restore_backup", "password":"pw", "source":saved["path"]});
    assert_eq!(run(&mut app, restore.clone())["status"], "needs_factor");
    assert!(
        !destination.path().join(".vor").exists(),
        "no staged home before the factor"
    );
    keys.plug(SoftwareKey::new([3; 32], None));
    refused(&mut app, serde_json::json!({"kind":"unlock_with_key"}));
    assert!(!destination.path().join(".vor").exists());
    run(&mut app, serde_json::json!({"kind":"lock"}));
    keys.plug(SoftwareKey::new([2; 32], None));
    assert!(matches!(
        refused(&mut app, serde_json::json!({"kind":"unlock_with_key"})),
        AppError::NothingToUnlock
    ));
    assert_eq!(run(&mut app, restore)["status"], "needs_factor");
    std::fs::rename(
        saved["path"].as_str().unwrap(),
        output.path().join("moved-while-waiting"),
    )
    .unwrap();
    let opened = run(&mut app, serde_json::json!({"kind":"unlock_with_key"}));
    assert!(row(&opened, "private", "Bank").is_some());
    assert_eq!(opened["protection"]["unlock"], "password_and_factor");
    run(&mut app, serde_json::json!({"kind":"lock"}));
    assert_eq!(
        run(
            &mut app,
            serde_json::json!({"kind":"open", "password":"pw"})
        )["status"],
        "needs_factor"
    );
}

/// An old app command must not resolve to the new tenant of a storage slot.
#[cfg(feature = "networked")]
#[test]
fn reopened_shared_vaults_use_adoption_identities_after_slot_reuse() {
    let mut desk = Desk::new();
    for expected in 0..u32::from(vor_vault::home::MAX_SHARED_VAULTS) + 2 {
        let added = desk.run(serde_json::json!({"kind": "create_shared"}));
        assert_eq!(added["shared"].as_array().unwrap().len(), 1);
        assert_eq!(added["shared"][0]["shared"], expected);
        let reopened = desk.lock_and_open();
        assert_eq!(reopened["shared"][0]["shared"], expected);
        for stale in 0..expected {
            assert!(matches!(
                refused(
                    &mut desk.app,
                    serde_json::json!({
                        "kind": "summaries", "vault": {"shared": stale}
                    })
                ),
                AppError::NoSharedVault
            ));
            assert!(matches!(
                refused(
                    &mut desk.app,
                    serde_json::json!({"kind": "sync", "shared": stale})
                ),
                AppError::NoSharedVault
            ));
        }
        let forgotten = desk.run(serde_json::json!({
            "kind": "forget_shared", "shared": expected, "password": "pw"
        }));
        assert_eq!(forgotten["shared"].as_array().unwrap().len(), 0);
        let reopened = desk.lock_and_open();
        assert_eq!(reopened["shared"].as_array().unwrap().len(), 0);
    }
}

#[cfg(feature = "networked")]
#[test]
fn forgetting_one_shared_vault_requires_password_and_preserves_the_rest() {
    let mut desk = Desk::new();
    desk.save("private", "Diary", &serde_json::json!({"notes": "private"}));
    for _ in 0..vor_vault::home::MAX_SHARED_VAULTS {
        desk.run(serde_json::json!({"kind": "create_shared"}));
    }
    desk.save(
        "shared 1",
        "Keep",
        &serde_json::json!({"password": "retained"}),
    );
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({
                "kind": "forget_shared", "shared": 0, "password": "wrong"
            })
        ),
        AppError::Location(vor_vault::location::LocationError::CurrentPassword)
    ));
    assert_eq!(desk.list()["shared"].as_array().unwrap().len(), 8);
    desk.run(serde_json::json!({"kind": "forget_shared", "shared": 0, "password": "pw"}));
    let added = desk.run(serde_json::json!({"kind": "create_shared"}));
    assert_eq!(added["shared"].as_array().unwrap().len(), 8);
    assert_eq!(added["shared"][7]["shared"], 8);
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({
                "kind": "forget_shared", "shared": 0, "password": "pw"
            })
        ),
        AppError::NoSharedVault
    ));
    desk.lock_and_open();
    assert_eq!(desk.reveal("private", "Diary", "notes"), "private");
    assert_eq!(desk.reveal("shared 1", "Keep", "password"), "retained");
}
