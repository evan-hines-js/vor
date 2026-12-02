//! "Forget this vault on this device" runs the one erasure, and afterwards
//! the app answers exactly as when no vault matches a password.
#[cfg(feature = "networked")]
mod support;

use std::path::{Path, PathBuf};
use std::time::Duration;
use vor_app::{AppError, Application, Request};
use vor_vault::location::LocationError;

fn request(value: serde_json::Value) -> Request {
    serde_json::from_value(value).unwrap()
}

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(1801, label, &vor_test_fixtures::clock())
}

struct Desk {
    dir: tempfile::TempDir,
    app: Application,
}

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut app = Application::new(
            dir.path().join("home"),
            provider("desk"),
            vor_test_fixtures::command_runtime().handle().clone(),
        );
        app.run(request(
            serde_json::json!({"kind": "create", "password": "the password"}),
        ))
        .unwrap();
        Self { dir, app }
    }

    fn run(&mut self, value: serde_json::Value) -> Result<serde_json::Value, AppError> {
        self.app
            .run(request(value))
            .map(|reply| serde_json::to_value(reply).unwrap())
    }

    fn open(&mut self, password: &str) -> Result<serde_json::Value, AppError> {
        self.run(serde_json::json!({"kind": "open", "password": password}))
    }

    fn list(&mut self) -> serde_json::Value {
        self.run(serde_json::json!({"kind": "list"})).unwrap()
    }

    fn vor(&self) -> PathBuf {
        self.dir.path().join("home/.vor")
    }
}

/// Every home folder under `vor`.
fn homes(vor: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(vor)
        .map(|entries| entries.map(|entry| entry.unwrap().path()).collect())
        .unwrap_or_default()
}

/// Wait for the erasure's background half to remove every home folder.
fn until_erased(vor: &Path) {
    while !homes(vor).is_empty() {
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// What an open answered, as the person and the integration API see it.
fn answer(result: Result<serde_json::Value, AppError>) -> String {
    match result {
        Err(error @ AppError::Location(LocationError::NoVault)) => error.to_string(),
        other => panic!("expected no vault, got {other:?}"),
    }
}

/// An erasure interrupted once its headers are gone, before anything else
/// is removed, is finished by the next host as it starts, before any
/// unlock.
#[test]
fn a_new_host_finishes_an_interrupted_erasure_as_it_starts() {
    let dir = tempfile::tempdir().unwrap();
    let vor = dir.path().join("home/.vor");
    let kept = vor_vault::location::Homes::for_test(vor.clone());
    let home = kept
        .create(
            &vor_vault::location::Place::ThisComputer,
            &vor_keys::Password::new("the password".into()).unwrap(),
            &provider("interrupted"),
        )
        .unwrap();
    let folder = home.directory().to_owned();
    let forgetting = kept
        .confirm_forget(
            &home.header_key(),
            &vor_keys::Password::new("the password".into()).unwrap(),
        )
        .unwrap();
    drop(home);
    kept.erase_interrupted_for_test(forgetting, 3).unwrap();
    assert!(!folder.join("0").exists(), "the header is gone");
    assert!(folder.join("7").is_file(), "the journal waits");
    assert_eq!(homes(&vor).len(), 1);

    let runtime = vor_test_fixtures::command_runtime();
    #[cfg(feature = "networked")]
    let network = vor_onion::MockNetwork::new();
    let _host = vor_app::native_host::NativeHost::new(
        dir.path().join("home"),
        runtime.handle().clone(),
        #[cfg(feature = "networked")]
        std::sync::Arc::new(support::Launcher::new(&network, 1)),
        provider("next start"),
    );
    until_erased(&vor);
}

/// Forgetting the open home takes its current password, then closes the
/// home and erases it; afterwards its password finds nothing.
#[test]
fn forgetting_the_home_takes_its_password_and_erases_it() {
    let mut desk = Desk::new();
    let refused = desk
        .run(serde_json::json!({"kind": "forget_home", "password": "not it"}))
        .unwrap_err();
    assert!(matches!(
        refused,
        AppError::Location(LocationError::CurrentPassword)
    ));
    assert_eq!(desk.list()["status"], "open");
    let forgotten = desk
        .run(serde_json::json!({"kind": "forget_home", "password": "the password"}))
        .unwrap();
    assert_eq!(forgotten["status"], "closed");
    until_erased(&desk.vor());
    answer(desk.open("the password"));
}
