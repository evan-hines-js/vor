//! A vault kept on a USB stick through the application: made there, opened
//! by password alone, plain about what the stick cannot protect, locked when
//! the stick is pulled out, and leaving nothing behind on the laptop.
#[path = "support/topology.rs"]
mod topology;

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use vor_app::{AppError, Application, Request};
use vor_fs::{Drive, TestDrives};

fn request(value: serde_json::Value) -> Request {
    serde_json::from_value(value).unwrap()
}

fn run(app: &mut Application, value: serde_json::Value) -> serde_json::Value {
    serde_json::to_value(app.run(request(value)).unwrap()).unwrap()
}

/// Every path under `root`.
fn paths(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries {
            let path = entry.unwrap().path();
            found.extend(paths(&path));
            found.push(path);
        }
    }
    found.sort();
    found
}

struct Laptop {
    _dir: tempfile::TempDir,
    home: PathBuf,
    stick: PathBuf,
    drives: Arc<TestDrives>,
    _removable: vor_fs::RemovableFolder,
}

impl Laptop {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let stick = dir.path().join("Volumes/STICK");
        std::fs::create_dir_all(&stick).unwrap();
        let removable = vor_fs::treat_as_removable(&stick);
        let drives = Arc::new(TestDrives::default());
        drives.plug(Drive::new("STICK".to_owned(), stick.clone()));
        Self {
            _dir: dir,
            home,
            stick,
            drives,
            _removable: removable,
        }
    }

    fn app(&self) -> Application {
        Application::new(
            self.home.clone(),
            vor_test_fixtures::provider(1302, "drives", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        )
        .with_drives(self.drives.clone())
    }

    /// Pull the stick out: it unmounts, so its folder is gone.
    fn pull_out(&self) -> PathBuf {
        let held = self.stick.with_extension("held");
        std::fs::rename(&self.stick, &held).unwrap();
        self.drives.unplug(&self.stick);
        held
    }

    fn plug_in(&self, held: &Path) {
        std::fs::rename(held, &self.stick).unwrap();
        self.drives
            .plug(Drive::new("STICK".to_owned(), self.stick.clone()));
    }
}

#[test]
fn a_stick_vault_says_it_is_removable_and_leaves_nothing_on_the_laptop() {
    let laptop = Laptop::new();
    let mut app = laptop.app();
    let drives = run(&mut app, serde_json::json!({"kind": "drives"}));
    assert_eq!(
        drives,
        serde_json::json!({"kind": "drives", "drives": [{"name": "STICK", "root": laptop.stick}]})
    );
    let created = run(
        &mut app,
        serde_json::json!({"kind": "create", "password": "stick password",
            "place": {"kind": "drive", "root": laptop.stick}}),
    );
    assert_eq!(created["status"], "open");
    assert_eq!(created["storage"], "removable");
    #[cfg(feature = "networked")]
    {
        let started = run(&mut app, serde_json::json!({"kind": "create_shared"}));
        assert_eq!(started["shared"][0]["status"], "unlocked");
        assert_eq!(started["storage"], "removable");
    }
    for vault in topology::vaults() {
        run(
            &mut app,
            serde_json::json!({"kind": "set_value", "vault": vault, "key": "Sources/Ana", "value": vor_test_fixtures::entry::secret([("phone", serde_json::json!("secret"))]), "expected": []}),
        );
    }
    run(&mut app, serde_json::json!({"kind": "lock"}));
    let opened = run(
        &mut app,
        serde_json::json!({"kind": "open", "password": "stick password"}),
    );
    assert_eq!(opened["storage"], "removable");
    assert_eq!(opened["private"]["entries"][0]["key"], "Sources/Ana");
    #[cfg(feature = "networked")]
    assert_eq!(opened["shared"][0]["entries"][0]["key"], "Sources/Ana");

    // Pulled out while unlocked: the vault locks, the request that found
    // it is refused, and the listing says why.
    let held = laptop.pull_out();
    assert!(matches!(
        app.run(Request::Read(vor_app::ReadRequest::List {
            since: vor_app::Since::new(),
        })),
        Err(AppError::StoreLost)
    ));
    let listing = run(&mut app, serde_json::json!({"kind": "list"}));
    assert_eq!(listing["status"], "store_lost");
    for vault in topology::vaults() {
        assert!(matches!(
            app.run(request(
                serde_json::json!({"kind": "set_value", "vault": vault, "key": "Sources/Ana",
                "value": vor_test_fixtures::entry::secret([("phone", serde_json::json!("changed"))]), "expected": []})
            )),
            Err(AppError::NoVault)
        ));
    }
    let error = app
        .run(request(
            serde_json::json!({"kind": "open", "password": "stick password"}),
        ))
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "No vault on this computer or its drives opens with this password."
    );

    laptop.plug_in(&held);
    let reopened = run(
        &mut app,
        serde_json::json!({"kind": "open", "password": "stick password"}),
    );
    assert_eq!(reopened["private"]["entries"][0]["key"], "Sources/Ana");
    #[cfg(feature = "networked")]
    assert_eq!(reopened["shared"][0]["entries"][0]["key"], "Sources/Ana");
    run(&mut app, serde_json::json!({"kind": "lock"}));
    drop(app);
    assert_eq!(
        paths(&laptop.home),
        Vec::<PathBuf>::new(),
        "the laptop keeps nothing about the stick vault"
    );
}

#[test]
fn a_vault_on_this_computer_is_private() {
    let laptop = Laptop::new();
    let mut app = laptop.app();
    let created = run(
        &mut app,
        serde_json::json!({"kind": "create", "password": "laptop password"}),
    );
    assert_eq!(created["storage"], "private");
    assert!(laptop.home.join(".vor").is_dir());
    assert_eq!(paths(&laptop.stick), Vec::<PathBuf>::new());
}

#[test]
fn a_drive_that_is_not_plugged_in_holds_no_new_vault() {
    let laptop = Laptop::new();
    let mut app = laptop.app();
    let held = laptop.pull_out();
    let error = app
        .run(request(
            serde_json::json!({"kind": "create", "password": "x",
            "place": {"kind": "drive", "root": laptop.stick}}),
        ))
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "That drive is no longer plugged in. Plug it in and try again."
    );
    assert_eq!(paths(&held), Vec::<PathBuf>::new());
    assert!(!laptop.home.join(".vor").exists());
}
