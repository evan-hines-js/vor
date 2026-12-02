//! Security keys through the application, with the software authenticator:
//! the password finds the vault, and once it has a second way in, one key
//! or the recovery code unlocks it. A vault kept on a USB stick works the
//! same way.
#[path = "support/topology.rs"]
mod topology;

use std::sync::Arc;
use vor_app::{AppError, Application, Request};
use vor_authenticator::{
    software::{SoftwareKey, SoftwareKeys},
    KeyFault, Pin,
};

fn request(value: serde_json::Value) -> Request {
    serde_json::from_value(value).unwrap()
}

fn run(app: &mut Application, value: serde_json::Value) -> serde_json::Value {
    serde_json::to_value(app.run(request(value)).unwrap()).unwrap()
}

fn refused(app: &mut Application, value: serde_json::Value) -> AppError {
    app.run(request(value)).err().unwrap()
}

struct Desk {
    _dir: tempfile::TempDir,
    app: Application,
    keys: Arc<SoftwareKeys>,
    _removable: vor_fs::RemovableFolder,
}

fn key(seed: u8) -> SoftwareKey {
    SoftwareKey::new([seed; 32], None)
}

impl Desk {
    fn new(place: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let keys = Arc::new(SoftwareKeys::default());
        let drives = Arc::new(vor_fs::TestDrives::default());
        let stick = dir.path().join("STICK");
        std::fs::create_dir(&stick).unwrap();
        let removable = vor_fs::treat_as_removable(&stick);
        drives.plug(vor_fs::Drive::new("STICK".to_owned(), stick.clone()));
        let mut app = Application::new(
            dir.path().join("home"),
            vor_test_fixtures::provider(1601, "keys", &vor_test_fixtures::clock()),
            vor_test_fixtures::command_runtime().handle().clone(),
        )
        .with_drives(drives)
        .with_authenticator(keys.clone());
        let place = match place {
            Some(_) => serde_json::json!({"kind": "drive", "root": stick}),
            None => serde_json::json!({"kind": "this_computer"}),
        };
        run(
            &mut app,
            serde_json::json!({"kind": "create", "password": "pw", "place": place}),
        );
        #[cfg(feature = "networked")]
        run(&mut app, serde_json::json!({"kind": "create_shared"}));
        for vault in topology::vaults() {
            run(
                &mut app,
                serde_json::json!({"kind": "set_value", "vault": vault, "key": "Wifi", "value": vor_test_fixtures::entry::secret([("password", serde_json::json!("hunter2"))]), "expected": []}),
            );
        }
        Self {
            _dir: dir,
            app,
            keys,
            _removable: removable,
        }
    }

    fn add_key(&mut self, seed: u8, name: &str) -> serde_json::Value {
        self.keys.plug(key(seed));
        run(
            &mut self.app,
            serde_json::json!({"kind": "add_security_key", "password": "pw", "name": name}),
        )
    }

    fn lock_and_find(&mut self) -> serde_json::Value {
        run(&mut self.app, serde_json::json!({"kind": "lock"}));
        run(
            &mut self.app,
            serde_json::json!({"kind": "open", "password": "pw"}),
        )
    }
}

#[test]
fn two_keys_turn_on_password_and_key_and_either_unlocks() {
    let mut desk = Desk::new(None);
    let first = desk.add_key(1, "blue");
    assert_eq!(first["protection"]["unlock"], "password");
    assert_eq!(first["protection"]["keys"][0]["name"], "blue");
    let second = desk.add_key(2, "green");
    assert_eq!(second["protection"]["unlock"], "password_and_factor");
    let found = desk.lock_and_find();
    assert_eq!(found["status"], "needs_factor");
    assert_eq!(found["keys"].as_array().unwrap().len(), 2);
    assert_eq!(found["recovery_code"], false);
    assert!(found.get("entries").is_none(), "nothing is open yet");

    desk.keys.plug(key(9));
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "unlock_with_key"})
        ),
        AppError::SecurityKey(KeyFault::NotRegistered)
    ));
    desk.keys.unplug();
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "unlock_with_key"})
        ),
        AppError::SecurityKey(KeyFault::NoKey)
    ));
    desk.keys.plug(key(2));
    let opened = run(
        &mut desk.app,
        serde_json::json!({"kind": "unlock_with_key"}),
    );
    assert_opened(&opened);
}

#[test]
fn a_recovery_code_unlocks_with_the_password_when_every_key_is_lost() {
    let mut desk = Desk::new(None);
    desk.add_key(1, "blue");
    let code = run(
        &mut desk.app,
        serde_json::json!({"kind": "create_recovery_code", "password": "pw"}),
    );
    let code = code["recovery_code"].as_str().unwrap().to_owned();
    assert_eq!(code.split('-').count(), 10);
    let listing = run(&mut desk.app, serde_json::json!({"kind": "list"}));
    assert_eq!(listing["protection"]["unlock"], "password_and_factor");
    assert_eq!(listing["protection"]["recovery_code"], true);
    let found = desk.lock_and_find();
    assert_eq!(found["recovery_code"], true);
    desk.keys.unplug();
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "unlock_with_recovery_code", "recovery_code": "0".repeat(50)}),
        ),
        AppError::Location(_)
    ));
    let opened = run(
        &mut desk.app,
        serde_json::json!({"kind": "unlock_with_recovery_code", "recovery_code": code.to_lowercase()}),
    );
    assert_opened(&opened);
    // With the recovery code in hand, the lost key comes off.
    let id = opened["protection"]["keys"][0]["id"].clone();
    let removal = refused(
        &mut desk.app,
        serde_json::json!({"kind": "remove_security_key", "password": "pw", "key": id}),
    );
    assert!(
        removal
            .to_string()
            .contains("Add another key or create a recovery code first"),
        "{removal}"
    );
}

#[test]
fn key_changes_take_the_current_password_and_keep_a_second_way_in() {
    let mut desk = Desk::new(None);
    desk.keys.plug(key(1));
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "add_security_key", "password": "wrong", "name": "blue"}),
        ),
        AppError::Location(vor_vault::location::LocationError::CurrentPassword)
    ));
    desk.add_key(1, "blue");
    let two = desk.add_key(2, "green");
    let blue = two["protection"]["keys"][0]["id"].clone();
    // A key id has one spelling: the lowercase hex every reply writes.
    let shouted = blue.as_str().unwrap().to_ascii_uppercase();
    assert!(serde_json::from_value::<Request>(serde_json::json!(
        {"kind": "remove_security_key", "password": "pw", "key": shouted}
    ))
    .is_err());
    let removal = refused(
        &mut desk.app,
        serde_json::json!({"kind": "remove_security_key", "password": "pw", "key": blue}),
    );
    assert!(
        matches!(
            removal,
            AppError::Location(vor_vault::location::LocationError::Key(
                vor_keys::KeyError::LastBackup
            ))
        ),
        "{removal}"
    );
    run(
        &mut desk.app,
        serde_json::json!({"kind": "create_recovery_code", "password": "pw"}),
    );
    let removed = run(
        &mut desk.app,
        serde_json::json!({"kind": "remove_security_key", "password": "pw", "key": blue}),
    );
    assert_eq!(removed["protection"]["keys"].as_array().unwrap().len(), 1);
    assert_eq!(removed["protection"]["keys"][0]["name"], "green");
}

#[test]
fn a_pin_key_asks_for_its_pin_and_a_new_password_keeps_the_keys() {
    let mut desk = Desk::new(None);
    desk.keys.plug(SoftwareKey::new(
        [5; 32],
        Some(Pin::new("2468".to_owned()).unwrap()),
    ));
    let added = run(
        &mut desk.app,
        serde_json::json!({"kind": "add_security_key", "password": "pw", "name": "pin key", "pin": "2468"}),
    );
    assert_eq!(added["protection"]["keys"][0]["pin"], true);
    desk.add_key(6, "spare");
    run(
        &mut desk.app,
        serde_json::json!({"kind": "change_password", "password": "pw", "new_password": "new"}),
    );
    run(&mut desk.app, serde_json::json!({"kind": "lock"}));
    let found = run(
        &mut desk.app,
        serde_json::json!({"kind": "open", "password": "new"}),
    );
    assert_eq!(found["status"], "needs_factor");
    desk.keys.plug(SoftwareKey::new(
        [5; 32],
        Some(Pin::new("2468".to_owned()).unwrap()),
    ));
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "unlock_with_key"})
        ),
        AppError::SecurityKey(KeyFault::PinRequired)
    ));
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "unlock_with_key", "pin": "1111"})
        ),
        AppError::SecurityKey(KeyFault::PinWrong { retries: Some(7) })
    ));
    let opened = run(
        &mut desk.app,
        serde_json::json!({"kind": "unlock_with_key", "pin": "2468"}),
    );
    assert_opened(&opened);
}

#[test]
fn a_stick_vault_takes_its_keys_the_same_way() {
    let mut desk = Desk::new(Some("stick"));
    desk.add_key(1, "blue");
    desk.add_key(2, "green");
    let found = desk.lock_and_find();
    assert_eq!(found["status"], "needs_factor");
    desk.keys.plug(key(1));
    let opened = run(
        &mut desk.app,
        serde_json::json!({"kind": "unlock_with_key"}),
    );
    assert_eq!(opened["storage"], "removable");
}

/// A vault waiting for its key holds the password that found it, so the
/// inactivity lock runs then too: it waits the default, since the vault's
/// own setting opens only with the vault.
#[test]
fn a_vault_waiting_for_its_key_locks_after_the_default_inactivity() {
    let mut desk = Desk::new(None);
    desk.add_key(1, "blue");
    desk.add_key(2, "green");
    run(&mut desk.app, serde_json::json!({"kind": "lock"}));
    let found = desk
        .app
        .run(request(
            serde_json::json!({"kind": "open", "password": "pw"}),
        ))
        .unwrap();
    let vor_app::Reply::Directory { vault, .. } = found else {
        panic!("open answers with the directory");
    };
    assert_eq!(
        vault.auto_lock(),
        Some(vor_app::auto_lock::AutoLock::DEFAULT)
    );
}

#[test]
fn locking_forgets_a_found_vault() {
    let mut desk = Desk::new(None);
    desk.add_key(1, "blue");
    desk.add_key(2, "green");
    desk.lock_and_find();
    let locked = run(&mut desk.app, serde_json::json!({"kind": "lock"}));
    assert_eq!(locked["status"], "closed");
    assert!(matches!(
        refused(
            &mut desk.app,
            serde_json::json!({"kind": "unlock_with_key"})
        ),
        AppError::NothingToUnlock
    ));
}

fn assert_opened(opened: &serde_json::Value) {
    assert_eq!(opened["status"], "open");
    assert_eq!(opened["private"]["entries"][0]["key"], "Wifi");
    #[cfg(feature = "networked")]
    {
        assert_eq!(opened["shared"][0]["status"], "unlocked");
        assert_eq!(opened["shared"][0]["entries"][0]["key"], "Wifi");
    }
}
