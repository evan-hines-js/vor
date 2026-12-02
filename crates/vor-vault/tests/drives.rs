//! Vaults kept on a drive, such as a USB stick: found by password alone,
//! with nothing on this computer recording that they exist.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use vor_core::vault::{EntryContent, EntryValue};
use vor_fs::{Drive, StorageKind, TestDrives};
use vor_test_fixtures::copy_directory;
use vor_test_fixtures::password as pw;
use vor_vault::location::{Homes, LocationError, Place, Threads};

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(1301, label, &vor_test_fixtures::clock())
}

/// A laptop with its Vor folder, and one stick whose file system cannot
/// record owner-only permissions.
struct Laptop {
    _dir: tempfile::TempDir,
    vor: PathBuf,
    stick: PathBuf,
    drives: Arc<TestDrives>,
    home: Homes,
    _removable: vor_fs::RemovableFolder,
}

impl Laptop {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vor = dir.path().join("home/.vor");
        let stick = dir.path().join("Volumes/STICK");
        std::fs::create_dir_all(&stick).unwrap();
        let removable = vor_fs::treat_as_removable(&stick);
        let drives = Arc::new(TestDrives::default());
        drives.plug(Drive::new("STICK".to_owned(), stick.clone()));
        let home = Homes::new(vor.clone(), drives.clone(), Arc::new(Threads));
        Self {
            _dir: dir,
            vor,
            stick,
            drives,
            home,
            _removable: removable,
        }
    }

    fn on_stick(&self) -> Place {
        Place::Drive(self.stick.clone())
    }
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

/// The portable build looks only at the stick it runs from: it never finds
/// a home in the computer's own Vor folder, never makes one there, and the
/// computer's folder stays byte for byte as it was through create, unlock,
/// lock and forget on the stick.
#[test]
fn a_stick_scan_finds_only_the_sticks_homes() {
    let laptop = Laptop::new();
    laptop
        .home
        .create_private_for_test(&Place::ThisComputer, &pw("on the laptop"), provider("home"))
        .unwrap();
    let before: Vec<(PathBuf, Vec<u8>)> = paths(&laptop.vor)
        .into_iter()
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap_or_default();
            (path, bytes)
        })
        .collect();
    let stick = Homes::on_stick(
        Drive::new("STICK".to_owned(), laptop.stick.clone()),
        Arc::new(Threads),
    );
    assert_eq!(
        stick.drives().unwrap(),
        [Drive::new("STICK".to_owned(), laptop.stick.clone())]
    );
    assert!(matches!(
        stick.create_private_for_test(&Place::ThisComputer, &pw("nowhere"), provider("refused")),
        Err(LocationError::OnlyOnThisDrive)
    ));
    assert!(matches!(
        stick.unlock_private_for_test(&pw("on the laptop"), provider("laptop")),
        Err(LocationError::NoVault)
    ));
    let local = stick
        .create_private_for_test(&laptop.on_stick(), &pw("on the stick"), provider("stick"))
        .unwrap();
    drop(local);
    let local = stick
        .unlock_private_for_test(&pw("on the stick"), provider("again"))
        .unwrap();
    drop(local);
    let after: Vec<(PathBuf, Vec<u8>)> = paths(&laptop.vor)
        .into_iter()
        .map(|path| {
            let bytes = std::fs::read(&path).unwrap_or_default();
            (path, bytes)
        })
        .collect();
    assert!(before == after, "the computer's Vor folder changed");
}

#[test]
fn a_vault_made_on_a_stick_lives_only_on_the_stick_and_says_it_is_removable() {
    let laptop = Laptop::new();
    let mut local = laptop
        .home
        .create_private_for_test(
            &laptop.on_stick(),
            &pw("stick password"),
            provider("create"),
        )
        .unwrap();
    assert_eq!(
        vault_folder(local.path()).parent(),
        Some(laptop.stick.as_path())
    );
    assert_eq!(
        local.view().member().unwrap().storage(),
        StorageKind::Removable
    );
    let revision = local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("press/source"),
            EntryContent::Value(EntryValue::new(b"meet at noon".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    local.lock();
    drop(local);

    let local = laptop
        .home
        .unlock_private_for_test(&pw("stick password"), provider("unlock"))
        .unwrap();
    let vault = local.view().member().unwrap();
    assert_eq!(vault.storage(), StorageKind::Removable);
    assert_eq!(
        vault
            .access()
            .unwrap()
            .reveal(revision)
            .unwrap()
            .content()
            .value()
            .unwrap()
            .as_bytes(),
        b"meet at noon"
    );
    drop(local);
    holds_nothing(&laptop.vor);
    let top: Vec<PathBuf> = std::fs::read_dir(&laptop.stick)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(
        top.len(),
        1,
        "only the vault's folder is at the top: {top:?}"
    );
    assert!(top[0]
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.len() == 64
            && name
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))));
}

#[test]
fn a_vault_on_this_computer_stays_private_beside_a_stick() {
    let laptop = Laptop::new();
    let local = laptop
        .home
        .create_private_for_test(
            &Place::ThisComputer,
            &pw("laptop password"),
            provider("home"),
        )
        .unwrap();
    assert!(local.path().starts_with(&laptop.vor));
    assert_eq!(
        local.view().member().unwrap().storage(),
        StorageKind::Private
    );
    assert!(
        paths(&laptop.stick).is_empty(),
        "{:?}",
        paths(&laptop.stick)
    );
}

#[test]
fn one_password_opens_one_vault_across_the_laptop_and_its_drives() {
    let laptop = Laptop::new();
    laptop
        .home
        .create_private_for_test(&Place::ThisComputer, &pw("taken"), provider("home"))
        .unwrap();
    assert!(matches!(
        laptop
            .home
            .create_private_for_test(&laptop.on_stick(), &pw("taken"), provider("stick")),
        Err(LocationError::PasswordInUse)
    ));
    laptop
        .home
        .create_private_for_test(&laptop.on_stick(), &pw("stick only"), provider("stick"))
        .unwrap();
    // A copy of the laptop vault put on the stick by hand makes the
    // password ambiguous, and Vor will not choose.
    let laptop_vault = std::fs::read_dir(&laptop.vor)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.is_dir())
        .unwrap();
    copy_directory(&laptop_vault, &laptop.stick.join("f".repeat(64)));
    assert!(matches!(
        laptop
            .home
            .unlock_private_for_test(&pw("taken"), provider("ambiguous")),
        Err(LocationError::PasswordShared)
    ));
    laptop
        .home
        .unlock_private_for_test(&pw("stick only"), provider("unaffected"))
        .unwrap();
}

#[test]
fn a_pulled_out_stick_holds_no_vault_and_its_open_vault_sees_its_store_gone() {
    let laptop = Laptop::new();
    let local = laptop
        .home
        .create_private_for_test(
            &laptop.on_stick(),
            &pw("stick password"),
            provider("create"),
        )
        .unwrap();
    assert!(local.store_reachable());
    // Pulling a stick out unmounts it: its folder is gone.
    let held = laptop.stick.with_extension("held");
    std::fs::rename(&laptop.stick, &held).unwrap();
    laptop.drives.unplug(&laptop.stick);
    assert!(!local.store_reachable());
    drop(local);
    assert!(matches!(
        laptop
            .home
            .unlock_private_for_test(&pw("stick password"), provider("gone")),
        Err(LocationError::NoVault)
    ));
    assert!(matches!(
        laptop
            .home
            .create_private_for_test(&laptop.on_stick(), &pw("another"), provider("gone"),),
        Err(LocationError::DriveGone)
    ));
    // Plugged back in, the same password opens it again.
    std::fs::rename(&held, &laptop.stick).unwrap();
    laptop
        .drives
        .plug(Drive::new("STICK".to_owned(), laptop.stick.clone()));
    laptop
        .home
        .unlock_private_for_test(&pw("stick password"), provider("back"))
        .unwrap();
    holds_nothing(&laptop.vor);
}

#[test]
fn only_a_mounted_drive_can_hold_a_new_vault() {
    let laptop = Laptop::new();
    let elsewhere = laptop.stick.parent().unwrap().join("not a drive");
    std::fs::create_dir_all(&elsewhere).unwrap();
    assert!(matches!(
        laptop.home.create_private_for_test(
            &Place::Drive(elsewhere.clone()),
            &pw("x"),
            provider("x"),
        ),
        Err(LocationError::DriveGone)
    ));
    assert!(paths(&elsewhere).is_empty());
}

/// The folder of the vault whose database is at `database`.
fn vault_folder(database: &Path) -> &Path {
    database
        .parent()
        .expect("a database is inside its vault's folder")
}

/// The laptop holds nothing for a vault kept on a drive: not even Vor's
/// own folder exists.
fn holds_nothing(vor: &Path) {
    assert!(
        !vor.exists(),
        "the laptop holds something about the stick vault: {:?}",
        paths(vor)
    );
}

/// A laptop with one vault on its stick, kept under `password`.
fn stick_vault(password: &str) -> (Laptop, PathBuf) {
    let laptop = Laptop::new();
    let local = laptop
        .home
        .create_private_for_test(&laptop.on_stick(), &pw(password), provider("create"))
        .unwrap();
    let folder = vault_folder(local.path()).to_owned();
    drop(local);
    (laptop, folder)
}

/// A vault whose folder is not named by exactly 64 lowercase hex
/// characters is never found, however valid it is inside.
#[test]
fn a_vault_in_a_folder_not_named_by_64_hex_characters_is_not_found() {
    let (laptop, folder) = stick_vault("renamed");
    let name = folder.file_name().unwrap().to_str().unwrap().to_owned();
    for other in [
        "backup".to_owned(),
        name.to_ascii_uppercase(),
        name[..63].to_owned(),
        format!("{name}0"),
    ] {
        let renamed = laptop.stick.join(&other);
        std::fs::rename(&folder, &renamed).unwrap();
        assert!(
            matches!(
                laptop
                    .home
                    .unlock_private_for_test(&pw("renamed"), provider("renamed")),
                Err(LocationError::NoVault)
            ),
            "{other}"
        );
        std::fs::rename(&renamed, &folder).unwrap();
    }
    let nested = laptop.stick.join("Vor");
    std::fs::create_dir(&nested).unwrap();
    std::fs::rename(&folder, nested.join(&name)).unwrap();
    assert!(matches!(
        laptop
            .home
            .unlock_private_for_test(&pw("renamed"), provider("nested")),
        Err(LocationError::NoVault)
    ));
    std::fs::rename(nested.join(&name), &folder).unwrap();
    laptop
        .home
        .unlock_private_for_test(&pw("renamed"), provider("restored"))
        .unwrap();
}

/// A 64-hex folder without a header of the exact header size is skipped,
/// and the vault beside it still opens.
#[test]
fn a_64_hex_folder_without_a_header_sized_file_is_skipped() {
    let (laptop, folder) = stick_vault("beside");
    let header = std::fs::read(folder.join("0")).unwrap();
    let shapes: [(&str, Option<Vec<u8>>); 4] = [
        ("1", None),
        ("2", Some(header[..header.len() - 1].to_vec())),
        ("3", Some([header.as_slice(), &[0]].concat())),
        ("4", Some(Vec::new())),
    ];
    for (digit, bytes) in shapes {
        let other = laptop.stick.join(digit.repeat(64));
        std::fs::create_dir(&other).unwrap();
        match bytes {
            None => std::fs::create_dir(other.join("0")).unwrap(),
            Some(bytes) => std::fs::write(other.join("0"), bytes).unwrap(),
        }
    }
    std::fs::write(laptop.stick.join("a".repeat(64)), &header).unwrap();
    std::fs::write(laptop.stick.join("notes.txt"), b"someone else's").unwrap();
    laptop
        .home
        .unlock_private_for_test(&pw("beside"), provider("beside"))
        .unwrap();
    assert!(matches!(
        laptop
            .home
            .unlock_private_for_test(&pw("nothing here"), provider("missing")),
        Err(LocationError::NoVault)
    ));
}
