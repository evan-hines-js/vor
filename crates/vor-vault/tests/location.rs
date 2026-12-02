use std::{collections::BTreeSet, path::Path};
use vor_core::vault::EntryValue;
use vor_test_fixtures::copy_directory;
use vor_test_fixtures::password as pw;
use vor_vault::location::{Homes, LocationError};

/// Every path under `root`, relative to it, and every file's bytes.
fn walk(root: &Path, at: &Path, paths: &mut Vec<String>, contents: &mut Vec<Vec<u8>>) {
    for entry in std::fs::read_dir(at).unwrap() {
        let path = entry.unwrap().path();
        paths.push(
            path.strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
        if path.is_dir() {
            walk(root, &path, paths, contents);
        } else {
            contents.push(std::fs::read(&path).unwrap());
        }
    }
}

/// The vault directories in `home`, which holds nothing else.
fn vault_directories(home: &Path) -> Vec<std::path::PathBuf> {
    let mut directories = Vec::new();
    for entry in std::fs::read_dir(home).unwrap() {
        let path = entry.unwrap().path();
        assert!(path.is_dir(), "{} is not a vault directory", path.display());
        directories.push(path);
    }
    directories.sort();
    directories
}

#[test]
fn password_vault_reopens_after_restart_and_rejects_wrong_password() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join("missing/.vor"));
    let text = "correct horse battery staple";
    let password = pw(text);
    let mut local = home
        .create_private_for_test(
            &vor_vault::location::Place::ThisComputer,
            &password,
            vor_test_fixtures::provider(1201, "location", &vor_test_fixtures::clock()),
        )
        .unwrap();
    let vaults = vault_directories(&root.path().join("missing/.vor"));
    let [vault] = vaults.as_slice() else {
        panic!("one vault directory expected")
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for directory in [root.path().join("missing/.vor"), vault.clone()] {
            assert_eq!(
                std::fs::metadata(directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }
    let revision = local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("email"),
            vor_core::vault::EntryContent::Value(
                EntryValue::new(b"private credential".to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let device = local.view().member().unwrap().device_id().unwrap();
    local.lock();
    drop(local);
    let error = home
        .unlock_private_for_test(
            &pw("wrong"),
            vor_test_fixtures::provider(1201, "wrong", &vor_test_fixtures::clock()),
        )
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "No vault on this computer or its drives opens with this password."
    );
    let local = home
        .unlock_private_for_test(
            &password,
            vor_test_fixtures::provider(1201, "reopen", &vor_test_fixtures::clock()),
        )
        .unwrap();
    assert_eq!(local.view().member().unwrap().device_id().unwrap(), device);
    assert_eq!(
        local
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .reveal(revision)
            .unwrap()
            .content()
            .value()
            .unwrap()
            .as_bytes(),
        b"private credential"
    );
    drop(local);
    let header = std::fs::read(vault.join("0")).unwrap();
    assert!(!header.windows(text.len()).any(|w| w == text.as_bytes()));
    std::fs::write(vault.join("0"), [0; 4096]).unwrap();
    assert!(matches!(
        home.unlock_private_for_test(
            &password,
            vor_test_fixtures::provider(1201, "damaged", &vor_test_fixtures::clock())
        ),
        Err(LocationError::NoVault)
    ));
}

#[test]
fn each_password_opens_its_own_vault_and_no_two_vaults_share_one() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join(".vor"));
    let mut devices = Vec::new();
    for (index, password) in ["first vault password", "other vault password"]
        .iter()
        .enumerate()
    {
        let local = home
            .create_private_for_test(
                &vor_vault::location::Place::ThisComputer,
                &pw(password),
                vor_test_fixtures::provider(
                    1201,
                    &format!("create-{index}"),
                    &vor_test_fixtures::clock(),
                ),
            )
            .unwrap();
        devices.push(local.view().member().unwrap().device_id().unwrap());
    }
    for (password, device) in ["first vault password", "other vault password"]
        .iter()
        .zip(&devices)
    {
        let local = home
            .unlock_private_for_test(
                &pw(password),
                vor_test_fixtures::provider(1201, "unlock", &vor_test_fixtures::clock()),
            )
            .unwrap();
        assert_eq!(&local.view().member().unwrap().device_id().unwrap(), device);
    }
    assert!(matches!(
        home.create_private_for_test(
            &vor_vault::location::Place::ThisComputer,
            &pw("other vault password"),
            vor_test_fixtures::provider(1201, "again", &vor_test_fixtures::clock()),
        ),
        Err(LocationError::PasswordInUse)
    ));
    assert_eq!(vault_directories(&root.path().join(".vor")).len(), 2);
}

/// A seized device shows how much storage Vor uses, never what any vault is
/// called or which vault it is: every vault directory has a random name and
/// the same layout, and the vault's id, shared by every member, is never
/// stored readably.
#[test]
fn stored_vaults_carry_no_chosen_names() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join(".vor"));
    let passwords = ["family recipes password", "work accounts password!"];
    let mut groups = Vec::new();
    for (index, password) in passwords.iter().enumerate() {
        let mut local = home
            .create_private_for_test(
                &vor_vault::location::Place::ThisComputer,
                &pw(password),
                vor_test_fixtures::provider(
                    1201,
                    &format!("names-{index}"),
                    &vor_test_fixtures::clock(),
                ),
            )
            .unwrap();
        groups.push(local.group_id().to_bytes());
        local
            .state()
            .member()
            .unwrap()
            .write(
                &vor_test_fixtures::clock::path("Family/Recipes"),
                vor_core::vault::EntryContent::Value(
                    EntryValue::new(b"grandma's secret".to_vec()).unwrap(),
                ),
                &std::collections::BTreeSet::new(),
            )
            .unwrap();
    }
    let vor = root.path().join(".vor");
    let mut layouts = BTreeSet::new();
    let mut names = Vec::new();
    for path in vault_directories(&vor) {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(name.len(), 64, "{name}");
        assert!(name
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        names.push(name);
        let (mut paths, mut contents) = (Vec::new(), Vec::new());
        walk(&path, &path, &mut paths, &mut contents);
        paths.sort();
        for stored in &paths {
            assert!(
                stored.bytes().all(|b| b.is_ascii_digit()
                    || (b'a'..=b'f').contains(&b)
                    || matches!(b, b'.' | b'/' | b'\\')),
                "{stored} is not a neutral name"
            );
        }
        layouts.insert(paths.clone());
        for chosen in [
            b"Laptop".as_slice(),
            b"Family".as_slice(),
            b"Recipes".as_slice(),
            b"grandma".as_slice(),
            passwords[0].as_bytes(),
            passwords[1].as_bytes(),
            groups[0].as_slice(),
            groups[1].as_slice(),
        ] {
            assert!(paths
                .iter()
                .all(|p| !p.as_bytes().windows(chosen.len()).any(|w| w == chosen)));
            for bytes in &contents {
                assert!(!bytes.windows(chosen.len()).any(|w| w == chosen));
            }
        }
    }
    assert_eq!(names.len(), 2);
    assert_ne!(names[0], names[1]);
    assert_eq!(layouts.len(), 1, "vault layouts differ: {layouts:?}");
}

fn only_vault(home: &Path) -> std::path::PathBuf {
    let vaults = vault_directories(home);
    let [vault] = vaults.as_slice() else {
        panic!("one vault directory expected")
    };
    vault.clone()
}

/// The header is a format version, then the key header: the password salt,
/// the finder, and the sealed slot table.
fn header_parts(vault: &Path) -> (u8, [u8; 16], vor_keys::header::VaultHeader) {
    let header = std::fs::read(vault.join("0")).unwrap();
    assert_eq!(header.len(), 1 + vor_keys::header::VAULT_HEADER_BYTES);
    (
        header[0],
        header[1..17].try_into().unwrap(),
        borsh::from_slice(&header[1..]).unwrap(),
    )
}

#[test]
fn the_header_holds_only_a_version_a_salt_a_finder_and_the_sealed_slots() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join(".vor"));
    let local = home
        .create_private_for_test(
            &vor_vault::location::Place::ThisComputer,
            &pw("header password"),
            vor_test_fixtures::provider(1201, "header", &vor_test_fixtures::clock()),
        )
        .unwrap();
    let group = local.group_id();
    let vault = only_vault(&root.path().join(".vor"));
    let (version, _, wrapped) = header_parts(&vault);
    assert_eq!(version, 0);
    let vor_keys::header::Opening::Unlocked(opened) = wrapped.open(&pw("header password")).unwrap()
    else {
        panic!("the password alone unlocks a vault without keys")
    };
    assert_eq!(opened.vault, group);
}

#[test]
fn changing_the_password_rewraps_the_key_and_keeps_the_vault_and_device() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join(".vor"));
    let opened = home
        .create(
            &vor_vault::location::Place::ThisComputer,
            &pw("old password"),
            &vor_test_fixtures::provider(1201, "change", &vor_test_fixtures::clock()),
        )
        .unwrap();
    let mut local = opened
        .open_private(vor_test_fixtures::provider(
            1201,
            "open",
            &vor_test_fixtures::clock(),
        ))
        .unwrap();
    let revision = local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("email"),
            vor_core::vault::EntryContent::Value(
                EntryValue::new(b"kept across the change".to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let group = local.group_id();
    let device = local.view().member().unwrap().device_id().unwrap();
    let vault = only_vault(&root.path().join(".vor"));
    let (_, old_salt, _) = header_parts(&vault);
    home.change_password(
        &opened.header_key(),
        &pw("old password"),
        &pw("new password"),
        &vor_test_fixtures::provider(1201, "rewrap", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert_eq!(
        local.view().member().unwrap().device_id().unwrap(),
        device,
        "the open vault keeps working"
    );
    drop((local, opened));
    let (_, new_salt, _) = header_parts(&vault);
    assert_ne!(new_salt, old_salt, "a fresh salt for the new password");
    assert!(matches!(
        home.unlock_private_for_test(
            &pw("old password"),
            vor_test_fixtures::provider(1201, "old", &vor_test_fixtures::clock())
        ),
        Err(LocationError::NoVault)
    ));
    let local = home
        .unlock_private_for_test(
            &pw("new password"),
            vor_test_fixtures::provider(1201, "new", &vor_test_fixtures::clock()),
        )
        .unwrap();
    assert_eq!(local.group_id(), group);
    let engine = local.view().member().unwrap();
    assert_eq!(engine.device_id().unwrap(), device);
    assert_eq!(
        engine
            .access()
            .unwrap()
            .reveal(revision)
            .unwrap()
            .content()
            .value()
            .unwrap()
            .as_bytes(),
        b"kept across the change"
    );
    assert!(!vault.join("1").exists(), "no temporary header is left");
}

#[test]
fn a_password_change_needs_this_vaults_current_password_and_an_unused_new_one() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join(".vor"));
    let first = home
        .create(
            &vor_vault::location::Place::ThisComputer,
            &pw("first password"),
            &vor_test_fixtures::provider(1201, "first", &vor_test_fixtures::clock()),
        )
        .unwrap();
    home.create_private_for_test(
        &vor_vault::location::Place::ThisComputer,
        &pw("second password"),
        vor_test_fixtures::provider(1201, "second", &vor_test_fixtures::clock()),
    )
    .unwrap();
    for current in ["wrong password", "second password"] {
        assert!(matches!(
            home.change_password(
                &first.header_key(),
                &pw(current),
                &pw("fresh"),
                &vor_test_fixtures::provider(1201, "current", &vor_test_fixtures::clock())
            ),
            Err(LocationError::CurrentPassword)
        ));
    }
    for taken in ["second password", "first password"] {
        assert!(matches!(
            home.change_password(
                &first.header_key(),
                &pw("first password"),
                &pw(taken),
                &vor_test_fixtures::provider(1201, "taken", &vor_test_fixtures::clock())
            ),
            Err(LocationError::PasswordInUse)
        ));
    }
    drop(first);
    home.unlock_private_for_test(
        &pw("first password"),
        vor_test_fixtures::provider(1201, "still", &vor_test_fixtures::clock()),
    )
    .unwrap();
}

/// A setting kept by a test in the new vault.
#[derive(Debug, PartialEq, Eq)]
struct Mark(u8);
impl vor_vault::DeviceSetting for Mark {
    const NAME: vor_vault::SettingName = vor_vault::SettingName::AutoLock;
    type Error = std::array::TryFromSliceError;
    fn encode(&self) -> Vec<u8> {
        vec![self.0]
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let [mark] = <[u8; 1]>::try_from(bytes)?;
        Ok(Self(mark))
    }
}

/// A shared vault is the home's only once it is prepared: a refused
/// preparation leaves the home without one, and what a preparation saves
/// is there from the vault's first use.
#[test]
fn a_new_shared_vault_is_the_homes_only_once_it_is_prepared() {
    let root = tempfile::tempdir().unwrap();
    let home = Homes::for_test(root.path().join(".vor"));
    let provider = |label| vor_test_fixtures::provider(1201, label, &vor_test_fixtures::clock());
    let mut opened = home
        .create(
            &vor_vault::location::Place::ThisComputer,
            &pw("prepared password"),
            &provider("create"),
        )
        .unwrap();
    assert!(opened
        .create_shared(provider("refused"), |_| {
            Err(vor_vault::local::LocalVaultError::Locked)
        })
        .is_err());
    drop(opened);
    let mut opened = home.unlock_password_only(&pw("prepared password")).unwrap();
    assert!(opened
        .open_shared(vor_vault::home::SharedSlot::FIRST, provider("none"))
        .unwrap()
        .is_none());
    drop(
        opened
            .create_shared(provider("prepared"), |local| {
                local.save_device_setting(&Mark(7))
            })
            .unwrap(),
    );
    drop(opened);
    let shared = home
        .unlock_password_only(&pw("prepared password"))
        .unwrap()
        .open_shared(vor_vault::home::SharedSlot::FIRST, provider("open"))
        .unwrap()
        .expect("the prepared shared vault");
    assert_eq!(shared.device_setting::<Mark>().unwrap(), Some(Mark(7)));
}

/// Whether `password` opens the vault directory `vault`.
fn header_opens(vault: &Path, password: &str) -> bool {
    let (_, _, wrapped) = header_parts(vault);
    wrapped.open(&pw(password)).is_ok()
}

/// Should two vaults ever open with one password, Vor refuses to choose
/// between them rather than open whichever it reads first.
#[test]
fn a_password_two_vaults_share_opens_neither() {
    let root = tempfile::tempdir().unwrap();
    let vor = root.path().join(".vor");
    let home = Homes::for_test(vor.clone());
    home.create_private_for_test(
        &vor_vault::location::Place::ThisComputer,
        &pw("shared password"),
        vor_test_fixtures::provider(1201, "shared", &vor_test_fixtures::clock()),
    )
    .unwrap();
    home.create_private_for_test(
        &vor_vault::location::Place::ThisComputer,
        &pw("other password"),
        vor_test_fixtures::provider(1201, "other", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let vault = vault_directories(&vor)
        .into_iter()
        .find(|path| header_opens(path, "shared password"))
        .unwrap();
    copy_directory(&vault, &vor.join("f".repeat(64)));
    assert!(matches!(
        home.unlock_private_for_test(
            &pw("shared password"),
            vor_test_fixtures::provider(1201, "ambiguous", &vor_test_fixtures::clock())
        ),
        Err(LocationError::PasswordShared)
    ));
    assert!(matches!(
        home.create_private_for_test(
            &vor_vault::location::Place::ThisComputer,
            &pw("shared password"),
            vor_test_fixtures::provider(1201, "again", &vor_test_fixtures::clock()),
        ),
        Err(LocationError::PasswordShared)
    ));
    home.unlock_private_for_test(
        &pw("other password"),
        vor_test_fixtures::provider(1201, "unaffected", &vor_test_fixtures::clock()),
    )
    .unwrap();
}
