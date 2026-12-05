//! A home: one password opens a private vault, which never connects to
//! anything, and each of the home's shared vaults with its independent key.
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use vor_core::vault::{EntryContent, EntryValue};
use vor_fs::{Drive, StorageKind, TestDrives};
use vor_test_fixtures::password as pw;
use vor_vault::{
    home::{Home, SharedSlot, MAX_SHARED_VAULTS},
    local::LocalVault,
    location::{Homes, LocationError, Place, Threads},
};

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(1401, label, &vor_test_fixtures::clock())
}

fn write(local: &mut LocalVault, key: &str, value: &[u8]) -> vor_core::vault::RevisionId {
    local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path(key),
            EntryContent::Value(EntryValue::new(value.to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap()
}

fn read(local: &LocalVault, revision: vor_core::vault::RevisionId) -> Vec<u8> {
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
        .as_bytes()
        .to_vec()
}

/// Count entries visible to this local vault.
fn entry_count(local: &LocalVault) -> usize {
    local
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .len()
}

/// Every name directly in `folder`, sorted.
fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn new_home(homes: &Homes, password: &str) -> Home {
    homes
        .create(&Place::ThisComputer, &pw(password), &provider("create"))
        .unwrap()
}

#[test]
fn approval_proofs_belong_to_one_open_home_and_do_not_survive_reopening() {
    use vor_vault::approve::{Ask, Presence};
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join("owner"));
    let others = Homes::for_test(root.path().join("other"));
    let mut home = new_home(&homes, "owner password");
    let other = new_home(&others, "other password");
    let (_, mut shared) = home.create_shared(provider("shared"), |_| Ok(())).unwrap();
    let plan = shared
        .state()
        .member()
        .unwrap()
        .plan(&[Ask::Settings(
            vor_crypto::approvals::SettingsChange::VersionLimit(vor_crypto::VersionLimit::AtMost(
                std::num::NonZeroU16::MIN,
            )),
        )])
        .unwrap()
        .unwrap();
    let wrong = other
        .confirm(&Presence::Password(pw("other password")))
        .unwrap();
    assert!(home
        .approve(wrong, &plan, &provider("foreign proof"))
        .is_err());
    assert!(home
        .confirm(&Presence::Password(pw("wrong password")))
        .is_err());
    let fresh = home
        .confirm(&Presence::Password(pw("owner password")))
        .unwrap();
    assert!(home.approve(fresh, &plan, &provider("fresh proof")).is_ok());
    let stale = home
        .confirm(&Presence::Password(pw("owner password")))
        .unwrap();
    drop((shared, home));
    let reopened = homes.unlock_password_only(&pw("owner password")).unwrap();
    assert!(reopened
        .approve(stale, &plan, &provider("stale proof"))
        .is_err());
    let fresh = reopened
        .confirm(&Presence::Password(pw("owner password")))
        .unwrap();
    assert!(reopened
        .approve(fresh, &plan, &provider("reopened proof"))
        .is_ok());
}

/// A home, a desktop's or a server's, starts with its private vault alone;
/// the person adds a shared vault when they first share or join.
#[test]
fn a_new_home_holds_its_private_vault_and_no_shared_vault() {
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let home = new_home(&homes, "home password");
    assert!(!home.has_shared());
    assert!(home
        .open_shared(SharedSlot::FIRST, provider("shared"))
        .unwrap()
        .is_none());
    let mut private = home.open_private(provider("private")).unwrap();
    write(&mut private, "own/diary", b"only mine");
    assert_eq!(names(home.directory()), ["0", "2", "2.d", "4", "6"]);
}

/// One unlock opens both vaults: the header unlocks the private root, and
/// the shared vault opens under its independently generated, wrapped key.
#[test]
fn one_password_opens_the_private_and_the_shared_vault() {
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let mut home = new_home(&homes, "home password");
    let mut private = home.open_private(provider("private")).unwrap();
    let (slot, mut shared) = home.create_shared(provider("shared"), |_| Ok(())).unwrap();
    assert_eq!(slot, SharedSlot::FIRST);
    let group = shared.group_id();
    let own = write(&mut private, "own/diary", b"only mine");
    let ours = write(&mut shared, "ours/wifi", b"for everyone");
    assert_ne!(group, private.group_id());
    drop((private, shared, home));

    let home = homes.unlock_password_only(&pw("home password")).unwrap();
    assert!(home.has_shared());
    let private = home.open_private(provider("private again")).unwrap();
    let shared = home
        .open_shared(slot, provider("shared again"))
        .unwrap()
        .expect("the home keeps its shared vault");
    assert_eq!(shared.group_id(), group);
    assert_eq!(read(&private, own), b"only mine");
    assert_eq!(read(&shared, ours), b"for everyone");
    assert_eq!(
        names(home.directory()),
        ["0", "2", "2.d", "30", "30.d", "4", "6"]
    );
}

/// The shared vault uses a separate key: its key cannot open the private store.
#[test]
fn the_shared_vault_is_not_keyed_by_the_private_root() {
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let mut home = new_home(&homes, "home password");
    let private = home.open_private(provider("private")).unwrap();
    let (_, shared) = home.create_shared(provider("shared"), |_| Ok(())).unwrap();
    let (directory, group) = (home.directory().to_owned(), shared.group_id());
    let private_group = private.group_id();
    drop((private, shared, home));
    let (database, shared_key, found) = homes
        .find_shared_for_test(&pw("home password"))
        .unwrap()
        .expect("the home has a shared vault");
    assert_eq!(
        (database.as_path(), found),
        (directory.join("30").as_path(), group)
    );
    assert!(vor_test_fixtures::faults::raw_store(&database, &shared_key, group).is_ok());
    let root_key = vor_keys::MasterKey::for_test(b"never", b"used").unwrap();
    assert!(vor_test_fixtures::faults::raw_store(&database, &root_key, group).is_err());
    assert!(
        vor_test_fixtures::faults::raw_store(directory.join("2"), &shared_key, private_group)
            .is_err(),
        "the shared key opens nothing of the private vault"
    );
}

/// A home holds several shared vaults side by side, each in its own place
/// with its own database and state folder, and refuses one past its bound.
#[test]
fn a_home_holds_up_to_its_bound_of_shared_vaults() {
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let mut home = new_home(&homes, "home password");
    let (first, mut one) = home.create_shared(provider("first"), |_| Ok(())).unwrap();
    let (second, mut two) = home.create_shared(provider("second"), |_| Ok(())).unwrap();
    let ours = write(&mut one, "ours/wifi", b"first vault");
    let theirs = write(&mut two, "theirs/door", b"second vault");
    let groups = (one.group_id(), two.group_id());
    assert_ne!(groups.0, groups.1);
    drop((one, two));
    for index in 2..MAX_SHARED_VAULTS {
        home.create_shared(provider(&format!("vault {index}")), |_| Ok(()))
            .unwrap();
    }
    assert!(matches!(
        home.create_shared(provider("past the bound"), |_| Ok(())),
        Err(LocationError::TooManySharedVaults)
    ));
    drop(home);
    let home = homes.unlock_password_only(&pw("home password")).unwrap();
    assert_eq!(home.shared_slots().len(), usize::from(MAX_SHARED_VAULTS));
    let one = home
        .open_shared(first, provider("first again"))
        .unwrap()
        .unwrap();
    let two = home
        .open_shared(second, provider("second again"))
        .unwrap()
        .unwrap();
    assert_eq!((one.group_id(), two.group_id()), groups);
    assert_eq!(read(&one, ours), b"first vault");
    assert_eq!(read(&two, theirs), b"second vault");
    assert!(one
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reveal(theirs)
        .is_err());
    assert!(two
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reveal(ours)
        .is_err());
}

/// A shared vault whose start was interrupted before the record named it
/// is not the home's: the home has none, and a new start replaces what
/// was left.
#[test]
fn an_interrupted_start_leaves_no_shared_vault_and_a_new_start_replaces_it() {
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let mut home = new_home(&homes, "home password");
    let refused = home.create_shared(provider("refused"), |_| {
        Err(vor_vault::local::LocalVaultError::Locked)
    });
    assert!(refused.is_err());
    assert!(!home.has_shared());
    let directory = home.directory().to_owned();
    std::fs::write(directory.join("30"), b"left by a crash").unwrap();
    vor_fs::create_storage_dir_all(&directory.join("30.d/1")).unwrap();
    drop(home);
    let mut home = homes.unlock_password_only(&pw("home password")).unwrap();
    assert!(home
        .open_shared(SharedSlot::FIRST, provider("none"))
        .unwrap()
        .is_none());
    let (_, mut shared) = home.create_shared(provider("started"), |_| Ok(())).unwrap();
    let revision = write(&mut shared, "ours/wifi", b"for everyone");
    assert_eq!(read(&shared, revision), b"for everyone");
    assert!(!directory.join("30.d/1").exists());
}

/// An open home is open in one place: a second unlock waits for the first
/// to close.
#[test]
fn a_home_opens_in_one_place_at_a_time() {
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let home = new_home(&homes, "home password");
    assert!(matches!(
        homes.unlock_password_only(&pw("home password")),
        Err(LocationError::Vault(vor_vault::VaultError::AlreadyOpen))
    ));
    drop(home);
    assert!(homes.unlock_password_only(&pw("home password")).is_ok());
}

/// A home's own settings are kept with it, sealed, and read back on the
/// next unlock.
#[test]
fn a_homes_settings_outlive_a_lock() {
    use vor_vault::{DeviceSetting, SettingName};
    #[derive(Debug, PartialEq)]
    struct Minutes(u16);
    impl DeviceSetting for Minutes {
        const NAME: SettingName = SettingName::AutoLock;
        type Error = std::array::TryFromSliceError;
        fn encode(&self) -> Vec<u8> {
            self.0.to_le_bytes().to_vec()
        }
        fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
            Ok(Self(u16::from_le_bytes(bytes.try_into()?)))
        }
    }
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let mut home = new_home(&homes, "home password");
    assert_eq!(home.setting::<Minutes>().unwrap(), None);
    home.save_setting(&Minutes(25), &provider("save")).unwrap();
    let record = std::fs::read(home.directory().join("4")).unwrap();
    assert!(!record.windows(2).any(|bytes| bytes == 25u16.to_le_bytes()));
    drop(home);
    let home = homes.unlock_password_only(&pw("home password")).unwrap();
    assert_eq!(home.setting::<Minutes>().unwrap(), Some(Minutes(25)));
}

/// A home on a stick holds both vaults on the stick, says it is
/// removable, and leaves nothing on this computer.
#[test]
fn a_home_on_a_stick_keeps_both_vaults_there() {
    let dir = vor_test_fixtures::vault_directory();
    let vor = dir.path().join("home/.vor");
    let stick = dir.path().join("Volumes/STICK");
    std::fs::create_dir_all(&stick).unwrap();
    let _removable = vor_fs::treat_as_removable(&stick);
    let drives = Arc::new(TestDrives::default());
    drives.plug(Drive::new("STICK".to_owned(), stick.clone()));
    let homes = Homes::new(vor.clone(), drives, Arc::new(Threads));
    let mut home = homes
        .create(
            &Place::Drive(stick.clone()),
            &pw("stick password"),
            &provider("stick"),
        )
        .unwrap();
    assert_eq!(home.storage(), StorageKind::Removable);
    assert_eq!(home.directory().parent(), Some(stick.as_path()));
    let mut private = home.open_private(provider("private")).unwrap();
    let (slot, mut shared) = home.create_shared(provider("shared"), |_| Ok(())).unwrap();
    let own = write(&mut private, "own/diary", b"only mine");
    let ours = write(&mut shared, "ours/wifi", b"for everyone");
    drop((private, shared, home));
    let home = homes.unlock_password_only(&pw("stick password")).unwrap();
    assert_eq!(home.storage(), StorageKind::Removable);
    assert_eq!(
        read(&home.open_private(provider("p")).unwrap(), own),
        b"only mine"
    );
    assert_eq!(
        read(
            &home.open_shared(slot, provider("s")).unwrap().unwrap(),
            ours
        ),
        b"for everyone"
    );
    let found: Vec<PathBuf> = std::fs::read_dir(&stick)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(found, [home.directory().to_owned()]);
    assert!(!vor.join(home.directory().file_name().unwrap()).exists());
}

/// A wrong key leaves existing staging untouched; failed preparation removes only staging.
fn assert_failed_recovery_preserves_home(
    home: &mut Home,
    wrong: &vor_vault::recovery::MemberRecovery,
    checkpoint: &vor_vault::recovery::MemberRecovery,
) {
    std::fs::write(
        home.directory()
            .join(vor_vault::layout::shared_database(SharedSlot::FIRST)),
        b"interrupted staging",
    )
    .unwrap();
    assert!(home
        .restore_shared(wrong, provider("wrong recovery"), |_| Ok(()))
        .is_err());
    assert_eq!(
        std::fs::read(
            home.directory()
                .join(vor_vault::layout::shared_database(SharedSlot::FIRST))
        )
        .unwrap(),
        b"interrupted staging"
    );
    assert!(!home.has_shared());
    assert!(home
        .restore_shared(checkpoint, provider("prepare fails"), |_| {
            Err(vor_vault::local::LocalVaultError::Vault(
                vor_vault::VaultError::Invalid,
            ))
        })
        .is_err());
    assert_no_shared_database(home);
}

#[test]
fn shared_recovery_is_empty_freshly_keyed_and_does_not_touch_private_data() {
    let directory = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(directory.path().join("homes"));
    let password = vor_keys::Password::new("restore home test".into()).unwrap();
    let mut home = homes
        .create(&Place::ThisComputer, &password, &provider("home"))
        .unwrap();
    let (private_key, _) = homes.find_private_key_for_test(&password).unwrap().unwrap();
    let mut private = home.open_private(provider("private")).unwrap();
    write(&mut private, "private", b"private");
    let group = vor_ids::GroupId::from_bytes([73; 32]);
    let mut members = vor_test_fixtures::vault_group(
        &directory.path().join("members"),
        group,
        2,
        8182,
        &vor_test_fixtures::clock(),
    );
    let original = members.pop().unwrap();
    let mut owner = members.pop().unwrap();
    let device = original.device_id().unwrap();
    owner
        .write(
            &vor_test_fixtures::clock::path("shared"),
            vor_core::vault::EntryContent::Value(
                vor_core::vault::EntryValue::new(b"shared".to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let wrong_key = vor_test_fixtures::test_master_key_arc();
    let wrong = original.recovery_checkpoint(&wrong_key).unwrap();
    let checkpoint = original.recovery_checkpoint(&private_key).unwrap();
    assert_failed_recovery_preserves_home(&mut home, &wrong, &checkpoint);
    let (slot, mut restored) = home
        .restore_shared(&checkpoint, provider("restore"), |_| Ok(()))
        .unwrap();
    assert_eq!(
        restored.view().member().unwrap().device_id().unwrap(),
        device
    );
    // The restored device reads nothing until its key grant syncs in.
    assert!(!restored
        .view()
        .member()
        .unwrap()
        .access()
        .unwrap()
        .reads_now());
    assert_eq!(entry_count(&private), 1);
    let recaptured = home.shared_recovery(&restored).unwrap();
    assert!(home
        .restore_shared(&recaptured, provider("occupied"), |_| Ok(()))
        .is_err());
    vor_test_fixtures::sync(&mut owner, &mut restored.state().member().unwrap()).unwrap();
    assert_eq!(entry_count(&restored), 1);
    let shared_path = home
        .directory()
        .join(vor_vault::layout::shared_database(SharedSlot::FIRST));
    drop((restored, private, home));
    assert!(
        vor_vault::Vault::open(&shared_path, group, wrong_key, provider("old storage key"))
            .is_err()
    );
    let home = homes.unlock_password_only(&password).unwrap();
    assert_eq!(
        home.open_shared(slot, provider("reopen shared"))
            .unwrap()
            .unwrap()
            .view()
            .member()
            .unwrap()
            .device_id()
            .unwrap(),
        device
    );
    assert_eq!(
        home.open_private(provider("reopen private"))
            .unwrap()
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .directory()
            .unwrap()
            .len(),
        1
    );
}

/// Carry membership through an offline home and portable archive without ever
/// installing its shared database. Private-only export must omit that envelope.
#[test]
fn retained_recovery_round_trips_without_opening_shared_data() {
    use std::io::Cursor;
    use vor_vault::backup::{Part, Restore, Verified};
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let password = pw("offline recovery");
    let mut home = homes
        .create(&Place::ThisComputer, &password, &provider("offline"))
        .unwrap();
    let (key, _) = homes.find_private_key_for_test(&password).unwrap().unwrap();
    let mut private = home.open_private(provider("private")).unwrap();
    let id = private.group_id();
    let revision = write(&mut private, "own/note", b"kept privately");
    drop(private);
    let mut members = vor_test_fixtures::vault_group(
        &root.path().join("members"),
        vor_test_fixtures::group(75),
        2,
        8183,
        &vor_test_fixtures::clock(),
    );
    let member = members.pop().unwrap();
    let mut owner = members.pop().unwrap();
    let checkpoint = member.recovery_checkpoint(&key).unwrap();
    let wrong = member
        .recovery_checkpoint(vor_test_fixtures::test_master_key())
        .unwrap();
    drop(member);
    assert!(home.retain_shared_recovery(&wrong).is_err());
    assert!(home.retained_shared_recovery().unwrap().is_none());
    home.retain_shared_recovery(&checkpoint).unwrap();
    drop(home);
    let home = homes.unlock_password_only(&password).unwrap();
    assert_no_shared_database(&home);
    let kept = home.retained_shared_recovery().unwrap().unwrap();
    assert_eq!(kept.as_bytes(), checkpoint.as_bytes());
    let stored = vor_test_fixtures::at_rest::assert_encrypted_at_rest(
        root.path(),
        &["own/note", "kept privately", "offline recovery"],
    );
    assert!(stored
        .iter()
        .any(|(_, kind)| *kind == vor_test_fixtures::at_rest::Stored::Recovery));
    let private_only = Verified::open(
        Cursor::new(export_private_with_recovery(&home, &password, None)),
        &key,
        id,
    )
    .unwrap();
    assert_eq!(
        private_only.parts().collect::<Vec<_>>(),
        vec![Part::PrivateDatabase]
    );
    let bytes = export_private_with_recovery(&home, &password, Some(kept.as_bytes()));
    let mut input = Cursor::new(bytes);
    let header = vor_vault::backup::header(&mut input).unwrap();
    let vor_keys::header::Opening::Unlocked(unlocked) = header.open(&password).unwrap() else {
        panic!("fixture has no second factor");
    };
    let destination = Homes::for_test(root.path().join("another-computer"));
    let mut restored = destination
        .restore(
            &Place::ThisComputer,
            &password,
            Restore::open(input, unlocked).unwrap(),
            &provider("restore offline"),
            |home, _, archive| {
                let mut bytes = Vec::new();
                archive.copy(Part::Membership, &mut bytes)?;
                home.retain_shared_recovery(&vor_vault::recovery::MemberRecovery::from_bytes(
                    bytes,
                )?)
            },
        )
        .unwrap();
    assert_no_shared_database(&restored);
    let private = restored.open_private(provider("read private")).unwrap();
    assert_eq!(read(&private, revision), b"kept privately");
    let kept = restored.retained_shared_recovery().unwrap().unwrap();
    assert_eq!(kept.as_bytes(), checkpoint.as_bytes());
    let (_, mut shared) = restored
        .restore_shared(&kept, provider("networked restore"), |_| Ok(()))
        .unwrap();
    vor_test_fixtures::sync(&mut owner, &mut shared.state().member().unwrap()).unwrap();
    assert!(restored.retained_shared_recovery().is_err());
    assert!(restored.retain_shared_recovery(&kept).is_err());
    assert!(!restored
        .directory()
        .join(vor_vault::disk_names::RECOVERY)
        .exists());
    assert!(!restored
        .directory()
        .join(vor_vault::disk_names::RECOVERY_REPLACEMENT)
        .exists());
}

/// Export the private database and, when requested, the retained membership envelope.
fn export_private_with_recovery(
    home: &Home,
    password: &vor_keys::Password,
    membership: Option<&[u8]>,
) -> Vec<u8> {
    use vor_vault::backup::Part;
    let mut output = home
        .backup_plan(password)
        .unwrap()
        .begin(Vec::new())
        .unwrap()
        .append(
            Part::PrivateDatabase,
            &mut std::fs::File::open(home.directory().join(vor_vault::layout::PRIVATE_DATABASE))
                .unwrap(),
        )
        .unwrap();
    if let Some(mut bytes) = membership {
        output = output.append(Part::Membership, &mut bytes).unwrap();
    }
    output.finish(&mut provider("export").rng()).unwrap()
}

fn assert_no_shared_database(home: &Home) {
    assert!(!home.has_shared());
    assert!(!home
        .directory()
        .join(vor_vault::layout::shared_database(SharedSlot::FIRST))
        .exists());
}

#[test]
fn forgetting_one_shared_vault_frees_its_slot_and_preserves_the_rest_after_restart() {
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let mut home = new_home(&homes, "forget one");
    let mut private = home.open_private(provider("private")).unwrap();
    let private_entry = write(&mut private, "own/note", b"keep privately");
    let mut kept = Vec::new();
    for index in 0..MAX_SHARED_VAULTS {
        let (slot, mut vault) = home
            .create_shared(provider(&format!("shared {index}")), |_| Ok(()))
            .unwrap();
        let revision = write(&mut vault, "note", &[index]);
        kept.push((slot, vault.group_id(), revision));
    }
    let (slot, old_group, _) = kept.remove(3);
    let old_id = home.shared_id(old_group).unwrap();
    let path = home
        .directory()
        .join(vor_vault::layout::shared_database(slot));
    assert!(home
        .forget_shared_local(old_id, &provider("forget"))
        .unwrap());
    assert!(!path.exists());
    assert!(!vor_vault::layout::state_dir(&path).exists());
    assert_eq!(
        home.shared_slots().len(),
        usize::from(MAX_SHARED_VAULTS - 1)
    );
    assert_eq!(read(&private, private_entry), b"keep privately");
    drop((private, home));
    let mut home = homes.unlock_password_only(&pw("forget one")).unwrap();
    assert!(home.shared_slot(old_group).is_none());
    let (reused, replacement) = home
        .create_shared(provider("replacement"), |_| Ok(()))
        .unwrap();
    assert_eq!(reused, slot);
    assert_ne!(replacement.group_id(), old_group);
    assert!(!home
        .forget_shared_local(old_id, &provider("stale forget"))
        .unwrap());
    assert_eq!(home.shared_slot(replacement.group_id()), Some(slot));
    for (kept_slot, group, revision) in kept {
        let vault = home
            .open_shared(kept_slot, provider("read kept"))
            .unwrap()
            .unwrap();
        assert_eq!(vault.group_id(), group);
        assert_eq!(read(&vault, revision), [kept_slot.index()]);
    }
    assert_eq!(
        read(
            &home.open_private(provider("read private")).unwrap(),
            private_entry
        ),
        b"keep privately"
    );
}

#[test]
fn forgetting_a_shared_vault_refuses_while_its_engine_is_still_open() {
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let mut home = new_home(&homes, "busy vault");
    let (slot, vault) = home.create_shared(provider("shared"), |_| Ok(())).unwrap();
    let group = vault.group_id();
    let id = home.shared_id(group).unwrap();
    assert!(matches!(
        home.forget_shared_local(id, &provider("busy")),
        Err(LocationError::Vault(vor_vault::VaultError::AlreadyOpen))
    ));
    assert_eq!(home.shared_slot(group), Some(slot));
    assert!(vault.path().exists());
    drop(vault);
    assert!(home.forget_shared_local(id, &provider("closed")).unwrap());
}

#[test]
fn adoption_identities_survive_restart_and_never_repeat_when_the_group_returns() {
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join(".vor"));
    let mut home = new_home(&homes, "returning group");
    let mut retired = Vec::new();
    let mut group = None;
    for expected in 0..u32::from(MAX_SHARED_VAULTS) + 2 {
        // Replay the same deterministic provider to construct the same GroupId.
        // This exercises storage adoption identity, not the MLS rejoin protocol.
        let (slot, local) = home
            .create_shared(provider("same group"), |_| Ok(()))
            .unwrap();
        assert_eq!(slot, SharedSlot::FIRST);
        assert_eq!(*group.get_or_insert(local.group_id()), local.group_id());
        let id = home.shared_id(local.group_id()).unwrap();
        assert_eq!(id.value(), expected);
        drop((local, home));
        home = homes.unlock_password_only(&pw("returning group")).unwrap();
        assert_eq!(home.shared_group(id), group);
        for stale in &retired {
            assert_eq!(home.shared_group(*stale), None);
            assert!(!home
                .forget_shared_local(*stale, &provider("stale"))
                .unwrap());
        }
        assert_eq!(home.shared_group(id), group);
        assert!(home
            .forget_shared_local(id, &provider("forget current"))
            .unwrap());
        retired.push(id);
        drop(home);
        home = homes.unlock_password_only(&pw("returning group")).unwrap();
    }
}

/// Build real signed history under this home's authority, without retaining MLS
/// state in the home being tested.
fn carried_history_for_home(
    key: &vor_keys::MasterKey,
    group: vor_ids::GroupId,
    source: vor_crypto::Provider,
) -> vor_crypto::prune_evidence::PruneEvidence {
    use vor_core::{
        vault::{Ending, EntryVersion, NewVersion, Objects},
        version::{VersionClock, WriteSequence},
    };
    use vor_crypto::{
        approvals::{AuthoritySigner, SettingsChange},
        GroupSession, Identity, Retention, RetentionDays,
    };
    let mut member = GroupSession::create(
        Identity::for_vault(key, group, source).unwrap(),
        key.authority_root(),
    )
    .unwrap();
    let authority = AuthoritySigner::derive(key.authority_root(), group);
    let approved = authority
        .approve(
            &vor_crypto::approvals::ApprovalRequest::new(
                group,
                vor_crypto::approvals::Action::Settings {
                    change: SettingsChange::Retention(Retention::Days(
                        RetentionDays::new(1).unwrap(),
                    )),
                    replaces: member.roster().settings_since(),
                },
            ),
            None,
        )
        .unwrap();
    member
        .as_committer_mut()
        .unwrap()
        .change_settings(&approved)
        .unwrap();
    let keys = authority.first_keyring();
    let name = vor_test_fixtures::clock::path("Bank");
    let writer = member.entry_signer().unwrap();
    let make = |parents: Vec<&EntryVersion>, sequence, byte| {
        let draft = VersionClock::next(
            &writer,
            keys.entry_id(&name),
            parents.into_iter().map(EntryVersion::sealed),
            sequence,
        )
        .unwrap();
        EntryVersion::new(
            draft,
            NewVersion {
                name: &name,
                content: vor_test_fixtures::value(byte),
                saved: vor_core::UnixSeconds::new(1).unwrap(),
                objects: Objects::none(),
            },
            &keys,
            [byte; 32],
        )
        .unwrap()
    };
    let first = make(Vec::new(), None, 1);
    let current = make(vec![&first], WriteSequence::new(1), 2);
    let request = member
        .as_committer()
        .unwrap()
        .ask_prunes(first.entry(), [(first.revision(), Ending::Replaced)])
        .unwrap();
    vor_test_fixtures::prune_evidence(
        &member,
        &member.policy_checkpoint(),
        request,
        vec![first.into_sealed(), current.into_sealed()],
        Vec::new(),
    )
    .unwrap()
}

#[test]
fn carried_prune_review_survives_restart_and_forgetting_clears_receipts() {
    use vor_vault::{approve::Presence, custody::Custody, DeviceSetting, SettingName};
    struct ReceiptBytes(Vec<u8>);
    impl DeviceSetting for ReceiptBytes {
        const NAME: SettingName = SettingName::PruneObservations;
        type Error = std::convert::Infallible;
        fn encode(&self) -> Vec<u8> {
            self.0.clone()
        }
        fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
            Ok(Self(bytes.to_vec()))
        }
    }
    let root = vor_test_fixtures::vault_directory();
    let homes = Homes::for_test(root.path().join("home"));
    let password = pw("offline approval");
    let clock = vor_test_fixtures::clock();
    let source = || vor_test_fixtures::provider(724, "offline", &clock);
    let mut home = homes
        .create(&Place::ThisComputer, &password, &source())
        .unwrap();
    let (_, shared) = home.create_shared(source(), |_| Ok(())).unwrap();
    let group = shared.group_id();
    let id = home.shared_id(group).unwrap();
    drop(shared);
    let (key, _) = homes.find_private_key_for_test(&password).unwrap().unwrap();
    let evidence = carried_history_for_home(&key, group, source());
    let expected = evidence.ask().due().next().unwrap().0;
    drop(key);
    let observed = home.observe_prunes(evidence.clone(), &source()).unwrap();
    let proof = home
        .confirm(&Presence::Password(pw("offline approval")))
        .unwrap();
    assert!(home
        .prepare_prunes(proof, &observed, &Custody::default(), &source())
        .unwrap()
        .is_none());
    drop((observed, home));
    assert!(clock.advance(std::time::Duration::from_hours(24)));
    let mut home = homes.unlock_password_only(&password).unwrap();
    let observed = home.observe_prunes(evidence.clone(), &source()).unwrap();
    let proof = home
        .confirm(&Presence::Password(pw("offline approval")))
        .unwrap();
    let prepared = home
        .prepare_prunes(proof, &observed, &Custody::default(), &source())
        .unwrap()
        .unwrap();
    assert_eq!(prepared.plan().items().len(), 1);
    let signed = home.approve_prepared(prepared, &source()).unwrap();
    assert_eq!(signed.prunes().len(), 1);
    assert_eq!(
        signed.prunes()[0]
            .pruned()
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![expected]
    );
    assert_ne!(
        home.setting::<ReceiptBytes>().unwrap().unwrap().0,
        vec![0; 4]
    );
    home.retire_prune_observations(&signed, &source()).unwrap();
    assert_eq!(
        home.setting::<ReceiptBytes>().unwrap().unwrap().0,
        vec![0; 4]
    );
    let new_observation = home.observe_prunes(evidence, &source()).unwrap();
    let proof = home
        .confirm(&Presence::Password(pw("offline approval")))
        .unwrap();
    assert!(home
        .prepare_prunes(proof, &new_observation, &Custody::default(), &source())
        .unwrap()
        .is_none());
    assert!(home.forget_shared_local(id, &source()).unwrap());
    drop(home);
    let home = homes.unlock_password_only(&password).unwrap();
    assert_eq!(
        home.setting::<ReceiptBytes>().unwrap().unwrap().0,
        vec![0; 4]
    );
}
