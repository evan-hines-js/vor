use std::io::Cursor;
use vor_keys::header::{Opening, VaultHeader};
use vor_test_fixtures::{clock, password, provider};
use vor_vault::{
    backup::{Part, Restore, Writer},
    location::{Homes, LocationError, Place},
};

fn fixture(with_membership: bool) -> (Vec<u8>, vor_ids::GroupId, vor_core::vault::RevisionId) {
    let directory = tempfile::tempdir().unwrap();
    let homes = Homes::for_test(directory.path().join("original"));
    let provider = provider(9321, "private backup", &clock());
    let password = password("private backup");
    let home = homes
        .create(&Place::ThisComputer, &password, &provider)
        .unwrap();
    let mut private = home.open_private(provider.fresh_storage()).unwrap();
    let revision = private
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("my note"),
            vor_core::vault::EntryContent::Value(
                vor_core::vault::EntryValue::new(b"private value".to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    private
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("my note"),
            vor_core::vault::EntryContent::Value(
                vor_core::vault::EntryValue::new(b"updated private value".to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::from([revision]),
        )
        .unwrap();
    let (root, group) = homes.find_private_key_for_test(&password).unwrap().unwrap();
    let staging = vor_fs::create_storage_dir_all(&directory.path().join("snapshot")).unwrap();
    private
        .view()
        .member()
        .unwrap()
        .snapshot_storage(&staging, vor_fs::FileName::new("snapshot").unwrap())
        .unwrap();
    let header = VaultHeader::create(&password, &root, group, &mut provider.rng()).unwrap();
    let mut writer = Writer::new(Vec::new(), &header, group)
        .unwrap()
        .append(
            Part::PrivateDatabase,
            &mut std::fs::File::open(staging.path().join("snapshot")).unwrap(),
        )
        .unwrap();
    if with_membership {
        writer = writer
            .append(Part::Membership, &mut b"sealed credentials".as_slice())
            .unwrap();
    }
    let bytes = writer.finish(&root, &mut provider.rng()).unwrap();
    (bytes, group, revision)
}

fn unlock(bytes: Vec<u8>) -> Restore<Cursor<Vec<u8>>> {
    let mut source = Cursor::new(bytes);
    let header = vor_vault::backup::header(&mut source).unwrap();
    let Opening::Unlocked(unlocked) = header.open(&password("private backup")).unwrap() else {
        panic!("password fixture")
    };
    Restore::open(source, unlocked).unwrap()
}

#[test]
fn a_restored_home_is_published_only_after_preparation_and_reopens_elsewhere() {
    let (bytes, group, revision) = fixture(false);
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("different-path");
    let homes = Homes::for_test(root.clone());
    let provider = provider(9322, "restore", &clock());
    let pw = password("private backup");
    assert!(homes
        .restore(
            &Place::ThisComputer,
            &password("wrong"),
            unlock(bytes.clone()),
            &provider,
            |_, _, _| Ok(())
        )
        .is_err());
    assert!(!root.exists(), "wrong password must not start an install");
    let refused = homes.restore(
        &Place::ThisComputer,
        &pw,
        unlock(bytes.clone()),
        &provider,
        |_, _, _| Err(LocationError::InvalidMetadata),
    );
    assert!(refused.is_err());
    assert_eq!(
        std::fs::read_dir(&root).unwrap().count(),
        0,
        "failed staging is removed"
    );
    let restored = homes
        .restore(
            &Place::ThisComputer,
            &pw,
            unlock(bytes.clone()),
            &provider,
            |home, private, _| {
                assert_eq!(private.group_id(), group);
                assert!(
                    !home
                        .directory()
                        .join(vor_vault::disk_names::HEADER)
                        .exists(),
                    "not visible yet"
                );
                Ok(())
            },
        )
        .unwrap();
    assert!(!restored.has_shared());
    let path = restored.directory().to_owned();
    drop(restored);
    let reopened = homes.unlock_password_only(&pw).unwrap();
    assert_eq!(reopened.directory(), path);
    let private = reopened.open_private(provider.fresh_storage()).unwrap();
    assert_eq!(private.group_id(), group);
    let access = private.view().member().unwrap().access().unwrap();
    assert_eq!(access.directory().unwrap().len(), 1);
    assert_eq!(
        access
            .reveal(revision)
            .unwrap()
            .content()
            .value()
            .unwrap()
            .as_bytes(),
        b"private value",
        "history is preserved"
    );
    drop((private, reopened));
    assert!(matches!(
        homes.restore(
            &Place::ThisComputer,
            &pw,
            unlock(bytes),
            &provider,
            |_, _, _| Ok(())
        ),
        Err(LocationError::PasswordInUse)
    ));
    assert_eq!(
        std::fs::read_dir(&root).unwrap().count(),
        1,
        "duplicate restore left no staged copy"
    );
}

#[test]
fn restore_cannot_silently_skip_an_archive_component() {
    let (bytes, _, _) = fixture(true);
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("homes");
    let homes = Homes::for_test(root.clone());
    let result = homes.restore(
        &Place::ThisComputer,
        &password("private backup"),
        unlock(bytes),
        &provider(9324, "skipped component", &clock()),
        |_, _, _| Ok(()),
    );
    assert!(matches!(result, Err(LocationError::Backup(_))));
    assert_eq!(std::fs::read_dir(root).unwrap().count(), 0);
}
