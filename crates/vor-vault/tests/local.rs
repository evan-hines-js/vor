use std::sync::Arc;
use vor_core::vault::EntryValue;
use vor_ids::GroupId;
use vor_vault::local::{LocalVault, LocalVaultError, LocalVaultStatus};

#[test]
fn create_edit_lock_wrong_key_unlock_and_restart_preserve_identity_and_values() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("vault.db");
    let key = vor_test_fixtures::test_master_key_arc();
    let weak = Arc::downgrade(&key);
    let mut local = LocalVault::create(
        &path,
        key,
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(1101, "local", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let group = local.group_id();
    let device = local.view().member().unwrap().device_id().unwrap();
    let revision = local
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("password"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"offline".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    assert_eq!(local.status(), LocalVaultStatus::Unlocked);
    local.lock();
    assert!(
        weak.upgrade().is_none(),
        "locking must release the engine's master key"
    );
    assert_eq!(local.status(), LocalVaultStatus::Locked);
    assert!(local.view().member().is_none());
    assert!(local.state().member().is_none());
    let wrong_key = Arc::new(vor_keys::MasterKey::for_test(b"wrong", &[11; 16]).unwrap());
    assert!(local
        .state()
        .locked()
        .unwrap()
        .unlock(
            wrong_key,
            vor_test_fixtures::provider(1102, "local", &vor_test_fixtures::clock())
        )
        .is_err());
    assert_eq!(local.status(), LocalVaultStatus::Locked);
    local
        .state()
        .locked()
        .unwrap()
        .unlock(
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::provider(1103, "local", &vor_test_fixtures::clock()),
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
        b"offline"
    );
    assert!(local.state().locked().is_none());
    drop(local);
    let mut restarted = LocalVault::at(&path, group);
    restarted
        .state()
        .locked()
        .unwrap()
        .unlock(
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::provider(1105, "local", &vor_test_fixtures::clock()),
        )
        .unwrap();
    assert_eq!(
        restarted.view().member().unwrap().device_id().unwrap(),
        device
    );
    assert_eq!(
        restarted
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .directory()
            .unwrap()[0]
            .revisions(),
        [revision].into()
    );
}

#[test]
fn opening_missing_vault_does_not_create_an_empty_database() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("missing.db");
    let mut local = LocalVault::at(&path, GroupId::from_bytes([8; 32]));
    assert!(local
        .state()
        .locked()
        .unwrap()
        .unlock(
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::provider(1106, "local", &vor_test_fixtures::clock())
        )
        .is_err());
    assert_eq!(local.status(), LocalVaultStatus::Locked);
    assert!(!path.exists());
}

#[test]
fn creating_over_existing_vault_is_rejected_without_changing_its_state() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("vault.db");
    let mut first = LocalVault::create(
        &path,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(1107, "local", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let device = first.view().member().unwrap().device_id().unwrap();
    let revision = first
        .state()
        .member()
        .unwrap()
        .write(
            &vor_test_fixtures::clock::path("kept"),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    first.lock();
    assert!(LocalVault::create(
        &path,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(1108, "local", &vor_test_fixtures::clock())
    )
    .is_err());
    first
        .state()
        .locked()
        .unwrap()
        .unlock(
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::provider(1109, "local", &vor_test_fixtures::clock()),
        )
        .unwrap();
    assert_eq!(first.view().member().unwrap().device_id().unwrap(), device);
    assert_eq!(
        first
            .view()
            .member()
            .unwrap()
            .access()
            .unwrap()
            .directory()
            .unwrap()[0]
            .revisions(),
        [revision].into()
    );
}

#[test]
fn unlock_leases_never_survive_locking_or_authorize_another_handle() {
    let dir = vor_test_fixtures::vault_directory();
    let mut a = LocalVault::create(
        &dir.path().join("a.db"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(1112, "local", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let mut b = LocalVault::create(
        &dir.path().join("b.db"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(1113, "local", &vor_test_fixtures::clock()),
    )
    .unwrap();
    let lease = a.lease().unwrap();
    assert!(a.engine_for(&lease).is_ok());
    assert!(matches!(
        b.engine_for(&lease),
        Err(LocalVaultError::SessionExpired)
    ));
    a.lock();
    assert!(matches!(
        a.engine_for(&lease),
        Err(LocalVaultError::SessionExpired)
    ));
    a.state()
        .locked()
        .unwrap()
        .unlock(
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::provider(1114, "local", &vor_test_fixtures::clock()),
        )
        .unwrap();
    assert!(matches!(
        a.engine_for(&lease),
        Err(LocalVaultError::SessionExpired)
    ));
    let fresh = a.lease().unwrap();
    assert!(a.engine_for(&fresh).is_ok());
}
