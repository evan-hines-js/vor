use vor_ids::GroupId;
use vor_vault::local::{LocalVault, LocalVaultStatus};

#[test]
fn only_the_locked_phase_accepts_an_unlock_key() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let clock = vor_test_fixtures::clock();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut local = LocalVault::create(
        &path,
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(14007, "phase-create", &clock),
    )
    .unwrap();
    let group: GroupId = local.group_id();
    assert!(local.state().locked().is_none());
    let device = local.state().member().unwrap().device_id().unwrap();
    local.lock();
    assert!(local.state().member().is_none());
    local
        .state()
        .locked()
        .unwrap()
        .unlock(
            key,
            vor_test_fixtures::provider(14007, "phase-reopen", &clock),
        )
        .unwrap();
    assert_eq!(local.status(), LocalVaultStatus::Unlocked);
    assert_eq!(local.group_id(), group);
    assert_eq!(local.state().member().unwrap().device_id().unwrap(), device);
}
