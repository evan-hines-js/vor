use vor_vault::local::{LocalVault, LocalVaultError, LocalVaultStatus};

#[test]
fn joining_network_restart_expires_old_work_and_preserves_the_request() {
    let home = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &home.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(111, "owner", &clock),
    )
    .unwrap();
    let invitation = owner
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let attempt = vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        &key,
        vor_test_fixtures::provider(112, "joining", &clock),
    )
    .unwrap();
    let mut joining =
        LocalVault::from_join_attempt(&home.path().join("joining.db"), key, attempt).unwrap();
    let network = joining.network_bootstrap().unwrap();
    let request = joining.view().joining().unwrap().request().encode();
    joining.invalidate_async_work().unwrap();
    assert!(matches!(
        joining.check_network_lease(&network),
        Err(LocalVaultError::SessionExpired)
    ));
    assert_eq!(joining.status(), LocalVaultStatus::Joining);
    assert_eq!(
        joining.view().joining().unwrap().request().encode(),
        request
    );
    assert!(joining
        .check_network_lease(&joining.network_bootstrap().unwrap())
        .is_ok());
}

#[test]
fn admission_keeps_the_current_network_lease_for_retries() {
    let home = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = LocalVault::create(
        &home.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::authority_root(),
        vor_test_fixtures::provider(211, "owner", &clock),
    )
    .unwrap();
    let invitation = owner
        .state()
        .member()
        .unwrap()
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let attempt = vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        &key,
        vor_test_fixtures::provider(212, "joining", &clock),
    )
    .unwrap();
    let mut joining =
        LocalVault::from_join_attempt(&home.path().join("joining.db"), key, attempt).unwrap();
    let network = joining.network_bootstrap().unwrap();
    let lease = joining.join_lease().unwrap();
    let vor_vault::pairing::AccessPoll::Granted(grant) = vor_test_fixtures::approve_local(
        &mut owner.state().member().unwrap(),
        &mut joining,
        &lease,
    )
    .unwrap() else {
        panic!("a invitation admits")
    };
    joining
        .state()
        .joining()
        .unwrap()
        .install_access(&grant)
        .unwrap();
    assert_eq!(joining.status(), LocalVaultStatus::Unlocked);
    joining.check_network_lease(&network).unwrap();
    joining.lock();
    assert!(joining.check_network_lease(&network).is_err());
}
