//! One open engine per vault: a second open of the same vault fails plainly
//! until the first is locked or dropped.
use vor_vault::{location::Homes, Vault, VaultError};

const ALREADY_OPEN: &str = "This vault is already open in another Vor window";

#[test]
fn lock_failure_is_plain_and_keeps_the_io_cause() {
    use std::error::Error;
    let error = VaultError::Lock(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    assert_eq!(
        error.to_string(),
        "Vor could not lock this vault's files for use. Check that its folder is available and writable, then try opening it again."
    );
    assert_eq!(
        error
            .source()
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

#[test]
fn second_unlock_fails_until_first_engine_is_locked() {
    let root = vor_test_fixtures::vault_directory();
    let home = Homes::for_test(root.path().join(".vor"));
    let password = &vor_keys::Password::new("correct horse battery staple".into()).unwrap();
    let mut first = home
        .create_private_for_test(
            &vor_vault::location::Place::ThisComputer,
            password,
            vor_test_fixtures::provider(1301, "create", &vor_test_fixtures::clock()),
        )
        .unwrap();

    let error = home
        .unlock_private_for_test(
            password,
            vor_test_fixtures::provider(1301, "second", &vor_test_fixtures::clock()),
        )
        .err()
        .unwrap();
    assert_eq!(error.to_string(), ALREADY_OPEN);

    first.lock();
    let mut second = home
        .unlock_private_for_test(
            password,
            vor_test_fixtures::provider(1301, "second", &vor_test_fixtures::clock()),
        )
        .unwrap();
    let error = first
        .state()
        .locked()
        .unwrap()
        .unlock(
            vor_test_fixtures::test_master_key_arc(),
            vor_test_fixtures::provider(1301, "relock", &vor_test_fixtures::clock()),
        )
        .err()
        .unwrap();
    assert_eq!(error.to_string(), ALREADY_OPEN);
    second.lock();
    drop(
        home.unlock_private_for_test(
            password,
            vor_test_fixtures::provider(1301, "third", &vor_test_fixtures::clock()),
        )
        .unwrap(),
    );
}

#[test]
fn engine_open_is_exclusive_while_another_engine_holds_the_vault() {
    let root = vor_test_fixtures::vault_directory();
    let path = root.path().join("engine.db");
    let key = vor_test_fixtures::test_master_key_arc();
    let group = vor_ids::GroupId::from_bytes([0x13; 32]);
    let held = Vault::create(
        &path,
        key.clone(),
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(1301, "engine", &vor_test_fixtures::clock()),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    assert!(matches!(
        Vault::open(
            &path,
            group,
            key.clone(),
            vor_test_fixtures::provider(1301, "again", &vor_test_fixtures::clock())
        ),
        Err(VaultError::AlreadyOpen)
    ));
    drop(held);
    Vault::open(
        &path,
        group,
        key,
        vor_test_fixtures::provider(1301, "again", &vor_test_fixtures::clock()),
    )
    .unwrap();
}
