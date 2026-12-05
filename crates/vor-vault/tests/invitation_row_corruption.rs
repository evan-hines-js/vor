use vor_crypto::pairing::{DispatchWindow, JoinAttempt};
use vor_ids::GroupId;
use vor_test_fixtures::{clock, faults::raw_store, identity, provider, test_master_key_arc};
use vor_vault::{Vault, VaultError};

fn owner(path: &std::path::Path, seed: u64) -> Vault {
    Vault::create(
        path,
        test_master_key_arc(),
        identity(
            GroupId::from_bytes([82; 32]),
            provider(seed, "invitation-rows", &clock()),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap()
}
fn corrupt_secret(error: &VaultError) {
    assert!(
        matches!(
            error,
            VaultError::Storage(vor_vault::StoreError::Corrupt {
                table: vor_vault::Table::Invitations,
                column: vor_vault::Column::Secret
            })
        ),
        "{error:?}"
    );
}

#[test]
fn admission_checks_the_stored_invitation_expiry_against_its_secret() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("owner.db");
    let mut owner = owner(&path, 8043);
    let invitation = owner
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let attempt = JoinAttempt::from_invitation(
        &invitation,
        DispatchWindow::IMMEDIATE,
        &test_master_key_arc(),
        provider(8044, "joiner", &clock()),
    )
    .unwrap();
    raw_store(&path, &test_master_key_arc(), GroupId::from_bytes([82; 32]))
        .unwrap()
        .execute("UPDATE invitations SET expires=expires+1", [])
        .unwrap();
    match vor_test_fixtures::poll(&mut owner, &attempt, attempt.request()) {
        Err(vor_vault::connection::PeerError::Vault(error)) => corrupt_secret(&error),
        _ => panic!("a corrupt invitation row answers nothing"),
    }
}

#[test]
fn invitation_listing_checks_the_owner_of_its_secret() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("owner.db");
    let mut owner = owner(&path, 8045);
    owner
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    let mut other = self::owner(&dir.path().join("other.db"), 8046);
    let foreign = other
        .create_invitation(&vor_test_fixtures::policy(
            vor_core::vault::MemberAccess::ReadWrite,
        ))
        .unwrap();
    assert_ne!(owner.device_id().unwrap(), other.device_id().unwrap());
    raw_store(&path, &test_master_key_arc(), GroupId::from_bytes([82; 32]))
        .unwrap()
        .execute(
            "UPDATE invitations SET id=?, secret=?, expires=?",
            rusqlite::params![
                foreign.id().as_bytes().as_slice(),
                foreign.encode().unwrap().as_str(),
                foreign.expires_at().as_secs()
            ],
        )
        .unwrap();
    corrupt_secret(
        &owner
            .access()
            .and_then(|grant| grant.open_invitations())
            .unwrap_err(),
    );
}
