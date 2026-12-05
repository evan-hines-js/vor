use vor_ids::GroupId;
use vor_test_fixtures::{clock, faults::raw_store, identity, provider, test_master_key_arc};
use vor_vault::{Vault, VaultError, VaultReadError};

#[test]
fn a_stored_epoch_disagreeing_with_its_session_is_unreadable() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let group = GroupId::from_bytes([81; 32]);
    let key = test_master_key_arc();
    let provider = provider(8041, "load-corruption", &clock());
    drop(
        Vault::create(
            &path,
            key.clone(),
            identity(group, provider.fresh_storage()),
            vor_test_fixtures::authority_root(),
        )
        .unwrap(),
    );
    raw_store(&path, &key, group)
        .unwrap()
        .execute("UPDATE membership SET epoch = epoch + 1", [])
        .unwrap();
    let error = match Vault::open(&path, group, key, provider.fresh_storage()) {
        Ok(_) => panic!("damaged membership opened"),
        Err(error) => VaultReadError::from(error),
    };
    assert!(matches!(
        error,
        VaultReadError::Unreadable(VaultError::Storage(vor_vault::StoreError::Corrupt {
            table: vor_vault::Table::Membership,
            column: vor_vault::Column::Epoch,
        }))
    ));
    assert!(error.to_string().contains("damaged"));
}
