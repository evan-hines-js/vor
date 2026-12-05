use vor_core::vault::EntryValue;
use vor_ids::GroupId;
use vor_vault::{
    directory::{EntryKind, Versions},
    Vault,
};

#[test]
fn directory_preserves_all_choices_without_returning_values() {
    let dir = vor_test_fixtures::vault_directory();
    let provider = vor_test_fixtures::provider(1001, "directory", &vor_test_fixtures::clock());
    let identity = vor_test_fixtures::identity(GroupId::from_bytes([32; 32]), provider);
    let mut vault = Vault::create(
        &dir.path().join("vault.db"),
        vor_test_fixtures::test_master_key_arc(),
        identity,
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let password = vault
        .write(
            &vor_test_fixtures::clock::path("password"),
            vor_core::vault::EntryContent::Value(
                EntryValue::new(b"do not list me".to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vault
        .write(
            &vor_test_fixtures::clock::path("file"),
            vor_core::vault::EntryContent::Value(
                EntryValue::new(br#"{"type":"vor","name":"report.pdf"}"#.to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let deleted = vault
        .write(
            &vor_test_fixtures::clock::path("deleted"),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let access = vault.access().unwrap();
    let rows = access.directory().unwrap();
    assert_eq!(
        rows.iter()
            .map(vor_vault::directory::DirectoryEntry::name)
            .collect::<Vec<_>>(),
        ["deleted", "file", "password"]
    );
    for (row, kind) in rows
        .iter()
        .zip([EntryKind::Deleted, EntryKind::Present, EntryKind::Present])
    {
        let Versions::Single(version) = row.versions() else {
            panic!("one version expected")
        };
        assert_eq!(version.kind(), kind);
        assert_eq!(row.revisions().len(), 1);
    }
    assert!(!format!("{rows:?}").contains("do not list me"));
    assert!(!format!("{rows:?}").contains("report.pdf"));
    assert_eq!(
        access
            .reveal(password)
            .unwrap()
            .content()
            .value()
            .unwrap()
            .as_bytes(),
        b"do not list me"
    );
    assert!(access.reveal(deleted).unwrap().content().value().is_none());
    vault
        .resolve(
            &vor_test_fixtures::clock::path("password"),
            password,
            &[password].into(),
        )
        .unwrap();
    // The resolved version stays readable in the entry's history, and no
    // longer shows as current.
    let access = vault.access().unwrap();
    assert!(access.reveal(password).is_ok());
    assert!(!access
        .directory()
        .unwrap()
        .iter()
        .any(|row| row.revisions().contains(&password)));
}
