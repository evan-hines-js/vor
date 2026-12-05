//! The actual vault database must stay encrypted and bound to its group and key.
use crate::store::vault::EntryStore;
use vor_core::vault::EntryValue;
use vor_keys::MasterKey;
use vor_test_fixtures::{faults, group};

#[test]
fn vault_storage_reopens_only_with_the_correct_key_and_group() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("vault.db");
    let key = MasterKey::for_test(b"correct", &[1; 16]).unwrap();
    let wrong = MasterKey::for_test(b"incorrect", &[1; 16]).unwrap();
    let revision = {
        let mut store = EntryStore::create(&path, group(1), &key).unwrap();
        store
            .write(
                &vor_test_fixtures::clock_signer(vor_test_fixtures::group(1), 1),
                &vor_core::vault::EntryPath::new("private name".into()).unwrap(),
                vor_core::vault::EntryContent::Value(
                    EntryValue::new(b"private value".to_vec()).unwrap(),
                ),
                &std::collections::BTreeSet::new(),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .unwrap()
            .commit()
            .unwrap()
            .revision()
    };
    assert!(EntryStore::open(&path, group(1), &wrong).is_err());
    assert!(EntryStore::open(&path, group(2), &key).is_err());
    let store = EntryStore::open(&path, group(1), &key).unwrap();
    let entry = store.entry(revision).unwrap().unwrap();
    assert_eq!(
        entry.content().value().unwrap().as_bytes(),
        b"private value"
    );
    drop(store);
    let bytes = std::fs::read(path).unwrap();
    assert_ne!(&bytes[..16], b"SQLite format 3\0");
    for secret in [b"private name".as_slice(), b"private value".as_slice()] {
        assert!(!bytes.windows(secret.len()).any(|window| window == secret));
    }
}

#[test]
fn the_vault_store_opens_with_the_shipped_settings() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("vault.db");
    let key = MasterKey::for_test(b"settings", &[1; 16]).unwrap();
    drop(EntryStore::create(&path, group(1), &key).unwrap());
    let conn = faults::raw_store(&path, &key, group(1)).unwrap();
    assert_eq!(
        faults::store_settings(&conn).unwrap(),
        faults::shipped_store_settings()
    );
}
