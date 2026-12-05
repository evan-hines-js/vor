use crate::store::vault::{EntryStore, StagedEntry};
use vor_core::{
    prune::InventoryId,
    vault::{EntryValue, RevisionId},
};
use vor_test_fixtures::clock_signer;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_test_fixtures::{group, test_master_key};

#[test]
fn offline_entries_survive_restart_and_stale_writes_fail() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let revision: RevisionId;
    {
        let mut store = EntryStore::create(&path, group(1), test_master_key()).unwrap();
        let entry = store
            .write(
                &clock_signer(group(1), 1),
                &vor_core::vault::EntryPath::new("password".into()).unwrap(),
                vor_core::vault::EntryContent::Value(EntryValue::new(b"secret".to_vec()).unwrap()),
                &std::collections::BTreeSet::new(),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .unwrap()
            .commit()
            .unwrap();
        revision = entry.revision();
        assert!(store.contains(InventoryId::Version(revision)).unwrap());
        assert!(!store
            .contains(InventoryId::Version(RevisionId::from_bytes([0; 32])))
            .unwrap());
        assert!(store
            .write(
                &clock_signer(group(1), 1),
                &vor_core::vault::EntryPath::new("password".into()).unwrap(),
                vor_core::vault::EntryContent::Tombstone,
                &std::collections::BTreeSet::new(),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .and_then(StagedEntry::commit)
            .is_err());
    }
    let mut store = EntryStore::open(&path, group(1), test_master_key()).unwrap();
    assert!(store.contains(InventoryId::Version(revision)).unwrap());
    let entries = store.entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].content().value().map(EntryValue::as_bytes),
        Some(b"secret".as_slice())
    );
    store
        .write(
            &clock_signer(group(1), 1),
            &vor_core::vault::EntryPath::new("password".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &[revision].into(),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
        .commit()
        .unwrap();
    drop(store);
    let store = EntryStore::open(&path, group(1), test_master_key()).unwrap();
    // The deletion is a new version; the deleted value stays in history.
    assert!(store.contains(InventoryId::Version(revision)).unwrap());
    let kept = store.entries().unwrap();
    assert_eq!(kept.len(), 2);
    assert!(kept
        .iter()
        .any(|version| version.content().value().is_none()));
}

#[test]
fn failed_entry_write_does_not_delete_the_previous_value() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let id = group(2);
    let mut store = EntryStore::create(&path, id, test_master_key()).unwrap();
    let entry = store
        .write(
            &clock_signer(id, 1),
            &vor_core::vault::EntryPath::new("key".into()).unwrap(),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
            &std::collections::BTreeSet::new(),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
        .commit()
        .unwrap();
    let connection = raw_store(&path, test_master_key(), id).unwrap();
    FaultPoint::EntryInsert.arm(&connection).unwrap();
    assert!(store
        .write(
            &clock_signer(id, 1),
            &vor_core::vault::EntryPath::new("key".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &[entry.revision()].into(),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .and_then(StagedEntry::commit)
        .is_err());
    let entries = store.entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].revision(), entry.revision());
}

#[test]
fn membership_and_commit_archive_roll_back_together() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let id = group(3);
    let mut store = EntryStore::create(&path, id, test_master_key()).unwrap();
    let commit = vor_test_fixtures::membership_commit(id, 3201);
    store
        .initialize_member(
            vor_core::EpochId::new(0),
            &sealed(b"original state"),
            vor_test_fixtures::BASE_TIME.try_into().unwrap(),
            &generation(),
        )
        .unwrap();
    let connection = raw_store(&path, test_master_key(), id).unwrap();
    FaultPoint::CommitArchive.arm(&connection).unwrap();
    assert!(store
        .commit_membership(
            &sealed(b"new state"),
            crate::store::vault::Membership::Member {
                commit: &commit,
                roster: &[],
            },
            crate::store::vault::AddressMove::Keep {
                others: &std::collections::BTreeSet::new(),
            },
        )
        .is_err());
    assert_eq!(
        store.crypto_state().unwrap().unwrap(),
        crate::store::vault::CryptoState::Member {
            epoch: vor_core::EpochId::new(0),
            origin: crate::store::vault::MemberOrigin::Founded,
            sealed: sealed(b"original state")
        }
    );
    assert_eq!(
        store.membership_commit(vor_core::EpochId::new(1)).unwrap(),
        None
    );
    drop(store);
    let store = EntryStore::open(&path, id, test_master_key()).unwrap();
    assert_eq!(
        store.crypto_state().unwrap().unwrap(),
        crate::store::vault::CryptoState::Member {
            epoch: vor_core::EpochId::new(0),
            origin: crate::store::vault::MemberOrigin::Founded,
            sealed: sealed(b"original state")
        }
    );
}

#[test]
fn membership_archive_rejects_foreign_writes_and_misindexed_reads() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let id = group(4);
    let mut store = EntryStore::create(&path, id, test_master_key()).unwrap();
    store
        .initialize_member(
            vor_core::EpochId::new(0),
            &sealed(b"original"),
            vor_test_fixtures::BASE_TIME.try_into().unwrap(),
            &generation(),
        )
        .unwrap();
    let foreign = vor_test_fixtures::membership_commit(group(5), 3202);
    let commit = vor_test_fixtures::membership_commit(id, 3203);
    assert!(store
        .commit_membership(
            &sealed(b"new"),
            crate::store::vault::Membership::Member {
                commit: &foreign,
                roster: &[],
            },
            crate::store::vault::AddressMove::Keep {
                others: &std::collections::BTreeSet::new(),
            },
        )
        .is_err());
    assert_eq!(
        store.crypto_state().unwrap().unwrap(),
        crate::store::vault::CryptoState::Member {
            epoch: vor_core::EpochId::new(0),
            origin: crate::store::vault::MemberOrigin::Founded,
            sealed: sealed(b"original")
        }
    );
    store
        .commit_membership(
            &sealed(b"new"),
            crate::store::vault::Membership::Member {
                commit: &commit,
                roster: &[],
            },
            crate::store::vault::AddressMove::Keep {
                others: &std::collections::BTreeSet::new(),
            },
        )
        .unwrap();
    assert_eq!(
        store.membership_commit(vor_core::EpochId::new(1)).unwrap(),
        Some(commit)
    );
    let connection = raw_store(&path, test_master_key(), id).unwrap();
    connection
        .execute(
            "UPDATE membership_commits SET epoch = 2 WHERE epoch = 1",
            [],
        )
        .unwrap();
    drop(store);
    let store = EntryStore::open(&path, id, test_master_key()).unwrap();
    assert!(matches!(
        store.membership_commit(vor_core::EpochId::new(2)),
        Err(crate::store::StoreError::Corrupt {
            table: crate::store::Table::MembershipCommits,
            column: crate::store::Column::Epoch
        })
    ));
}

fn sealed(label: &[u8]) -> vor_crypto::SealedState {
    let mut bytes = vec![0; 32];
    bytes.extend_from_slice(label);
    vor_crypto::SealedState::from_bytes(bytes).unwrap()
}

/// A first address generation, for stores that never derive addresses.
fn generation() -> crate::store::vault::GenerationStart {
    crate::store::vault::GenerationStart::new(
        vor_crypto::addresses::AddressGeneration::from_parts(
            vor_core::EpochId::FIRST,
            vor_crypto::onion::EpochAddressSecret::from_bytes(&[7; 32]),
        ),
        std::collections::BTreeSet::new(),
        vor_core::UnixSeconds::new(vor_test_fixtures::BASE_TIME).unwrap(),
    )
}
