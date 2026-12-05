//! One writer cannot multiply the current versions of a key: it keeps its
//! lowest revisions. Every writer's concurrent version is held, however many
//! writers there are.
use crate::store::vault::{EntryStore, Merged};
use vor_core::vault::{EntryValue, EntryVersion};
use vor_test_fixtures::{clock_signer, group, test_master_key};

fn version(writer: &vor_core::version::DeviceSigner<'_>, value: Vec<u8>) -> EntryVersion {
    let clock =
        vor_test_fixtures::clock::next(writer, &vor_test_fixtures::clock::path("k"), [], None)
            .unwrap();
    vor_test_fixtures::clock::seal(
        clock,
        vor_core::vault::EntryContent::Value(EntryValue::new(value).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap()
}

/// `entry` merged into `store` in its own committed transaction.
fn merge(store: &mut EntryStore, entry: &EntryVersion) -> Merged {
    let scoped = store
        .this_vaults(entry.sealed(), entry.clock().authority())
        .unwrap();
    let (merged, change) = store
        .merge(
            crate::store::vault::Ingest::Read(entry),
            vor_core::vault::Arrival::WhileMember,
            scoped,
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap();
    change.commit().unwrap();
    merged
}

fn current(store: &EntryStore) -> usize {
    store.entries().unwrap().len()
}

#[test]
fn equal_counter_variants_from_one_writer_are_bounded() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(3),
        test_master_key(),
    )
    .unwrap();
    let writer = clock_signer(group(3), 8);
    let variants: Vec<_> = (0..200u8)
        .map(|byte| version(&writer, vec![byte]))
        .collect();
    for variant in &variants[..vor_core::vault::MAX_AUTHOR_VERSIONS] {
        assert_eq!(merge(&mut store, variant), Merged::Stored);
    }
    for variant in &variants[vor_core::vault::MAX_AUTHOR_VERSIONS..] {
        assert_ne!(
            merge(&mut store, variant),
            Merged::Stored,
            "a variant past the bound joined"
        );
    }
    let mut lowest: Vec<_> = variants.iter().map(EntryVersion::revision).collect();
    lowest.sort();
    lowest.truncate(vor_core::vault::MAX_AUTHOR_VERSIONS);
    let mut kept: Vec<_> = store
        .entries()
        .unwrap()
        .iter()
        .map(EntryVersion::revision)
        .collect();
    kept.sort();
    assert_eq!(kept, lowest);
}

#[test]
fn every_writers_concurrent_version_is_held() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(4),
        test_master_key(),
    )
    .unwrap();
    for index in 0..64u8 {
        let entry = version(&clock_signer(group(4), index), vec![index]);
        merge(&mut store, &entry);
    }
    assert_eq!(current(&store), 64);
}
