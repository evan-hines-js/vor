//! A version's stored `present` flag always matches the verified version
//! it came from, so a listing opens no version where the flag decides; and
//! this device's erasures settle versions here alone, as the owner's
//! prune records settle them everywhere.
use crate::directory::{list, EntryKind};
use crate::store::vault::{EntryStore, Held, Kept, Merged, Standing, DECODED};
use crate::store::{Column, StoreError, Table};
use rusqlite::params;
use std::collections::BTreeSet;
use vor_core::{
    prune::{InventoryId, PruneRecord},
    vault::{
        AccessLevel, Arrival, EntryContent, EntryPath, EntryValue, EntryVersion, MemberAccess,
        RevisionId, Selection,
    },
    version::{DeviceSigner, WriteSequence, WriteSigner},
};
use vor_test_fixtures::{clock_signer, faults::raw_store, group, test_master_key};

const GROUP: u8 = 8;

fn key(name: &str) -> EntryPath {
    vor_test_fixtures::clock::path(name)
}

fn value(byte: u8) -> EntryContent {
    EntryContent::Value(EntryValue::new(vec![byte]).unwrap())
}

/// `writer`'s version of `name` holding `content`, replacing `reviewed`,
/// after it last wrote at `written`.
fn version(
    writer: &DeviceSigner<'_>,
    name: &str,
    reviewed: &[&EntryVersion],
    written: u64,
    content: EntryContent,
) -> EntryVersion {
    let clock = vor_test_fixtures::clock::next(
        writer,
        &key(name),
        reviewed.iter().copied(),
        WriteSequence::new(written),
    )
    .unwrap();
    vor_test_fixtures::clock::seal(clock, content, vor_core::time::UnixSeconds::EPOCH).unwrap()
}

fn merge(store: &mut EntryStore, entry: &EntryVersion) -> Merged {
    let scoped = store
        .this_vaults(entry.sealed(), entry.clock().authority())
        .unwrap();
    let (merged, change) = store
        .merge(
            crate::store::vault::Ingest::Read(entry),
            Arrival::WhileMember,
            scoped,
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap();
    change.commit().unwrap();
    merged
}

fn decoded() -> usize {
    DECODED.with(std::cell::Cell::take)
}

fn erase(store: &mut EntryStore, name: &str, revisions: &BTreeSet<RevisionId>) {
    let change = store
        .change_history(&key(name), vor_core::time::UnixSeconds::EPOCH)
        .unwrap();
    change.erase(revisions).unwrap();
    change.commit().unwrap();
}

fn kept(store: &EntryStore, name: &str) -> BTreeSet<RevisionId> {
    store
        .history(&key(name))
        .unwrap()
        .0
        .iter()
        .map(EntryVersion::revision)
        .collect()
}

fn settled(store: &EntryStore, revision: RevisionId) -> bool {
    store.contains(InventoryId::Version(revision)).unwrap()
}

/// The present flag is written from each verified version as it is
/// stored, tombstones and concurrent versions included, and survives
/// reopening; a row whose flag disagrees with its seal is corrupt.
#[test]
fn the_present_flag_is_the_verified_versions_content() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let mut store = EntryStore::create(&path, group(GROUP), test_master_key()).unwrap();
    let (a, b) = (clock_signer(group(GROUP), 1), clock_signer(group(GROUP), 2));
    let first = version(&a, "k", &[], 0, value(1));
    let deleted = version(&b, "k", &[&first], 0, EntryContent::Tombstone);
    let concurrent = version(&a, "k", &[&first], 1, value(2));
    for entry in [&first, &deleted, &concurrent] {
        assert_eq!(merge(&mut store, entry), Merged::Stored);
    }
    drop(store);
    let store = EntryStore::open(&path, group(GROUP), test_master_key()).unwrap();
    let rows = store.current_rows().unwrap();
    let held: Vec<_> = rows.iter().map(|row| (row.revision, row.held)).collect();
    let mut expected = vec![
        (deleted.revision(), Held::Deletion(Kept::Undecided)),
        (concurrent.revision(), Held::Value),
    ];
    expected.sort_by_key(|(revision, _)| *revision);
    assert_eq!(held, expected);
    for entry in [&first, &deleted, &concurrent] {
        let reloaded = store.entry(entry.revision()).unwrap().unwrap();
        assert_eq!(reloaded.content(), entry.content());
    }
    let raw = raw_store(&path, test_master_key(), group(GROUP)).unwrap();
    for entry in [&first, &deleted] {
        raw.execute(
            "UPDATE entries SET present = 1 - present WHERE revision = ?1",
            params![entry.revision().as_bytes().as_slice()],
        )
        .unwrap();
        assert!(
            matches!(
                store.entry(entry.revision()),
                Err(StoreError::Corrupt {
                    table: Table::Entries,
                    column: Column::Present
                })
            ),
            "a flipped present flag was read as a version"
        );
    }
    assert!(
        raw.execute(
            "UPDATE entries SET history_kept = 1 WHERE revision = ?1",
            params![concurrent.revision().as_bytes().as_slice()],
        )
        .is_err(),
        "a value's row kept a deletion's history"
    );
}

/// A listing opens nothing where at most one current version of a key
/// holds a value: single values, deletions, agreeing deletions and a value
/// against a deletion. Only a key with two current values opens them.
#[test]
fn a_listing_opens_only_keys_with_two_current_values() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(GROUP),
        test_master_key(),
    )
    .unwrap();
    let (a, b) = (clock_signer(group(GROUP), 1), clock_signer(group(GROUP), 2));
    let single = version(&a, "single", &[], 0, value(1));
    let gone = version(&a, "gone", &[], 1, EntryContent::Tombstone);
    let left = version(&a, "agreed", &[], 2, EntryContent::Tombstone);
    let right = version(&b, "agreed", &[], 0, EntryContent::Tombstone);
    let kept_value = version(&a, "conflict", &[], 3, value(4));
    let deletion = version(&b, "conflict", &[], 1, EntryContent::Tombstone);
    for entry in [&single, &gone, &left, &right, &kept_value, &deletion] {
        merge(&mut store, entry);
    }
    decoded();
    let listed = list(
        &store,
        a.device(),
        AccessLevel::Member(MemberAccess::Contributor),
    )
    .unwrap();
    assert_eq!(decoded(), 0, "the listing opened a version");
    let selection = |name: &str| {
        listed
            .iter()
            .find(|row| row.name() == &key(name))
            .unwrap()
            .selection()
    };
    assert_eq!(selection("single"), Selection::Single(single.revision()));
    assert_eq!(selection("gone"), Selection::Single(gone.revision()));
    assert!(matches!(selection("agreed"), Selection::Agreed(agreed) if agreed.count() == 2));
    assert_eq!(selection("conflict"), Selection::Conflict);
    let gone_row = listed
        .iter()
        .find(|row| row.name() == &key("gone"))
        .unwrap();
    assert!(gone_row
        .versions()
        .shown()
        .all(|version| version.kind() == EntryKind::Deleted));
    let same = [
        version(&a, "values", &[], 4, value(9)),
        version(&b, "values", &[], 2, value(9)),
    ];
    let differing = [
        version(&a, "differ", &[], 5, value(1)),
        version(&b, "differ", &[], 3, value(2)),
    ];
    for entry in same.iter().chain(&differing) {
        merge(&mut store, entry);
    }
    decoded();
    let listed = list(
        &store,
        a.device(),
        AccessLevel::Member(MemberAccess::Contributor),
    )
    .unwrap();
    assert_eq!(decoded(), 4, "only the two keys of two values open theirs");
    for row in &listed {
        assert_eq!(
            row.can_change(),
            matches!(row.name().as_str(), "single" | "gone"),
            "all current authors must participate, even agreeing or deleted versions"
        );
    }
    let selection = |name: &str| {
        listed
            .iter()
            .find(|row| row.name() == &key(name))
            .unwrap()
            .selection()
    };
    assert!(matches!(selection("values"), Selection::Agreed(_)));
    assert_eq!(selection("differ"), Selection::Conflict);
}

/// A deletion by another device is a notice until its history is kept;
/// this device's own deletion, and a deletion beside a value, never is.
#[test]
fn a_deletion_by_another_device_is_a_notice_until_its_history_is_kept() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(GROUP),
        test_master_key(),
    )
    .unwrap();
    let (me, other) = (clock_signer(group(GROUP), 1), clock_signer(group(GROUP), 2));
    let first = version(&me, "theirs", &[], 0, value(1));
    let deletion = version(&other, "theirs", &[&first], 0, EntryContent::Tombstone);
    let own = version(&me, "mine", &[], 1, EntryContent::Tombstone);
    for entry in [&first, &deletion, &own] {
        merge(&mut store, entry);
    }
    let notice = |store: &EntryStore, name: &str| {
        list(store, me.device(), AccessLevel::Admin)
            .unwrap()
            .into_iter()
            .find(|row| row.name() == &key(name))
            .unwrap()
            .notice()
    };
    assert_eq!(
        notice(&store, "theirs").map(|notice| notice.by()),
        Some(other.device())
    );
    assert_eq!(notice(&store, "mine"), None);
    let change = store
        .change_history(&key("theirs"), vor_core::time::UnixSeconds::EPOCH)
        .unwrap();
    change.keep_history().unwrap();
    change.commit().unwrap();
    assert_eq!(notice(&store, "theirs"), None);
    let again = version(&other, "theirs", &[&deletion], 1, EntryContent::Tombstone);
    merge(&mut store, &again);
    assert!(
        notice(&store, "theirs").is_some(),
        "a new deletion is a new notice"
    );
}

/// Erasing an entry leaves nothing of it here: every version is settled,
/// so sync never brings one back, and a version that only erased versions
/// name is erased as it arrives; a later version building on an erased one
/// is kept, and the erasure holds after reopening.
#[test]
fn an_erased_entry_stays_erased_here_and_later_versions_still_arrive() {
    let directory = vor_test_fixtures::vault_directory();
    let path = directory.path().join("vault.db");
    let mut store = EntryStore::create(&path, group(GROUP), test_master_key()).unwrap();
    let (a, b) = (clock_signer(group(GROUP), 1), clock_signer(group(GROUP), 2));
    let ancestor = version(&a, "k", &[], 0, value(0));
    let first = version(&a, "k", &[&ancestor], 1, value(1));
    let deleted = version(&b, "k", &[&first], 0, EntryContent::Tombstone);
    merge(&mut store, &first);
    merge(&mut store, &deleted);
    let change = store
        .change_history(&key("k"), vor_core::time::UnixSeconds::EPOCH)
        .unwrap();
    let standing = change.standing().unwrap();
    assert_eq!(standing.get(&first.revision()), Some(&Standing::Past));
    assert_eq!(standing.get(&deleted.revision()), Some(&Standing::Current));
    drop(change);
    erase(
        &mut store,
        "k",
        &[first.revision(), deleted.revision()].into(),
    );
    drop(store);
    let mut store = EntryStore::open(&path, group(GROUP), test_master_key()).unwrap();
    assert!(kept(&store, "k").is_empty());
    assert_eq!(store.current_rows().unwrap().len(), 0);
    for entry in [&first, &deleted] {
        assert!(settled(&store, entry.revision()));
        assert_eq!(merge(&mut store, entry), Merged::Pruned);
    }
    assert!(!settled(&store, ancestor.revision()));
    assert_eq!(merge(&mut store, &ancestor), Merged::Pruned);
    assert!(settled(&store, ancestor.revision()));
    assert!(kept(&store, "k").is_empty());
    assert_eq!(store.removals(&key("k")).unwrap().erased, 3);
    assert_eq!(store.removals(&key("k")).unwrap().by_owner, 0);
    let restored = version(&a, "k", &[&deleted], 2, value(2));
    assert_eq!(merge(&mut store, &restored), Merged::Stored);
    assert_eq!(kept(&store, "k"), [restored.revision()].into());
    let current: Vec<_> = store
        .current_rows()
        .unwrap()
        .iter()
        .map(|row| row.revision)
        .collect();
    assert_eq!(current, [restored.revision()]);
    assert!(store
        .rooted_revisions()
        .unwrap()
        .contains(&restored.revision()));
}

/// Erasing earlier versions keeps the current one current: the erased
/// versions keep superseding what they named.
#[test]
fn erased_earlier_versions_keep_superseding() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(GROUP),
        test_master_key(),
    )
    .unwrap();
    let a = clock_signer(group(GROUP), 1);
    let first = version(&a, "k", &[], 0, value(1));
    let second = version(&a, "k", &[&first], 1, value(2));
    let third = version(&a, "k", &[&second], 2, value(3));
    for entry in [&first, &second, &third] {
        merge(&mut store, entry);
    }
    erase(&mut store, "k", &[second.revision()].into());
    assert_eq!(
        kept(&store, "k"),
        [first.revision(), third.revision()].into()
    );
    let current: Vec<_> = store
        .current_rows()
        .unwrap()
        .iter()
        .map(|row| row.revision)
        .collect();
    assert_eq!(current, [third.revision()]);
}

/// The owner's prune and this device's erasure of one version agree: each
/// alone or both settle it, it never returns, and the history counts it
/// once, as the owner's.
#[test]
fn an_owner_prune_and_an_erasure_of_one_version_agree() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = EntryStore::create(
        &directory.path().join("vault.db"),
        group(GROUP),
        test_master_key(),
    )
    .unwrap();
    let a = clock_signer(group(GROUP), 1);
    let first = version(&a, "k", &[], 0, value(1));
    let second = version(&a, "k", &[&first], 1, value(2));
    merge(&mut store, &first);
    merge(&mut store, &second);
    erase(&mut store, "k", &[first.revision()].into());
    for record in PruneRecord::sign(
        group(GROUP),
        vor_test_fixtures::clock::authority_key(),
        vor_test_fixtures::clock::authority_signing_key(),
        vor_test_fixtures::clock::entry_id(group(GROUP), &key("k")),
        &[(first.sealed(), vor_core::vault::Ending::Replaced)],
    )
    .unwrap()
    {
        assert!(store
            .apply_prune(
                &record,
                record.authority(),
                vor_core::time::UnixSeconds::EPOCH
            )
            .unwrap());
    }
    assert_eq!(merge(&mut store, &first), Merged::Pruned);
    let removals = store.removals(&key("k")).unwrap();
    assert_eq!((removals.by_owner, removals.erased), (1, 0));
    // A pruned version still current here stays until something replaces
    // it; erasing the entry erases it too.
    let lone = version(&a, "lone", &[], 2, value(3));
    merge(&mut store, &lone);
    for record in PruneRecord::sign(
        group(GROUP),
        vor_test_fixtures::clock::authority_key(),
        vor_test_fixtures::clock::authority_signing_key(),
        vor_test_fixtures::clock::entry_id(group(GROUP), &key("lone")),
        &[(lone.sealed(), vor_core::vault::Ending::Replaced)],
    )
    .unwrap()
    {
        store
            .apply_prune(
                &record,
                record.authority(),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .unwrap();
    }
    assert_eq!(kept(&store, "lone"), [lone.revision()].into());
    erase(&mut store, "lone", &[lone.revision()].into());
    assert!(kept(&store, "lone").is_empty());
    assert_eq!(merge(&mut store, &lone), Merged::Pruned);
    let removals = store.removals(&key("lone")).unwrap();
    assert_eq!((removals.by_owner, removals.erased), (1, 0));
}

/// A device that erased a version holds it for agreement, as its answer to
/// a query of that version says: its inventory summary stays equal to a
/// holder's, so their Syncs skip per-entry negotiation, and a device
/// missing a version still differs.
#[test]
fn an_erasure_keeps_inventory_summaries_equal() {
    let directory = vor_test_fixtures::vault_directory();
    let store = |name: &str| {
        EntryStore::create(
            &directory.path().join(name),
            group(GROUP),
            test_master_key(),
        )
        .unwrap()
    };
    let (mut holder, mut eraser, mut behind) = (store("holder"), store("eraser"), store("behind"));
    let a = clock_signer(group(GROUP), 1);
    let first = version(&a, "k", &[], 0, value(1));
    let second = version(&a, "k", &[&first], 1, value(2));
    let third = version(&a, "k", &[&second], 2, value(3));
    for entry in [&first, &second, &third] {
        merge(&mut holder, entry);
        merge(&mut eraser, entry);
    }
    for entry in [&first, &second] {
        merge(&mut behind, entry);
    }
    assert_eq!(
        eraser.inventory_summary().unwrap(),
        holder.inventory_summary().unwrap()
    );
    erase(&mut eraser, "k", &[second.revision()].into());
    assert!(settled(&eraser, second.revision()));
    assert_eq!(
        eraser.inventory_summary().unwrap(),
        holder.inventory_summary().unwrap()
    );
    assert_ne!(
        behind.inventory_summary().unwrap(),
        holder.inventory_summary().unwrap()
    );
}

/// The owner's records closing `name` with `closed` as its closing
/// versions and `replaced` as its earlier ones, applied to `store`.
fn close(store: &mut EntryStore, name: &str, replaced: &[&EntryVersion], closed: &[&EntryVersion]) {
    use vor_core::vault::Ending;
    let versions: Vec<_> = replaced
        .iter()
        .map(|version| (version.sealed(), Ending::Replaced))
        .chain(
            closed
                .iter()
                .map(|version| (version.sealed(), Ending::Closed)),
        )
        .collect();
    for record in PruneRecord::sign(
        group(GROUP),
        vor_test_fixtures::clock::authority_key(),
        vor_test_fixtures::clock::authority_signing_key(),
        vor_test_fixtures::clock::entry_id(group(GROUP), &key(name)),
        &versions,
    )
    .unwrap()
    {
        store
            .apply_prune(
                &record,
                record.authority(),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .unwrap();
    }
}

fn store(directory: &vor_test_fixtures::TemporaryStorageDir, name: &str) -> EntryStore {
    EntryStore::create(
        &directory.path().join(name),
        group(GROUP),
        test_master_key(),
    )
    .unwrap()
}

/// A deletion the owner closes leaves with its entry, current as it is,
/// and neither it nor the value it replaced comes back from a lagging
/// peer; a device that never saw the deletion, holding the old value as
/// current, drops it too, since the closing record names what the
/// deletion replaced.
#[test]
fn a_closed_deletion_leaves_and_never_comes_back() {
    let directory = vor_test_fixtures::vault_directory();
    let a = clock_signer(group(GROUP), 1);
    let first = version(&a, "k", &[], 0, value(1));
    let deleted = version(&a, "k", &[&first], 1, EntryContent::Tombstone);

    let mut holder = store(&directory, "holder.db");
    merge(&mut holder, &first);
    merge(&mut holder, &deleted);
    close(&mut holder, "k", &[&first], &[&deleted]);
    assert!(kept(&holder, "k").is_empty());
    assert_eq!(merge(&mut holder, &deleted), Merged::Pruned);
    assert_eq!(merge(&mut holder, &first), Merged::Pruned);
    assert!(kept(&holder, "k").is_empty());

    let mut lagging = store(&directory, "lagging.db");
    merge(&mut lagging, &first);
    close(&mut lagging, "k", &[&first], &[&deleted]);
    assert!(kept(&lagging, "k").is_empty());
    assert_eq!(merge(&mut lagging, &deleted), Merged::Pruned);
    assert!(kept(&lagging, "k").is_empty());
}

/// A closing record over a version this device holds as a value, which an
/// honest owner never signs, leaves the value shown: no device shows less
/// than it can prove.
#[test]
fn a_closing_prune_of_a_value_is_kept_off_a_reader() {
    let directory = vor_test_fixtures::vault_directory();
    let a = clock_signer(group(GROUP), 1);
    let only = version(&a, "k", &[], 0, value(1));
    let mut reader = store(&directory, "reader.db");
    merge(&mut reader, &only);
    close(&mut reader, "k", &[], &[&only]);
    assert_eq!(kept(&reader, "k"), [only.revision()].into());
    assert_eq!(
        reader.current_revisions(&key("k")).unwrap(),
        [only.revision()].into()
    );
}
