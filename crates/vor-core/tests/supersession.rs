//! A version supersedes what it names and, through them, everything reachable. Versions its
//! writer did not review stay visible, and one writer cannot multiply
//! versions of a key.
use vor_core::{
    vault::{EntryValue, EntryVersion, VaultView},
    version::{DeviceSigner, WriteSigner},
};
use vor_ids::GroupId;

fn signer(id: u8) -> DeviceSigner<'static> {
    vor_test_fixtures::clock_signer(GroupId::from_bytes([1; 32]), id)
}

fn write(writer: &dyn WriteSigner, observed: &[&EntryVersion], byte: u8) -> EntryVersion {
    let clock = vor_test_fixtures::clock::next(
        writer,
        &vor_test_fixtures::clock::path("k"),
        observed.iter().copied(),
        None,
    )
    .unwrap();
    let entry = vor_test_fixtures::clock::seal(
        clock,
        vor_core::vault::EntryContent::Value(EntryValue::new(vec![byte]).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    vor_test_fixtures::clock::reopen(&entry)
}

fn current(all: &[&EntryVersion]) -> Vec<u8> {
    let view = VaultView::project(all.iter().copied(), &std::collections::BTreeMap::default());
    let mut values: Vec<_> = view
        .versions(&vor_test_fixtures::clock::path("k"))
        .iter()
        .map(|v| v.version().content().value().unwrap().as_bytes()[0])
        .collect();
    values.sort_unstable();
    values
}

#[test]
fn a_successor_keeps_an_equal_counter_sibling_it_never_observed() {
    let a = signer(7);
    let b = signer(8);
    let v1 = write(&a, &[], 1);
    let w = write(&b, &[&v1], 2);
    let v1b = write(&a, &[], 9);
    assert_ne!(v1.revision(), v1b.revision());
    assert_eq!(current(&[&v1, &v1b]), vec![1, 9]);
    for order in [[&v1b, &v1, &w], [&v1, &w, &v1b], [&w, &v1b, &v1]] {
        assert_eq!(
            current(&order),
            vec![2, 9],
            "B's write dropped A's unobserved sibling"
        );
    }
    let resolved = write(&b, &[&w, &v1b], 4);
    assert_eq!(current(&[&v1, &v1b, &w, &resolved]), vec![4]);
}

/// Every version nothing supersedes is shown and admitted in any order,
/// however many writers made one; only an author's own concurrent versions
/// are bounded.
#[test]
fn every_writers_concurrent_version_is_shown_and_only_an_author_is_bounded() {
    let writers: Vec<_> = (0..40).map(signer).collect();
    let versions: Vec<_> = writers
        .iter()
        .zip(0u8..)
        .map(|(writer, byte)| write(writer, &[], byte))
        .collect();
    for order in [
        versions.iter().collect::<Vec<_>>(),
        versions.iter().rev().collect(),
    ] {
        for (index, incoming) in order.iter().enumerate() {
            assert!(vor_test_fixtures::clock::displaced(
                order[..index].iter().copied(),
                incoming,
                &std::collections::BTreeMap::default()
            )
            .past()
            .is_empty());
        }
        assert_eq!(current(&order), (0..40).collect::<Vec<u8>>());
    }
    let mut held: Vec<_> = versions.iter().collect();
    let more: Vec<_> = (1..vor_core::vault::MAX_AUTHOR_VERSIONS)
        .map(|index| write(&writers[0], &[], 100 + u8::try_from(index).unwrap()))
        .collect();
    for version in &more {
        assert!(vor_test_fixtures::clock::displaced(
            held.iter().copied(),
            version,
            &std::collections::BTreeMap::default()
        )
        .past()
        .is_empty());
        held.push(version);
    }
    let flood = write(&writers[0], &[], 200);
    let highest = more
        .iter()
        .chain([&versions[0], &flood])
        .map(EntryVersion::revision)
        .max()
        .unwrap();
    assert_eq!(
        vor_test_fixtures::clock::displaced(
            held.iter().copied(),
            &flood,
            &std::collections::BTreeMap::default()
        )
        .into_past(),
        [highest].into()
    );
}

/// However an author's concurrent versions of a key arrive, a replica keeps
/// the same `MAX_AUTHOR_VERSIONS` of them: the lowest revisions.
#[test]
fn an_author_past_the_cap_keeps_its_lowest_revisions_in_any_order() {
    let author = signer(7);
    let versions: Vec<_> = (0..12).map(|byte| write(&author, &[], byte)).collect();
    let mut lowest: Vec<_> = versions.iter().map(EntryVersion::revision).collect();
    lowest.sort();
    lowest.truncate(vor_core::vault::MAX_AUTHOR_VERSIONS);
    for order in [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        [11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
        [2, 0, 11, 3, 9, 1, 10, 4, 8, 5, 7, 6],
    ] {
        let mut held: Vec<&EntryVersion> = Vec::new();
        for index in order {
            let incoming = &versions[index];
            let displaced = vor_test_fixtures::clock::displaced(
                held.iter().copied(),
                incoming,
                &std::collections::BTreeMap::default(),
            )
            .into_past();
            held.push(incoming);
            held.retain(|version| !displaced.contains(&version.revision()));
        }
        let mut kept: Vec<_> = held.iter().map(|version| version.revision()).collect();
        kept.sort();
        assert_eq!(kept, lowest, "order {order:?}");
    }
}

/// A version written by `writer` after it last used write sequence `written`.
fn write_after(
    writer: &dyn WriteSigner,
    observed: &[&EntryVersion],
    written: u64,
    byte: u8,
) -> EntryVersion {
    let clock = vor_test_fixtures::clock::next(
        writer,
        &vor_test_fixtures::clock::path("k"),
        observed.iter().copied(),
        vor_core::version::WriteSequence::new(written),
    )
    .unwrap();
    let entry = vor_test_fixtures::clock::seal(
        clock,
        vor_core::vault::EntryContent::Value(EntryValue::new(vec![byte]).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    vor_test_fixtures::clock::reopen(&entry)
}

/// Two copies of one device share its write sequence. Both at 10, the
/// original writes #11; the copy writes #11 and then #12 without seeing the
/// original's #11. Every version stays shown until a write names it.
#[test]
fn a_copys_later_write_keeps_the_twin_version_it_never_reviewed() {
    let device = signer(7);
    let base = write_after(&device, &[], 9, 1);
    let original = write_after(&device, &[&base], 10, 2);
    let copy = write_after(&device, &[&base], 10, 3);
    let later = write_after(&device, &[&copy], 11, 4);
    for order in [
        [&base, &original, &copy, &later],
        [&later, &copy, &original, &base],
        [&original, &later, &base, &copy],
    ] {
        assert_eq!(current(&order), vec![2, 4], "the copy hid its twin's #11");
    }
    let reviewed = write_after(&device, &[&original, &later], 12, 5);
    assert_eq!(current(&[&original, &later, &reviewed]), vec![5]);
}

/// A device restored from an older backup writes at sequences its original
/// already used. Neither the restored write nor anything the original wrote
/// after the backup hides the other.
#[test]
fn a_restored_backup_and_its_original_keep_each_others_unreviewed_writes() {
    let device = signer(7);
    let backup = write_after(&device, &[], 9, 1);
    let mut original = backup.clone();
    for (written, byte) in (10..45).zip(10u8..) {
        original = write_after(&device, &[&original], written, byte);
    }
    let restored = write_after(&device, &[&backup], 10, 99);
    let last = original.content().value().unwrap().as_bytes()[0];
    assert_eq!(current(&[&backup, &original, &restored]), vec![last, 99]);
}
