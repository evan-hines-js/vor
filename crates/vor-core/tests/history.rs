//! Every saved version stays in its key's history. A version supersedes
//! what it names and, through them, every version reachable from there; a
//! parent a device has not received yet never hides a version, and a
//! pruned version keeps superseding what it named.
use std::collections::BTreeMap;
use vor_core::{
    prune::PruneRecord,
    time::UnixSeconds,
    vault::{
        Ending, EntryContent, EntryValue, EntryVersion, History, Pruned, PrunedVersion, RevisionId,
        VaultView, MAX_AUTHOR_VERSIONS,
    },
    version::{DeviceSigner, WriteSequence, WriteSigner},
};
use vor_ids::GroupId;

const GROUP: GroupId = GroupId::from_bytes([1; 32]);

fn signer(id: u8) -> DeviceSigner<'static> {
    vor_test_fixtures::clock_signer(GROUP, id)
}

fn key() -> vor_core::vault::EntryPath {
    vor_test_fixtures::clock::path("k")
}

/// `writer`'s version of the key replacing `reviewed`, holding `byte`,
/// saved at `saved` seconds, after it last wrote at `written`.
fn write(
    writer: &dyn WriteSigner,
    reviewed: &[&EntryVersion],
    written: u64,
    byte: u8,
) -> EntryVersion {
    let clock = vor_test_fixtures::clock::next(
        writer,
        &key(),
        reviewed.iter().copied(),
        WriteSequence::new(written),
    )
    .unwrap();
    let entry = vor_test_fixtures::clock::seal(
        clock,
        EntryContent::Value(EntryValue::new(vec![byte]).unwrap()),
        UnixSeconds::new(1_000 + u64::from(byte)).unwrap(),
    )
    .unwrap();
    vor_test_fixtures::clock::reopen(&entry)
}

fn shown(versions: &[&EntryVersion], pruned: &Pruned) -> Vec<u8> {
    let view = VaultView::project(versions.iter().copied(), pruned);
    let mut values: Vec<_> = view
        .versions(&key())
        .iter()
        .map(|v| v.version().content().value().unwrap().as_bytes()[0])
        .collect();
    values.sort_unstable();
    values
}

fn none() -> Pruned {
    BTreeMap::new()
}

/// A chain of edits keeps every version, oldest first, each naming the one
/// it replaced; only the newest is current.
#[test]
fn every_edit_stays_in_history_in_order() {
    let a = signer(1);
    let first = write(&a, &[], 0, 1);
    let second = write(&a, &[&first], 1, 2);
    let third = write(&a, &[&second], 2, 3);
    for order in [
        [&first, &second, &third],
        [&third, &first, &second],
        [&second, &third, &first],
    ] {
        assert_eq!(shown(&order, &none()), [3]);
        let history = History::of(&key(), order, &none());
        let listed: Vec<_> = history
            .versions()
            .iter()
            .map(|version| version.version().revision())
            .collect();
        assert_eq!(
            listed,
            [first.revision(), second.revision(), third.revision()]
        );
        let current: Vec<_> = history
            .versions()
            .iter()
            .map(vor_core::vault::HistoryVersion::current)
            .collect();
        assert_eq!(current, [false, false, true]);
        assert_eq!(history.versions()[2].replaced(), [second.revision()]);
        assert_eq!(history.versions()[0].replaced(), []);
        assert_eq!(history.versions()[2].clock()[&a.device()], 3);
    }
}

/// "A supersedes B" is reachability: a version supersedes what its
/// ancestors replaced, without naming it.
#[test]
fn a_version_supersedes_everything_reachable_from_it() {
    let (a, b) = (signer(1), signer(2));
    let base = write(&a, &[], 0, 1);
    let edit = write(&b, &[&base], 0, 2);
    let later = write(&a, &[&edit], 1, 3);
    assert!(!later.clock().names(base.author(), &base.revision()));
    assert_eq!(shown(&[&base, &edit, &later], &none()), [3]);
    let history = History::of(&key(), [&base, &edit, &later], &none());
    let clock = history.versions()[2].clock();
    assert_eq!((clock[&a.device()], clock[&b.device()]), (2, 1));
}

/// A device holding a version whose parent has not arrived yet shows what
/// that parent replaced, since it cannot prove it superseded; once the
/// parent arrives the gap closes.
#[test]
fn a_missing_parent_never_hides_a_version() {
    let a = signer(1);
    let first = write(&a, &[], 0, 1);
    let second = write(&a, &[&first], 1, 2);
    let third = write(&a, &[&second], 2, 3);
    assert_eq!(shown(&[&first, &third], &none()), [1, 3]);
    let history = History::of(&key(), [&first, &third], &none());
    assert_eq!(history.versions()[1].missing(), [second.revision()]);
    assert_eq!(history.versions()[1].replaced(), []);
    assert_eq!(shown(&[&first, &third, &second], &none()), [3]);
}

/// A name that pairs a revision with another writer than the one that
/// signed it supersedes nothing.
#[test]
fn a_parent_named_under_the_wrong_writer_supersedes_nothing() {
    let (a, b) = (signer(1), signer(2));
    let theirs = write(&b, &[], 0, 1);
    let mine = write(&a, &[], 0, 2);
    let lying = write(&a, &[&mine], 1, 3);
    assert_eq!(shown(&[&theirs, &mine, &lying], &none()), [1, 3]);
}

/// A pruned version leaves its edges behind: what it replaced stays
/// superseded on a device that never received it.
#[test]
fn a_pruned_version_keeps_superseding_what_it_named() {
    let a = signer(1);
    let first = write(&a, &[], 0, 1);
    let second = write(&a, &[&first], 1, 2);
    let third = write(&a, &[&second], 2, 3);
    let pruned: Pruned = [(
        second.revision(),
        PrunedVersion::of(second.sealed(), Ending::Replaced),
    )]
    .into();
    assert_eq!(shown(&[&first, &third], &pruned), [3]);
    let history = History::of(&key(), [&first, &third], &pruned);
    assert_eq!(history.versions()[1].replaced(), [second.revision()]);
    assert_eq!(history.versions()[1].missing(), []);
    assert_eq!(history.versions()[1].clock()[&a.device()], 3);
}

/// Copies of one device each keep their own current version, up to
/// `MAX_AUTHOR_VERSIONS`; past it, the author keeps its lowest revisions
/// whatever order its versions arrive in.
#[test]
fn honest_copies_are_kept_and_only_a_flood_is_bounded() {
    let device = signer(7);
    let base = write(&device, &[], 0, 0);
    let copies: Vec<_> = (1..=u8::try_from(MAX_AUTHOR_VERSIONS).unwrap())
        .map(|byte| write(&device, &[&base], 1, byte))
        .collect();
    let mut held = vec![&base];
    for copy in &copies {
        assert!(
            vor_test_fixtures::clock::displaced(held.iter().copied(), copy, &none())
                .past()
                .is_empty()
        );
        held.push(copy);
    }
    let flood = write(&device, &[&base], 1, 200);
    let mut lowest: Vec<RevisionId> = copies
        .iter()
        .chain([&flood])
        .map(EntryVersion::revision)
        .collect();
    lowest.sort();
    let excess = lowest.split_off(MAX_AUTHOR_VERSIONS);
    assert_eq!(
        vor_test_fixtures::clock::displaced(held.iter().copied(), &flood, &none()).into_past(),
        excess.into_iter().collect()
    );
}

/// A prune record is the authority's alone: it round-trips, and any other
/// signer or any changed byte is refused.
#[test]
fn a_prune_record_verifies_only_under_its_authority() {
    let a = signer(1);
    let first = write(&a, &[], 0, 1);
    let second = write(&a, &[&first], 1, 2);
    let authority = vor_test_fixtures::clock::authority_signing_key();
    let device = vor_test_fixtures::clock::authority_key();
    let records = PruneRecord::sign(
        GROUP,
        device,
        authority,
        vor_test_fixtures::clock::entry_id(GROUP, &key()),
        &[(first.sealed(), Ending::Replaced)],
    )
    .unwrap();
    let [record] = records.as_slice() else {
        panic!("one record");
    };
    assert_eq!(PruneRecord::decode(&record.encode()).as_ref(), Ok(record));
    assert_eq!(
        record.pruned().get(&first.revision()),
        Some(&PrunedVersion::of(first.sealed(), Ending::Replaced))
    );
    let mut tampered = record.encode();
    let at = tampered.len() - 70;
    tampered[at] ^= 1;
    assert!(PruneRecord::decode(&tampered).is_err());
    let forged = PruneRecord::sign(
        GROUP,
        device,
        &ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
        vor_test_fixtures::clock::entry_id(GROUP, &key()),
        &[(second.sealed(), Ending::Replaced)],
    );
    assert!(forged.is_err());
}

/// A prune record signs how each version left: a closing deletion's
/// ending round-trips, and an ending that is neither kind is refused.
#[test]
fn a_prune_record_signs_each_versions_ending() {
    let a = signer(1);
    let first = write(&a, &[], 0, 1);
    let deleted = write(&a, &[&first], 1, 2);
    let records = PruneRecord::sign(
        GROUP,
        vor_test_fixtures::clock::authority_key(),
        vor_test_fixtures::clock::authority_signing_key(),
        vor_test_fixtures::clock::entry_id(GROUP, &key()),
        &[
            (first.sealed(), Ending::Replaced),
            (deleted.sealed(), Ending::Closed),
        ],
    )
    .unwrap();
    let [record] = records.as_slice() else {
        panic!("one record");
    };
    let decoded = PruneRecord::decode(&record.encode()).unwrap();
    assert_eq!(&decoded, record);
    assert_eq!(
        decoded.pruned()[&deleted.revision()].ending(),
        Ending::Closed
    );
    assert_eq!(
        decoded.pruned()[&first.revision()].ending(),
        Ending::Replaced
    );
    // The first version's ending follows its revision and writer.
    let mut invalid = record.encode();
    invalid[1 + 32 + 32 + 32 + 2 + 32 + 32] = 2;
    assert!(PruneRecord::decode(&invalid).is_err());
}
