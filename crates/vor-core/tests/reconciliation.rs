use std::collections::BTreeSet;
use vor_core::vault::{EntryContent, EntryValue, EntryVersion, RevisionId, Selection, VaultView};

fn signer(id: u8) -> vor_core::version::DeviceSigner<'static> {
    vor_test_fixtures::clock_signer(vor_ids::GroupId::from_bytes([1; 32]), id)
}

#[test]
fn concurrent_versions_remain_a_conflict_in_every_order_until_a_successor_observes_them() {
    let operations: Vec<_> = (0..8)
        .map(|i| {
            vor_test_fixtures::clock::seal(
                vor_test_fixtures::clock::next(
                    &signer(i),
                    &vor_test_fixtures::clock::path("key"),
                    [],
                    None,
                )
                .unwrap(),
                vor_test_fixtures::clock::content(if i == 0 {
                    None
                } else {
                    Some(EntryValue::new(vec![i]).unwrap())
                }),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .unwrap()
        })
        .collect();
    for rotation in 0..8 {
        let input = operations.iter().cycle().skip(rotation).take(16);
        let view = VaultView::project(input, &std::collections::BTreeMap::default());
        assert_eq!(
            view.selection(&vor_test_fixtures::clock::path("key")),
            Some(Selection::Conflict)
        );
        assert_eq!(
            view.versions(&vor_test_fixtures::clock::path("key")).len(),
            8
        );
        assert!(view
            .versions(&vor_test_fixtures::clock::path("key"))
            .iter()
            .any(|v| v.version().content().value().is_none()));
    }
    // A successor that observed only part of the set leaves the rest concurrent.
    let partial = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &signer(9),
            &vor_test_fixtures::clock::path("key"),
            operations[..4].iter(),
            None,
        )
        .unwrap(),
        vor_core::vault::EntryContent::Value(EntryValue::new(b"partial".to_vec()).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let view = VaultView::project(
        operations.iter().chain([&partial]),
        &std::collections::BTreeMap::default(),
    );
    assert_eq!(
        view.selection(&vor_test_fixtures::clock::path("key")),
        Some(Selection::Conflict)
    );
    assert_eq!(
        view.versions(&vor_test_fixtures::clock::path("key")).len(),
        5
    );
    // A successor that observed every remaining version supersedes them all.
    let later = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &signer(9),
            &vor_test_fixtures::clock::path("key"),
            view.versions(&vor_test_fixtures::clock::path("key"))
                .iter()
                .map(vor_core::vault::SecretVersion::version),
            None,
        )
        .unwrap(),
        vor_core::vault::EntryContent::Tombstone,
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let view = VaultView::project(
        operations.iter().chain([&partial, &later]),
        &std::collections::BTreeMap::default(),
    );
    assert_eq!(
        view.selection(&vor_test_fixtures::clock::path("key")),
        Some(Selection::Single(later.revision()))
    );
}

#[test]
fn copied_clock_does_not_authenticate_a_modified_entry_value() {
    let signer = vor_test_fixtures::clock_signer(vor_ids::GroupId::from_bytes([97; 32]), 1);
    let entry = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &signer,
            &vor_test_fixtures::clock::path("secret"),
            [],
            None,
        )
        .unwrap(),
        vor_core::vault::EntryContent::Value(
            EntryValue::new(b"content binding test value".to_vec()).unwrap(),
        ),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let mut substituted = entry.sealed().encode();
    let position = substituted.len() - 64 - 1;
    substituted[position] ^= 1;
    assert!(
        vor_core::vault::SealedVersion::decode(&substituted).is_err(),
        "a copied clock authenticated substituted entry content"
    );
}

#[test]
fn equal_clock_variants_remain_a_conflict() {
    let signer = vor_test_fixtures::clock_signer(vor_ids::GroupId::from_bytes([97; 32]), 1);
    let clock = vor_test_fixtures::clock::next(
        &signer,
        &vor_test_fixtures::clock::path("secret"),
        [],
        None,
    )
    .unwrap();
    let left = vor_test_fixtures::clock::seal(
        clock.clone(),
        vor_core::vault::EntryContent::Value(EntryValue::new(vec![7]).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let right = vor_test_fixtures::clock::seal(
        clock,
        vor_core::vault::EntryContent::Value(EntryValue::new(vec![9]).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    for order in [[&left, &right], [&right, &left]] {
        let view = VaultView::project(order, &std::collections::BTreeMap::default());
        assert_eq!(
            view.selection(&vor_test_fixtures::clock::path("secret")),
            Some(Selection::Conflict)
        );
        assert_eq!(
            view.versions(&vor_test_fixtures::clock::path("secret"))
                .len(),
            2
        );
    }
}

fn first_version(id: u8, content: EntryContent) -> EntryVersion {
    vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &signer(id),
            &vor_test_fixtures::clock::path("key"),
            [],
            None,
        )
        .unwrap(),
        content,
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap()
}

/// What concurrent versions show depends only on their revisions and on
/// which of them hold equal content, so a reader that compares something
/// equivalent to content, such as whether each is a deletion when at most
/// one holds a value, selects exactly as the projection does.
#[test]
fn selection_among_contents_matches_the_projection() {
    let candidates = [
        value(b"same"),
        value(b"same"),
        value(b"other"),
        EntryContent::Tombstone,
        EntryContent::Tombstone,
    ];
    for mask in 1u8..32 {
        let versions: Vec<_> = (0u8..5)
            .filter(|index| mask & (1 << index) != 0)
            .map(|index| first_version(index + 1, candidates[usize::from(index)].clone()))
            .collect();
        let projected = selection_of(&versions.iter().collect::<Vec<_>>());
        let mut by_content: Vec<_> = versions
            .iter()
            .map(|version| (version.revision(), version.content()))
            .collect();
        by_content.reverse();
        assert_eq!(Selection::among(by_content), projected, "{mask:05b}");
        let values = versions
            .iter()
            .filter(|version| version.content().value().is_some())
            .count();
        if values <= 1 {
            let by_kind = versions.iter().map(|version| {
                (
                    version.revision(),
                    matches!(version.content(), EntryContent::Tombstone),
                )
            });
            assert_eq!(Selection::among(by_kind), projected, "{mask:05b} by kind");
        }
    }
    assert_eq!(Selection::among(Vec::<(RevisionId, bool)>::new()), None);
}

fn value(bytes: &[u8]) -> EntryContent {
    EntryContent::Value(EntryValue::new(bytes.to_vec()).unwrap())
}

fn selection_of(versions: &[&EntryVersion]) -> Option<Selection> {
    VaultView::project(
        versions.iter().copied(),
        &std::collections::BTreeMap::default(),
    )
    .selection(&vor_test_fixtures::clock::path("key"))
}

/// The shown revision and every agreeing revision.
fn agreeing(selection: Option<Selection>) -> (RevisionId, BTreeSet<RevisionId>) {
    let Some(Selection::Agreed(agreed)) = selection else {
        panic!("expected agreeing versions, got {selection:?}");
    };
    (agreed.shown(), agreed.revisions().collect())
}

#[test]
fn concurrent_versions_holding_one_value_agree_and_show_the_lowest_revision() {
    let versions: Vec<_> = (0..3).map(|id| first_version(id, value(b"same"))).collect();
    let revisions: BTreeSet<_> = versions.iter().map(EntryVersion::revision).collect();
    for rotation in 0..3 {
        let order: Vec<_> = versions.iter().cycle().skip(rotation).take(3).collect();
        let (shown, agreed) = agreeing(selection_of(&order));
        assert_eq!(agreed, revisions);
        assert_eq!(Some(&shown), revisions.first());
    }
    let Some(Selection::Agreed(agreed)) = selection_of(&versions.iter().collect::<Vec<_>>()) else {
        panic!("agreeing versions");
    };
    assert_eq!(agreed.count(), 3);
}

#[test]
fn concurrent_deletions_agree() {
    let left = first_version(1, EntryContent::Tombstone);
    let right = first_version(2, EntryContent::Tombstone);
    let (_, agreed) = agreeing(selection_of(&[&left, &right]));
    assert_eq!(agreed, [left.revision(), right.revision()].into());
}

#[test]
fn concurrent_versions_differing_in_any_one_stay_a_conflict() {
    let same = [
        first_version(1, value(b"same")),
        first_version(2, value(b"same")),
    ];
    for other in [value(b"other"), value(b"same "), EntryContent::Tombstone] {
        let different = first_version(3, other);
        assert_eq!(
            selection_of(&[&same[0], &same[1], &different]),
            Some(Selection::Conflict)
        );
    }
    let deleted = first_version(4, EntryContent::Tombstone);
    assert_eq!(
        selection_of(&[&same[0], &deleted]),
        Some(Selection::Conflict)
    );
}

#[test]
fn a_write_supersedes_agreeing_versions_only_when_it_names_every_one() {
    let left = first_version(1, value(b"same"));
    let right = first_version(2, value(b"same"));
    let key = vor_test_fixtures::clock::path("key");
    let view = VaultView::project([&left, &right], &std::collections::BTreeMap::default());
    let (shown, all) = agreeing(view.selection(&key));
    assert_eq!(
        view.check_revisions(&key, &[shown].into()),
        Err(vor_core::vault::VaultError::Conflict),
        "a review of the shown version alone is stale"
    );
    view.check_revisions(&key, &all).unwrap();
    let later = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            &signer(3),
            &key,
            view.versions(&key)
                .iter()
                .map(vor_core::vault::SecretVersion::version),
            None,
        )
        .unwrap(),
        value(b"later"),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    assert_eq!(
        selection_of(&[&left, &right, &later]),
        Some(Selection::Single(later.revision()))
    );
    // A successor that observed only one of them agrees with the other.
    let partial = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(&signer(4), &key, [&left], None).unwrap(),
        value(b"same"),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let (_, remaining) = agreeing(selection_of(&[&left, &right, &partial]));
    assert_eq!(remaining, [right.revision(), partial.revision()].into());
}
