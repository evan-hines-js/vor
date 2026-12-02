use std::collections::BTreeSet;
use vor_core::vault::EntryValue;
use vor_core::vault::{EntryVersion, VaultView};

fn writer(id: u8) -> &'static vor_core::version::DeviceSigner<'static> {
    Box::leak(Box::new(vor_test_fixtures::clock_signer(
        vor_ids::GroupId::from_bytes([1; 32]),
        id,
    )))
}
fn initial_clock(name: &str) -> vor_test_fixtures::clock::Draft<'static> {
    vor_test_fixtures::clock::next(writer(1), &vor_test_fixtures::clock::path(name), [], None)
        .unwrap()
}

/// Skipping signature checks needs the seal this device's store made when it
/// verified that exact encoding; other bytes, another revision, or another
/// vault's key do not reload.
#[test]
fn only_sealed_verified_encodings_reload_without_signature_checks() {
    use vor_core::vault::{EntryKey, RevisionId, VaultError};
    let key = |byte| {
        EntryKey::derive(
            vor_test_fixtures::test_master_key(),
            vor_ids::GroupId::from_bytes([byte; 32]),
        )
        .unwrap()
    };
    let entry = vor_test_fixtures::clock::seal(
        initial_clock("entry"),
        vor_core::vault::EntryContent::Value(EntryValue::new(b"sealed".to_vec()).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let sealed = key(1).seal(entry.sealed());
    let plaintext = entry.sealed().encode();
    assert!(!sealed
        .windows(plaintext.len())
        .any(|window| window == plaintext.as_slice()));
    let reloaded =
        vor_core::vault::SealedVersion::reload(&key(1).open(entry.revision(), &sealed).unwrap())
            .unwrap();
    assert_eq!(reloaded.revision(), entry.revision());
    assert_eq!(
        vor_test_fixtures::clock::open(reloaded).content(),
        entry.content()
    );
    assert_eq!(
        key(2).open(entry.revision(), &sealed).err(),
        Some(VaultError::SealMismatch)
    );
    assert_eq!(
        key(1).open(RevisionId::from_bytes([0; 32]), &sealed).err(),
        Some(VaultError::SealMismatch)
    );
    let mut forged = sealed.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(
        key(1).open(entry.revision(), &forged).err(),
        Some(VaultError::SealMismatch)
    );
}

#[test]
fn offline_edits_and_deletion_need_manual_reconciliation() {
    let initial = vor_test_fixtures::clock::seal(
        initial_clock("entry"),
        vor_core::vault::EntryContent::Value(EntryValue::new(b"old".to_vec()).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let update = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            writer(1),
            &vor_test_fixtures::clock::path("entry"),
            [&initial],
            None,
        )
        .unwrap(),
        vor_core::vault::EntryContent::Value(EntryValue::new(b"new".to_vec()).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let delete = vor_test_fixtures::clock::seal(
        vor_test_fixtures::clock::next(
            writer(2),
            &vor_test_fixtures::clock::path("entry"),
            [&initial],
            None,
        )
        .unwrap(),
        vor_core::vault::EntryContent::Tombstone,
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    for operations in [
        [&initial, &update, &delete],
        [&delete, &update, &initial],
        [&update, &initial, &delete],
    ] {
        let view = VaultView::project(operations, &std::collections::BTreeMap::default());
        assert_eq!(
            view.versions(&vor_test_fixtures::clock::path("entry"))
                .len(),
            2
        );
        assert!(view
            .check_revisions(
                &vor_test_fixtures::clock::path("entry"),
                &[update.revision()].into()
            )
            .is_err());
        assert!(view
            .check_revisions(
                &vor_test_fixtures::clock::path("entry"),
                &[update.revision(), delete.revision()].into()
            )
            .is_ok());
        let clock = vor_test_fixtures::clock::next(
            writer(1),
            &vor_test_fixtures::clock::path("entry"),
            view.versions(&vor_test_fixtures::clock::path("entry"))
                .iter()
                .map(vor_core::vault::SecretVersion::version),
            None,
        )
        .unwrap();
        let resolved = vor_test_fixtures::clock::seal(
            clock,
            vor_core::vault::EntryContent::Value(EntryValue::new(b"chosen".to_vec()).unwrap()),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap();
        let view = VaultView::project(
            [&resolved, &initial, &delete, &update, &resolved],
            &std::collections::BTreeMap::default(),
        );
        assert_eq!(
            view.versions(&vor_test_fixtures::clock::path("entry"))
                .len(),
            1
        );
        assert_eq!(
            view.versions(&vor_test_fixtures::clock::path("entry"))[0]
                .version()
                .content()
                .value()
                .map(EntryValue::as_bytes),
            Some(b"chosen".as_slice())
        );
    }
}

#[test]
fn reused_writer_counter_cannot_silently_select_a_value() {
    let a = vor_test_fixtures::clock::seal(
        initial_clock("entry"),
        vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let b = vor_test_fixtures::clock::seal(
        initial_clock("entry"),
        vor_core::vault::EntryContent::Value(EntryValue::new(vec![2]).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    for order in [[&a, &b], [&b, &a]] {
        assert_eq!(
            VaultView::project(order, &std::collections::BTreeMap::default())
                .selection(&vor_test_fixtures::clock::path("entry")),
            Some(vor_core::vault::Selection::Conflict)
        );
    }
}

#[test]
fn codec_is_bounded_canonical_and_redacted() {
    let operation = vor_test_fixtures::clock::seal(
        initial_clock("private/name"),
        vor_core::vault::EntryContent::Value(EntryValue::new(b"sensitive".to_vec()).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let bytes = operation.sealed().encode();
    let decoded = vor_core::vault::SealedVersion::decode(&bytes).unwrap();
    assert_eq!(decoded.revision(), operation.revision());
    assert!(!format!("{decoded:?}").contains("sensitive"));
    assert!(!format!("{decoded:?}").contains("private"));
    for plaintext in [b"sensitive".as_slice(), b"private/name".as_slice()] {
        assert!(
            !bytes
                .windows(plaintext.len())
                .any(|window| window == plaintext),
            "a sealed version shows its name or value"
        );
    }
    for len in 0..bytes.len() {
        assert!(vor_core::vault::SealedVersion::decode(&bytes[..len]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(vor_core::vault::SealedVersion::decode(&trailing).is_err());
    assert!(EntryValue::new(vec![0; vor_core::vault::MAX_VALUE_BYTES]).is_ok());
    assert_eq!(
        EntryValue::new(vec![0; vor_core::vault::MAX_VALUE_BYTES + 1]),
        Err(vor_core::vault::VaultError::ValueTooLarge)
    );
    // Format tag, scope, and an empty past, then the author's own writer and
    // grant precede its counter.
    let counter = 1 + 96 + 1 + 33 + 64;
    let mut zero_count = bytes.clone();
    assert_eq!(zero_count[counter..counter + 8], 1u64.to_le_bytes());
    zero_count[counter..counter + 8].fill(0);
    assert!(vor_core::vault::SealedVersion::decode(&zero_count).is_err());
}

proptest::proptest! {
    #[test]
    fn replicas_converge_under_reordering_duplicates_and_offline_edits(
        edits in proptest::collection::vec((0usize..3, 0usize..40, proptest::bool::ANY), 1..40),
        shuffle in proptest::collection::vec(proptest::num::u64::ANY, 40),
    ) {
        let mut operations: Vec<EntryVersion> = Vec::new();
        let mut latest: [Option<usize>; 3] = [None; 3];
        for (index, (writer, observed, delete)) in edits.iter().enumerate() {
            let mut clocks = Vec::new();
            if let Some(last) = latest[*writer] { clocks.push(&operations[last]); }
            if index > 0 { clocks.push(&operations[observed % index]); }
            let clock = vor_test_fixtures::clock::next(self::writer(u8::try_from(*writer).expect("three generated writers")), &vor_test_fixtures::clock::path("entry"), clocks, None).unwrap();
            let op = if *delete { vor_test_fixtures::clock::seal(clock, vor_core::vault::EntryContent::Tombstone, vor_core::time::UnixSeconds::EPOCH) } else { vor_test_fixtures::clock::seal(clock, vor_core::vault::EntryContent::Value(EntryValue::new(vec![u8::try_from(index).expect("fewer than forty generated edits")]).unwrap()), vor_core::time::UnixSeconds::EPOCH) }.unwrap();
            operations.push(op);
            latest[*writer] = Some(index);
        }
        let left = VaultView::project(&operations, &std::collections::BTreeMap::default());
        let mut indices: Vec<_> = (0..operations.len()).collect();
        indices.sort_by_key(|i| shuffle[*i]);
        let right = VaultView::project(indices.into_iter().flat_map(|i| [&operations[i], &operations[i]]), &std::collections::BTreeMap::default());
        let revisions = |view: &VaultView<'_>| view.versions(&vor_test_fixtures::clock::path("entry")).iter().map(vor_core::vault::SecretVersion::revision).collect::<Vec<_>>();
        proptest::prop_assert_eq!(revisions(&left), revisions(&right));
        proptest::prop_assert_eq!(left.selection(&vor_test_fixtures::clock::path("entry")), right.selection(&vor_test_fixtures::clock::path("entry")));
        let mut expected: Vec<_> = operations.iter().filter(|a| !operations.iter().any(|b| b.clock().names(a.author(), &a.revision()))).map(EntryVersion::revision).collect();
        expected.sort(); expected.dedup();
        let contents: BTreeSet<_> = expected.iter().map(|revision| operations.iter().find(|op| op.revision() == *revision).map(|op| op.content().value().map(|value| value.as_bytes().to_vec()))).collect();
        match (left.selection(&vor_test_fixtures::clock::path("entry")), &expected[..]) {
            (Some(vor_core::vault::Selection::Single(shown)), [only]) => proptest::prop_assert_eq!(shown, *only),
            (Some(vor_core::vault::Selection::Agreed(agreed)), [first, _, ..]) => {
                proptest::prop_assert_eq!(contents.len(), 1);
                proptest::prop_assert_eq!(agreed.shown(), *first);
                proptest::prop_assert_eq!(agreed.revisions().collect::<Vec<_>>(), expected.clone());
            }
            (Some(vor_core::vault::Selection::Conflict), [_, _, ..]) => proptest::prop_assert!(contents.len() > 1),
            (selection, _) => proptest::prop_assert!(false, "{selection:?} for {} versions", expected.len()),
        }
        proptest::prop_assert_eq!(revisions(&left), expected);
    }
}

#[test]
fn a_typed_key_may_start_or_end_at_the_root_slash() {
    use vor_core::vault::{EntryPath, NameProblem, VaultError, MAX_SECRET_NAME_BYTES};
    for typed in [
        "Work/GitHub",
        "/Work/GitHub",
        "Work/GitHub/",
        "/Work/GitHub/",
    ] {
        assert_eq!(
            EntryPath::new(typed.into()).unwrap().as_str(),
            "Work/GitHub",
            "{typed}"
        );
    }
    for (invalid, problem) in [
        ("", NameProblem::Empty),
        ("/", NameProblem::Empty),
        ("//", NameProblem::Empty),
        ("//Work", NameProblem::EmptySegment),
        ("Work//GitHub", NameProblem::EmptySegment),
        ("Work/GitHub//", NameProblem::EmptySegment),
        ("/./x", NameProblem::DotSegment),
        ("x/../y", NameProblem::DotSegment),
    ] {
        assert_eq!(
            EntryPath::new(invalid.into()),
            Err(VaultError::InvalidName(problem)),
            "{invalid:?}"
        );
    }
    assert_eq!(
        EntryPath::new("x".repeat(MAX_SECRET_NAME_BYTES + 1)),
        Err(VaultError::InvalidName(NameProblem::TooLong))
    );
}

/// Characters that render as nothing or break a line, so two keys that look
/// identical would otherwise differ: every `Default_Ignorable_Code_Point` range,
/// bidirectional controls, and line and paragraph separators.
const LOOKALIKES: [&str; 24] = [
    "\u{00AD}",
    "\u{034F}",
    "\u{115F}",
    "\u{1160}",
    "\u{17B4}",
    "\u{180B}",
    "\u{180E}",
    "\u{180F}",
    "\u{2028}",
    "\u{2029}",
    "\u{2061}",
    "\u{2064}",
    "\u{2065}",
    "\u{3164}",
    "\u{FE00}",
    "\u{FE0F}",
    "\u{FFA0}",
    "\u{FFF0}",
    "\u{1BCA0}",
    "\u{1D173}",
    "\u{E0001}",
    "\u{E0041}",
    "\u{E0100}",
    "\u{E0FFF}",
];

/// Noncharacters render as nothing distinctive, so a key spelled with one
/// would look like a key spelled without it.
#[test]
fn a_key_refuses_every_noncharacter() {
    use vor_core::vault::{EntryPath, NameProblem, VaultError};
    let contiguous = (0xFDD0..=0xFDEF).filter_map(char::from_u32);
    let plane_ends = (0..=0x10_u32)
        .flat_map(|plane| [plane * 0x1_0000 + 0xFFFE, plane * 0x1_0000 + 0xFFFF])
        .filter_map(char::from_u32);
    for character in contiguous.chain(plane_ends) {
        assert_eq!(
            EntryPath::new(format!("Work/Git{character}Hub")),
            Err(VaultError::InvalidName(NameProblem::Hidden)),
            "U+{:04X}",
            u32::from(character)
        );
        assert!(vor_core::text::VisibleText::new(format!("a{character}")).is_err());
    }
    for neighbour in ['\u{FDCF}', '\u{FDF0}', '\u{1FFFD}'] {
        assert!(vor_core::text::VisibleText::new(format!("a{neighbour}")).is_ok());
    }
}

/// Two keys that render identically must be the same key, so invisible
/// formatting characters are refused and only NFC spellings are accepted.
#[test]
fn a_key_has_one_visible_spelling() {
    use vor_core::vault::{EntryPath, NameProblem, VaultError};
    let invisible = [
        '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}', '\u{200E}', '\u{200F}',
        '\u{061C}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}',
        '\u{2067}', '\u{2068}', '\u{2069}',
    ];
    for character in invisible {
        let typed = format!("Work/Git{character}Hub");
        assert_eq!(
            EntryPath::new(typed),
            Err(VaultError::InvalidName(NameProblem::Hidden)),
            "U+{:04X}",
            u32::from(character)
        );
    }
    assert_eq!(
        EntryPath::new("Cafe\u{301}".into()),
        Err(VaultError::InvalidName(NameProblem::Hidden))
    );
    for lookalike in LOOKALIKES {
        assert_eq!(
            EntryPath::new(format!("Work/Git{lookalike}Hub")),
            Err(VaultError::InvalidName(NameProblem::Hidden)),
            "{lookalike:?}"
        );
    }
    assert_eq!(
        EntryPath::new("Caf\u{E9}".into()).unwrap().as_str(),
        "Caf\u{E9}"
    );
    assert_eq!(
        EntryPath::new("Notes/日本語".into()).unwrap().as_str(),
        "Notes/日本語"
    );
}

#[test]
fn signed_entries_carry_only_the_canonical_key() {
    use vor_core::vault::{EntryPath, NameProblem, VaultError};
    for (name, problem) in [
        ("/entry", NameProblem::EmptySegment),
        ("entry/", NameProblem::EmptySegment),
        ("/", NameProblem::EmptySegment),
        ("", NameProblem::Empty),
    ] {
        assert_eq!(
            EntryPath::canonical(name.into()),
            Err(VaultError::InvalidName(problem)),
            "{name}"
        );
    }
    assert_eq!(
        EntryPath::canonical("entry".into()).unwrap().as_str(),
        "entry"
    );
}
