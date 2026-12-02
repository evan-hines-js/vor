//! A version's clock names exactly the versions it replaced, under one
//! vault, key and authority, signed by its writer's granted key.
use std::collections::BTreeSet;
use vor_core::{
    vault::{EntryContent, EntryValue, EntryVersion, RevisionId, VaultError, VaultView},
    version::{ClockError, DeviceSigner, SignerContext, WriteSequence, WriteSigner, MAX_PARENTS},
};
use vor_test_fixtures::clock::path;

fn group() -> vor_ids::GroupId {
    vor_ids::GroupId::from_bytes([1; 32])
}

/// A version of `name` holding `value`, written by `signer` after reviewing
/// `reviewed`, at the sequence after `written`.
fn write(
    signer: &dyn WriteSigner,
    name: &str,
    reviewed: &[&EntryVersion],
    value: &[u8],
    written: Option<WriteSequence>,
) -> Result<EntryVersion, VaultError> {
    let draft =
        vor_test_fixtures::clock::next(signer, &path(name), reviewed.iter().copied(), written)?;
    vor_test_fixtures::clock::seal(
        draft,
        EntryContent::Value(EntryValue::new(value.to_vec()).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
}

/// A version of "entry" reviewing `reviewed`.
fn next(signer: &dyn WriteSigner, reviewed: &[&EntryVersion]) -> EntryVersion {
    write(signer, "entry", reviewed, b"value", None).unwrap()
}

fn writer(index: u8) -> DeviceSigner<'static> {
    vor_test_fixtures::clock_signer(group(), index)
}

/// The current versions among `versions`.
fn current(versions: &[&EntryVersion]) -> BTreeSet<RevisionId> {
    VaultView::project(
        versions.iter().copied(),
        &std::collections::BTreeMap::default(),
    )
    .versions(&path("entry"))
    .iter()
    .map(vor_core::vault::SecretVersion::revision)
    .collect()
}

#[test]
fn two_offline_laptops_conflict_until_a_manual_resolution() {
    let (a, b) = (writer(1), writer(2));
    let initial = next(&a, &[]);
    let left = next(&a, &[&initial]);
    let right = next(&b, &[&initial]);
    assert_eq!(
        current(&[&initial, &left, &right]),
        [left.revision(), right.revision()].into()
    );
    let resolved = next(&a, &[&left, &right]);
    assert_eq!(
        current(&[&initial, &left, &right, &resolved]),
        [resolved.revision()].into()
    );
}

/// A version names exactly the versions it reviewed, in any order, and
/// nothing they named; a writer's offline edit it never reviewed stays
/// shown.
#[test]
fn a_version_names_exactly_what_it_reviewed() {
    let (owner, member) = (
        vor_test_fixtures::clock::authority_signer(group()),
        writer(2),
    );
    let initial = next(&owner, &[]);
    let ancestor = next(&member, &[&initial]);
    let reviewed = next(&owner, &[&ancestor]);
    let offline = next(&member, &[&ancestor]);
    let resolved = next(&owner, &[&reviewed]);
    let parents: Vec<_> = resolved.clock().parents().collect();
    assert_eq!(parents, [(reviewed.revision(), owner.device())]);
    let all = [&initial, &ancestor, &reviewed, &offline, &resolved];
    assert_eq!(
        current(&all),
        [offline.revision(), resolved.revision()].into()
    );
    let both = next(&member, &[&resolved, &offline]);
    let reversed = next(&member, &[&offline, &resolved]);
    assert_eq!(both.sealed().encode(), reversed.sealed().encode());
    assert_eq!(
        current(&[&initial, &ancestor, &reviewed, &offline, &resolved, &both]),
        [both.revision()].into()
    );
}

/// One vault's versions are never reviewed under another vault, key, or
/// authority.
#[test]
fn versions_belong_to_one_vault_and_key() {
    let a = writer(1);
    let initial = next(&a, &[]);
    assert_eq!(
        write(&a, "different entry", &[&initial], b"value", None).err(),
        Some(VaultError::Clock(ClockError::Scope))
    );
    let elsewhere = vor_test_fixtures::clock_signer(vor_ids::GroupId::from_bytes([2; 32]), 1);
    assert_eq!(
        write(&elsewhere, "entry", &[&initial], b"value", None).err(),
        Some(VaultError::Clock(ClockError::Scope))
    );
}

#[test]
fn injected_signing_port_cannot_impersonate_the_granted_key() {
    let granted = writer(3);
    let wrong = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
    let impostor = DeviceSigner::new(
        SignerContext::new(
            granted.context().grant().clone(),
            vor_core::EpochId::FIRST,
            vor_core::keys::Generation::FIRST,
        ),
        &wrong,
    );
    assert_eq!(
        write(&impostor, "entry", &[], b"value", None).err(),
        Some(VaultError::Clock(ClockError::Signature))
    );
}

/// A resolution of the most current versions one version can name, with
/// the largest value, still fits one entry and decodes to itself.
#[test]
fn a_version_naming_the_most_parents_fits_one_entry() {
    let heads: Vec<_> = (0..MAX_PARENTS)
        .map(|index| {
            let value = u16::try_from(index).unwrap().to_le_bytes();
            write(&writer(1), "entry", &[], &value, None).unwrap()
        })
        .collect();
    let reviewed: Vec<_> = heads.iter().collect();
    let full = write(&writer(2), "entry", &reviewed, &vec![1; 64 * 1024], None).unwrap();
    assert_eq!(full.clock().parents().count(), MAX_PARENTS);
    let encoded = full.sealed().encode();
    assert!(encoded.len() <= vor_core::vault::MAX_ENTRY_BYTES);
    assert_eq!(
        vor_core::vault::SealedVersion::decode(&encoded)
            .unwrap()
            .revision(),
        full.revision()
    );
    let mut over = reviewed.clone();
    let extra = write(&writer(3), "entry", &[], b"one more", None).unwrap();
    over.push(&extra);
    assert_eq!(
        write(&writer(2), "entry", &over, b"value", None).err(),
        Some(VaultError::Clock(ClockError::TooManyVersions))
    );
}

/// A writer's later edit supersedes its earlier version only by naming it:
/// an edit made without reviewing it stays concurrent, whatever its sequence.
#[test]
fn a_writers_later_edit_supersedes_its_earlier_version_only_by_naming_it() {
    let author = writer(1);
    let earlier = write(&author, "entry", &[], b"earlier", WriteSequence::new(4)).unwrap();
    let unreviewed = write(&author, "entry", &[], b"later", WriteSequence::new(5)).unwrap();
    assert_eq!(unreviewed.authorship().sequence().get(), 6);
    assert_eq!(
        current(&[&earlier, &unreviewed]),
        [earlier.revision(), unreviewed.revision()].into()
    );
    let reviewed = write(
        &author,
        "entry",
        &[&earlier],
        b"later",
        WriteSequence::new(6),
    )
    .unwrap();
    assert_eq!(
        current(&[&earlier, &reviewed]),
        [reviewed.revision()].into()
    );
}
