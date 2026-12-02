use super::*;
use std::collections::BTreeMap;

/// Approval must change whenever the prune record it authorizes changes,
/// even if the UI's revision count and displayed entry name stay the same.
#[test]
fn prune_plan_digest_binds_every_signed_history_field() {
    let group = GroupId::from_bytes([0x79; 32]);
    let signer = vor_test_fixtures::authority(group);
    let writer = vor_test_fixtures::clock::fixture_device(1);
    let other = vor_test_fixtures::clock::fixture_device(2);
    let revision = RevisionId::from_bytes([1; 32]);
    let parent = RevisionId::from_bytes([2; 32]);
    let entry = EntryId::from_bytes([3; 32]);
    let metadata = |author, parents| PrunedVersion::new(author, parents, Ending::Replaced).unwrap();
    let plan = |entry, metadata| ApprovalPlan {
        vault: group,
        authority: signer.public(),
        items: vec![Item::Prune {
            name: vor_test_fixtures::clock::path("Bank"),
            entry,
            versions: vec![(revision, metadata)],
            reason: PruneReason::Rules,
        }],
        custody: Custody::default(),
    };
    let original = plan(entry, metadata(writer, BTreeMap::from([(parent, writer)])));
    let provider = vor_crypto::Provider::default();
    let records = original.sign(&signer, &provider).unwrap();
    for changed in [
        plan(
            EntryId::from_bytes([4; 32]),
            metadata(writer, BTreeMap::from([(parent, writer)])),
        ),
        plan(entry, metadata(other, BTreeMap::from([(parent, writer)]))),
        plan(entry, metadata(writer, BTreeMap::new())),
        plan(entry, metadata(writer, BTreeMap::from([(parent, other)]))),
        plan(
            entry,
            metadata(
                writer,
                BTreeMap::from([(RevisionId::from_bytes([5; 32]), writer)]),
            ),
        ),
    ] {
        assert_ne!(
            records.prunes(),
            changed.sign(&signer, &provider).unwrap().prunes()
        );
        assert_ne!(original.digest(), changed.digest());
    }
    assert_eq!(original.digest(), original.clone().digest());
}
