use vor_core::{
    time::UnixSeconds,
    vault::{Arrival, EntryContent},
    version::WriteSequence,
};
use vor_crypto::MembershipCommit;
use vor_ids::GroupId;

#[test]
fn offline_checkpoint_tracks_removals_and_rejects_partial_advancement() {
    let group = GroupId::from_bytes([0x7D; 32]);
    let clock = vor_test_fixtures::clock();
    let mut members = vor_test_fixtures::create_n_member_group(group, 3, 720, &clock);
    let removed = members[2].device_id().unwrap();
    let relay = members[0].device_id().unwrap();
    let writer = members[2].entry_signer().unwrap();
    let draft = vor_test_fixtures::clock::next(
        &writer,
        &vor_test_fixtures::clock::path("Bank"),
        [],
        WriteSequence::new(0),
    )
    .unwrap();
    let version = vor_test_fixtures::clock::seal(
        draft,
        EntryContent::Tombstone,
        UnixSeconds::new(100).unwrap(),
    )
    .unwrap()
    .into_sealed();
    let mut checkpoint = members[0].policy_checkpoint();
    let before = checkpoint.roster().clone();
    assert_eq!(
        checkpoint.authorize_author(&version, relay),
        Ok(Arrival::WhileMember)
    );
    let encoded = vor_test_fixtures::remove_member(&mut members[0], removed).unwrap();
    let commit = MembershipCommit::decode(&encoded).unwrap();
    // The first transition is valid but the repeated second one is not.
    assert!(checkpoint.advance([Ok(&commit), Ok(&commit)]).is_err());
    assert!(checkpoint.roster() == &before);
    assert_eq!(
        checkpoint.authorize_author(&version, relay),
        Ok(Arrival::WhileMember)
    );
    let unchanged = checkpoint.encode_stored();
    // A valid record followed by a truncated or unauthenticated tail must
    // publish neither the roster nor the removed member's history.
    assert!(checkpoint
        .advance([
            Ok(commit.clone()),
            Err(vor_crypto::CryptoError::InvalidPermissions),
        ])
        .is_err());
    assert_eq!(checkpoint.encode_stored(), unchanged);
    checkpoint.advance([Ok(&commit)]).unwrap();
    assert!(checkpoint.roster() == members[0].roster());
    assert_eq!(
        checkpoint.authorize_author(&version, relay),
        Ok(Arrival::AfterRemoval)
    );
    assert_eq!(
        checkpoint.authorize_author(&version, relay),
        members[0].authorize_author(&version, relay)
    );
    assert!(checkpoint.authorize_author(&version, removed).is_err());
    assert_eq!(
        checkpoint.authorize_author(&version, removed),
        members[0].authorize_author(&version, removed)
    );
    assert!(checkpoint.advance([Ok(commit)]).is_err());
    assert!(checkpoint.roster() == members[0].roster());
    let stored = checkpoint.encode_stored();
    let restored =
        vor_crypto::policy_checkpoint::PolicyCheckpoint::restore_stored(&stored, group).unwrap();
    assert!(restored.roster() == checkpoint.roster());
    assert_eq!(
        restored.authorize_author(&version, relay),
        Ok(Arrival::AfterRemoval)
    );
    assert!(restored.authorize_author(&version, removed).is_err());
    assert!(
        vor_crypto::policy_checkpoint::PolicyCheckpoint::restore_stored(
            &stored,
            GroupId::from_bytes([0x7E; 32]),
        )
        .is_err()
    );
    let mut trailing = stored;
    trailing.push(0);
    assert!(
        vor_crypto::policy_checkpoint::PolicyCheckpoint::restore_stored(&trailing, group).is_err()
    );
}
