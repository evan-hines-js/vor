use vor_crypto::{policy_batch::PolicyBatch, MembershipCommit};
use vor_ids::GroupId;

#[test]
fn carried_policy_is_atomic_and_requires_the_receivers_checkpoint() {
    let group = GroupId::from_bytes([0x7F; 32]);
    let clock = vor_test_fixtures::clock();
    let mut members = vor_test_fixtures::create_n_member_group(group, 3, 721, &clock);
    let mut checkpoint = members[0].policy_checkpoint();
    let mut batch = PolicyBatch::new(group, members[0].epoch());
    for index in [2, 1] {
        let device = members[index].device_id().unwrap();
        let encoded = vor_test_fixtures::remove_member(&mut members[0], device).unwrap();
        assert!(batch
            .push(&MembershipCommit::decode(&encoded).unwrap())
            .unwrap());
    }
    let bytes = batch.encode();
    let before = checkpoint.encode_stored();
    let mut damaged = bytes.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(PolicyBatch::decode(&damaged)
        .unwrap()
        .apply(&mut checkpoint)
        .is_err());
    assert_eq!(checkpoint.encode_stored(), before);
    assert!(PolicyBatch::decode(&bytes[..bytes.len() - 1]).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(PolicyBatch::decode(&trailing).is_err());
    let mut other_group = bytes.clone();
    other_group[0] ^= 1;
    assert!(PolicyBatch::decode(&other_group)
        .unwrap()
        .apply(&mut checkpoint)
        .is_err());
    assert_eq!(checkpoint.encode_stored(), before);
    let decoded = PolicyBatch::decode(&bytes).unwrap();
    decoded.apply(&mut checkpoint).unwrap();
    assert_eq!(
        checkpoint.encode_stored(),
        members[0].policy_checkpoint().encode_stored()
    );
    let saved = checkpoint.encode_stored();
    decoded.apply(&mut checkpoint).unwrap();
    assert_eq!(checkpoint.encode_stored(), saved);
}

#[test]
fn a_full_batch_continues_without_skipping_the_first_unappended_commit() {
    let group = GroupId::from_bytes([0x80; 32]);
    let clock = vor_test_fixtures::clock();
    let mut members = vor_test_fixtures::create_n_member_group(group, 1, 722, &clock);
    let owner = &mut members[0];
    let mut checkpoint = owner.policy_checkpoint();
    let mut batch = PolicyBatch::new(group, owner.epoch());
    let mut batches = 0;
    for number in 1..=130_u16 {
        let approval = vor_test_fixtures::settings(
            owner,
            vor_crypto::approvals::SettingsChange::VersionLimit(vor_crypto::VersionLimit::AtMost(
                number.try_into().unwrap(),
            )),
        );
        let encoded = owner
            .as_committer_mut()
            .unwrap()
            .change_settings(&approval)
            .unwrap();
        let commit = MembershipCommit::decode(&encoded).unwrap();
        if !batch.push(&commit).unwrap() {
            assert_eq!(batch.through(), commit.epoch());
            PolicyBatch::decode(&batch.encode())
                .unwrap()
                .apply(&mut checkpoint)
                .unwrap();
            batch = PolicyBatch::new(group, batch.through());
            assert!(batch.push(&commit).unwrap());
            batches += 1;
        }
    }
    PolicyBatch::decode(&batch.encode())
        .unwrap()
        .apply(&mut checkpoint)
        .unwrap();
    assert_eq!(batches, 1);
    assert_eq!(
        checkpoint.encode_stored(),
        owner.policy_checkpoint().encode_stored()
    );
    assert!(PolicyBatch::decode(&vec![
        0;
        vor_crypto::policy_batch::MAX_POLICY_BATCH_BYTES + 1
    ])
    .is_err());
}

#[test]
fn overlapping_batches_keep_local_history_and_require_a_contiguous_suffix() {
    let group = GroupId::from_bytes([0x81; 32]);
    let clock = vor_test_fixtures::clock();
    let mut members = vor_test_fixtures::create_n_member_group(group, 3, 724, &clock);
    let mut checkpoint = members[0].policy_checkpoint();
    let mut first = PolicyBatch::new(group, members[0].epoch());
    let device = members[2].device_id().unwrap();
    let encoded = vor_test_fixtures::remove_member(&mut members[0], device).unwrap();
    first
        .push(&MembershipCommit::decode(&encoded).unwrap())
        .unwrap();
    let mut both = first.clone();
    let device = members[1].device_id().unwrap();
    let encoded = vor_test_fixtures::remove_member(&mut members[0], device).unwrap();
    let commit = MembershipCommit::decode(&encoded).unwrap();
    both.push(&commit).unwrap();
    let mut suffix = PolicyBatch::new(group, commit.epoch());
    suffix.push(&commit).unwrap();
    let before = checkpoint.encode_stored();
    assert!(suffix.apply(&mut checkpoint).is_err());
    assert_eq!(checkpoint.encode_stored(), before);
    first.apply(&mut checkpoint).unwrap();
    let before = checkpoint.encode_stored();
    let mut damaged = both.encode();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(PolicyBatch::decode(&damaged)
        .unwrap()
        .apply(&mut checkpoint)
        .is_err());
    assert_eq!(checkpoint.encode_stored(), before);
    both.apply(&mut checkpoint).unwrap();
    assert_eq!(
        checkpoint.encode_stored(),
        members[0].policy_checkpoint().encode_stored()
    );
    let before = checkpoint.encode_stored();
    first.apply(&mut checkpoint).unwrap();
    assert_eq!(checkpoint.encode_stored(), before);
}
