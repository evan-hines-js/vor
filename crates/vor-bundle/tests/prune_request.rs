use vor_bundle::PruneRequest;
use vor_core::{
    time::UnixSeconds,
    vault::{Ending, EntryContent},
    version::WriteSequence,
};
use vor_crypto::policy_batch::PolicyBatch;
use vor_ids::GroupId;

#[test]
fn truncated_record_from_fuzzing_is_rejected() {
    // This tiny payload claims a 0x00ff_ffff-byte policy record. Decoding
    // must reject the missing bytes without allocating the claimed length.
    let bytes = include_bytes!("fixtures/prune_request_truncated_record.bin");
    assert!(matches!(
        PruneRequest::decode(bytes),
        Err(vor_bundle::BundleError::Malformed)
    ));
}

#[test]
fn carried_prune_history_is_bounded_complete_and_locally_authorized() {
    let clock = vor_test_fixtures::clock();
    let group = GroupId::from_bytes([0x79; 32]);
    let members = vor_test_fixtures::create_n_member_group(group, 1, 719, &clock);
    let member = &members[0];
    let writer = member.entry_signer().unwrap();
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
    let request = member
        .as_committer()
        .unwrap()
        .ask_prunes(version.entry(), [(version.revision(), Ending::Replaced)])
        .unwrap();
    let policy = member.policy_checkpoint();
    let before = policy.encode_stored();
    let relay = member
        .attest_prune_history(&request, std::slice::from_ref(&version), &[])
        .unwrap();
    let carried = PruneRequest::new(
        PolicyBatch::new(group, member.epoch()),
        request.clone(),
        relay.clone(),
        vec![version.clone()],
        Vec::new(),
    )
    .unwrap();
    let encoded = carried.encode().unwrap();
    // Every record kind must reject lengths that exceed the remaining input.
    let mut offset = 9;
    while offset < encoded.len() {
        let length = u32::from_be_bytes(encoded[offset..offset + 4].try_into().unwrap());
        let mut truncated = encoded.clone();
        truncated[offset..offset + 4].copy_from_slice(&(length + 1).to_be_bytes());
        truncated.truncate(offset + 4 + length as usize);
        assert!(PruneRequest::decode(&truncated).is_err());
        offset += 4 + length as usize;
    }
    // A paired sender can reseal arbitrary payloads. An intact outer bundle
    // cannot excuse a forged exporter signature inside it.
    let mut forged = encoded.clone();
    let proof = relay.encode();
    let start = forged
        .windows(proof.len())
        .position(|window| window == proof)
        .unwrap();
    forged[start + proof.len() - 1] ^= 1;
    assert!(PruneRequest::decode(&forged)
        .unwrap()
        .verify(&policy)
        .is_err());

    let evidence = PruneRequest::decode(&encoded)
        .unwrap()
        .verify(&policy)
        .unwrap();
    assert_eq!(evidence.versions()[0].encode(), version.encode());
    assert_eq!(policy.encode_stored(), before);
    for end in [0, 1, 8, 9, encoded.len() / 2, encoded.len() - 1] {
        assert!(PruneRequest::decode(&encoded[..end]).is_err());
    }
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(PruneRequest::decode(&trailing).is_err());
    let mut damaged = encoded.clone();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(PruneRequest::decode(&damaged).is_err());
    let mut count = encoded;
    count[1..5].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(PruneRequest::decode(&count).is_err());
    let missing = PruneRequest::new(
        PolicyBatch::new(group, member.epoch()),
        request.clone(),
        relay.clone(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    assert!(missing.verify(&policy).is_err());
    assert!(PruneRequest::new(
        PolicyBatch::new(GroupId::from_bytes([0x80; 32]), member.epoch()),
        request,
        relay,
        vec![version],
        Vec::new(),
    )
    .is_err());
    assert_eq!(policy.encode_stored(), before);
}
