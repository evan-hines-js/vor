use vor_core::{
    time::UnixSeconds,
    vault::{Ending, EntryContent, SealedVersion},
    version::WriteSequence,
};
use vor_crypto::{prune_relay::PruneRelay, GroupSession};
use vor_ids::GroupId;

fn version(member: &GroupSession, sequence: u64) -> SealedVersion {
    let writer = member.entry_signer().unwrap();
    let draft = vor_test_fixtures::clock::next(
        &writer,
        &vor_test_fixtures::clock::path("Bank"),
        [],
        WriteSequence::new(sequence),
    )
    .unwrap();
    vor_test_fixtures::clock::seal(
        draft,
        EntryContent::Tombstone,
        UnixSeconds::new(100).unwrap(),
    )
    .unwrap()
    .into_sealed()
}

#[test]
fn an_exporter_binds_the_entire_history_and_must_still_be_authorized() {
    let clock = vor_test_fixtures::clock();
    let group = GroupId::from_bytes([0x79; 32]);
    let mut members = vor_test_fixtures::create_n_member_group(group, 3, 721, &clock);
    let versions = vec![version(&members[2], 0), version(&members[2], 1)];
    let request = members[0]
        .as_committer()
        .unwrap()
        .ask_prunes(
            versions[0].entry(),
            [(versions[0].revision(), Ending::Replaced)],
        )
        .unwrap();
    let policy = members[0].policy_checkpoint();
    let relay = members[1]
        .attest_prune_history(&request, &versions, &[])
        .unwrap();
    assert_eq!(relay.encode().len(), PruneRelay::ENCODED_BYTES);
    let relay = PruneRelay::decode(&relay.encode()).unwrap();
    assert!(relay
        .verify(&policy, request.clone(), versions.clone(), vec![])
        .is_ok());
    assert!(relay
        .verify(&policy, request.clone(), vec![versions[0].clone()], vec![])
        .is_err());
    let mut reversed = versions.clone();
    reversed.reverse();
    assert!(relay
        .verify(&policy, request.clone(), reversed, vec![])
        .is_err());
    let changed = members[0]
        .as_committer()
        .unwrap()
        .ask_prunes(
            versions[0].entry(),
            [(versions[0].revision(), Ending::Closed)],
        )
        .unwrap();
    assert!(relay
        .verify(&policy, changed, versions.clone(), vec![])
        .is_err());
    let mut damaged = relay.encode();
    *damaged.last_mut().unwrap() ^= 1;
    assert!(PruneRelay::decode(&damaged)
        .unwrap()
        .verify(&policy, request.clone(), versions.clone(), vec![])
        .is_err());
    damaged.push(0);
    assert!(PruneRelay::decode(&damaged).is_err());

    let author = members[2].device_id().unwrap();
    let removal = vor_test_fixtures::remove_member(&mut members[0], author).unwrap();
    vor_test_fixtures::apply_commit(&mut members[1], &removal).unwrap();
    let current = members[0].policy_checkpoint();
    assert!(relay
        .verify(&current, request.clone(), versions.clone(), vec![])
        .is_err());
    let fresh = members[1]
        .attest_prune_history(&request, &versions, &[])
        .unwrap();
    assert!(fresh
        .verify(&current, request.clone(), versions.clone(), vec![])
        .is_ok());
    // Even a correctly signed export loses its standing when its exporter leaves.
    let exporter = members[1].device_id().unwrap();
    vor_test_fixtures::remove_member(&mut members[0], exporter).unwrap();
    assert!(fresh
        .verify(&members[0].policy_checkpoint(), request, versions, vec![])
        .is_err());
}

#[test]
fn dishonest_exporters_cannot_replace_receiver_side_authorization() {
    use vor_core::vault::MemberAccess;
    let clock = vor_test_fixtures::clock();
    let group = GroupId::from_bytes([0x7a; 32]);
    let mut members = vor_test_fixtures::create_n_member_group(group, 2, 722, &clock);
    for (seed, access) in [(723, MemberAccess::Mailbox), (724, MemberAccess::ReadOnly)] {
        let member = vor_test_fixtures::admit_session(
            &mut members,
            access,
            vor_test_fixtures::provider(seed, "hostile exporter", &clock),
        );
        members.push(member);
    }
    let versions = vec![version(&members[1], 0)];
    let request = members[0]
        .as_committer()
        .unwrap()
        .ask_prunes(
            versions[0].entry(),
            [(versions[0].revision(), Ending::Replaced)],
        )
        .unwrap();
    // Mailbox and reader can export a current writer's signed versions.
    for exporter in &members[2..] {
        let signed = exporter
            .attest_prune_history(&request, &versions, &[])
            .unwrap();
        assert!(signed
            .verify(
                &members[0].policy_checkpoint(),
                request.clone(),
                versions.clone(),
                vec![]
            )
            .is_ok());
    }
    let author = members[1].device_id().unwrap();
    let removal = vor_test_fixtures::remove_member(&mut members[0], author).unwrap();
    for exporter in &mut members[2..] {
        vor_test_fixtures::apply_commit(exporter, &removal).unwrap();
    }
    for exporter in &members[2..] {
        // Deliberately sign what this exporter cannot endorse. This is a valid
        // current member signature, not a malformed or corrupted message.
        let signed = exporter
            .attest_prune_history(&request, &versions, &[])
            .unwrap();
        assert!(matches!(
            signed.verify(
                &members[0].policy_checkpoint(),
                request.clone(),
                versions.clone(),
                vec![]
            ),
            Err(vor_crypto::CryptoError::InvalidPermissions)
        ));
    }
    let outsiders = vor_test_fixtures::create_n_member_group(group, 1, 725, &clock);
    let mut injected = versions;
    injected.push(version(&outsiders[0], 1));
    // Even the honest roster's committer can sign malicious history. Its valid
    // signature does not replace checks of each author's membership and scope.
    let signed = members[0]
        .attest_prune_history(&request, &injected, &[])
        .unwrap();
    assert!(signed
        .verify(&members[0].policy_checkpoint(), request, injected, vec![])
        .is_err());
}
