//! Online members and offline approval holders authenticate the same request.
use vor_core::vault::{Ending, EntryId, RevisionId};
use vor_crypto::prune_ask::SignedPruneAsk;
use vor_ids::GroupId;

#[test]
fn offline_prune_verification_uses_the_same_vault_and_committer_binding() {
    let clock = vor_test_fixtures::clock();
    let group = GroupId::from_bytes([0x75; 32]);
    let members = vor_test_fixtures::create_n_member_group(group, 1, 715, &clock);
    let member = &members[0];
    let entry = EntryId::from_bytes([7; 32]);
    let due = [(RevisionId::from_bytes([8; 32]), Ending::Replaced)];
    let signed = member
        .as_committer()
        .unwrap()
        .ask_prunes(entry, due)
        .unwrap();
    let decoded = SignedPruneAsk::decode(&signed.encode()).unwrap();
    let online = member.verify_prune_ask(&decoded).unwrap();
    let offline = decoded.verify(group, member.committer()).unwrap();
    assert_eq!(online, offline);
    assert_eq!(offline.entry(), entry);
    assert_eq!(offline.due().collect::<Vec<_>>(), due);
    assert!(decoded
        .verify(GroupId::from_bytes([0x76; 32]), member.committer())
        .is_err());
    assert!(decoded
        .verify(group, vor_test_fixtures::clock::fixture_device(99))
        .is_err());
    let mut damaged = signed.encode();
    *damaged.last_mut().unwrap() ^= 1;
    let damaged = SignedPruneAsk::decode(&damaged).unwrap();
    assert!(damaged.verify(group, member.committer()).is_err());
    assert!(member.verify_prune_ask(&damaged).is_err());
}

#[test]
fn carried_history_cannot_substitute_another_entry_or_hide_a_missing_revision() {
    use vor_core::{time::UnixSeconds, vault::EntryContent, version::WriteSequence};
    let clock = vor_test_fixtures::clock();
    let group = GroupId::from_bytes([0x77; 32]);
    let members = vor_test_fixtures::create_n_member_group(group, 1, 717, &clock);
    let member = &members[0];
    let writer = member.entry_signer().unwrap();
    let version = |name| {
        let draft = vor_test_fixtures::clock::next(
            &writer,
            &vor_test_fixtures::clock::path(name),
            [],
            WriteSequence::new(0),
        )
        .unwrap();
        vor_test_fixtures::clock::seal(
            draft,
            EntryContent::Tombstone,
            UnixSeconds::new(100).unwrap(),
        )
        .unwrap()
        .into_sealed()
    };
    let local = version("Bank");
    let other = version("Email");
    let signed = member
        .as_committer()
        .unwrap()
        .ask_prunes(local.entry(), [(local.revision(), Ending::Replaced)])
        .unwrap();
    let policy = member.policy_checkpoint();
    let evidence = |versions| {
        vor_test_fixtures::prune_evidence(member, &policy, signed.clone(), versions, Vec::new())
    };
    assert!(evidence(vec![local.clone()]).is_ok());
    assert!(evidence(Vec::new()).is_err());
    assert!(evidence(vec![other.clone()]).is_err());
    assert!(evidence(vec![local.clone(), other]).is_err());
    assert!(evidence(vec![local.clone(), local]).is_err());
}

#[test]
fn carried_history_requires_policy_authorization_not_just_valid_signatures() {
    use vor_core::{time::UnixSeconds, vault::EntryContent, version::WriteSequence};
    use vor_crypto::MembershipCommit;

    let clock = vor_test_fixtures::clock();
    let group = GroupId::from_bytes([0x78; 32]);
    let mut members = vor_test_fixtures::create_n_member_group(group, 3, 718, &clock);
    let outsiders = vor_test_fixtures::create_n_member_group(group, 1, 719, &clock);
    let owner = &members[0];
    let policy = owner.policy_checkpoint();
    // These all carry authentic signatures and grants for the same vault.
    // Only the first has a writer, epoch and generation this policy allows.
    let signers = [
        members[2].entry_signer().unwrap(),
        outsiders[0].entry_signer().unwrap(),
        owner
            .entry_signer_at(owner.epoch().next().unwrap())
            .unwrap(),
        owner
            .entry_signer_under(vor_core::keys::Generation::new(99))
            .unwrap(),
    ];
    let versions: Vec<_> = signers
        .iter()
        .map(|signer| {
            let draft = vor_test_fixtures::clock::next(
                signer,
                &vor_test_fixtures::clock::path("Bank"),
                [],
                WriteSequence::new(0),
            )
            .unwrap();
            vor_test_fixtures::clock::seal(
                draft,
                EntryContent::Tombstone,
                UnixSeconds::new(100).unwrap(),
            )
            .unwrap()
            .into_sealed()
        })
        .collect();
    for (index, version) in versions.iter().enumerate() {
        let request = owner
            .as_committer()
            .unwrap()
            .ask_prunes(version.entry(), [(version.revision(), Ending::Replaced)])
            .unwrap();
        let evidence = vor_test_fixtures::prune_evidence(
            owner,
            &policy,
            request,
            vec![version.clone()],
            Vec::new(),
        );
        assert_eq!(evidence.is_ok(), index == 0);
    }
    let removed = members[2].device_id().unwrap();
    let encoded = vor_test_fixtures::remove_member(&mut members[0], removed).unwrap();
    let mut current = policy;
    current
        .advance([MembershipCommit::decode(&encoded)])
        .unwrap();
    let historical = versions.into_iter().next().unwrap();
    let request = members[0]
        .as_committer()
        .unwrap()
        .ask_prunes(
            historical.entry(),
            [(historical.revision(), Ending::Replaced)],
        )
        .unwrap();
    let evidence = vor_test_fixtures::prune_evidence(
        &members[0],
        &current,
        request,
        vec![historical],
        Vec::new(),
    )
    .unwrap();
    assert_eq!(evidence.policy().encode_stored(), current.encode_stored());
}
