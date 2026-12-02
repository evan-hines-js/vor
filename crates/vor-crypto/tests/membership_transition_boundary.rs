use vor_crypto::{
    membership::{MembershipReceipt, MembershipTransition},
    pairing::MAX_WELCOME_BYTES,
    MembershipCommit,
};
use vor_ids::GroupId;

/// A real add commit, its welcome, the generation it carries to the joiner,
/// the owner that made it and the joiner.
fn added() -> (
    MembershipCommit,
    vor_crypto::Welcome,
    vor_crypto::addresses::CarriedGeneration,
    vor_crypto::GroupSession,
    vor_crypto::pairing::JoinAttempt,
) {
    let clock = vor_test_fixtures::clock();
    let identity = |label| {
        vor_test_fixtures::identity(
            GroupId::from_bytes([21; 32]),
            vor_test_fixtures::provider(1416, label, &clock),
        )
    };
    let mut owner = vor_crypto::GroupSession::create(
        identity("owner"),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let invitation = owner
        .as_committer()
        .unwrap()
        .create_invitation(vor_test_fixtures::onion_address(1))
        .unwrap();
    let member = vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(1416, "member", &clock),
    )
    .unwrap();
    let verified = owner
        .verify_access_request(member.request(), &invitation)
        .unwrap();
    let added = owner
        .as_committer_mut()
        .unwrap()
        .add_access_request(
            &verified,
            &vor_test_fixtures::admission(&verified, vor_core::vault::MemberAccess::ReadWrite),
        )
        .unwrap();
    let carry = owner
        .carry_generation(
            &owner.start_address_generation().unwrap(),
            verified.device(),
        )
        .unwrap();
    (
        MembershipCommit::decode(added.commit()).unwrap(),
        added.welcome().clone(),
        carry,
        owner,
        member,
    )
}

#[test]
fn membership_transition_bounds_its_welcome() {
    assert!(vor_crypto::Welcome::try_from(vec![4; MAX_WELCOME_BYTES + 1]).is_err());
    assert!(vor_crypto::Welcome::try_from(Vec::new()).is_err());
}

#[test]
fn nested_transition_decoder_checks_the_commit_and_its_epoch() {
    let (commit, _, _, _, _) = added();
    let mut exhausted = commit.encode();
    // The borsh length, the MLS version and wire format, and the 32-byte
    // group id with its one-byte length precede the epoch.
    // The authority's attestation names the epoch, so a commit whose MLS
    // epoch was changed no longer decodes, nested or alone.
    exhausted[41..49].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(matches!(
        MembershipCommit::decode(&exhausted),
        Err(vor_crypto::CryptoError::InvalidAttestation)
    ));
    for wire in [
        borsh::to_vec(&(1u8, &exhausted)).unwrap(),
        borsh::to_vec(&(1u8, vec![0u8; 16])).unwrap(),
    ] {
        assert!(borsh::from_slice::<MembershipTransition>(&wire).is_err());
    }
    let wire = borsh::to_vec(&(1u8, &commit)).unwrap();
    let decoded = borsh::from_slice::<MembershipTransition>(&wire).unwrap();
    assert_eq!(decoded.commit(), &commit);
    assert_eq!(decoded.epoch(), commit.epoch().next().expect("next epoch"));
    // A receipt applying the transition derives the same epoch, and refuses
    // the exhausted one as it decodes.
    let applied = |commit: &MembershipCommit| borsh::to_vec(&(1u8, [1u8; 32], 0u8, 1u8, commit));
    let receipt: MembershipReceipt = borsh::from_slice(&applied(&commit).unwrap()).unwrap();
    assert_eq!(
        receipt.request_id(),
        vor_crypto::membership::MembershipRequestId::Removal(
            vor_crypto::membership::RemovalId::from_bytes([1; 32])
        )
    );
    // A transition that changes the members answers no admission.
    let admission = borsh::to_vec(&(0u8, [1u8; 32], 0u8, 1u8, &commit)).unwrap();
    assert!(borsh::from_slice::<MembershipReceipt>(&admission).is_err());
    let transition = receipt.transition().unwrap();
    assert_eq!(
        transition.epoch(),
        commit.epoch().next().expect("next epoch")
    );
    assert!(transition.welcome().is_none());
    let changed = borsh::to_vec(&(1u8, [1u8; 32], 0u8, 1u8, &exhausted)).unwrap();
    assert!(borsh::from_slice::<MembershipReceipt>(&changed).is_err());
}

#[test]
fn added_transition_roundtrips_a_structurally_checked_welcome() {
    let (commit, welcome, carry, owner, member) = added();
    let transition = MembershipTransition::added(commit, welcome, carry).unwrap();
    let decoded: MembershipTransition =
        borsh::from_slice(&borsh::to_vec(&transition).unwrap()).unwrap();
    assert_eq!(decoded.welcome(), transition.welcome());
    assert_eq!(decoded.carry(), transition.carry());
    let grant = owner
        .as_committer()
        .unwrap()
        .sign_access_grant(member.request(), &decoded)
        .unwrap();
    assert!(member.accept(&grant).is_ok());
}
