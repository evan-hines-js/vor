//! Inbound MLS commits: members already in a group must be able to
//! ingest a commit authored by the authority (e.g. an admission commit
//! that grafts a new leaf onto the tree), advance to the new epoch, and
//! continue agreeing on the epoch secrets with the same roster.

use vor_core::vault::MemberAccess;
use vor_crypto::GroupSession;
use vor_ids::GroupId;
use vor_test_fixtures::{admit, apply_commit};

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(3101, label, &vor_test_fixtures::clock())
}

fn pair(group_id: GroupId, owner: &str, member: &str) -> (GroupSession, GroupSession) {
    let mut session_a = GroupSession::create(
        vor_test_fixtures::identity(group_id, provider(owner)),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .expect("create");
    let session_b = admit(&mut session_a, MemberAccess::ReadWrite, provider(member)).session;
    (session_a, session_b)
}

#[test]
fn bob_processes_alices_add_commit_and_lands_on_the_same_epoch() {
    let (mut session_a, mut session_b) =
        pair(GroupId::from_bytes([0x11; 32]), "device-0", "device-1");
    let epoch_after_bob = session_a.epoch();
    assert_eq!(
        session_b.epoch(),
        epoch_after_bob,
        "two-member epoch matches"
    );

    // Alice admits carol. This authors a commit that bob has NOT yet seen.
    let carol = admit(
        &mut session_a,
        MemberAccess::ReadWrite,
        provider("device-2"),
    );
    let new_epoch = session_a.epoch();
    assert_ne!(new_epoch, epoch_after_bob, "alice advanced");
    assert_eq!(
        session_b.epoch(),
        epoch_after_bob,
        "bob has not yet seen the commit"
    );

    // Bob ingests the commit from gossip.
    apply_commit(&mut session_b, &carol.commit).expect("bob processes commit");
    assert_eq!(
        session_b.epoch(),
        new_epoch,
        "bob advances to the new epoch"
    );
    assert_eq!(carol.session.epoch(), new_epoch, "carol lands on new epoch");
}

#[test]
fn bob_follows_a_second_commit_to_the_same_epoch_secrets() {
    let (mut session_a, mut session_b) =
        pair(GroupId::from_bytes([0x22; 32]), "device-3", "device-4");
    let carol = admit(
        &mut session_a,
        MemberAccess::ReadWrite,
        provider("device-5"),
    );
    apply_commit(&mut session_b, &carol.commit).expect("bob processes commit");
    assert_eq!(session_b.epoch(), session_a.epoch());
    assert_eq!(
        session_b.epoch_authenticator(),
        session_a.epoch_authenticator()
    );
}

#[test]
fn a_commit_decoder_rejects_garbage_bytes() {
    let (_, mut session_b) = pair(GroupId::from_bytes([0x44; 32]), "device-8", "device-9");
    let epoch = session_b.epoch();
    apply_commit(&mut session_b, b"\x00\x01\x02garbage").expect_err("must reject");
    assert_eq!(session_b.epoch(), epoch);
}

#[test]
fn a_commit_decodes_only_with_the_attestation_of_the_device_it_names_and_applies_only_from_the_committer(
) {
    let group = GroupId::from_bytes([47; 32]);
    let mut sessions =
        vor_test_fixtures::create_n_member_group(group, 3, 4701, &vor_test_fixtures::clock());
    let owner = sessions[0].device_id().unwrap();
    let member = sessions[1].device_id().unwrap();
    assert_eq!(sessions[2].committer(), owner);

    // A member's own commit carries its own valid attestation: it decodes,
    // and the vault's policy refuses it.
    let forked =
        vor_crypto::MembershipCommit::decode(&sessions[1].member_commit(&[]).unwrap()).unwrap();
    assert_eq!(forked.committer(), member);
    let epoch = sessions[2].epoch();
    assert!(matches!(
        forked.apply(&mut sessions[2]),
        Err(vor_crypto::CryptoError::NotCommitter)
    ));
    assert_eq!(sessions[2].epoch(), epoch);

    // The same attestation naming the owner no longer decodes: the owner
    // did not sign it. The committer and its attestation end the encoding.
    let mut renamed = forked.encode();
    let named = renamed.len() - borsh::to_vec(&forked.attestation()).unwrap().len() - 32;
    assert_eq!(&renamed[named..named + 32], member.as_bytes());
    renamed[named..named + 32].copy_from_slice(owner.as_bytes());
    assert!(matches!(
        vor_crypto::MembershipCommit::decode(&renamed),
        Err(vor_crypto::CryptoError::InvalidAttestation)
    ));

    // The committer's commit names the committer, and the policy accepts it.
    let removed = sessions[2].device_id().unwrap();
    let commit = vor_crypto::MembershipCommit::decode(
        &vor_test_fixtures::remove_member(&mut sessions[0], removed).unwrap(),
    )
    .unwrap();
    assert_eq!(commit.committer(), owner);
    commit.apply(&mut sessions[1]).unwrap();
}
