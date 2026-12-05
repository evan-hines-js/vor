use super::*;
use crate::authority::{AuthorityInput, Committer, Refusal, Settleable};
use vor_crypto::membership::RejectionReason;

/// `vault`'s role as the committer.
fn committer(vault: &mut Vault) -> Committer<VaultAccessMut<'_>> {
    vault
        .access_mut()
        .unwrap()
        .role()
        .committer(Refusal::Queued)
        .unwrap()
}

#[test]
fn a_member_cannot_discard_a_committer_commit_source() {
    let group = GroupId::from_bytes([83; 32]);
    let clock = vor_test_fixtures::clock();
    let directory = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let mut owner = Vault::create(
        &directory.path().join("owner.db"),
        key,
        vor_test_fixtures::identity(group, vor_test_fixtures::provider(8047, "member-0", &clock)),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let mut member = crate::test_support::join(
        &mut owner,
        &directory.path().join("member.db"),
        vor_test_fixtures::provider(8047, "member-1", &clock),
        vor_test_fixtures::provider(8047, "member-1-open", &clock),
    );
    let mut staged_owner = owner.stage_session().unwrap();
    let added = vor_test_fixtures::admit(
        &mut staged_owner,
        vor_core::vault::MemberAccess::ReadWrite,
        vor_test_fixtures::provider(8048, "joiner", &clock),
    );
    let commit = vor_crypto::MembershipCommit::decode(&added.commit).unwrap();
    let mut staged = member.stage_session().unwrap();
    vor_crypto::MembershipCommit::decode(&added.commit)
        .unwrap()
        .apply(&mut staged)
        .unwrap();
    // Staging the committer's own commit takes the committer's role, which
    // a member's grant never holds; a commit a member receives stages as a
    // member's.
    assert!(matches!(
        member
            .access_mut()
            .unwrap()
            .role()
            .committer(Refusal::Queued),
        Err(VaultError::NotCommitter)
    ));
    assert!(matches!(
        StagedMembership::received(staged, &commit),
        StagedMembership::Member(_)
    ));
}

#[test]
fn an_approved_addition_cannot_be_settled_by_a_rejection() {
    let group = GroupId::from_bytes([65; 32]);
    let clock = vor_test_fixtures::clock();
    let directory = vor_test_fixtures::vault_directory();
    let mut owner = Vault::create(
        &directory.path().join("owner.db"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::identity(group, vor_test_fixtures::provider(65, "owner", &clock)),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let joiner = crate::test_support::invitation_attempt(
        &mut owner,
        vor_test_fixtures::provider(3304, "joiner", &clock),
    );
    let id = committer(&mut owner)
        .request_access(joiner.request())
        .unwrap();
    let device = owner.device_id().unwrap();
    owner
        .store
        .queue_admission(&vor_crypto::membership::MembershipRequest::new(
            device,
            vor_crypto::membership::MembershipAction::Add(joiner.request().clone()),
        ))
        .unwrap();
    // A rejection names the removal it declines, so it decodes under no
    // admission's id.
    let declined = Removal::new(device, device)
        .rejected(vor_core::EpochId::FIRST, RejectionReason::TargetNotMember);
    let forged = borsh::to_vec(&(
        vor_crypto::membership::MembershipRequestId::Admission(id),
        declined.outcome(),
    ))
    .unwrap();
    assert!(borsh::from_slice::<MembershipReceipt>(&forged).is_err());
    assert_eq!(
        owner.access().unwrap().pending_membership().unwrap().len(),
        1
    );
    owner
        .act_on_approvals(crate::approvals::Focus::Background)
        .unwrap();
    crate::test_support::verify_join(&mut owner, joiner.device_id()).unwrap();
    assert!(owner
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
}

/// The committer commits a queued admission only under the authority's
/// approval, whichever path queued it; the approval comes as the authority's
/// person marks the join code verified.
#[test]
fn a_queued_admission_waits_for_the_authority_s_approval() {
    let group = GroupId::from_bytes([66; 32]);
    let clock = vor_test_fixtures::clock();
    let directory = vor_test_fixtures::vault_directory();
    let mut owner = Vault::create(
        &directory.path().join("owner.db"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::identity(group, vor_test_fixtures::provider(66, "owner", &clock)),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let policy = vor_test_fixtures::invitation_policy();
    let invitation = owner.create_invitation(&policy).unwrap();
    let joiner = vor_crypto::pairing::JoinAttempt::from_invitation(
        &invitation,
        vor_crypto::pairing::DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(3305, "joiner", &clock),
    )
    .unwrap();
    let id = committer(&mut owner)
        .request_access(joiner.request())
        .unwrap();
    let device = owner.device_id().unwrap();
    owner
        .store
        .queue_admission(&vor_crypto::membership::MembershipRequest::new(
            device,
            vor_crypto::membership::MembershipAction::Add(joiner.request().clone()),
        ))
        .unwrap();
    assert!(matches!(
        committer(&mut owner).submit(&AuthorityInput::Decline(Settleable::Admission(id))),
        Err(VaultError::Crypto(vor_crypto::CryptoError::InvalidApproval))
    ));
    owner
        .act_on_approvals(crate::approvals::Focus::Background)
        .unwrap();
    assert_eq!(owner.epoch().get(), 0);
    crate::test_support::verify_join(&mut owner, joiner.device_id()).unwrap();
    assert_eq!(owner.epoch().get(), 1);
}
