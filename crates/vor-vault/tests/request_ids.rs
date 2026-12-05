//! A membership request's id follows from what it asks, so no member can
//! file a request under another request's id.
use vor_crypto::membership::MembershipAction;
use vor_ids::GroupId;
use vor_test_fixtures::{
    faults::FaultPoint,
    link::{End, Ends, Link},
};
use vor_vault::connection::{Payload, PeerFrame};

#[test]
fn a_member_cannot_take_a_joiners_request_id() {
    let clock = vor_test_fixtures::clock();
    let provider = |label| vor_test_fixtures::provider(1515, label, &clock);
    let group = GroupId::from_bytes([22; 32]);
    let dir = vor_test_fixtures::vault_directory();
    let mut owner =
        vor_test_fixtures::owner_vault(&dir.path().join("owner.db"), group, provider("owner"));
    let (mut member, malicious) = vor_test_fixtures::joined_with_session(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &dir.path().join("member.db"),
        provider("member"),
        provider("malicious"),
    );
    let member_device = malicious.device_id().unwrap();
    vor_test_fixtures::sync(&mut owner, &mut member).unwrap();

    // The owner records the joiner's request and binds its invitation, and
    // the admission's commit fails, so the request stays queued.
    let attempt = vor_test_fixtures::invited_attempt(
        &mut owner,
        &vor_test_fixtures::policy(vor_core::vault::MemberAccess::ReadOnly),
        provider("joiner"),
    );
    let fault = vor_test_fixtures::faults::raw_store(
        dir.path().join("owner.db"),
        vor_test_fixtures::test_master_key(),
        group,
    )
    .unwrap();
    FaultPoint::CommitArchive.arm(&fault).unwrap();
    assert!(vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).is_err());
    FaultPoint::CommitArchive.disarm(&fault).unwrap();
    let id = attempt.request().id();

    // The member learned the joiner's request id and files a request of
    // its own; the request carries no id, and its own is a removal's.
    let squat = vor_crypto::membership::MembershipRequest::new(
        member_device,
        MembershipAction::Remove(member_device),
    );
    assert_ne!(
        squat.id(),
        vor_crypto::membership::MembershipRequestId::Admission(id)
    );
    let mut link = Link::open(&mut member, &mut owner).unwrap();
    let _ = link.inject(
        &mut Ends {
            a: &mut member,
            b: &mut owner,
        },
        End::A,
        PeerFrame::Data(Payload::MembershipRequest(squat.clone())),
    );
    assert!(
        owner
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()
            .iter()
            .any(|request| request.id() == squat.id()),
        "the removal is queued under its own id"
    );

    assert!(matches!(
        vor_test_fixtures::approve_and_poll(&mut owner, &attempt, attempt.request()).unwrap(),
        vor_vault::pairing::AccessPoll::Granted(_)
    ));
}
