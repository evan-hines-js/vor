use vor_core::vault::MemberAccess;
use vor_crypto::{
    membership::{MembershipAction, MembershipRequest},
    pairing::AccessRequestState,
    GroupSession,
};
use vor_ids::GroupId;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_test_fixtures::link::{End, Ends, Link};
use vor_test_fixtures::{approve_and_poll, invitation_attempt, poll};
use vor_vault::{
    connection::{Payload, PeerFrame},
    pairing::AccessPoll,
    Vault,
};

/// `request` from member `session` as a sync payload: a modified client
/// sends it whatever its own queue allows.
fn crafted(session: &GroupSession, action: MembershipAction) -> Payload {
    Payload::MembershipRequest(MembershipRequest::new(session.device_id().unwrap(), action))
}

/// `from` sends `payload` inside an admitted connection to `to`.
fn send(
    from: &mut Vault,
    to: &mut Vault,
    payload: Payload,
) -> Result<(), vor_vault::connection::PeerError> {
    let mut link = Link::open(from, to)?;
    link.inject(
        &mut Ends { a: from, b: to },
        End::A,
        PeerFrame::Data(payload),
    )
}

fn provider(seed: u64) -> vor_crypto::Provider {
    vor_test_fixtures::provider(seed, "access-approval", &vor_test_fixtures::clock())
}

#[test]
fn owner_approval_survives_storage_failure() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("owner.db");
    let group = GroupId::from_bytes([51; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let environment = provider(1301);
    let mut owner = vor_test_fixtures::owner_vault(&path, group, environment.fresh_storage());
    let joiner = invitation_attempt(&mut owner, provider(1302));
    let request = joiner.request().clone();
    let id = request.id();
    // The request waits, the owner verifies it, and the membership commit fails.
    let fault = raw_store(&path, &key, group).unwrap();
    FaultPoint::CommitArchive.arm(&fault).unwrap();
    assert!(approve_and_poll(&mut owner, &joiner, &request).is_err());
    assert_eq!(
        owner.epoch().get(),
        0,
        "a queued approval is not yet a commit"
    );
    assert_eq!(
        owner.access().unwrap().pending_membership().unwrap().len(),
        1
    );
    assert!(owner
        .access()
        .and_then(|grant| grant.access_grant(id))
        .is_err());
    assert!(matches!(
        owner
            .access()
            .unwrap()
            .access_requests()
            .unwrap()
            .as_slice(),
        [AccessRequestState::ApprovedQueued(_)]
    ));
    drop(owner);
    let mut owner = Vault::open(&path, group, key.clone(), environment.fresh_storage()).unwrap();
    assert!(approve_and_poll(&mut owner, &joiner, &request).is_err());
    assert_eq!(owner.epoch().get(), 0);
    assert!(matches!(
        owner
            .access()
            .unwrap()
            .access_requests()
            .unwrap()
            .as_slice(),
        [AccessRequestState::ApprovedQueued(_)]
    ));
    drop(owner);
    FaultPoint::CommitArchive.disarm(&fault).unwrap();
    let mut owner = Vault::open(&path, group, key, environment.fresh_storage()).unwrap();
    let AccessPoll::Granted(grant) = approve_and_poll(&mut owner, &joiner, &request).unwrap()
    else {
        panic!("the approved request is admitted")
    };
    assert_eq!(owner.epoch().get(), 1);
    let (session, _) = joiner.accept(&grant).unwrap();
    assert_eq!(session.epoch(), owner.epoch());
    assert!(matches!(
        owner
            .access()
            .unwrap()
            .access_requests()
            .unwrap()
            .as_slice(),
        [AccessRequestState::Granted { .. }]
    ));
    let AccessPoll::Granted(again) = approve_and_poll(&mut owner, &joiner, &request).unwrap()
    else {
        panic!("a lost grant is delivered again")
    };
    assert_eq!(again.encode(), grant.encode());
    assert_eq!(owner.epoch().get(), 1);
    // A member answers no joiner: it holds no invitation.
    let mut member = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadWrite,
        &dir.path().join("member.db"),
        provider(1304),
        provider(1305),
    );
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    assert!(poll(&mut member, &joiner, &request).is_err());
}

/// Devices join only through their own invitation: a writer's proposal to
/// add an outsider is refused on arrival, and the outsider's invitation
/// still admits it.
#[test]
fn a_writer_proposal_to_add_an_outsider_is_refused() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("owner.db");
    let group = GroupId::from_bytes([52; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let environment = provider(1401);
    let mut owner = vor_test_fixtures::owner_vault(&path, group, environment.fresh_storage());
    let (mut writer, session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadWrite,
        &dir.path().join("writer.db"),
        provider(1402),
        provider(1412),
    );
    let outsider = invitation_attempt(&mut owner, provider(1403));
    let request = outsider.request().clone();
    // The writer proposes the outsider before the owner has seen its request.
    let proposal = crafted(&session, MembershipAction::Add(request.clone()));
    assert!(send(&mut writer, &mut owner, proposal).is_err());
    assert!(owner
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    drop(owner);
    let mut owner = Vault::open(&path, group, key, environment.fresh_storage()).unwrap();
    assert_eq!(owner.epoch().get(), 1);
    assert!(owner
        .access()
        .and_then(|grant| grant.access_grant(request.id()))
        .is_err());
    assert!(!owner
        .access()
        .unwrap()
        .access_requests()
        .unwrap()
        .iter()
        .any(|state| state.request().id() == request.id()));
    assert!(matches!(
        approve_and_poll(&mut owner, &outsider, &request).unwrap(),
        AccessPoll::Granted(_)
    ));
    assert_eq!(owner.epoch().get(), 2);
}

#[test]
fn writer_flood_cannot_exhaust_owner_admission_capacity() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("owner.db");
    let group = GroupId::from_bytes([53; 32]);
    let key = vor_test_fixtures::test_master_key_arc();
    let environment = provider(1501);
    let mut owner = vor_test_fixtures::owner_vault(&path, group, environment.fresh_storage());
    let (mut writer, session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadWrite,
        &dir.path().join("writer.db"),
        provider(1502),
        provider(1512),
    );
    // A modified writer bypasses its own queue limits. The receiver bounds it.
    let mut link = Link::open(&mut writer, &mut owner).unwrap();
    let mut delivered = 0;
    // Each proposal names another target, so each is a distinct request.
    for target in 0..=u8::MAX {
        let flood = crafted(
            &session,
            MembershipAction::Remove(vor_test_fixtures::clock::fixture_device(target)),
        );
        let mut ends = Ends {
            a: &mut writer,
            b: &mut owner,
        };
        if link
            .inject(&mut ends, End::A, PeerFrame::Data(flood))
            .is_ok()
        {
            delivered += 1;
        } else {
            // The owner also bounds how often one device may connect.
            match Link::open(&mut writer, &mut owner) {
                Ok(reopened) => link = reopened,
                Err(_) => break,
            }
        }
    }
    drop(link);
    assert!(
        delivered >= 32,
        "only {delivered} proposals reached the owner"
    );
    assert!(owner.access().unwrap().pending_membership().unwrap().len() <= 32);
    drop(owner);
    let mut owner = Vault::open(&path, group, key, environment.fresh_storage()).unwrap();
    let outsider = invitation_attempt(&mut owner, provider(1503));
    assert!(
        matches!(
            approve_and_poll(&mut owner, &outsider, outsider.request()).unwrap(),
            AccessPoll::Granted(_)
        ),
        "writer proposals cannot consume owner capacity"
    );
    assert_eq!(owner.epoch().get(), 2);
    assert!(owner.access().unwrap().pending_membership().unwrap().len() <= 32);
}

/// Joining is invitation-only: a request whose invitation was cancelled, or
/// one never presented to the owner, never applies, whoever proposes it.
#[test]
fn an_add_without_a_verified_invitation_proof_never_applies() {
    let dir = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([54; 32]);
    let environment = provider(1601);
    let mut owner = vor_test_fixtures::owner_vault(
        &dir.path().join("owner.db"),
        group,
        environment.fresh_storage(),
    );
    let (mut writer, session) = vor_test_fixtures::joined_with_session(
        &mut owner,
        MemberAccess::ReadWrite,
        &dir.path().join("writer.db"),
        provider(1602),
        provider(1612),
    );
    // One outsider's invitation was cancelled; the other's was never presented.
    let revoked = invitation_attempt(&mut owner, provider(1603));
    owner
        .access_mut()
        .unwrap()
        .cancel_invitation(revoked.request().invitation().id())
        .unwrap();
    let unpresented = invitation_attempt(&mut owner, provider(1604));
    for outsider in [&revoked, &unpresented] {
        let proposal = crafted(&session, MembershipAction::Add(outsider.request().clone()));
        assert!(send(&mut writer, &mut owner, proposal).is_err());
        assert_eq!(owner.epoch().get(), 1);
    }
    assert!(approve_and_poll(&mut owner, &revoked, revoked.request()).is_err());
    assert_eq!(owner.epoch().get(), 1);
    assert_eq!(owner.membership_view().unwrap().members.len(), 2);
}

/// A vault holds at most 160 devices, its owner included, counting the
/// requests already on their way in. Past that the owner answers that the
/// vault is full, and the refused invitation stays unused.
#[test]
fn the_owner_refuses_access_once_the_vault_is_full() {
    const MAX_MEMBERS: usize = 160;
    let dir = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([54; 32]);
    let mut owner =
        vor_test_fixtures::owner_vault(&dir.path().join("owner.db"), group, provider(1601));
    for index in 0..MAX_MEMBERS - 2 {
        let attempt = invitation_attempt(&mut owner, provider(1700 + index as u64));
        let joined = vor_test_fixtures::admit_attempt(&mut owner, &attempt);
        vor_test_fixtures::meet(&mut owner, &joined);
    }
    assert_eq!(
        owner.membership_view().unwrap().members.len(),
        MAX_MEMBERS - 1
    );
    // The last seat is held by a request on its way in: the owner recorded
    // it and bound its invitation, and its admission's commit failed.
    let last = vor_test_fixtures::invited_attempt(
        &mut owner,
        &vor_test_fixtures::policy(MemberAccess::ReadWrite),
        provider(1602),
    );
    let refused = invitation_attempt(&mut owner, provider(1603));
    let fault = raw_store(
        dir.path().join("owner.db"),
        vor_test_fixtures::test_master_key(),
        group,
    )
    .unwrap();
    FaultPoint::CommitArchive.arm(&fault).unwrap();
    assert!(approve_and_poll(&mut owner, &last, last.request()).is_err());
    FaultPoint::CommitArchive.disarm(&fault).unwrap();
    assert!(matches!(
        approve_and_poll(&mut owner, &refused, refused.request()).unwrap(),
        AccessPoll::Full
    ));
    assert!(matches!(
        approve_and_poll(&mut owner, &last, last.request()).unwrap(),
        AccessPoll::Granted(_)
    ));
    assert_eq!(owner.membership_view().unwrap().members.len(), MAX_MEMBERS);
    assert!(matches!(
        approve_and_poll(&mut owner, &refused, refused.request()).unwrap(),
        AccessPoll::Full
    ));
    assert!(!owner
        .access()
        .unwrap()
        .access_requests()
        .unwrap()
        .iter()
        .any(|state| state.request().id() == refused.request().id()));
}
