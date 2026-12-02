use vor_crypto::{
    pairing::{DispatchWindow, Invitation, JoinAttempt, SignedAccessRequest},
    CryptoError, GroupSession, Identity,
};
use vor_ids::GroupId;
use vor_test_fixtures::onion_address;
fn identity(group: GroupId, seed: u8) -> Identity {
    vor_test_fixtures::identity(
        group,
        vor_test_fixtures::provider(
            u64::from(seed),
            "access-request",
            &vor_test_fixtures::clock(),
        ),
    )
}
/// A real invitation issued by `owner`, and a join attempt from it.
fn invited(owner: &GroupSession, seed: u8) -> (Invitation, JoinAttempt) {
    let invitation = owner
        .as_committer()
        .unwrap()
        .create_invitation(onion_address(1))
        .unwrap();
    let attempt = attempt_from(&invitation, seed);
    (invitation, attempt)
}
fn attempt_from(invitation: &Invitation, seed: u8) -> JoinAttempt {
    JoinAttempt::from_invitation(
        invitation,
        DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(
            u64::from(seed),
            "access-request",
            &vor_test_fixtures::clock(),
        ),
    )
    .unwrap()
}
#[test]
fn access_request_binds_the_joining_device_and_vault_before_approval() {
    let group = GroupId::from_bytes([12; 32]);
    let mut owner = GroupSession::create(
        identity(group, 1),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let (invitation, attempt) = invited(&owner, 2);
    let request = SignedAccessRequest::decode(&attempt.request().encode()).unwrap();
    let verified = owner.verify_access_request(&request, &invitation).unwrap();
    assert_eq!(verified.device(), attempt.device_id());
    assert_eq!(verified.invitation(), invitation.id());
    assert_eq!(
        owner.epoch().get(),
        0,
        "request verification is not approval"
    );
    let added = owner
        .as_committer_mut()
        .unwrap()
        .add_access_request(
            &verified,
            &vor_test_fixtures::admission(&verified, vor_core::vault::MemberAccess::ReadWrite),
        )
        .unwrap();
    assert!(!added.welcome().as_bytes().is_empty());
    assert_eq!(owner.epoch().get(), 1);
    assert!(owner.contains_device(attempt.device_id()));
    let foreign = GroupSession::create(
        identity(GroupId::from_bytes([13; 32]), 3),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    assert!(foreign
        .verify_access_request(&request, &invitation)
        .is_err());
    let mut bytes = request.encode();
    *bytes.last_mut().unwrap() ^= 1;
    let tampered = SignedAccessRequest::decode(&bytes).unwrap();
    assert!(owner.verify_access_request(&tampered, &invitation).is_err());
    let mut trailing = request.encode();
    trailing.push(0);
    assert!(SignedAccessRequest::decode(&trailing).is_err());
}
#[test]
fn request_encoding_replays_with_controlled_entropy_and_time() {
    let build = || {
        let owner = GroupSession::create(
            identity(GroupId::from_bytes([14; 32]), 3),
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap();
        invited(&owner, 4).1.request().encode()
    };
    assert_eq!(build(), build());
}
/// A request is verified only against the invitation it redeems, and only
/// against an invitation the vault's own authority signed.
#[test]
fn a_request_is_refused_against_any_other_invitation() {
    let group = GroupId::from_bytes([15; 32]);
    let owner = GroupSession::create(
        identity(group, 5),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let (invitation, attempt) = invited(&owner, 6);
    let other = owner
        .as_committer()
        .unwrap()
        .create_invitation(onion_address(2))
        .unwrap();
    assert!(matches!(
        owner.verify_access_request(attempt.request(), &other),
        Err(CryptoError::InvalidAccessRequest)
    ));
    // A same-vault invitation signed by a device that is not the authority.
    let impostor = GroupSession::create(
        identity(group, 7),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let forged = impostor
        .as_committer()
        .unwrap()
        .create_invitation(onion_address(1))
        .unwrap();
    let forged_attempt = attempt_from(&forged, 8);
    assert!(matches!(
        owner.verify_access_request(forged_attempt.request(), &forged),
        Err(CryptoError::InvalidAccessRequest)
    ));
    assert_eq!(
        owner
            .verify_access_request(attempt.request(), &invitation)
            .unwrap()
            .invitation(),
        invitation.id()
    );
}

#[test]
fn joining_rejects_trailing_welcome_bytes() {
    let mut owner = GroupSession::create(
        identity(GroupId::from_bytes([16; 32]), 7),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let (invitation, attempt) = invited(&owner, 8);
    let verified = owner
        .verify_access_request(attempt.request(), &invitation)
        .unwrap();
    let mut welcome = owner
        .as_committer_mut()
        .unwrap()
        .add_access_request(
            &verified,
            &vor_test_fixtures::admission(&verified, vor_core::vault::MemberAccess::ReadWrite),
        )
        .unwrap()
        .welcome()
        .as_bytes()
        .to_vec();
    welcome.push(0);
    assert!(vor_crypto::Welcome::try_from(welcome).is_err());
}

#[test]
fn membership_add_identity_is_the_access_request_identity_at_every_boundary() {
    use vor_crypto::membership::{MembershipAction, MembershipRequest};
    let owner = GroupSession::create(
        identity(GroupId::from_bytes([17; 32]), 10),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let request = invited(&owner, 9).1.request().clone();
    let id = request.id();
    let membership = MembershipRequest::new(
        vor_test_fixtures::clock::fixture_device(1),
        MembershipAction::Add(request),
    );
    assert_eq!(
        membership.id(),
        vor_crypto::membership::MembershipRequestId::Admission(id)
    );
    let mut bytes = borsh::to_vec(&membership).unwrap();
    assert!(borsh::from_slice::<MembershipRequest>(&bytes).is_ok());
    bytes[32] = 9;
    assert!(borsh::from_slice::<MembershipRequest>(&bytes).is_err());
}
