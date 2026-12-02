//! After a join, the joining device and the owner's device each show a code
//! derived from the invitation and both devices' keys. They match only when
//! both talked to each other.
use vor_crypto::{
    pairing::{DispatchWindow, Invitation, JoinAttempt, JoinCode},
    GroupSession, Identity,
};
use vor_ids::GroupId;
use vor_test_fixtures::onion_address;

fn identity(group: GroupId, label: &str) -> Identity {
    vor_test_fixtures::identity(
        group,
        vor_test_fixtures::provider(31, label, &vor_test_fixtures::clock()),
    )
}

fn invitation(owner: &GroupSession) -> Invitation {
    owner
        .as_committer()
        .unwrap()
        .create_invitation(onion_address(1))
        .unwrap()
}

fn attempt(invitation: &Invitation, label: &str) -> JoinAttempt {
    JoinAttempt::from_invitation(
        invitation,
        DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_test_fixtures::provider(31, label, &vor_test_fixtures::clock()),
    )
    .unwrap()
}

/// The owner's code for a request it verified.
fn owner_code(owner: &GroupSession, invitation: &Invitation, joiner: &JoinAttempt) -> JoinCode {
    owner
        .verify_access_request(joiner.request(), invitation)
        .unwrap()
        .join_code()
}

#[test]
fn both_devices_derive_the_same_code() {
    let owner = GroupSession::create(
        identity(GroupId::from_bytes([40; 32]), "owner"),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let invitation = invitation(&owner);
    let joiner = attempt(&invitation, "joiner");
    assert_eq!(joiner.join_code(), owner_code(&owner, &invitation, &joiner));
    let other = attempt(&invitation, "other joiner");
    assert_ne!(other.join_code(), joiner.join_code());
}

/// Someone between the two devices swaps the invitation for one naming its
/// own keys, then joins the real vault with its own device. Each leg is
/// cryptographically sound, and the codes on the two real devices differ.
#[test]
fn a_device_in_the_middle_cannot_make_the_codes_match() {
    let group = GroupId::from_bytes([41; 32]);
    let owner = GroupSession::create(
        identity(group, "owner"),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let real = invitation(&owner);
    // The interceptor answers the joiner as an owner of the same vault id.
    let interceptor = GroupSession::create(
        identity(group, "interceptor"),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let substituted = invitation(&interceptor);
    assert_ne!(substituted.committer().noise(), real.committer().noise());
    let joiner = attempt(&substituted, "joiner");
    let joiner_leg = owner_code(&interceptor, &substituted, &joiner);
    assert_eq!(joiner.join_code(), joiner_leg);
    let relay = attempt(&real, "interceptor's device");
    let owner_leg = owner_code(&owner, &real, &relay);
    assert_eq!(relay.join_code(), owner_leg);
    assert_ne!(joiner.join_code(), owner_leg);
}

#[test]
fn the_code_reads_as_six_groups_of_four_digits() {
    let owner = GroupSession::create(
        identity(GroupId::from_bytes([42; 32]), "owner"),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let code = attempt(&invitation(&owner), "joiner").join_code();
    let text = code.to_string();
    let groups: Vec<&str> = text.split(' ').collect();
    assert_eq!(groups.len(), 6);
    assert!(groups
        .iter()
        .all(|group| group.len() == 4 && group.bytes().all(|b| b.is_ascii_digit())));
    assert_eq!(JoinCode::from_bytes(*code.as_bytes()), code);
}
