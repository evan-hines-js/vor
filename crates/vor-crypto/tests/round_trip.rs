//! Two-member create → welcome round trip: the joiner reaches the creator's
//! epoch with the same epoch secrets, which admission and addresses use.

use vor_crypto::GroupSession;
use vor_ids::GroupId;

#[test]
fn alice_to_bob_round_trip_agrees_on_the_epoch_secrets() {
    let alice = vor_test_fixtures::identity(
        GroupId::from_bytes([1; 32]),
        vor_test_fixtures::provider(3106, "device-0", &vor_test_fixtures::clock()),
    );
    let mut alice_session =
        GroupSession::create(alice, vor_test_fixtures::test_master_key().authority_root())
            .expect("alice creates group");
    let bob_session = vor_test_fixtures::admit(
        &mut alice_session,
        vor_core::vault::MemberAccess::ReadWrite,
        vor_test_fixtures::provider(3106, "device-1", &vor_test_fixtures::clock()),
    )
    .session;
    assert_eq!(bob_session.epoch(), alice_session.epoch());
    assert_eq!(
        bob_session.epoch_authenticator(),
        alice_session.epoch_authenticator()
    );
}

#[test]
fn epoch_advances_after_welcome() {
    let alice = vor_test_fixtures::identity(
        GroupId::from_bytes([2; 32]),
        vor_test_fixtures::provider(3106, "device-2", &vor_test_fixtures::clock()),
    );
    let mut alice_session =
        GroupSession::create(alice, vor_test_fixtures::test_master_key().authority_root())
            .expect("create");
    let epoch_before = alice_session.epoch();
    let _ = vor_test_fixtures::admit(
        &mut alice_session,
        vor_core::vault::MemberAccess::ReadWrite,
        vor_test_fixtures::provider(3106, "device-3", &vor_test_fixtures::clock()),
    );
    let epoch_after = alice_session.epoch();
    assert!(
        epoch_after.get() > epoch_before.get(),
        "epoch must advance when membership changes"
    );
}
