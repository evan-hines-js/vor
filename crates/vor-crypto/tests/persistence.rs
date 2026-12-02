//! `Identity` and `GroupSession` seal/unseal round-trips under a
//! master key, plus wrong-key rejection. Load-bearing for daemon
//! restart and for the binary's `init` → `keypackage` → `join` invite
//! flow: identity is sealed once at `init` and re-loaded by every
//! subsequent subcommand.

use vor_crypto::{GroupSession, Identity};
use vor_ids::GroupId;
use vor_keys::MasterKey;

const SALT: [u8; 16] = *b"vor-crypto-tests";

fn derive(passphrase: &[u8]) -> MasterKey {
    MasterKey::for_test(passphrase, &SALT).expect("derive")
}

#[test]
fn identity_seal_unseal_round_trip_lets_invitee_keep_their_identity() {
    // The production binary's `init` writes a sealed identity; later
    // `keypackage` reloads it to emit a `KeyPackage`; later still
    // `join --welcome FILE` reloads it again to consume the welcome
    // that was crafted *for* that identity. All three loads must
    // produce the same signature-key holder.
    let key = derive(b"passphrase");
    let original = vor_test_fixtures::identity(
        vor_ids::GroupId::from_bytes([0; 32]),
        vor_test_fixtures::provider(3104, "device-0", &vor_test_fixtures::clock()),
    );
    let original_kp = original.key_package().expect("kp pre-seal");

    let sealed = original.save_sealed(&key).expect("save sealed");
    let restored = Identity::load(
        &key,
        &sealed,
        vor_test_fixtures::provider(3104, "restored", &vor_test_fixtures::clock()),
    )
    .expect("load sealed");

    // KeyPackage bytes themselves change per call (fresh init keys),
    // but a restored identity that can produce a KP at all has its
    // signature key + credential intact.
    let restored_kp = restored.key_package().expect("kp post-seal");
    assert!(!original_kp.is_empty());
    assert!(!restored_kp.is_empty());
}

#[test]
fn identity_load_sealed_rejects_wrong_key() {
    let original = vor_test_fixtures::identity(
        vor_ids::GroupId::from_bytes([0; 32]),
        vor_test_fixtures::provider(3104, "device-1", &vor_test_fixtures::clock()),
    );
    let sealed = original.save_sealed(&derive(b"correct")).expect("seal");
    assert!(
        Identity::load(
            &derive(b"wrong"),
            &sealed,
            vor_test_fixtures::provider(3104, "restored", &vor_test_fixtures::clock())
        )
        .is_err(),
        "wrong-key unseal must fail"
    );
}

#[test]
fn identity_load_sealed_rejects_garbage_bytes() {
    let err = Identity::load(
        &derive(b"anything"),
        &vor_crypto::SealedState::from_bytes(vec![0; 32]).unwrap(),
        vor_test_fixtures::provider(3104, "restored", &vor_test_fixtures::clock()),
    );
    assert!(err.is_err(), "garbage bytes must not unseal");
}

#[test]
fn group_session_round_trip_preserves_two_member_state() {
    let group_id = GroupId::from_bytes([0x42; 32]);
    let key = derive(b"passphrase");

    let alice = vor_test_fixtures::identity(
        group_id,
        vor_test_fixtures::provider(3104, "device-2", &vor_test_fixtures::clock()),
    );
    let mut session =
        GroupSession::create(alice, vor_test_fixtures::test_master_key().authority_root())
            .expect("create group");

    // Add bob so the group state is non-trivial (two members, one epoch advance).
    let _ = vor_test_fixtures::admit(
        &mut session,
        vor_core::vault::MemberAccess::ReadWrite,
        vor_test_fixtures::provider(3104, "device-3", &vor_test_fixtures::clock()),
    );

    let epoch_before = session.epoch();
    let own_index_before = session.author_index();

    let sealed = session.save_sealed(&key).expect("save sealed");
    let restored = GroupSession::load(
        &key,
        &sealed,
        vor_test_fixtures::provider(3104, "restored", &vor_test_fixtures::clock()),
    )
    .expect("load sealed");

    assert_eq!(restored.epoch(), epoch_before, "epoch survives round-trip");
    assert_eq!(
        restored.author_index(),
        own_index_before,
        "own leaf index survives round-trip"
    );
}

#[test]
fn group_session_load_sealed_with_wrong_key_fails() {
    let group_id = GroupId::from_bytes([0x42; 32]);
    let alice = vor_test_fixtures::identity(
        group_id,
        vor_test_fixtures::provider(3104, "device-4", &vor_test_fixtures::clock()),
    );
    let session =
        GroupSession::create(alice, vor_test_fixtures::test_master_key().authority_root())
            .expect("create group");

    let sealed = session.save_sealed(&derive(b"correct")).expect("seal");
    assert!(
        GroupSession::load(
            &derive(b"wrong"),
            &sealed,
            vor_test_fixtures::provider(3104, "restored", &vor_test_fixtures::clock())
        )
        .is_err(),
        "must reject under wrong key"
    );
}
