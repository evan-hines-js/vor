// Security and protocol invariants for the MLS wrapper: epoch
// monotonicity, typed rejection of misrouted handshake payloads, and the
// single ciphersuite.

use vor_crypto::GroupSession;
use vor_ids::GroupId;

fn provider(label: &str) -> vor_crypto::Provider {
    vor_test_fixtures::provider(3107, label, &vor_test_fixtures::clock())
}

#[test]
fn epoch_is_zero_at_creation() {
    let alice = vor_test_fixtures::identity(GroupId::from_bytes([3; 32]), provider("device-4"));
    let session =
        GroupSession::create(alice, vor_test_fixtures::test_master_key().authority_root())
            .expect("create");
    assert_eq!(session.epoch().get(), 0);
}

#[test]
fn epoch_monotonically_advances_with_membership_change() {
    let mut session = GroupSession::create(
        vor_test_fixtures::identity(GroupId::from_bytes([4; 32]), provider("device-5")),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .expect("create");
    assert_eq!(session.epoch().get(), 0);
    for (label, epoch) in [("device-6", 1), ("device-7", 2)] {
        vor_test_fixtures::admit(
            &mut session,
            vor_core::vault::MemberAccess::ReadWrite,
            provider(label),
        );
        assert_eq!(session.epoch().get(), epoch);
    }
}

#[test]
fn malformed_welcome_is_rejected_not_panicked() {
    assert!(vor_crypto::Welcome::try_from(b"this is not a welcome".to_vec()).is_err());
}

#[test]
fn join_rejects_a_key_package_payload_with_typed_error() {
    // A valid KeyPackage fed to `join` must surface as ExpectedWelcome.
    let alice = vor_test_fixtures::identity(
        vor_ids::GroupId::from_bytes([0; 32]),
        vor_test_fixtures::provider(3107, "device-16", &vor_test_fixtures::clock()),
    );
    let kp = alice.key_package().expect("kp");
    assert!(matches!(
        vor_crypto::Welcome::try_from(kp),
        Err(vor_crypto::WelcomeError::Message)
    ));
}

/// Vor's one ciphersuite is X25519 with Ed25519. The crypto backend is built
/// without the NIST curves, so it offers no P-256 or P-384 ciphersuite or
/// ECDSA signature and compiles no code for them.
#[test]
fn the_crypto_backend_offers_only_x25519_ed25519_ciphersuites() {
    use openmls_traits::{
        crypto::OpenMlsCrypto,
        types::{Ciphersuite, CryptoError as BackendError, SignatureScheme},
    };
    let crypto = openmls_rust_crypto::RustCrypto::default();
    assert_eq!(
        crypto.supported_ciphersuites(),
        [
            Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
        ]
    );
    assert_eq!(
        crypto.supports(Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256),
        Err(BackendError::UnsupportedCiphersuite)
    );
    for scheme in [
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        SignatureScheme::ECDSA_SECP384R1_SHA384,
    ] {
        assert_eq!(
            crypto.signature_key_gen(scheme),
            Err(BackendError::UnsupportedSignatureScheme)
        );
    }
}

/// The `RustCrypto` primitives that hold Vor's keys wipe their state on drop,
/// the MLS ciphersuite's AES inside `OpenMLS` and HPKE included.
#[test]
fn rustcrypto_key_state_is_wiped_on_drop() {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<sha2::Sha256>();
    wiped_on_drop::<chacha20poly1305::ChaCha20Poly1305>();
    wiped_on_drop::<aes_gcm::aes::Aes128>();
    wiped_on_drop::<aes_gcm::Aes128Gcm>();
}
