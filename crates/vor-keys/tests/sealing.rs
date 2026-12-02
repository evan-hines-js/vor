//! `MasterKey` AEAD seal/unseal round-trip and rejection properties.

use rand::rngs::SysRng;
use vor_keys::{KeyError, MasterKey, SealPurpose, Sealed};

const SALT: [u8; 16] = *b"vor-test-salt-01";

fn key(label: &[u8]) -> MasterKey {
    MasterKey::for_test(label, &SALT).expect("derive")
}

#[test]
fn seal_and_unseal_round_trip() {
    let key = key(b"correct horse battery");
    let sealed = key
        .seal(SealPurpose::Identity, b"hello at rest", &mut SysRng)
        .expect("seal");
    let plaintext = key.unseal(SealPurpose::Identity, &sealed).expect("unseal");
    assert_eq!(plaintext.as_slice(), b"hello at rest");
}

#[test]
fn generate_succeeds_with_mlock_on_a_normal_dev_environment() {
    // The mlock acquisition runs before the key bytes are written — if
    // RLIMIT_MEMLOCK is too tight or the kernel refuses page locking,
    // generate returns KeyError::Mlock. On every supported environment
    // this must succeed; if it fails on CI, raise the runner's
    // RLIMIT_MEMLOCK / grant CAP_IPC_LOCK rather than weaken the policy.
    let key =
        MasterKey::generate(&mut SysRng).expect("generate must succeed when mlock is allowed");
    let sealed = key
        .seal(SealPurpose::Identity, b"ok", &mut SysRng)
        .expect("locked key seals");
    assert_eq!(
        key.unseal(SealPurpose::Identity, &sealed)
            .expect("locked key unseals")
            .as_slice(),
        b"ok"
    );
}

#[test]
fn a_tampered_seal_is_reported_as_wrong_key_or_tampered() {
    let key = key(b"passphrase");
    let mut bytes = key
        .seal(SealPurpose::Identity, b"important", &mut SysRng)
        .expect("seal")
        .into_vec();
    let tail = bytes.len() - 1;
    bytes[tail] ^= 0x01;
    let tampered = Sealed::new(bytes).expect("still long enough");
    assert!(matches!(
        key.unseal(SealPurpose::Identity, &tampered),
        Err(KeyError::WrongKeyOrTampered)
    ));
}

#[test]
fn sealed_bytes_hold_at_least_a_nonce_and_a_tag() {
    let key = key(b"passphrase");
    let bytes = key
        .seal(SealPurpose::Identity, b"", &mut SysRng)
        .expect("seal")
        .into_vec();
    assert_eq!(bytes.len(), Sealed::MIN_BYTES);
    assert!(Sealed::new(bytes.clone()).is_ok());
    assert!(matches!(
        Sealed::new(bytes[..bytes.len() - 1].to_vec()),
        Err(KeyError::Truncated)
    ));
    assert!(matches!(Sealed::new(Vec::new()), Err(KeyError::Truncated)));
}

#[test]
fn unseal_with_wrong_key_fails() {
    let alice = key(b"alice's passphrase");
    let bob = key(b"bob's passphrase");
    let sealed = alice
        .seal(SealPurpose::Identity, b"alice's secret", &mut SysRng)
        .expect("seal");
    assert!(matches!(
        bob.unseal(SealPurpose::Identity, &sealed),
        Err(KeyError::WrongKeyOrTampered)
    ));
}

#[test]
fn two_seals_of_the_same_plaintext_produce_distinct_ciphertexts() {
    let key = key(b"passphrase");
    let c1 = key
        .seal(SealPurpose::Identity, b"identical", &mut SysRng)
        .expect("seal 1");
    let c2 = key
        .seal(SealPurpose::Identity, b"identical", &mut SysRng)
        .expect("seal 2");
    assert_ne!(
        c1.as_bytes(),
        c2.as_bytes(),
        "AEAD nonce must be random per seal"
    );
}

/// An entropy source that always fails.
struct NoEntropy;
impl rand::TryRng for NoEntropy {
    type Error = std::io::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(std::io::Error::other("no entropy"))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(std::io::Error::other("no entropy"))
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        Err(std::io::Error::other("no entropy"))
    }
}
impl rand::TryCryptoRng for NoEntropy {}

#[test]
fn sealing_without_entropy_reports_entropy() {
    let key = key(b"passphrase");
    assert!(matches!(
        key.seal(SealPurpose::Identity, b"secret", &mut NoEntropy),
        Err(KeyError::Entropy)
    ));
}

#[test]
fn sealed_state_opens_only_for_the_purpose_it_was_sealed_for() {
    let key = key(b"purpose");
    let sealed = key
        .seal(SealPurpose::GroupSession, b"session", &mut SysRng)
        .expect("seal");
    for other in [SealPurpose::Identity, SealPurpose::JoinAttempt] {
        assert!(matches!(
            key.unseal(other, &sealed),
            Err(KeyError::WrongKeyOrTampered)
        ));
    }
    assert_eq!(
        key.unseal(SealPurpose::GroupSession, &sealed)
            .expect("unseal")
            .as_slice(),
        b"session"
    );
}
