//! The entry seal: every stored entry version's encoding, sealed under the
//! vault's entry seal key and bound to its vault and revision.

use vor_ids::GroupId;
use vor_keys::{EntrySealKey, KeyError, MasterKey};

const VAULT: GroupId = GroupId::from_bytes([0x41; 32]);
const REVISION: [u8; 32] = [0x52; 32];

fn master() -> MasterKey {
    MasterKey::for_test(b"entry seal", &[5; 16]).expect("master")
}

fn key(vault: GroupId) -> EntrySealKey {
    master().entry_seal_key(vault).expect("pinned")
}

#[test]
fn a_sealed_encoding_opens_to_exactly_its_bytes() {
    let key = key(VAULT);
    let sealed = key.seal(&REVISION, b"a stored version").expect("seal");
    assert_eq!(
        sealed.len(),
        b"a stored version".len() + EntrySealKey::OVERHEAD
    );
    let opened = key.open(&REVISION, &sealed).expect("open");
    assert_eq!(opened.as_slice(), b"a stored version");
    assert_eq!(opened.capacity(), opened.len(), "sized up front");
}

#[test]
fn the_sealed_bytes_hold_no_plaintext() {
    let plaintext = b"correct horse battery staple";
    let sealed = key(VAULT).seal(&REVISION, plaintext).expect("seal");
    assert!(!sealed
        .windows(plaintext.len())
        .any(|window| window == plaintext));
}

/// One version always seals to the same bytes: its key is its own, derived
/// from its revision, which commits to exactly those bytes.
#[test]
fn a_version_seals_the_same_way_each_time_and_each_revision_its_own_way() {
    let key = key(VAULT);
    let sealed = key.seal(&REVISION, b"same").expect("seal");
    assert_eq!(sealed, key.seal(&REVISION, b"same").expect("seal"));
    assert_ne!(sealed, key.seal(&[0x53; 32], b"same").expect("seal"));
}

#[test]
fn a_changed_ciphertext_or_tag_is_refused() {
    let key = key(VAULT);
    let sealed = key.seal(&REVISION, b"tamper with me").expect("seal");
    for index in [0, sealed.len() - EntrySealKey::OVERHEAD, sealed.len() - 1] {
        let mut changed = sealed.clone();
        changed[index] ^= 1;
        assert!(matches!(
            key.open(&REVISION, &changed),
            Err(KeyError::WrongKeyOrTampered)
        ));
    }
    assert!(matches!(
        key.open(&REVISION, &sealed[..sealed.len() - 1]),
        Err(KeyError::WrongKeyOrTampered)
    ));
    assert!(matches!(
        key.open(&REVISION, &sealed[..EntrySealKey::OVERHEAD - 1]),
        Err(KeyError::Truncated)
    ));
}

#[test]
fn a_version_opens_only_under_its_own_revision_vault_and_master() {
    let sealed = key(VAULT).seal(&REVISION, b"bound").expect("seal");
    assert!(matches!(
        key(VAULT).open(&[0x53; 32], &sealed),
        Err(KeyError::WrongKeyOrTampered)
    ));
    assert!(matches!(
        key(GroupId::from_bytes([0x42; 32])).open(&REVISION, &sealed),
        Err(KeyError::WrongKeyOrTampered)
    ));
    let other = MasterKey::for_test(b"another master", &[5; 16])
        .expect("master")
        .entry_seal_key(VAULT)
        .expect("pinned");
    assert!(matches!(
        other.open(&REVISION, &sealed),
        Err(KeyError::WrongKeyOrTampered)
    ));
}

/// The construction, pinned: AES-256-GCM under the HKDF of the vault's entry
/// seal key and the revision, a zero nonce, and the vault and revision as
/// associated data.
#[test]
fn the_seal_is_aes_gcm_under_the_revisions_own_key() {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use vor_ids::sign::DeriveDomain;
    let key = key(VAULT);
    let version_key = vor_keys::derive_secret::<32>(
        key.bytes_for_test(),
        DeriveDomain::EntryVersionSeal,
        &[&REVISION],
    );
    let mut associated = VAULT.as_bytes().to_vec();
    associated.extend_from_slice(&REVISION);
    let expected = aes_gcm::Aes256Gcm::new((&*version_key).into())
        .encrypt(
            &[0; 12].into(),
            Payload {
                msg: b"pinned",
                aad: &associated,
            },
        )
        .expect("encrypt");
    assert_eq!(key.seal(&REVISION, b"pinned").expect("seal"), expected);
    assert_eq!(
        *key.bytes_for_test(),
        *vor_keys::derive_secret::<32>(
            master().bytes_for_test(),
            DeriveDomain::EntrySeal,
            &[VAULT.as_bytes()],
        )
    );
}
