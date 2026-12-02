//! Every subkey derives from the master key for one vault and one purpose.
//!
//! The same master key produces a distinct 32-byte key for every vault and
//! every purpose, so cross-vault or cross-purpose reuse is impossible without
//! the derivation step.
//!
//! Spec: `docs/DESIGN.md § On disk`.

use vor_ids::{DeviceKey, GroupId};
use vor_keys::{InvitationSeed, MasterKey};

fn master() -> MasterKey {
    MasterKey::for_test(b"group-storage test master", &[9u8; 16]).expect("master")
}

const VAULT: GroupId = GroupId::from_bytes([0x11; 32]);

#[test]
fn derive_is_deterministic_for_same_inputs() {
    let m = master();
    assert_eq!(*m.store_key(VAULT), *m.store_key(VAULT));
}

/// The vault's device-local database key is the vault's own: it differs
/// for each vault and each master key, and from the portable store's key.
#[test]
fn the_local_store_key_differs_across_vaults_masters_and_the_portable_store() {
    let m = master();
    let other = MasterKey::for_test(b"second master", &[9u8; 16]).expect("m2");
    let local = *m.local_store_key(VAULT);
    assert_eq!(local, *m.local_store_key(VAULT));
    assert_ne!(local, *m.store_key(VAULT));
    assert_ne!(local, *m.local_store_key(GroupId::from_bytes([0x22; 32])));
    assert_ne!(local, *other.local_store_key(VAULT));
}

#[test]
fn derive_differs_across_vaults_and_masters() {
    let m = master();
    let other = MasterKey::for_test(b"second master", &[9u8; 16]).expect("m2");
    let k = *m.store_key(VAULT);
    assert_ne!(k, *m.store_key(GroupId::from_bytes([0x22; 32])));
    assert_ne!(k, *other.store_key(VAULT));
}

/// The device whose signing key is seeded `seed`.
fn device(seed: u8) -> DeviceKey {
    DeviceKey::try_from(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key())
        .expect("a valid key")
}

#[test]
fn every_purpose_and_its_material_derive_a_distinct_key() {
    let m = master();
    let a = device(1);
    let b = device(2);
    let seed = |byte| InvitationSeed::from_bytes([byte; 32]);
    let keys: std::collections::BTreeSet<[u8; 32]> = [
        *m.store_key(VAULT),
        *m.entry_seal_key(VAULT).expect("pinned").bytes_for_test(),
        *m.noise_seed(VAULT, a),
        *m.noise_seed(VAULT, b),
        *m.onion_identity_seed(VAULT, a),
        *m.onion_discovery_seed(VAULT, a),
        *m.invitation_service_seed(VAULT, a, &seed(3)),
        *m.invitation_service_seed(VAULT, a, &seed(4)),
        *m.local_store_key(VAULT),
    ]
    .into_iter()
    .collect();
    assert_eq!(keys.len(), 9);
}

/// A device's static ML-KEM seed is its own 64-byte derivation per vault
/// and device, apart from its Noise seed.
#[test]
fn kem_seeds_are_distinct_per_vault_and_device() {
    let m = master();
    let other_vault = vor_ids::GroupId::from_bytes([8; 32]);
    let seeds: std::collections::BTreeSet<[u8; 64]> = [
        *m.kem_seed(VAULT, device(1)),
        *m.kem_seed(VAULT, device(2)),
        *m.kem_seed(other_vault, device(1)),
    ]
    .into_iter()
    .collect();
    assert_eq!(seeds.len(), 3);
    assert_eq!(*m.kem_seed(VAULT, device(1)), *m.kem_seed(VAULT, device(1)));
    assert_ne!(
        m.kem_seed(VAULT, device(1))[..32],
        *m.noise_seed(VAULT, device(1))
    );
}

/// The HKDF info is each field with a 8-byte big-endian length: the purpose
/// label, the vault, then the purpose's material in order.
#[test]
fn derivation_info_is_length_prefixed() {
    use hkdf::Hkdf;
    use sha2::{Digest, Sha256};
    let m = master();
    let expected = |master: &[u8; 32], fields: &[&[u8]]| {
        let mut info = Vec::new();
        for field in fields {
            info.extend_from_slice(&u64::try_from(field.len()).unwrap().to_be_bytes());
            info.extend_from_slice(field);
        }
        let mut out = [0; 32];
        Hkdf::<Sha256>::new(None, master)
            .expand(&info, &mut out)
            .unwrap();
        out
    };
    let raw: [u8; 32] = Sha256::new()
        .chain_update(b"group-storage test master")
        .chain_update([0])
        .chain_update([9u8; 16])
        .finalize()
        .into();
    assert_eq!(
        *m.local_store_key(VAULT),
        expected(&raw, &[b"vor.store.local.v1", VAULT.as_bytes()])
    );
    assert_eq!(
        *m.invitation_service_seed(VAULT, device(5), &InvitationSeed::from_bytes([6; 32])),
        expected(
            &raw,
            &[
                b"vor.onion.invitation.v2",
                VAULT.as_bytes(),
                device(5).as_bytes(),
                &[6; 32]
            ]
        )
    );
    // The one HKDF helper frames its parts the same way, under its domain.
    let shared = [7; 32];
    let derived: [u8; 32] = *vor_keys::derive_secret::<32>(
        &shared,
        vor_ids::sign::DeriveDomain::FileSession,
        &[b"request", &[8; 32]],
    );
    assert_eq!(
        derived,
        expected(&shared, &[b"vor.files.session.v3", b"request", &[8; 32]])
    );
}
