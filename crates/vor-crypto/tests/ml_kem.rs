//! Vor's ML-KEM-768 against NIST's FIPS 203 ACVP known answers: key
//! generation from a seed, deterministic encapsulation, and the
//! encapsulation-key check every decoded key passes.
use vor_crypto::kem::{
    encapsulate, KemCiphertext, KemError, KemPublic, KemSecret, CIPHERTEXT_BYTES,
    ENCAPSULATION_KEY_BYTES,
};

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    key_gen: Vec<KeyGen>,
    encapsulation: Vec<Encapsulation>,
    encapsulation_key_check: Vec<KeyCheck>,
}

#[derive(serde::Deserialize)]
struct KeyGen {
    d: String,
    z: String,
    ek: String,
}

#[derive(serde::Deserialize)]
struct Encapsulation {
    ek: String,
    m: String,
    c: String,
    k: String,
}

#[derive(serde::Deserialize)]
struct KeyCheck {
    ek: String,
    valid: bool,
}

fn vectors() -> Vectors {
    serde_json::from_str(include_str!("vectors/ml_kem_768.json")).unwrap()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    hex::decode(text).unwrap().try_into().unwrap()
}

#[test]
fn key_generation_matches_fips_203_known_answers() {
    for case in vectors().key_gen {
        let mut seed = [0; 64];
        seed[..32].copy_from_slice(&array::<32>(&case.d));
        seed[32..].copy_from_slice(&array::<32>(&case.z));
        let secret = KemSecret::from_seed(&seed);
        assert_eq!(hex::encode(secret.public().as_bytes()), case.ek);
    }
}

#[test]
fn encapsulation_matches_fips_203_known_answers() {
    for case in vectors().encapsulation {
        let public = KemPublic::try_from(&hex::decode(&case.ek).unwrap()[..]).unwrap();
        let (ciphertext, shared) = encapsulate(&public, &array::<32>(&case.m));
        assert_eq!(hex::encode(ciphertext.as_bytes()), case.c);
        assert_eq!(hex::encode(*shared), case.k);
    }
}

#[test]
fn decoded_encapsulation_keys_pass_the_fips_203_key_check() {
    let checks = vectors().encapsulation_key_check;
    assert!(checks.iter().any(|case| case.valid) && checks.iter().any(|case| !case.valid));
    for case in checks {
        let decoded = KemPublic::try_from(&hex::decode(&case.ek).unwrap()[..]);
        assert_eq!(decoded.is_ok(), case.valid);
        if !case.valid {
            assert_eq!(decoded.err(), Some(KemError::PublicKey));
        }
    }
}

#[test]
fn keys_and_ciphertexts_of_any_other_length_are_refused() {
    for length in [0, ENCAPSULATION_KEY_BYTES - 1, ENCAPSULATION_KEY_BYTES + 1] {
        assert_eq!(
            KemPublic::try_from(&vec![0; length][..]).err(),
            Some(KemError::PublicKey)
        );
    }
    for length in [0, CIPHERTEXT_BYTES - 1, CIPHERTEXT_BYTES + 1] {
        assert_eq!(
            KemCiphertext::try_from(&vec![0; length][..]).err(),
            Some(KemError::Ciphertext)
        );
    }
}

/// The holder of the seed decapsulates what was encapsulated to its key;
/// any changed ciphertext decapsulates to an unrelated secret (FIPS 203's
/// implicit rejection), so a tampered ciphertext fails at the first AEAD.
#[test]
fn decapsulation_recovers_the_secret_and_a_changed_ciphertext_does_not() {
    let secret = KemSecret::from_seed(&[7; 64]);
    let (ciphertext, shared) = encapsulate(secret.public(), &[9; 32]);
    assert_eq!(*secret.decapsulate(&ciphertext), *shared);
    let mut tampered = *ciphertext.as_bytes();
    tampered[0] ^= 1;
    let tampered = KemCiphertext::try_from(&tampered[..]).unwrap();
    assert_ne!(*secret.decapsulate(&tampered), *shared);
}
