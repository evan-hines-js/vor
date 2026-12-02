//! A device key has exactly one encoding, so equal keys compare equal as
//! bytes everywhere they are stored or signed.
use vor_ids::DeviceKey;

/// The little-endian encoding of `y`, which may be at or above the field
/// prime 2^255 - 19.
fn encoding(y: u64, above_prime: bool) -> [u8; 32] {
    let mut bytes = [0; 32];
    if above_prime {
        // p + y = 2^255 - 19 + y, for y below 19.
        bytes[0] = u8::try_from(0xed + y).expect("y below 19");
        bytes[1..31].fill(0xff);
        bytes[31] = 0x7f;
    } else {
        bytes[..8].copy_from_slice(&y.to_le_bytes());
    }
    bytes
}

/// Every point whose `y` has a second encoding at or above the prime is
/// refused under both, so no key reaches two byte strings.
#[test]
fn a_key_encoded_above_the_field_prime_is_refused() {
    for y in 0..19 {
        assert!(
            DeviceKey::from_bytes(&encoding(y, true)).is_err(),
            "y = p + {y} decoded"
        );
        assert!(
            DeviceKey::from_bytes(&encoding(y, false)).is_err(),
            "y = {y} is a device key"
        );
    }
}

#[test]
fn weak_and_off_curve_keys_are_refused() {
    assert!(DeviceKey::from_bytes(&encoding(1, false)).is_err());
    let real = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
    assert!(DeviceKey::try_from(real).is_ok());
}

/// A key with a small-order component verifies under the same strict
/// equation as other keys; only prime-order points are device keys.
#[test]
fn mixed_order_keys_are_refused() {
    use curve25519_dalek::{constants::EIGHT_TORSION, traits::IsIdentity};
    let real = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
    for torsion in EIGHT_TORSION
        .iter()
        .filter(|torsion| !torsion.is_identity())
    {
        let mixed = (real.to_edwards() + torsion).compress().to_bytes();
        assert!(DeviceKey::from_bytes(&mixed).is_err(), "{mixed:02x?}");
    }
}

#[test]
fn a_verified_message_names_the_key_that_verified_it() {
    use vor_ids::sign::{sign, SignDomain, SignedStatement, Statement, Verified};
    let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let device = DeviceKey::try_from(key.verifying_key()).unwrap();
    let statement = Statement::new(SignDomain::Extension, &[b"body"]);
    let signature = sign(&key, &statement).unwrap();
    let verified =
        Verified::try_from((SignedStatement::new(statement, signature), &device)).unwrap();
    assert_eq!(verified.signer(), device);
    assert_eq!(verified.as_ref().signer(), device);
}
