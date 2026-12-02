use vor_ids::OnionAddress;

fn address(seed: u8) -> OnionAddress {
    let public = ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes();
    OnionAddress::try_from(public).unwrap()
}

/// A key with a small-order component names no onion service Tor would
/// publish, and could alias another key's address.
#[test]
fn small_order_and_mixed_order_keys_are_not_addresses() {
    use curve25519_dalek::{
        constants::EIGHT_TORSION, edwards::CompressedEdwardsY, traits::IsIdentity,
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&[3; 32])
        .verifying_key()
        .to_bytes();
    let point = CompressedEdwardsY(key).decompress().unwrap();
    for torsion in &EIGHT_TORSION {
        let small = torsion.compress().to_bytes();
        assert!(OnionAddress::try_from(small).is_err(), "{small:02x?}");
        if !torsion.is_identity() {
            let mixed = (point + torsion).compress().to_bytes();
            assert!(OnionAddress::try_from(mixed).is_err(), "{mixed:02x?}");
        }
    }
    assert!(OnionAddress::try_from(key).is_ok());
}

#[test]
fn addresses_round_trip_through_text_and_binary_forms() {
    let mut distinct = std::collections::BTreeSet::new();
    for seed in 0..=u8::MAX {
        let address = address(seed);
        assert!(distinct.insert(address));
        let text = address.to_string();
        assert_eq!(text.len(), 56 + ".onion".len());
        assert_eq!(&text[56..], ".onion");
        assert_eq!(text.parse::<OnionAddress>().unwrap(), address);
        let encoded = borsh::to_vec(&address).unwrap();
        assert_eq!(encoded.len(), 32);
        assert_eq!(
            borsh::from_slice::<OnionAddress>(&encoded).unwrap(),
            address
        );
        for length in 0..encoded.len() {
            assert!(borsh::from_slice::<OnionAddress>(&encoded[..length]).is_err());
        }
        assert_eq!(format!("{address:?}"), "OnionAddress([REDACTED])");
    }
}

#[test]
fn text_must_be_one_canonical_version_three_address() {
    let text = address(7).to_string();
    let (label, _) = text.split_once('.').unwrap();
    let mut rejected = vec![
        String::new(),
        label.to_owned(),
        format!("{label}.onion."),
        format!("{label}.onion:80"),
        text.to_uppercase(),
        format!("a{text}"),
        text[1..].to_owned(),
        format!("{label}.example"),
    ];
    // Every single-character change breaks the checksum, the version, or the key.
    for (index, original) in label.char_indices() {
        let replacement = if original == 'a' { 'b' } else { 'a' };
        let mut changed = label.to_owned();
        changed.replace_range(index..=index, &replacement.to_string());
        rejected.push(format!("{changed}.onion"));
    }
    for text in rejected {
        assert!(text.parse::<OnionAddress>().is_err(), "accepted {text}");
    }
}

#[test]
fn bytes_that_are_not_an_ed25519_key_are_rejected_at_both_boundaries() {
    let invalid = (0..=u8::MAX)
        .map(|byte| [byte; 32])
        .find(|bytes| ed25519_dalek::VerifyingKey::from_bytes(bytes).is_err())
        .expect("not every byte string is an Ed25519 public key");
    assert!(OnionAddress::try_from(invalid).is_err());
    assert!(borsh::from_slice::<OnionAddress>(&invalid).is_err());
}
