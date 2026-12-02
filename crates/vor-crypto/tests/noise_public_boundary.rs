use vor_crypto::noise::{NoiseKey, NoisePublic};

#[test]
fn low_order_noise_keys_are_rejected_by_decoding() {
    for mut key in [[0u8; 32], {
        let mut one = [0; 32];
        one[0] = 1;
        one
    }] {
        for high_bit in [0, 128] {
            key[31] = high_bit;
            assert!(
                borsh::from_slice::<NoisePublic>(&key).is_err(),
                "accepted low-order key"
            );
        }
    }
}

#[test]
fn generated_noise_keys_roundtrip() {
    for seed in [0, 1, 42, 255] {
        let public = NoiseKey::from_secret(&[seed; 32]).public();
        let bytes = borsh::to_vec(&public).unwrap();
        assert_eq!(borsh::from_slice::<NoisePublic>(&bytes).unwrap(), public);
    }
}
