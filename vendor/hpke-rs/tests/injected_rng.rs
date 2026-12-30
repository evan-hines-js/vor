use hpke_rs::{Hpke, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_rust_crypto::{HpkeRustCrypto, HpkeRustCryptoPrng};

fn sender(seed: [u8; 32]) -> Hpke<HpkeRustCrypto> {
    Hpke::new_with_rng(
        Mode::Base,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::Aes128Gcm,
        HpkeRustCryptoPrng::from_seed(seed),
    )
}

#[test]
fn injected_randomness_replays_and_advances() {
    let mut first = sender([1; 32]);
    let mut replay = sender([1; 32]);
    let mut other = sender([2; 32]);
    let (private, public) = first.derive_key_pair(&[3; 32]).unwrap().into_keys();
    let seal = |hpke: &mut Hpke<HpkeRustCrypto>| {
        hpke.seal(&public, b"info", b"aad", b"secret", None, None, None)
            .unwrap()
    };
    let initial = seal(&mut first);
    assert_eq!(initial, seal(&mut replay));
    assert_ne!(initial, seal(&mut other));
    let next = seal(&mut first);
    assert_ne!(initial, next);
    assert_eq!(next, seal(&mut replay));
    assert_eq!(
        first
            .open(&initial.0, &private, b"info", b"aad", &initial.1, None, None, None)
            .unwrap(),
        b"secret"
    );
}
