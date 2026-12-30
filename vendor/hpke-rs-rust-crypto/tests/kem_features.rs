use hpke_rs_crypto::{types::KemAlgorithm, HpkeCrypto, HpkeDefaultPrng};
use hpke_rs_rust_crypto::HpkeRustCrypto;

#[test]
fn x25519_is_always_supported() {
    assert!(HpkeRustCrypto::supports_kem(KemAlgorithm::DhKem25519).is_ok());
    let mut prng = HpkeRustCrypto::try_prng().unwrap();
    assert!(HpkeRustCrypto::kem_key_gen(KemAlgorithm::DhKem25519, &mut prng).is_ok());
}

#[test]
fn each_curve_kem_is_supported_exactly_when_its_feature_is_enabled() {
    for (alg, enabled) in [
        (KemAlgorithm::DhKemP256, cfg!(feature = "p256")),
        (KemAlgorithm::DhKemP384, cfg!(feature = "p384")),
        (KemAlgorithm::DhKemK256, cfg!(feature = "k256")),
    ] {
        assert_eq!(HpkeRustCrypto::supports_kem(alg).is_ok(), enabled, "{alg:?}");
        let mut prng = HpkeRustCrypto::try_prng().unwrap();
        let generated = HpkeRustCrypto::kem_key_gen(alg, &mut prng);
        assert_eq!(generated.is_ok(), enabled, "{alg:?}");
        if let Ok((pk, sk)) = generated {
            assert_eq!(HpkeRustCrypto::secret_to_public(alg, &sk).unwrap(), pk);
        }
    }
}
