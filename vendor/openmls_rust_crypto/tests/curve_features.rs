use openmls_rust_crypto::RustCrypto;
use openmls_traits::{
    crypto::OpenMlsCrypto,
    types::{Ciphersuite, CryptoError, SignatureScheme},
};

#[test]
fn the_p256_ciphersuite_exists_exactly_when_the_nist_curves_are_built() {
    let crypto = RustCrypto::default();
    let suite = Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;
    assert_eq!(crypto.supports(suite).is_ok(), cfg!(feature = "nist-curves"));
    assert_eq!(
        crypto.supported_ciphersuites().contains(&suite),
        cfg!(feature = "nist-curves")
    );
    assert!(crypto
        .supports(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519)
        .is_ok());
}

#[test]
fn ecdsa_exists_exactly_when_the_nist_curves_are_built() {
    let crypto = RustCrypto::default();
    for scheme in [
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        SignatureScheme::ECDSA_SECP384R1_SHA384,
    ] {
        match crypto.signature_key_gen(scheme) {
            Ok((private, public)) => {
                assert!(cfg!(feature = "nist-curves"));
                let signature = crypto.sign(scheme, b"payload", &private).unwrap();
                crypto
                    .verify_signature(scheme, b"payload", &public, &signature)
                    .unwrap();
            }
            Err(error) => {
                assert!(!cfg!(feature = "nist-curves"));
                assert_eq!(error, CryptoError::UnsupportedSignatureScheme);
                assert_eq!(
                    crypto.sign(scheme, b"payload", &[1; 32]),
                    Err(CryptoError::UnsupportedSignatureScheme)
                );
                assert_eq!(
                    crypto.verify_signature(scheme, b"payload", &[], &[]),
                    Err(CryptoError::UnsupportedSignatureScheme)
                );
            }
        }
    }
}
