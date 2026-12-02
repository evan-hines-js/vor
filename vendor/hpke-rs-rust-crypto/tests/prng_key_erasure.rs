#![cfg(feature = "fast-key-erasure")]

use hpke_rs_crypto::{types::KemAlgorithm, HpkeCrypto};
use hpke_rs_rust_crypto::{HpkeRustCrypto, HpkeRustCryptoPrng};
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};

/// A model of the stream: each draw is followed by re-keying from the
/// stream's own next 32 bytes.
fn draw(model: &mut ChaCha20Rng, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    model.fill_bytes(&mut out);
    let mut key = [0; 32];
    model.fill_bytes(&mut key);
    *model = ChaCha20Rng::from_seed(key);
    out
}

/// Every draw ends by re-keying, so the state left behind cannot regenerate
/// any byte already handed out, and equal seeds still give equal output.
#[test]
fn each_draw_rekeys_the_stream_from_its_own_output() {
    let mut prng = HpkeRustCryptoPrng::from_seed([9; 32]);
    let mut model = ChaCha20Rng::from_seed([9; 32]);
    let mut bytes = [0; 16];
    prng.fill_bytes(&mut bytes);
    assert_eq!(bytes.to_vec(), draw(&mut model, 16));
    assert_eq!(prng.next_u64().to_le_bytes().to_vec(), draw(&mut model, 8));
    let (_, secret) = HpkeRustCrypto::kem_key_gen(KemAlgorithm::DhKem25519, &mut prng).unwrap();
    assert_eq!(secret, draw(&mut model, 32));
    let mut after = [0; 5];
    prng.fill_bytes(&mut after);
    assert_eq!(after.to_vec(), draw(&mut model, 5));
}
