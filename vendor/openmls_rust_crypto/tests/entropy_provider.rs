use openmls_rust_crypto::RustCrypto;
use openmls_traits::{crypto::OpenMlsCrypto, random::OpenMlsRand, types::*};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const HPKE: HpkeConfig = HpkeConfig(
    HpkeKemType::DhKem25519,
    HpkeKdfType::HkdfSha256,
    HpkeAeadType::AesGcm128,
);

fn transcript(backend: &RustCrypto) -> Vec<Vec<u8>> {
    let random = backend.random_vec(37).unwrap();
    let (secret, public) = backend.signature_key_gen(SignatureScheme::ED25519).unwrap();
    let signature = backend
        .sign(SignatureScheme::ED25519, b"message", &secret)
        .unwrap();
    backend
        .verify_signature(SignatureScheme::ED25519, b"message", &public, &signature)
        .unwrap();
    let recipient = backend.derive_hpke_keypair(HPKE, &[41; 32]).unwrap();
    let ciphertext = backend
        .hpke_seal(HPKE, &recipient.public, b"info", b"aad", b"payload")
        .unwrap();
    assert_eq!(
        backend
            .hpke_open(HPKE, &ciphertext, &recipient.private, b"info", b"aad")
            .unwrap(),
        b"payload"
    );
    let (enc, exported) = backend
        .hpke_setup_sender_and_export(HPKE, &recipient.public, b"info", b"context", 32)
        .unwrap();
    let recovered = backend
        .hpke_setup_receiver_and_export(HPKE, &enc, &recipient.private, b"info", b"context", 32)
        .unwrap();
    assert_eq!(&*exported, &*recovered);
    vec![
        random,
        public,
        signature,
        ciphertext.kem_output.as_slice().to_vec(),
        ciphertext.ciphertext.as_slice().to_vec(),
        enc,
        exported.to_vec(),
    ]
}

#[test]
fn injected_stream_replays_all_randomized_operations() {
    let first = RustCrypto::with_rng(ChaCha20Rng::from_seed([7; 32]));
    let replay = RustCrypto::with_rng(ChaCha20Rng::from_seed([7; 32]));
    let different = RustCrypto::with_rng(ChaCha20Rng::from_seed([8; 32]));
    let first_transcript = transcript(&first);
    assert_eq!(first_transcript, transcript(&replay));
    assert_ne!(first_transcript, transcript(&different));
    let next = transcript(&first);
    assert_ne!(first_transcript, next, "a provider must advance its stream");
    assert_eq!(next, transcript(&replay));
}

#[test]
fn default_backends_use_independent_entropy() {
    assert_ne!(
        transcript(&RustCrypto::default()),
        transcript(&RustCrypto::default())
    );
}

#[test]
fn fill_bytes_writes_the_next_draw_into_the_callers_buffer() {
    let filling = RustCrypto::with_rng(ChaCha20Rng::from_seed([9; 32]));
    let drawing = RustCrypto::with_rng(ChaCha20Rng::from_seed([9; 32]));
    let mut buffer = [0; 45];
    filling.fill_bytes(&mut buffer).unwrap();
    assert_eq!(buffer.to_vec(), drawing.random_vec(45).unwrap());
    filling.fill_bytes(&mut buffer).unwrap();
    assert_eq!(buffer.to_vec(), drawing.random_vec(45).unwrap());
}

/// Every draw ends by re-keying the stream from its own next 32 bytes, so
/// the state left behind cannot regenerate any byte already handed out.
#[cfg(feature = "fast-key-erasure")]
#[test]
fn each_draw_rekeys_the_stream_from_its_own_output() {
    use rand_core::RngCore;
    fn draw(model: &mut ChaCha20Rng, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        model.fill_bytes(&mut out);
        let mut key = [0; 32];
        model.fill_bytes(&mut key);
        *model = ChaCha20Rng::from_seed(key);
        out
    }
    let crypto = RustCrypto::with_rng(ChaCha20Rng::from_seed([7; 32]));
    let mut model = ChaCha20Rng::from_seed([7; 32]);
    assert_eq!(
        crypto.random_array::<16>().unwrap().to_vec(),
        draw(&mut model, 16)
    );
    assert_eq!(crypto.random_vec(40).unwrap(), draw(&mut model, 40));
    let mut filled = [0; 7];
    crypto.fill_bytes(&mut filled).unwrap();
    assert_eq!(filled.to_vec(), draw(&mut model, 7));
    let (secret, _) = crypto.signature_key_gen(SignatureScheme::ED25519).unwrap();
    assert_eq!(secret, draw(&mut model, 32));
    assert_eq!(crypto.random_vec(5).unwrap(), draw(&mut model, 5));
}
