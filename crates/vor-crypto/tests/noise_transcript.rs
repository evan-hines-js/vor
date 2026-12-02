//! Known-answer transcripts of `Noise_IKpsk0+hfs_25519+MLKEM768_ChaChaPoly_BLAKE2s`
//! as Vor runs it, for independent review.
//!
//! Each case fixes every input (static keys, the responder's ML-KEM seed, both
//! handshake seeds, payloads, frames) and records every byte on the wire, the
//! handshake hash and the first transport frames each way. It also records
//! the values an implementation without ML-KEM needs to replay the transcript:
//! each side's expanded handshake entropy, the prologue, the pre-shared key,
//! the initiator's ephemeral ML-KEM key and the responder's encapsulation to
//! it. ML-KEM itself is checked against FIPS 203 in `ml_kem.rs`, so the rest
//! of every transcript can be replayed from these files without ML-KEM.
//!
//! Regenerate the file with
//! `cargo test -p vor-crypto --test noise_transcript -- --ignored regenerate`.
use serde::{Deserialize, Serialize};
use vor_crypto::kem::{self, KemPublic, KemSecret, CIPHERTEXT_BYTES, KEY_SEED_BYTES};
use vor_crypto::noise::{accept, initiate, Answering, InvitationPsk, NoiseKey, Responder};
use vor_ids::sign::{DeriveDomain, HashDomain};

const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/noise_ikpsk0_hfs.json"
);

/// Every handshake's entropy (`noise::ENTROPY_BYTES`).
const ENTROPY_BYTES: usize = 128;
const X25519_BYTES: usize = 32;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Vectors {
    protocol: String,
    entropy_domain: String,
    prologue_domain: String,
    cases: Vec<Case>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Case {
    /// `member` (static ML-KEM encapsulation ahead of the first message) or
    /// `invitation` (an invitation's pre-shared key, nothing ahead).
    keying: String,
    initiator_static_secret: String,
    initiator_static_public: String,
    responder_static_secret: String,
    responder_static_public: String,
    /// The responder's static ML-KEM seed (`d ‖ z`) and its encapsulation key;
    /// empty for an invitation.
    responder_kem_seed: String,
    responder_kem_public: String,
    /// The invitation's pre-shared key; empty for a member.
    invitation_psk: String,
    initiator_seed: String,
    responder_seed: String,
    /// HKDF-SHA256 of each seed under `entropy_domain`, in the order it is
    /// drawn (see `draws`).
    initiator_entropy: String,
    responder_entropy: String,
    /// Which bytes of each side's entropy each draw takes.
    draws: Vec<Draw>,
    /// What travels ahead of Noise's first message: the static encapsulation
    /// for a member, nothing for an invitation.
    prefix: String,
    prologue: String,
    psk: String,
    initiator_e1_public: String,
    responder_ekem1_ciphertext: String,
    responder_ekem1_shared: String,
    initiator_payload: String,
    responder_payload: String,
    first_message: String,
    second_message: String,
    handshake_hash: String,
    initiator_frames: Vec<Frame>,
    responder_frames: Vec<Frame>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Draw {
    side: String,
    what: String,
    start: usize,
    end: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Frame {
    plaintext: String,
    message: String,
}

struct Inputs {
    keying: Keying,
    initiator: [u8; 32],
    responder: [u8; 32],
    initiator_seed: [u8; 32],
    responder_seed: [u8; 32],
    initiator_payload: &'static [u8],
    responder_payload: &'static [u8],
    initiator_frames: &'static [&'static [u8]],
    responder_frames: &'static [&'static [u8]],
}

enum Keying {
    Member([u8; KEY_SEED_BYTES]),
    Invitation([u8; 32]),
}

fn counting<const N: usize>(start: u8) -> [u8; N] {
    std::array::from_fn(|i| start.wrapping_add(i.to_le_bytes()[0]))
}

fn inputs() -> [Inputs; 2] {
    [
        Inputs {
            keying: Keying::Member(counting(0x40)),
            initiator: counting(0x01),
            responder: counting(0x21),
            initiator_seed: counting(0x81),
            responder_seed: counting(0xa1),
            initiator_payload: b"vor hello from a member",
            responder_payload: b"vor hello answered",
            initiator_frames: &[b"first frame", b""],
            responder_frames: &[b"frame back"],
        },
        Inputs {
            keying: Keying::Invitation(counting(0xc1)),
            initiator: counting(0x11),
            responder: counting(0x31),
            initiator_seed: counting(0x91),
            responder_seed: counting(0xb1),
            initiator_payload: b"vor access request",
            responder_payload: b"vor access answered",
            initiator_frames: &[b"joining"],
            responder_frames: &[b"welcome", b"second"],
        },
    ]
}

fn expand(seed: &[u8; 32]) -> zeroize::Zeroizing<[u8; ENTROPY_BYTES]> {
    vor_keys::derive_secret(seed, DeriveDomain::NoiseEntropy, &[])
}

fn draw(side: &str, what: &str, start: usize, end: usize) -> Draw {
    Draw {
        side: side.into(),
        what: what.into(),
        start,
        end,
    }
}

fn x25519_public(secret: &[u8]) -> [u8; 32] {
    NoiseKey::from_secret(secret.try_into().unwrap())
        .public()
        .as_bytes()
        .to_owned()
}

/// What the initiator draws, read off its entropy and checked against its
/// first message `first`: the static encapsulation for a member caller,
/// its X25519 ephemeral and its ephemeral ML-KEM seed. Returns the draws,
/// the prefix ahead of the first message, the pre-shared key and the
/// ephemeral ML-KEM secret.
fn initiator_draws(
    kem_secret: Option<&KemSecret>,
    invitation: Option<&InvitationPsk>,
    initiator_entropy: &[u8],
    first: &[u8],
    (prefix_len, ephemeral_start, kem_seed_start): (usize, usize, usize),
) -> (Vec<Draw>, Vec<u8>, Vec<u8>, KemSecret) {
    let mut draws = Vec::new();
    let (prefix, psk) = match (kem_secret, invitation) {
        (Some(secret), _) => {
            draws.push(draw(
                "initiator",
                "static encapsulation m",
                0,
                ephemeral_start,
            ));
            let randomness: [u8; kem::ENCAPSULATION_SEED_BYTES] =
                initiator_entropy[..ephemeral_start].try_into().unwrap();
            let (ciphertext, shared) = kem::encapsulate(secret.public(), &randomness);
            assert_eq!(&first[..prefix_len], ciphertext.as_bytes());
            (ciphertext.as_bytes().to_vec(), shared.to_vec())
        }
        (None, Some(psk)) => (Vec::new(), psk.as_bytes().to_vec()),
        (None, None) => unreachable!("every case has one keying"),
    };
    draws.push(draw(
        "initiator",
        "X25519 ephemeral e",
        ephemeral_start,
        kem_seed_start,
    ));
    assert_eq!(
        first[prefix_len..prefix_len + X25519_BYTES],
        x25519_public(&initiator_entropy[ephemeral_start..kem_seed_start])
    );
    let e1_end = kem_seed_start + KEY_SEED_BYTES;
    draws.push(draw(
        "initiator",
        "ephemeral ML-KEM seed e1",
        kem_seed_start,
        e1_end,
    ));
    let e1_seed: [u8; KEY_SEED_BYTES] = initiator_entropy[kem_seed_start..e1_end]
        .try_into()
        .unwrap();
    let e1 = KemSecret::from_seed(&e1_seed);
    (draws, prefix, psk, e1)
}

/// What the responder draws, read off its entropy and checked against its
/// reply `second`: its X25519 ephemeral, then its encapsulation to `e1`.
/// Returns that encapsulation and its shared secret.
fn responder_draws(
    draws: &mut Vec<Draw>,
    responder_entropy: &[u8],
    second: &[u8],
    e1: &KemSecret,
) -> (kem::KemCiphertext, kem::SharedSecret) {
    draws.push(draw("responder", "X25519 ephemeral e", 0, X25519_BYTES));
    assert_eq!(
        second[..X25519_BYTES],
        x25519_public(&responder_entropy[..X25519_BYTES])
    );
    let ekem1_end = X25519_BYTES + kem::ENCAPSULATION_SEED_BYTES;
    draws.push(draw(
        "responder",
        "encapsulation m to e1",
        X25519_BYTES,
        ekem1_end,
    ));
    let randomness: [u8; kem::ENCAPSULATION_SEED_BYTES] = responder_entropy
        [X25519_BYTES..ekem1_end]
        .try_into()
        .unwrap();
    let (ekem1, ekem1_shared) = kem::encapsulate(e1.public(), &randomness);
    assert_eq!(e1.decapsulate(&ekem1), ekem1_shared);
    (ekem1, ekem1_shared)
}

/// `frames` sealed by `from` and opened by `to` cell by cell, each as it
/// crossed.
fn exchange(
    from: &mut vor_crypto::noise::Channel,
    to: &mut vor_crypto::noise::Channel,
    frames: &[&[u8]],
) -> Vec<Frame> {
    frames
        .iter()
        .map(|frame| {
            let message = from.sender().seal(frame).unwrap();
            let opened: Vec<Vec<u8>> = message
                .chunks(vor_crypto::noise::CELL_BYTES)
                .filter_map(|cell| to.receiver().open(cell).unwrap())
                .collect();
            assert_eq!(opened, vec![frame.to_vec()]);
            Frame {
                plaintext: hex::encode(frame),
                message: hex::encode(message),
            }
        })
        .collect()
}

fn run(inputs: &Inputs) -> Case {
    let initiator = NoiseKey::from_secret(&inputs.initiator);
    let responder = NoiseKey::from_secret(&inputs.responder);
    let initiator_entropy = expand(&inputs.initiator_seed);
    let responder_entropy = expand(&inputs.responder_seed);
    let kem_secret = match &inputs.keying {
        Keying::Member(seed) => Some(KemSecret::from_seed(seed)),
        Keying::Invitation(_) => None,
    };
    let invitation = match &inputs.keying {
        Keying::Member(_) => None,
        Keying::Invitation(psk) => Some(InvitationPsk::from_bytes(psk)),
    };
    let (keyed, answering) = match (&kem_secret, &invitation) {
        (Some(secret), _) => (
            Responder::Member(secret.public()),
            Answering::Member(secret),
        ),
        (None, Some(psk)) => (Responder::Invitation(psk), Answering::Invitation(psk)),
        (None, None) => unreachable!("every case has one keying"),
    };

    let (first, waiting) = initiate(
        &initiator,
        responder.public(),
        keyed,
        inputs.initiator_payload,
        inputs.initiator_seed,
    )
    .unwrap();
    let (payload, arrival) = accept(&responder, answering, &first, inputs.responder_seed).unwrap();
    assert_eq!(payload, inputs.initiator_payload);
    assert_eq!(arrival.remote(), initiator.public());
    let (second, mut responder_channel) = arrival.respond(inputs.responder_payload).unwrap();
    let (reply, mut initiator_channel) = waiting.complete(&second).unwrap();
    assert_eq!(reply, inputs.responder_payload);
    assert_eq!(initiator_channel.binding(), responder_channel.binding());

    // The entropy layout, read off the wire: a member caller draws its static
    // encapsulation first, then its X25519 ephemeral, then its ephemeral
    // ML-KEM seed; the responder its X25519 ephemeral, then its encapsulation.
    let member = kem_secret.is_some();
    let prefix_len = if member { CIPHERTEXT_BYTES } else { 0 };
    let ephemeral_start = if member {
        kem::ENCAPSULATION_SEED_BYTES
    } else {
        0
    };
    let kem_seed_start = ephemeral_start + X25519_BYTES;
    let (mut draws, prefix, psk, e1) = initiator_draws(
        kem_secret.as_ref(),
        invitation.as_ref(),
        &initiator_entropy[..],
        &first,
        (prefix_len, ephemeral_start, kem_seed_start),
    );

    let (ekem1, ekem1_shared) = responder_draws(&mut draws, &responder_entropy[..], &second, &e1);

    let initiator_frames = exchange(
        &mut initiator_channel,
        &mut responder_channel,
        inputs.initiator_frames,
    );
    let responder_frames = exchange(
        &mut responder_channel,
        &mut initiator_channel,
        inputs.responder_frames,
    );

    let public =
        |key: Option<&KemPublic>| key.map_or_else(String::new, |k| hex::encode(k.as_bytes()));
    Case {
        keying: if member { "member" } else { "invitation" }.into(),
        initiator_static_secret: hex::encode(inputs.initiator),
        initiator_static_public: hex::encode(initiator.public().as_bytes()),
        responder_static_secret: hex::encode(inputs.responder),
        responder_static_public: hex::encode(responder.public().as_bytes()),
        responder_kem_seed: match &inputs.keying {
            Keying::Member(seed) => hex::encode(seed),
            Keying::Invitation(_) => String::new(),
        },
        responder_kem_public: public(kem_secret.as_ref().map(KemSecret::public)),
        invitation_psk: invitation
            .as_ref()
            .map_or_else(String::new, |psk| hex::encode(psk.as_bytes())),
        initiator_seed: hex::encode(inputs.initiator_seed),
        responder_seed: hex::encode(inputs.responder_seed),
        initiator_entropy: hex::encode(initiator_entropy.as_slice()),
        responder_entropy: hex::encode(responder_entropy.as_slice()),
        draws,
        prefix: hex::encode(&prefix),
        prologue: hex::encode(&*HashDomain::NoisePrologue.frame(&[&prefix])),
        psk: hex::encode(psk),
        initiator_e1_public: hex::encode(e1.public().as_bytes()),
        responder_ekem1_ciphertext: hex::encode(ekem1.as_bytes()),
        responder_ekem1_shared: hex::encode(ekem1_shared.as_slice()),
        initiator_payload: hex::encode(inputs.initiator_payload),
        responder_payload: hex::encode(inputs.responder_payload),
        first_message: hex::encode(&first),
        second_message: hex::encode(&second),
        handshake_hash: hex::encode(initiator_channel.binding()),
        initiator_frames,
        responder_frames,
    }
}

fn generate() -> Vectors {
    Vectors {
        protocol: "Noise_IKpsk0+hfs_25519+MLKEM768_ChaChaPoly_BLAKE2s".into(),
        entropy_domain: DeriveDomain::NoiseEntropy.tag().into(),
        prologue_domain: HashDomain::NoisePrologue.tag().into(),
        cases: inputs().iter().map(run).collect(),
    }
}

fn load() -> Vectors {
    serde_json::from_str(&std::fs::read_to_string(VECTORS).unwrap()).unwrap()
}

#[test]
#[ignore = "writes the committed vector file"]
fn regenerate() {
    let json = serde_json::to_string_pretty(&generate()).unwrap();
    std::fs::write(VECTORS, json + "\n").unwrap();
}

/// The committed transcripts are exactly what the handshake produces today.
#[test]
fn committed_transcripts_match_the_handshake() {
    assert_eq!(load(), generate());
}
