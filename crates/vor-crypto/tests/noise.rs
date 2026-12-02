//! Noise IK channels with a pre-shared key and hybrid forward secrecy:
//! standard handshake, controlled entropy, typed phases, and messages of
//! one size wherever they fall.
use vor_crypto::kem::{KemSecret, CIPHERTEXT_BYTES, ENCAPSULATION_KEY_BYTES, KEY_SEED_BYTES};
use vor_crypto::noise::{
    accept, initiate, Answering, InvitationPsk, NoiseError, NoiseKey, Receiver, Responder,
    CELL_BYTES, FIRST_MESSAGE_BYTES, FLOOR_CELLS, MAX_FRAME_BYTES, MAX_HANDSHAKE_PAYLOAD,
    MAX_SEALED_BYTES, REPLY_BYTES,
};

/// A handshake payload as Noise carries it: its length, the payload's
/// bound, and the authentication tag.
const SEALED_PAYLOAD_BYTES: usize = 2 + MAX_HANDSHAKE_PAYLOAD + 16;

fn key(byte: u8) -> NoiseKey {
    NoiseKey::from_secret(&[byte; 32])
}

fn kem_key(byte: u8) -> KemSecret {
    KemSecret::from_seed(&[byte; KEY_SEED_BYTES])
}

fn connect(seed: u8) -> (vor_crypto::noise::Channel, vor_crypto::noise::Channel) {
    let (initiator, responder, responder_kem) = (key(1), key(2), kem_key(2));
    let (first, waiting) = initiate(
        &initiator,
        responder.public(),
        Responder::Member(responder_kem.public()),
        b"hello",
        [seed; 32],
    )
    .unwrap();
    let (payload, arrival) = accept(
        &responder,
        Answering::Member(&responder_kem),
        &first,
        [seed ^ 0xff; 32],
    )
    .unwrap();
    assert_eq!(payload, b"hello");
    assert_eq!(arrival.remote(), initiator.public());
    let (second, responder_channel) = arrival.respond(b"welcome").unwrap();
    let (reply, initiator_channel) = waiting.complete(&second).unwrap();
    assert_eq!(reply, b"welcome");
    (initiator_channel, responder_channel)
}

/// Open every cell of `sealed` in order, collecting the frames they
/// complete.
fn deliver(receiver: &mut Receiver, sealed: &[u8]) -> Result<Vec<Vec<u8>>, NoiseError> {
    let mut frames = Vec::new();
    for cell in sealed.chunks(CELL_BYTES) {
        frames.extend(receiver.open(cell)?);
    }
    Ok(frames)
}

#[test]
fn both_sides_agree_on_binding_and_exchange_frames_in_both_directions() {
    let (mut a, mut b) = connect(7);
    assert_eq!(a.binding(), b.binding());
    for frame in [&b"one"[..], b"", &vec![9u8; MAX_FRAME_BYTES][..]] {
        let message = a.sender().seal(frame).unwrap();
        assert_eq!(
            deliver(b.receiver(), &message).unwrap(),
            vec![frame.to_vec()]
        );
    }
    let message = b.sender().seal(b"back").unwrap();
    assert_eq!(
        deliver(a.receiver(), &message).unwrap(),
        vec![b"back".to_vec()]
    );
}

#[test]
fn seeded_entropy_replays_exactly_and_different_seeds_differ() {
    assert_eq!(connect(3).0.binding(), connect(3).0.binding());
    assert_ne!(connect(3).0.binding(), connect(4).0.binding());
}

/// The first message is the static encapsulation, then Noise's `e`, `e1`
/// (the encrypted ephemeral ML-KEM key), `s` and the padded payload, each
/// encrypted field with its tag; the reply is `e`, `ekem1` and the padded
/// payload.
#[test]
fn handshake_messages_carry_both_kem_steps() {
    let (initiator, responder, responder_kem) = (key(1), key(2), kem_key(2));
    let (first, waiting) = initiate(
        &initiator,
        responder.public(),
        Responder::Member(responder_kem.public()),
        b"hello",
        [1; 32],
    )
    .unwrap();
    assert_eq!(
        first.len(),
        CIPHERTEXT_BYTES + 32 + (ENCAPSULATION_KEY_BYTES + 16) + (32 + 16) + SEALED_PAYLOAD_BYTES
    );
    let (_, arrival) = accept(
        &responder,
        Answering::Member(&responder_kem),
        &first,
        [2; 32],
    )
    .unwrap();
    let (reply, _) = arrival.respond(b"welcome").unwrap();
    assert_eq!(
        reply.len(),
        32 + (CIPHERTEXT_BYTES + 16) + SEALED_PAYLOAD_BYTES
    );
    waiting.complete(&reply).unwrap();
}

/// A member's first message, whatever its hello, and a joiner's, which
/// carries no encapsulation, have one size: exactly what the transport
/// reads from a caller it has not admitted. A hello past the bound is
/// refused.
#[test]
fn member_and_join_first_messages_are_one_size() {
    let (initiator, responder, responder_kem) = (key(1), key(2), kem_key(2));
    let psk = InvitationPsk::from_bytes(&[4; 32]);
    for payload in [vec![], vec![7; 100], vec![7; MAX_HANDSHAKE_PAYLOAD]] {
        for keyed in [
            Responder::Member(responder_kem.public()),
            Responder::Invitation(&psk),
        ] {
            let (first, _) =
                initiate(&initiator, responder.public(), keyed, &payload, [1; 32]).unwrap();
            assert_eq!(first.len(), FIRST_MESSAGE_BYTES);
        }
    }
    assert_eq!(
        initiate(
            &initiator,
            responder.public(),
            Responder::Member(responder_kem.public()),
            &vec![7; MAX_HANDSHAKE_PAYLOAD + 1],
            [1; 32],
        )
        .err(),
        Some(NoiseError::TooLarge)
    );
}

/// Every reply has one size, whatever it carries, and the padded payload
/// reaches the caller exactly.
#[test]
fn every_reply_is_one_size() {
    let (initiator, responder, responder_kem) = (key(1), key(2), kem_key(2));
    for payload in [vec![], vec![3; 999], vec![3; MAX_HANDSHAKE_PAYLOAD]] {
        let (first, waiting) = initiate(
            &initiator,
            responder.public(),
            Responder::Member(responder_kem.public()),
            b"hello",
            [1; 32],
        )
        .unwrap();
        let (_, arrival) = accept(
            &responder,
            Answering::Member(&responder_kem),
            &first,
            [2; 32],
        )
        .unwrap();
        let (reply, _) = arrival.respond(&payload).unwrap();
        assert_eq!(reply.len(), REPLY_BYTES);
        assert_eq!(waiting.complete(&reply).unwrap().0, payload);
    }
}

/// A responder without the static X25519 key, or without the static ML-KEM
/// key, the first message was made for refuses it the same way.
#[test]
fn only_the_intended_responder_can_read_the_first_message() {
    let (initiator, intended, intended_kem) = (key(1), key(2), kem_key(2));
    let (first, _) = initiate(
        &initiator,
        intended.public(),
        Responder::Member(intended_kem.public()),
        b"secret hello",
        [5; 32],
    )
    .unwrap();
    assert_eq!(
        accept(&key(3), Answering::Member(&intended_kem), &first, [6; 32]).err(),
        Some(NoiseError::Handshake)
    );
    assert_eq!(
        accept(&intended, Answering::Member(&kem_key(3)), &first, [6; 32]).err(),
        Some(NoiseError::Handshake)
    );
    assert!(accept(&intended, Answering::Member(&intended_kem), &first, [6; 32]).is_ok());
}

/// Every byte of both handshake messages is authenticated: the static
/// encapsulation, `e`, `e1`, `s` and the payload of the first, and `e`,
/// `ekem1` and the payload of the reply. A truncated first message, one
/// shorter than the encapsulation, is refused too.
#[test]
fn tampering_with_any_handshake_byte_fails() {
    let (initiator, responder, responder_kem) = (key(1), key(2), kem_key(2));
    let (first, _) = initiate(
        &initiator,
        responder.public(),
        Responder::Member(responder_kem.public()),
        b"hello",
        [8; 32],
    )
    .unwrap();
    for index in (0..first.len()).step_by(37).chain([first.len() - 1]) {
        let mut tampered = first.clone();
        tampered[index] ^= 1;
        assert_eq!(
            accept(
                &responder,
                Answering::Member(&responder_kem),
                &tampered,
                [9; 32]
            )
            .err(),
            Some(NoiseError::Handshake),
            "first message byte {index}"
        );
    }
    for length in [0, CIPHERTEXT_BYTES - 1, CIPHERTEXT_BYTES, first.len() - 1] {
        assert_eq!(
            accept(
                &responder,
                Answering::Member(&responder_kem),
                &first[..length],
                [9; 32]
            )
            .err(),
            Some(NoiseError::Handshake),
            "first message of {length} bytes"
        );
    }

    let (_, arrival) = accept(
        &responder,
        Answering::Member(&responder_kem),
        &first,
        [9; 32],
    )
    .unwrap();
    let (reply, _) = arrival.respond(b"welcome").unwrap();
    for index in (0..reply.len()).step_by(37).chain([reply.len() - 1]) {
        let (_, waiting) = initiate(
            &initiator,
            responder.public(),
            Responder::Member(responder_kem.public()),
            b"hello",
            [8; 32],
        )
        .unwrap();
        let mut tampered = reply.clone();
        tampered[index] ^= 1;
        assert_eq!(
            waiting.complete(&tampered).err(),
            Some(NoiseError::Handshake),
            "reply byte {index}"
        );
    }
}

#[test]
fn tampered_reordered_and_replayed_frames_are_rejected() {
    let (mut a, mut b) = connect(9);
    let first = a.sender().seal(b"first").unwrap();
    let second = a.sender().seal(b"second").unwrap();
    assert_eq!(
        b.receiver().open(&second).err(),
        Some(NoiseError::Frame),
        "reordered frame accepted"
    );
    let (mut a, mut b) = connect(9);
    let first_again = a.sender().seal(b"first").unwrap();
    assert_eq!(first, first_again, "same seed, same keys");
    let mut tampered = first_again.clone();
    tampered[0] ^= 1;
    assert_eq!(b.receiver().open(&tampered).err(), Some(NoiseError::Frame));
    let (mut a, mut b) = connect(9);
    let frame = a.sender().seal(b"once").unwrap();
    b.receiver().open(&frame).unwrap();
    assert_eq!(
        b.receiver().open(&frame).err(),
        Some(NoiseError::Frame),
        "replayed frame accepted"
    );
}

/// Every frame is sealed as whole cells: one for a frame that fits the
/// first cell, then one more per cell's worth of bytes.
#[test]
fn every_transport_message_is_one_cell() {
    let (mut a, mut b) = connect(2);
    for (length, cells) in [
        (0, 1),
        (1, 1),
        (1971, 1),
        (1972, 2),
        (1971 + 1975, 2),
        (1971 + 1975 + 1, 3),
        (MAX_FRAME_BYTES, MAX_SEALED_BYTES / CELL_BYTES),
    ] {
        let frame = vec![7u8; length];
        let sealed = a.sender().seal(&frame).unwrap();
        assert_eq!(
            sealed.len(),
            cells * CELL_BYTES,
            "a frame of {length} bytes"
        );
        assert_eq!(deliver(b.receiver(), &sealed).unwrap(), vec![frame]);
    }
}

#[test]
fn oversized_frames_are_refused_before_sending() {
    let (mut a, _) = connect(1);
    assert_eq!(
        a.sender().seal(&vec![0; MAX_FRAME_BYTES + 1]).err(),
        Some(NoiseError::TooLarge)
    );
}

/// The receiver opens exactly one cell at a time: anything longer,
/// shorter, or two cells at once is refused, and a refusal is terminal.
#[test]
fn messages_other_than_one_cell_are_refused() {
    let (mut a, mut b) = connect(16);
    let mut short = a.sender().seal(b"short").unwrap();
    short.pop();
    assert_eq!(b.receiver().open(&short).err(), Some(NoiseError::Frame));

    let (mut a, mut b) = connect(17);
    let mut joined = a.sender().seal(b"one").unwrap();
    joined.extend(a.sender().seal(b"two").unwrap());
    assert_eq!(b.receiver().open(&joined).err(), Some(NoiseError::Frame));
    let one = &joined[..CELL_BYTES];
    assert_eq!(
        b.receiver().open(one).err(),
        Some(NoiseError::Frame),
        "a refused channel opens nothing more"
    );

    let (_, mut b) = connect(18);
    assert_eq!(b.receiver().open(&[0; 15]).err(), Some(NoiseError::Frame));
}

/// The cells of everything `frames` and then `closing` seal into, sent
/// from one side to the other, with the frames the other side opens.
fn closed_direction(seed: u8, frames: &[Vec<u8>], closing: &[u8]) -> (usize, Vec<Vec<u8>>) {
    let (a, b) = connect(seed);
    let (_, mut sender, _) = a.into_halves();
    let (_, _, mut receiver) = b.into_halves();
    let mut cells = 0;
    let mut opened = Vec::new();
    for frame in frames {
        let sealed = sender.seal(frame).unwrap();
        cells += sealed.len() / CELL_BYTES;
        opened.extend(deliver(&mut receiver, &sealed).unwrap());
    }
    for message in sender.close(closing).unwrap() {
        let message = message.unwrap();
        assert_eq!(message.len() % CELL_BYTES, 0);
        cells += message.len() / CELL_BYTES;
        opened.extend(deliver(&mut receiver, &message).unwrap());
    }
    (cells, opened)
}

/// A closed direction's whole count of cells, its closing frame's
/// included, is its bucket: directions moving different amounts under the
/// floor show the same total, and the receiver gets exactly the frames.
#[test]
fn a_closed_direction_totals_a_bucket() {
    let floor = usize::try_from(FLOOR_CELLS.get()).unwrap();
    let (idle, opened) = closed_direction(3, &[], b"end");
    assert_eq!(idle, floor);
    assert_eq!(opened, vec![b"end".to_vec()]);

    let few: Vec<Vec<u8>> = (0..5).map(|index| vec![index; 3000]).collect();
    let (busy, opened) = closed_direction(4, &few, b"end");
    assert_eq!(busy, floor, "a few frames hide under the floor");
    assert_eq!(opened.len(), 6);
    assert_eq!(opened[..5], few[..]);

    let many: Vec<Vec<u8>> = (0..40).map(|index| vec![index; 2000]).collect();
    let (cells, opened) = closed_direction(5, &many, b"end");
    let bucket = vor_keys::padding::bucket(81, FLOOR_CELLS).get();
    assert_eq!(cells as u64, bucket);
    assert_eq!(opened.len(), 41);
}

/// A join's first message is Noise's alone, keyed to the invitation's
/// pre-shared key: a responder with any other key refuses it the same way,
/// and with every X25519 input the same, another key changes every
/// encrypted byte of it.
#[test]
fn a_join_first_message_is_keyed_to_the_invitation() {
    let (joiner, owner) = (key(1), key(2));
    let psk = InvitationPsk::from_bytes(&[4; 32]);
    let other = InvitationPsk::from_bytes(&[5; 32]);
    let join = |psk: &InvitationPsk| {
        initiate(
            &joiner,
            owner.public(),
            Responder::Invitation(psk),
            b"join",
            [6; 32],
        )
        .unwrap()
    };
    let (first, waiting) = join(&psk);
    assert_eq!(
        first.len(),
        32 + (ENCAPSULATION_KEY_BYTES + 16) + (32 + 16) + (SEALED_PAYLOAD_BYTES + CIPHERTEXT_BYTES)
    );
    assert_eq!(first.len(), FIRST_MESSAGE_BYTES);
    assert_eq!(
        accept(&owner, Answering::Invitation(&other), &first, [7; 32]).err(),
        Some(NoiseError::Handshake)
    );
    assert_eq!(
        accept(&owner, Answering::Member(&kem_key(2)), &first, [7; 32]).err(),
        Some(NoiseError::Handshake)
    );
    let (elsewhere, _) = join(&other);
    assert_eq!(first[..32], elsewhere[..32], "the same X25519 ephemeral");
    assert_ne!(first[32..], elsewhere[32..]);

    let (payload, arrival) = accept(&owner, Answering::Invitation(&psk), &first, [7; 32]).unwrap();
    assert_eq!(payload, b"join");
    assert_eq!(arrival.ephemeral().as_bytes()[..], first[..32]);
    let (reply, owner_channel) = arrival.respond(b"welcome").unwrap();
    assert_eq!(reply.len(), REPLY_BYTES);
    let (welcome, joiner_channel) = waiting.complete(&reply).unwrap();
    assert_eq!(welcome, b"welcome");
    assert_eq!(owner_channel.binding(), joiner_channel.binding());
}
