//! Hybrid Noise IK handshake messages from an untrusted caller or responder.
//! Raw first messages and replies must fail cleanly; an honest initiation
//! must deliver exactly its payload.
#![no_main]
vor_fuzz::cap_allocations!();
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vor_crypto::kem::CIPHERTEXT_BYTES;
use vor_crypto::noise::{
    accept, initiate, Answering, InvitationPsk, Responder, CELL_BYTES, FIRST_MESSAGE_BYTES,
    MAX_HANDSHAKE_PAYLOAD, REPLY_BYTES,
};
use vor_fuzz::{member_noise, owner_kem, owner_noise};

#[derive(Arbitrary, Debug)]
enum Case {
    /// A first message from anyone, read by the owner at a member address.
    First(Vec<u8>),
    /// A first message from anyone, read by the owner at an invitation's
    /// address.
    Join(Vec<u8>),
    /// A reply from anyone to the member's honest first message.
    Reply { payload: Vec<u8>, reply: Vec<u8> },
    /// An honest first message carrying an arbitrary payload, then an
    /// honest reply carrying another.
    Honest { first: Vec<u8>, second: Vec<u8> },
}

fuzz_target!(|case: Case| {
    let owner = owner_noise();
    let kem = owner_kem();
    let member = member_noise();
    match case {
        Case::First(message) => {
            if let Ok((payload, arrival)) =
                accept(&owner, Answering::Member(&kem), &message, [3; 32])
            {
                assert!(payload.len() <= MAX_HANDSHAKE_PAYLOAD);
                assert_eq!(message.len(), FIRST_MESSAGE_BYTES);
                assert_eq!(
                    &message[CIPHERTEXT_BYTES..CIPHERTEXT_BYTES + 32],
                    arrival.ephemeral().as_bytes()
                );
            }
        }
        Case::Join(message) => {
            let psk = InvitationPsk::from_bytes(&[5; 32]);
            if let Ok((payload, arrival)) =
                accept(&owner, Answering::Invitation(&psk), &message, [3; 32])
            {
                assert!(payload.len() <= MAX_HANDSHAKE_PAYLOAD);
                assert_eq!(message.len(), FIRST_MESSAGE_BYTES);
                assert_eq!(&message[..32], arrival.ephemeral().as_bytes());
            }
        }
        Case::Reply { payload, reply } => {
            if let Ok((_, initiation)) = initiate(
                &member,
                owner.public(),
                Responder::Member(kem.public()),
                &payload,
                [4; 32],
            ) {
                if let Ok((answer, _)) = initiation.complete(&reply) {
                    assert!(answer.len() <= MAX_HANDSHAKE_PAYLOAD);
                    assert_eq!(reply.len(), REPLY_BYTES);
                }
            }
        }
        Case::Honest { first, second } => {
            let Ok((message, initiation)) = initiate(
                &member,
                owner.public(),
                Responder::Member(kem.public()),
                &first,
                [4; 32],
            ) else {
                assert!(first.len() > MAX_HANDSHAKE_PAYLOAD);
                return;
            };
            let (opened, arrival) = accept(&owner, Answering::Member(&kem), &message, [3; 32])
                .expect("honest first message");
            assert_eq!(opened, first);
            assert_eq!(arrival.remote(), member.public());
            let Ok((reply, mut responder)) = arrival.respond(&second) else {
                assert!(second.len() > MAX_HANDSHAKE_PAYLOAD);
                return;
            };
            let (answer, mut caller) = initiation.complete(&reply).expect("honest reply");
            assert_eq!(answer, second);
            assert_eq!(caller.binding(), responder.binding());
            let message = caller.sender().seal(&first).expect("bounded frame");
            let mut frames = Vec::new();
            for cell in message.chunks(CELL_BYTES) {
                frames.extend(responder.receiver().open(cell).expect("honest cell"));
            }
            assert_eq!(frames, vec![first]);
        }
    }
});
