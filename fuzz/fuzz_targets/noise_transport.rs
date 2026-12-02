//! Cells inside an established Noise channel. The fuzzer interleaves
//! honest frames with forged, replayed, truncated, and bit-flipped messages;
//! the receiver must deliver honest frames intact and fail closed on
//! everything else.
#![no_main]
vor_fuzz::cap_allocations!();
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vor_crypto::noise::{
    accept, initiate, Answering, Channel, NoiseError, Receiver, Responder, CELL_BYTES,
};
use vor_fuzz::{member_noise, owner_kem, owner_noise};

#[derive(Arbitrary, Debug)]
enum Step {
    /// Seal a frame of `4 * length` bytes and deliver it.
    Honest(u16),
    /// Seal a frame and deliver its message with a bit flipped and cut to
    /// `keep` bytes.
    Altered { length: u16, flip: u32, keep: u16 },
    /// Deliver arbitrary bytes.
    Forged(Vec<u8>),
    /// Seal a frame, deliver it, then deliver its message again.
    Replayed(u16),
}

fn channels() -> (Channel, Channel) {
    let owner = owner_noise();
    let kem = owner_kem();
    let member = member_noise();
    let (first, initiation) = initiate(
        &member,
        owner.public(),
        Responder::Member(kem.public()),
        b"",
        [4; 32],
    )
    .expect("initiate");
    let (_, arrival) = accept(&owner, Answering::Member(&kem), &first, [3; 32]).expect("accept");
    let (reply, responder) = arrival.respond(b"").expect("respond");
    let (_, caller) = initiation.complete(&reply).expect("complete");
    (caller, responder)
}

fn frame(length: u16, index: usize) -> Vec<u8> {
    vec![index as u8; usize::from(length) * 4]
}

/// The frames `message` opens into, read one cell at a time as the
/// transport reads it.
fn deliver(receiver: &mut Receiver, message: &[u8]) -> Result<Vec<Vec<u8>>, NoiseError> {
    let mut frames = Vec::new();
    for cell in message.chunks(CELL_BYTES) {
        frames.extend(receiver.open(cell)?);
    }
    Ok(frames)
}

fuzz_target!(|steps: Vec<Step>| {
    let (mut caller, mut responder) = channels();
    for (index, step) in steps.into_iter().take(16).enumerate() {
        match step {
            Step::Honest(length) => {
                let frame = frame(length, index);
                let message = caller.sender().seal(&frame).expect("bounded frame");
                assert_eq!(message.len() % CELL_BYTES, 0);
                let opened = deliver(responder.receiver(), &message).expect("honest message");
                assert_eq!(opened, vec![frame]);
            }
            Step::Altered { length, flip, keep } => {
                let mut message = caller
                    .sender()
                    .seal(&frame(length, index))
                    .expect("bounded");
                let bit = flip as usize % (message.len() * 8);
                message[bit / 8] ^= 1 << (bit % 8);
                message.truncate(usize::from(keep).max(1).min(message.len()));
                // A cut that keeps only whole unaltered cells leaves the
                // frame incomplete; anything else fails.
                assert!(
                    !matches!(deliver(responder.receiver(), &message), Ok(frames) if !frames.is_empty()),
                    "an altered message delivered a frame"
                );
                return;
            }
            Step::Forged(bytes) => {
                assert!(responder.receiver().open(&bytes).is_err());
                return;
            }
            Step::Replayed(length) => {
                let message = caller
                    .sender()
                    .seal(&frame(length, index))
                    .expect("bounded");
                deliver(responder.receiver(), &message).expect("first delivery");
                assert!(deliver(responder.receiver(), &message).is_err());
                return;
            }
        }
    }
});
