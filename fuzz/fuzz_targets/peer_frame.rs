//! The single bounded decoder for every frame inside a peer channel: data
//! payloads (entry versions, membership requests, commits and receipts),
//! entry queries, exchange outcomes, acknowledgements, entry availability,
//! access submissions, and access polls. A decoded frame re-encodes to
//! exactly its input.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_vault::connection::{Payload, PeerFrame};

fuzz_target!(|bytes: &[u8]| {
    // A fragmented Data frame's payload, reassembled, meets the same
    // payload decoder.
    if let Ok(payload) = borsh::from_slice::<Payload>(bytes) {
        assert_eq!(borsh::to_vec(&payload).expect("payload encoding"), bytes);
    }
    let Ok(frame) = PeerFrame::decode(bytes) else {
        return;
    };
    assert_eq!(
        &*frame.encode().expect("a decoded frame is in bounds"),
        bytes
    );
});
