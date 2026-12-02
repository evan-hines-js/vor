//! Queued membership requests and the authority's receipts, as they arrive
//! inside sync frames. Each re-encodes to exactly its input.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_crypto::membership::{MembershipReceipt, MembershipRequest};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > vor_crypto::noise::MAX_FRAME_BYTES {
        return;
    }
    if let Ok(request) = borsh::from_slice::<MembershipRequest>(bytes) {
        assert_eq!(borsh::to_vec(&request).expect("request encoding"), bytes);
    }
    if let Ok(receipt) = borsh::from_slice::<MembershipReceipt>(bytes) {
        assert_eq!(borsh::to_vec(&receipt).expect("receipt encoding"), bytes);
        if let Some(transition) = receipt.transition() {
            assert_eq!(Some(transition.epoch()), transition.commit().epoch().next());
        }
    }
});
