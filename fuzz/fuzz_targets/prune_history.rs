//! Directly exercise inner courier formats, without relying on mutations to
//! preserve an outer bundle's encryption and signature. Large framing/count
//! claims still reach the decoders; physical input uses the bundle fuzz budget.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_bundle::PruneRequest;
use vor_crypto::{policy_batch::PolicyBatch, prune_relay::PruneRelay};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > vor_fuzz::MAX_BUNDLE_FUZZ_BYTES {
        return;
    }
    if let Ok(relay) = PruneRelay::decode(bytes) {
        assert_eq!(relay.encode(), bytes);
    }
    if let Ok(batch) = PolicyBatch::decode(bytes) {
        assert_eq!(batch.encode(), bytes);
        let mut policy = vor_fuzz::world().owner.policy_checkpoint();
        let before = policy.encode_stored();
        if batch.apply(&mut policy).is_err() {
            assert_eq!(policy.encode_stored(), before);
        }
    }
    if let Ok(request) = PruneRequest::decode(bytes) {
        assert_eq!(request.encode().expect("decoded bounded payload"), bytes);
        let policy = vor_fuzz::world().owner.policy_checkpoint();
        let before = policy.encode_stored();
        let _ = request.verify(&policy);
        assert_eq!(policy.encode_stored(), before);
    }
});
