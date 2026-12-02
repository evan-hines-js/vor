//! The committer's ask to prune what the history rules call due, from any
//! peer: bounded decoding and exact re-encoding. Its signature is checked
//! against the roster after decoding (`GroupSession::verify_prune_ask`).
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_crypto::prune_ask::{SignedPruneAsk, MAX_PRUNE_ASK_BYTES};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > MAX_PRUNE_ASK_BYTES + 1 {
        return;
    }
    if let Ok(ask) = SignedPruneAsk::decode(bytes) {
        assert_eq!(ask.encode(), bytes);
        assert_eq!(
            SignedPruneAsk::decode(&ask.encode()).ok().as_ref(),
            Some(&ask)
        );
    }
});
