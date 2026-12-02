//! The committer's notice of devices behind a removal, from any peer:
//! bounded decoding and exact re-encoding. Its signature is checked against
//! the roster after decoding (`GroupSession::verify_lag_notice`).
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_crypto::lag::{SignedLagNotice, MAX_LAG_NOTICE_BYTES};

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > MAX_LAG_NOTICE_BYTES + 1 {
        return;
    }
    if let Ok(notice) = SignedLagNotice::decode(bytes) {
        assert_eq!(notice.encode(), bytes);
        assert_eq!(
            SignedLagNotice::decode(&notice.encode()).ok().as_ref(),
            Some(&notice)
        );
    }
});
