//! Approval requests members queue and the approvals the vault's authority
//! signs: each bounded decoder, and exact re-encoding of whatever decodes.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_crypto::approvals::{Approval, ApprovalRequest, SignedApprovalRequest};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(request) = ApprovalRequest::decode(bytes) {
        assert_eq!(request.encode(), bytes);
    }
    if let Ok(request) = SignedApprovalRequest::decode(bytes) {
        assert_eq!(request.encode(), bytes);
    }
    if let Ok(approval) = Approval::decode(bytes) {
        assert_eq!(approval.encode(), bytes);
    }
});
