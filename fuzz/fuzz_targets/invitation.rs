//! Invitation text a person pastes or scans, the one strict decoder for both,
//! and the invitation proof each access request carries. A decoded
//! invitation re-encodes to a document that decodes to the same invitation.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_crypto::pairing::{DispatchWindow, Invitation, InvitationProof, JoinAttempt};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(proof) = borsh::from_slice::<InvitationProof>(bytes) {
        assert_eq!(borsh::to_vec(&proof).expect("proof encoding"), bytes);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let Ok(invitation) = Invitation::decode(text) else {
        return;
    };
    let encoded = invitation.encode().expect("a decoded invitation encodes");
    let again = Invitation::decode(&encoded).expect("an encoded invitation decodes");
    assert_eq!(again.id(), invitation.id());
    assert_eq!(again.committer(), invitation.committer());
    assert_eq!(again.expires_at(), invitation.expires_at());
    assert_eq!(
        *again.encode().expect("a decoded invitation encodes"),
        *encoded
    );
    // A joiner acts on any authentic invitation; this one runs at the fixed clock.
    let _ = JoinAttempt::from_invitation(
        &invitation,
        DispatchWindow::IMMEDIATE,
        vor_test_fixtures::test_master_key(),
        vor_fuzz::provider("joiner"),
    );
});
