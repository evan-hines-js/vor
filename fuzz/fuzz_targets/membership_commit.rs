//! MLS commits relayed between members: the structural TLS decoder that
//! precedes authentication, its exact re-encoding, and application to a
//! fresh copy of the member's MLS state, as the vault applies one.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use vor_crypto::{GroupSession, MembershipCommit, SealedState};

fn sealed_member() -> &'static SealedState {
    static SEALED: OnceLock<SealedState> = OnceLock::new();
    SEALED.get_or_init(|| {
        vor_fuzz::world()
            .member
            .save_sealed(vor_test_fixtures::test_master_key())
            .expect("seal member state")
    })
}

fuzz_target!(|bytes: &[u8]| {
    // A commit arrives inside one bounded sync frame.
    if bytes.len() > vor_crypto::noise::MAX_FRAME_BYTES {
        return;
    }
    let Ok(commit) = MembershipCommit::decode(bytes) else {
        return;
    };
    assert_eq!(commit.encode(), bytes);
    let mut member = GroupSession::load(
        vor_test_fixtures::test_master_key(),
        sealed_member(),
        vor_fuzz::provider("member-reload"),
    )
    .expect("reload member state");
    let epoch = member.epoch();
    if commit.apply(&mut member).is_ok() {
        assert_eq!(member.epoch().get(), epoch.get() + 1);
    } else {
        assert_eq!(member.epoch(), epoch);
    }
});
