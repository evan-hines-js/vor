//! The owner's answers to a joiner's access poll: bounded decoding of the
//! poll and its signed grant, exact re-encoding, and the joiner's
//! acceptance, which checks the owner's signature before joining from the
//! Welcome.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_crypto::pairing::SignedAccessGrant;
use vor_vault::pairing::AccessPoll;

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > vor_crypto::noise::MAX_TRANSPORT_FRAME_BYTES {
        return;
    }
    let world = vor_fuzz::world();
    if let Ok(grant) = SignedAccessGrant::decode(bytes) {
        assert_eq!(grant.encode(), bytes);
        let _ = world.attempt.accept(&grant);
    }
    if let Ok(poll) = borsh::from_slice::<AccessPoll>(bytes) {
        assert_eq!(borsh::to_vec(&poll).expect("poll encoding"), bytes);
        match poll {
            AccessPoll::Granted(grant) => {
                let _ = world.attempt.accept(&grant);
            }
            AccessPoll::AwaitingVerification | AccessPoll::Full | AccessPoll::Ended => {}
        }
    }
});
