//! The typed JSON hello a Noise handshake carries, decoded and admitted by
//! the owner exactly as a responder does before replying. The admission
//! check runs against a real two-member vault with a fixed clock, given the
//! Noise key the roster holds for the named device, so a hello naming a
//! member reaches the epoch checks.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_crypto::{connection::Hello, noise::MAX_HANDSHAKE_PAYLOAD};

fuzz_target!(|payload: &[u8]| {
    // A responder reads at most one handshake payload.
    if payload.len() > MAX_HANDSHAKE_PAYLOAD {
        return;
    }
    // A member hello carries a claimed committer split; its decoder sees
    // the same bytes.
    if let Ok(split) = vor_crypto::split::UnverifiedSplit::decode(payload) {
        assert_eq!(split.encode(), payload);
    }
    let Ok(hello) = Hello::decode(payload) else {
        return;
    };
    let world = vor_fuzz::world();
    match hello {
        Hello::Member(hello) => {
            let Some(keys) = world.owner.transport_keys(hello.device()) else {
                return;
            };
            let _ = world.owner.admit(&hello, keys.noise(), None);
            let _ = world
                .owner
                .admit(&hello, keys.noise(), Some(hello.device()));
            let _ = world.member.admit(&hello, keys.noise(), None);
        }
        Hello::Join(hello) => {
            if let Ok(admission) = world.owner.admit_join(&hello) {
                assert_eq!(admission.invitation(), hello.invitation());
                let reply = world.owner.join_reply(&admission).expect("join reply");
                assert!(matches!(Hello::decode(&reply), Ok(Hello::Join(_))));
            }
            assert!(world.member.admit_join(&hello).is_err());
        }
    }
});
