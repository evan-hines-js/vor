//! Access requests a joiner sends the owner: bounded borsh decoding, exact
//! re-encoding, then the owner's verification against its invitation, which
//! checks the invitation proof and parses and validates the joiner's MLS key
//! package.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_crypto::pairing::SignedAccessRequest;

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > vor_crypto::noise::MAX_TRANSPORT_FRAME_BYTES {
        return;
    }
    let world = vor_fuzz::world();
    if let Ok(request) = SignedAccessRequest::decode(bytes) {
        assert_eq!(request.encode(), bytes);
        let _ = world
            .owner
            .verify_access_request(&request, &world.invitation);
    }
});
