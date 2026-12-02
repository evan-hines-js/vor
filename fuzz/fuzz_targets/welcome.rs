//! The MLS Welcome an access grant carries, decoded on its own: the length
//! bound, the TLS framing, exactly one Welcome and nothing after it. A
//! decoded Welcome keeps exactly its input bytes.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_crypto::Welcome;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(welcome) = Welcome::try_from(bytes.to_vec()) {
        assert_eq!(welcome.as_bytes(), bytes);
    }
    if let Ok(welcome) = borsh::from_slice::<Welcome>(bytes) {
        assert_eq!(borsh::to_vec(&welcome).expect("welcome encoding"), bytes);
    }
});
