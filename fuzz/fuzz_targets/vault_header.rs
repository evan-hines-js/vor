//! The plain header at the top of a vault folder, which the drive scan
//! reads before unlock from a drive anyone may have written: its exact
//! size, its version, the key slot table and its factors. Each input is
//! padded or cut to the header's size, so mutations reach the decoder
//! instead of the size check. A decoded header re-encodes to its input.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_keys::header::{VaultHeader, VAULT_HEADER_BYTES};
use vor_vault::location::Header;

fuzz_target!(|bytes: &[u8]| {
    let mut sized = bytes.to_vec();
    sized.resize(VAULT_HEADER_BYTES + 1, 0);
    if let Ok(header) = Header::decode(&sized) {
        assert_eq!(borsh::to_vec(&header).expect("header encoding"), sized);
    }
    if let Ok(keys) = borsh::from_slice::<VaultHeader>(bytes) {
        assert_eq!(borsh::to_vec(&keys).expect("key header encoding"), bytes);
    }
});
