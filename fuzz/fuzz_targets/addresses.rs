//! Addresses and access bytes: onion addresses in text (invitations) and as
//! raw keys (contacts), and the vault access an invitation grants. Each
//! canonical form re-encodes to exactly its input.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_core::vault::MemberAccess;
use vor_ids::OnionAddress;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(address) = borsh::from_slice::<OnionAddress>(bytes) {
        assert_eq!(address.key().as_slice(), bytes);
        assert_eq!(
            address.to_string().parse::<OnionAddress>().ok(),
            Some(address)
        );
    }
    if let Ok(access) = borsh::from_slice::<MemberAccess>(bytes) {
        assert_eq!(borsh::to_vec(&access).expect("access encoding"), bytes);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    if let Ok(address) = text.parse::<OnionAddress>() {
        assert_eq!(address.to_string(), text);
    }
});
