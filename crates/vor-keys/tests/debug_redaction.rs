//! `MasterKey` MUST NOT surface its bytes through `Debug`. Logs and
//! panic messages call `{:?}` freely; a derived `Debug` here would
//! turn every accidental `dbg!(key)` into a credential leak.

use vor_keys::MasterKey;

const SALT: [u8; 16] = *b"vor-test-salt-01";

#[test]
fn debug_output_does_not_depend_on_key_bytes() {
    // Two distinct keys must format identically. If `Debug` ever
    // surfaced any byte of the key, derivations from different
    // seeds would produce different strings.
    let alpha = MasterKey::for_test(b"alpha passphrase", &SALT).expect("derive alpha");
    let beta = MasterKey::for_test(b"beta passphrase", &SALT).expect("derive beta");
    assert_eq!(format!("{alpha:?}"), format!("{beta:?}"));
}
