//! The authority's key grants, from any peer: bounded decoding that verifies
//! the authority's signature, exact re-encoding, and a reader's opening,
//! which refuses every grant not wrapped to it.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use vor_crypto::device::DeviceSecrets;
use vor_crypto::keys::{KeyGrant, MAX_KEY_GRANT_BYTES};

/// The harness reader's transport secrets.
fn secrets() -> &'static DeviceSecrets {
    static SECRETS: OnceLock<DeviceSecrets> = OnceLock::new();
    SECRETS.get_or_init(|| {
        DeviceSecrets::derive(
            vor_test_fixtures::test_master_key(),
            vor_fuzz::GROUP,
            vor_fuzz::identity("reader").device(),
        )
    })
}

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > MAX_KEY_GRANT_BYTES + 1 {
        return;
    }
    if let Ok(grant) = KeyGrant::decode(bytes) {
        assert_eq!(grant.encode(), bytes);
        assert_eq!(
            KeyGrant::decode(&grant.encode()).ok().as_ref(),
            Some(&grant)
        );
        if let Ok(keyring) = grant.open(grant.reader(), secrets()) {
            assert_eq!(keyring.latest(), grant.latest());
            assert_eq!(keyring.group(), grant.group());
        }
    }
});
