//! Sealed entry versions with their version clocks, from any peer. `decode`
//! verifies every signature, so mutated input rarely passes it; the same
//! structural decoder also runs on bytes opened from a valid entry seal
//! (`reload`), which skips only signatures, so the fuzzer reaches every
//! clock, file reference and seal-length check. Every accepted version
//! re-encodes to exactly its input, and opening its body with the harness
//! keyring either reads a body that names its own entry or refuses it.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use vor_core::keys::Keyring;
use vor_core::vault::{EntryKey, EntryVersion, RevisionId, SealedVersion, MAX_ENTRY_BYTES};
use vor_keys::{EntrySealKey, MasterKey};

/// The harness device's master key, which alone derives its entry seal key.
fn master() -> &'static MasterKey {
    static MASTER: OnceLock<MasterKey> = OnceLock::new();
    MASTER.get_or_init(|| {
        MasterKey::for_test(b"vor-fuzz-entry-version", b"vor-fuzz-ingest1").expect("master key")
    })
}

/// The store's entry key, and the same derived key the harness seals with.
fn keys() -> &'static (EntryKey, EntrySealKey) {
    static KEYS: OnceLock<(EntryKey, EntrySealKey)> = OnceLock::new();
    KEYS.get_or_init(|| {
        (
            EntryKey::derive(master(), vor_fuzz::GROUP).expect("entry key"),
            master()
                .entry_seal_key(vor_fuzz::GROUP)
                .expect("entry seal key"),
        )
    })
}

/// The reader keyring the seed corpus seals its versions under.
fn keyring() -> &'static Keyring {
    static KEYRING: OnceLock<Keyring> = OnceLock::new();
    KEYRING.get_or_init(|| vor_test_fixtures::clock::keyring_of(vor_fuzz::GROUP, 2))
}

/// The revision `bytes` would have as a version's encoding.
fn revision(bytes: &[u8]) -> RevisionId {
    RevisionId::from_bytes(vor_ids::sign::HashDomain::EntryRevision.digest(&[bytes]))
}

/// The seal a store keeps of a verified version, made here from the same
/// derived key so that arbitrary bytes reach the structural decoder.
fn seal(bytes: &[u8]) -> Vec<u8> {
    keys()
        .1
        .seal(revision(bytes).as_bytes(), bytes)
        .expect("a bounded input seals")
}

/// A reader opens `version` or refuses it; an opened body names the entry
/// the version's clock names under the keyring that opened it.
fn open(version: &SealedVersion) {
    if let Ok(opened) = EntryVersion::open(version.clone(), keyring()) {
        assert_eq!(keyring().entry_id(opened.name()), version.entry());
        assert_eq!(opened.revision(), version.revision());
    }
}

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > MAX_ENTRY_BYTES + 1 {
        return;
    }
    let key = &keys().0;
    let verified = SealedVersion::decode(bytes);
    if let Ok(version) = &verified {
        assert_eq!(version.encode(), bytes);
        assert_eq!(key.seal(version), seal(bytes));
        open(version);
    }
    let opened = key
        .open(revision(bytes), &seal(bytes))
        .expect("the harness seal opens");
    match SealedVersion::reload(&opened) {
        Ok(version) => {
            assert_eq!(version.encode(), bytes);
            assert_eq!(version.revision(), revision(bytes));
            assert_eq!(key.seal(&version), seal(bytes), "the harness seal drifted");
            open(&version);
        }
        Err(_) => assert!(verified.is_err(), "a verified version failed to reload"),
    }
});
