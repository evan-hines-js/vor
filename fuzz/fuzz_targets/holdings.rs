//! Holdings values as the file layer reads them: a holdings value decodes
//! strictly, names each of its files once and in order, re-encodes to the
//! same bytes, counts only at the holdings key of the device it names, and
//! carries no file of its own.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_files::payload::{holdings_path, Held, SignedHoldings, MAX_HOLDINGS};

fuzz_target!(|bytes: &[u8]| {
    // Holdings are vault values.
    if bytes.len() > vor_core::vault::MAX_VALUE_BYTES {
        return;
    }
    let other = vor_test_fixtures::clock::path("fuzzed");
    let Ok(holdings) = SignedHoldings::parse(bytes) else {
        assert!(!matches!(Held::of(&other, bytes), Held::Holdings(_)));
        return;
    };
    assert!(holdings.files().len() <= MAX_HOLDINGS);
    let encoded = holdings.encode().expect("decoded holdings encode");
    let again = SignedHoldings::parse(&encoded).expect("re-encoded holdings decode");
    assert_eq!(again, holdings);
    assert_eq!(again.encode().expect("decoded holdings encode"), encoded);
    assert_eq!(
        again.statement(),
        holdings.statement(),
        "one statement per holdings value"
    );
    let key = holdings_path(holdings.device()).expect("a device's holdings key");
    match Held::of(&key, bytes) {
        Held::Holdings(found) => assert_eq!(*found, holdings),
        other => panic!("holdings at their own key are holdings, not {other:?}"),
    }
    assert!(Held::of(&key, bytes).descriptors().is_empty());
    if other != key {
        assert!(matches!(Held::of(&other, bytes), Held::Damaged));
    }
});
