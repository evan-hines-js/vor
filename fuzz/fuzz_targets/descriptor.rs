//! Opaque vault values as the file layer reads them: a descriptor decodes
//! strictly and re-encodes to the same descriptor, and every descriptor an
//! entry's value holds, as an attachment of a document, does the same.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use vor_files::payload::{Held, SignedDescriptor};

fn round_trips(descriptor: &SignedDescriptor) {
    let encoded = descriptor.encode().expect("a decoded descriptor encodes");
    let again = SignedDescriptor::parse(&encoded).expect("a re-encoded descriptor decodes");
    assert_eq!(&again, descriptor);
    assert_eq!(
        again.encode().expect("a decoded descriptor encodes"),
        encoded
    );
    assert_eq!(again.download_id(), descriptor.download_id());
}

fuzz_target!(|bytes: &[u8]| {
    // File values are vault values.
    if bytes.len() > vor_core::vault::MAX_VALUE_BYTES {
        return;
    }
    if let Ok(descriptor) = SignedDescriptor::parse(bytes) {
        round_trips(&descriptor);
    }
    let name = vor_test_fixtures::clock::path("fuzzed");
    for descriptor in Held::of(&name, bytes).descriptors() {
        round_trips(descriptor);
    }
});
