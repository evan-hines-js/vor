//! Bundles from another computer: the one receive path with a home's keys,
//! as a home paired with the sender and as one paired with no one, each
//! accepted entry copy's attachments read to their end, record by record,
//! the QR frames of a sequence, one per line, and a home's kept pairings.
#![no_main]
vor_fuzz::cap_allocations!();
use libfuzzer_sys::fuzz_target;
use std::io::Read as _;
use vor_bundle::Courier as _;

fn arriving(bytes: &[u8]) -> vor_bundle::BundleStream {
    vor_bundle::BundleStream::new(Box::new(std::io::Cursor::new(bytes.to_vec())))
}

/// Read every attachment `received` carries to its end, in order, as
/// applying it would.
fn drain(received: Result<vor_bundle::Received, vor_bundle::BundleError>) {
    let Ok(vor_bundle::Received::Sealed(opened)) = received else {
        return;
    };
    let vor_bundle::Body::EntryCopy(entry) = opened.into_body() else {
        return;
    };
    let (_, _, attachments) = entry.into_parts();
    let mut buffer = vec![0; 64 * 1024];
    for attachment in attachments {
        let (_, _, size, mut stream) = attachment.into_parts();
        let mut read = 0u64;
        loop {
            match stream.read(&mut buffer) {
                Ok(0) => {
                    assert_eq!(read, size.get(), "an attachment ended short of its size");
                    break;
                }
                Ok(count) => {
                    read += count as u64;
                    assert!(read <= size.get(), "an attachment ran past its size");
                }
                Err(_) => return,
            }
        }
    }
}

fuzz_target!(|bytes: &[u8]| {
    if bytes.len() > vor_fuzz::MAX_BUNDLE_FUZZ_BYTES {
        return;
    }
    let home = vor_fuzz::bundle_home(0);
    let other = vor_fuzz::bundle_home(1);
    let mut paired = vor_bundle::Pairings::default();
    let key = other.public().clone();
    let id = key.id();
    paired
        .compare(
            home.public(),
            key,
            vor_bundle::PairingCode::derive(other.public(), home.public()),
        )
        .expect("a pairing with another home");
    paired
        .confirm(
            &id,
            vor_bundle::ComputerName::new("other".into()).expect("a name"),
        )
        .expect("a compared pairing");
    drain(vor_bundle::receive(
        &home,
        &vor_bundle::Pairings::default(),
        arriving(bytes),
    ));
    drain(vor_bundle::receive(&home, &paired, arriving(bytes)));
    if let Ok(text) = std::str::from_utf8(bytes) {
        let frames = text.lines().map(str::to_owned).collect();
        if let Ok(stream) = vor_bundle::QrSequence.unpack(frames) {
            drain(vor_bundle::receive(&home, &paired, stream));
        }
    }
    if let Ok(pairings) = vor_bundle::Pairings::decode(bytes) {
        assert_eq!(
            vor_bundle::Pairings::decode(&pairings.encode()),
            Ok(pairings)
        );
    }
});
