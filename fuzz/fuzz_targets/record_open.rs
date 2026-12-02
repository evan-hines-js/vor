//! Fixed-size file records from a holder or the local disk. Raw bytes must
//! fail authentication; records the harness encrypts with arbitrary bodies
//! and fill reach the shape checks; an honest record opens to exactly the
//! bytes sealed into it. A record a holder wraps in its channel unwraps to
//! exactly the stored record, and only at its own position.
#![no_main]
vor_fuzz::cap_allocations!();
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use vor_files::record::{
    ChannelKey, FileKey, FileSize, Layout, RecordError, RecordIndex, RecordPath, Slot, CHUNK_BYTES,
    MAX_FILE_BYTES, RECORD_BYTES,
};

const KEY: [u8; 32] = [5; 32];

#[derive(Arbitrary, Debug)]
enum Body {
    /// Arbitrary bytes presented as a record.
    Raw(Vec<u8>),
    /// A record encrypted under the key with this plaintext body, the rest
    /// of the chunk filled with `fill`.
    Forged { body: Vec<u8>, fill: u8 },
    /// An honest record of the expected length.
    Honest(u8),
}

#[derive(Arbitrary, Debug)]
struct Case {
    size: u64,
    channel: bool,
    index: u64,
    body: Body,
}

/// The associated data binding one file's records, as the record layer
/// writes it.
fn aad(size: FileSize) -> Vec<u8> {
    vor_ids::sign::HashDomain::FileRecord
        .frame(&[&size.get().to_le_bytes()])
        .to_vec()
}

fn nonce(index: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[..8].copy_from_slice(&index.to_le_bytes());
    nonce
}

fuzz_target!(|case: Case| {
    let size = FileSize::new(case.size % (MAX_FILE_BYTES + 1)).expect("in range");
    let layout = Layout::new(size);
    let index = case.index % layout.records().get().saturating_add(2);
    let slot_at =
        |index: u64| -> Result<Slot, RecordError> { layout.slot(RecordIndex::new(index)?) };
    macro_rules! exercise {
        ($key:expr) => {{
            let key = $key;
            match case.body {
                Body::Raw(bytes) => {
                    assert!(slot_at(index)
                        .and_then(|slot| key.open(slot, &bytes))
                        .is_err());
                }
                Body::Forged { body, fill } => {
                    let mut plain = vec![fill; CHUNK_BYTES];
                    let body = &body[..body.len().min(CHUNK_BYTES)];
                    plain[..body.len()].copy_from_slice(body);
                    let record = Aes256Gcm::new(&Key::<Aes256Gcm>::from(KEY))
                        .encrypt(
                            &Nonce::from(nonce(index)),
                            Payload {
                                msg: &plain,
                                aad: &aad(size),
                            },
                        )
                        .expect("encrypt");
                    assert_eq!(record.len(), RECORD_BYTES);
                    if let Ok(opened) = slot_at(index).and_then(|slot| key.open(slot, &record)) {
                        let expected = slot_at(index)
                            .expect("an opened record is in range")
                            .length();
                        assert_eq!(opened.as_slice(), &plain[..expected]);
                        assert!(plain[expected..].iter().all(|byte| *byte == 0));
                    }
                }
                Body::Honest(byte) => {
                    let Ok(slot) = slot_at(index) else {
                        return;
                    };
                    let data = vec![byte; slot.length()];
                    let record = key
                        .seal(slot.chunk(&data).expect("valid chunk"))
                        .expect("seal");
                    assert_eq!(record.len(), RECORD_BYTES);
                    let opened = slot_at(index)
                        .and_then(|slot| key.open(slot, &record))
                        .expect("open an honest record");
                    assert_eq!(opened, data);
                    if index > 0 {
                        assert!(slot_at(index - 1)
                            .and_then(|slot| key.open(slot, &record))
                            .is_err());
                    }
                }
            }
        }};
    }
    if !case.channel {
        exercise!(FileKey::from_bytes(KEY));
        return;
    }
    // A holder's channel carries each stored record as it is, with its
    // path.
    let channel = ChannelKey::from_bytes([3; 32]);
    let records = layout.stored();
    let path = RecordPath::from_bytes(records, &[0; 32 * 32]).expect("zeros are a path");
    let Ok(at) = RecordIndex::new(index) else {
        return;
    };
    match case.body {
        Body::Raw(bytes) => assert!(channel.open(records, at, &bytes).is_err()),
        Body::Forged { fill, .. } | Body::Honest(fill) => {
            let stored = vec![fill; RECORD_BYTES];
            let wrapped = channel
                .wrap(at, &stored, &path)
                .expect("a stored record wraps");
            assert_eq!(
                channel.open(records, at, &wrapped).expect("open"),
                (stored.clone(), path.clone())
            );
            if let Ok(next) = RecordIndex::new(index + 1) {
                assert!(channel.open(records, next, &wrapped).is_err());
            }
            assert!(channel.wrap(at, &stored[1..], &path).is_err());
        }
    }
});
