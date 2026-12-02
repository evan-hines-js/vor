//! Fixed-size encrypted records: one per chunk of a file.
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use vor_files::record::{
    FileKey, FileSize, Layout, RecordCount, RecordError, RecordIndex, StoredRecords, CHUNK_BYTES,
    FLOOR_RECORDS, MAX_FILE_BYTES, RECORD_BYTES,
};

fn layout(bytes: u64) -> Layout {
    Layout::new(FileSize::new(bytes).unwrap())
}

fn index(index: u64) -> RecordIndex {
    RecordIndex::new(index).unwrap()
}

fn key(byte: u8) -> FileKey {
    FileKey::from_bytes([byte; 32])
}

/// A file has one data record per chunk, then padding records up to the
/// bucket of that count, at least the floor: every holder stores the
/// bucket, and only the holders of the key know where the data ends.
#[test]
fn layouts_pad_to_the_bucket_with_a_floor() {
    let chunk = CHUNK_BYTES as u64;
    for (size, data, stored) in [
        (0, 0, 16),
        (1, 1, 16),
        (2048, 1, 16),
        (chunk, 1, 16),
        (chunk + 1, 2, 16),
        (16 * chunk, 16, 16),
        (16 * chunk + 1, 17, 18),
        (33 * chunk, 33, 36),
    ] {
        let layout = layout(size);
        assert_eq!(layout.records().get(), stored, "{size}");
        assert_eq!(layout.stored(), StoredRecords::of(layout.size()));
        let lengths: Vec<usize> = layout.slots().map(|slot| slot.length()).collect();
        assert_eq!(
            lengths.iter().filter(|length| **length > 0).count() as u64,
            data,
            "{size}"
        );
        assert!(
            lengths[usize::try_from(data).unwrap()..]
                .iter()
                .all(|length| *length == 0),
            "padding follows the data: {size}"
        );
        assert_eq!(
            lengths.iter().map(|length| *length as u64).sum::<u64>(),
            size
        );
    }
    assert_eq!(
        layout(MAX_FILE_BYTES).records().get(),
        MAX_FILE_BYTES / chunk
    );
    assert!(FileSize::new(MAX_FILE_BYTES + 1).is_err());
    assert_eq!(RECORD_BYTES, CHUNK_BYTES + 16);
    assert_eq!(FLOOR_RECORDS.get(), 16);
    for bucket in [16, 18, 36, MAX_FILE_BYTES / chunk] {
        assert_eq!(StoredRecords::new(bucket).unwrap().count().get(), bucket);
    }
    for unpadded in [0, 1, 15, 17, 35, MAX_FILE_BYTES / chunk + 1] {
        assert_eq!(StoredRecords::new(unpadded), Err(RecordError::Padding));
    }
}

/// A padding record is a record of zeros under the file's key: it opens
/// to no data, a padding record with any other byte is refused, and the
/// sharer's commitment covers it like a data record.
#[test]
fn padding_records_open_to_zeros_and_count_in_the_commitment() {
    use vor_files::record::RecordLeaves;
    let size = CHUNK_BYTES as u64 + 9;
    let layout = layout(size);
    let padding = layout.slot(index(2)).unwrap();
    assert_eq!(padding.length(), 0);
    let sealed = key(4).seal(padding.chunk(&[]).unwrap()).unwrap();
    assert_eq!(sealed.len(), RECORD_BYTES);
    assert_eq!(key(4).open(padding, &sealed).unwrap(), Vec::<u8>::new());
    let mut plain = vec![0u8; CHUNK_BYTES];
    assert_eq!(
        key(4).open(padding, &forge(size, 2, &plain)).unwrap(),
        Vec::<u8>::new()
    );
    plain[0] = 1;
    assert_eq!(
        key(4).open(padding, &forge(size, 2, &plain)),
        Err(RecordError::Fill)
    );
    let (layout, records) = sealed_records(&key(4), 1);
    let mut data = RecordLeaves::new();
    let mut all = RecordLeaves::new();
    for (slot, record) in layout.slots().zip(&records) {
        if slot.length() > 0 {
            data.push(slot.index(), record).unwrap();
        }
        all.push(slot.index(), record).unwrap();
    }
    assert_eq!(data.root(layout.stored()), None, "the data alone");
    assert!(all.root(layout.stored()).is_some());
}

#[test]
fn record_indices_stop_at_the_largest_file() {
    let last = layout(MAX_FILE_BYTES).records().get();
    assert!(RecordIndex::new(last - 1).is_ok());
    assert_eq!(RecordIndex::new(last), Err(RecordError::Index));
    let all = layout(MAX_FILE_BYTES).records();
    assert_eq!(all.following(), Err(RecordError::Index));
    assert_eq!(index(last - 1).through(), all);
}

/// A count of records names the record after them, and the bytes they take
/// sealed.
#[test]
fn record_counts_meet_record_indices_exactly() {
    let three = index(2).through();
    assert_eq!(three.get(), 3);
    assert_eq!(three.following(), Ok(index(3)));
    assert_eq!(index(3).before(), three);
    assert_eq!(RecordCount::ZERO.following(), Ok(index(0)));
    assert_eq!(three.sealed_bytes(), 3 * RECORD_BYTES as u64);
    let layout = layout(3 * CHUNK_BYTES as u64 + 5);
    assert_eq!(layout.records(), index(15).through());
    assert_eq!(layout.stored().sealed_bytes(), 16 * RECORD_BYTES as u64);
    assert_eq!(
        layout
            .slots_after(three)
            .map(|slot| slot.index())
            .collect::<Vec<_>>(),
        (3..16).map(index).collect::<Vec<_>>()
    );
    assert_eq!(
        layout.stored().after(three).collect::<Vec<_>>(),
        (3..16).map(index).collect::<Vec<_>>()
    );
    assert_eq!(layout.stored().index(index(15)), Ok(index(15)));
    assert_eq!(layout.stored().index(index(16)), Err(RecordError::Index));
    assert_eq!(layout.slots_after(layout.records()).count(), 0);
}

#[test]
fn records_round_trip_and_bind_key_index_and_size() {
    let layout = layout(3 * CHUNK_BYTES as u64 + 5);
    let k = key(1);
    let data = vec![7u8; 5];
    let sealed = layout
        .slot(index(3))
        .and_then(|slot| slot.chunk(&data))
        .and_then(|chunk| k.seal(chunk))
        .unwrap();
    assert_eq!(sealed.len(), RECORD_BYTES);
    assert_eq!(
        k.open(layout.slot(index(3)).unwrap(), &sealed).unwrap(),
        data
    );
    assert_eq!(
        key(2).open(layout.slot(index(3)).unwrap(), &sealed),
        Err(RecordError::Authentication)
    );
    assert_eq!(
        k.open(layout.slot(index(2)).unwrap(), &sealed),
        Err(RecordError::Authentication)
    );
    let other = self::layout(40 * CHUNK_BYTES as u64);
    assert_eq!(
        k.open(other.slot(index(3)).unwrap(), &sealed),
        Err(RecordError::Authentication)
    );
    let mut short = sealed.to_vec();
    short.pop();
    assert_eq!(
        k.open(layout.slot(index(3)).unwrap(), &short),
        Err(RecordError::Length)
    );
}

#[test]
fn every_record_has_exactly_its_expected_contents() {
    let layout = layout(CHUNK_BYTES as u64 + 9);
    let k = key(3);
    assert_eq!(layout.records().get(), 16);
    assert_eq!(
        layout
            .slot(index(0))
            .and_then(|slot| slot.chunk(&[1; 9]))
            .and_then(|chunk| k.seal(chunk)),
        Err(RecordError::ChunkShape)
    );
    assert_eq!(
        layout
            .slot(index(1))
            .and_then(|slot| slot.chunk(&[1]))
            .and_then(|chunk| k.seal(chunk)),
        Err(RecordError::ChunkShape)
    );
    assert_eq!(
        layout
            .slot(index(2))
            .and_then(|slot| slot.chunk(&[1]))
            .and_then(|chunk| k.seal(chunk)),
        Err(RecordError::ChunkShape),
        "a padding record carries no data"
    );
    assert_eq!(layout.slot(index(16)).err(), Some(RecordError::Index));
    let full = vec![2u8; CHUNK_BYTES];
    let first = layout
        .slot(index(0))
        .and_then(|slot| slot.chunk(&full))
        .and_then(|chunk| k.seal(chunk))
        .unwrap();
    assert_eq!(first.len(), RECORD_BYTES);
    assert_eq!(
        k.open(layout.slot(index(0)).unwrap(), &first).unwrap(),
        full
    );
    assert_eq!(layout.slots().count(), 16);
}

/// Encrypt `plain` as the stream key would for record `index` of a file of
/// `size` bytes.
fn forge(size: u64, index: u64, plain: &[u8]) -> Vec<u8> {
    let mut nonce = [0; 12];
    nonce[..8].copy_from_slice(&index.to_le_bytes());
    Aes256Gcm::new(&Key::<Aes256Gcm>::from([4; 32]))
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plain,
                aad: &vor_ids::sign::HashDomain::FileRecord.frame(&[&size.to_le_bytes()]),
            },
        )
        .unwrap()
}

/// The last record's chunk is filled with zeros; any other fill is refused.
#[test]
fn the_last_record_is_filled_only_with_zeros() {
    let size = CHUNK_BYTES as u64 + 9;
    let slot = || layout(size).slot(index(1)).unwrap();
    let mut plain = vec![0u8; CHUNK_BYTES];
    plain[..9].fill(5);
    assert_eq!(
        key(4).open(slot(), &forge(size, 1, &plain)).unwrap(),
        [5; 9]
    );
    plain[9] = 1;
    assert_eq!(
        key(4).open(slot(), &forge(size, 1, &plain)),
        Err(RecordError::Fill)
    );
    plain[9] = 0;
    plain[CHUNK_BYTES - 1] = 1;
    assert_eq!(
        key(4).open(slot(), &forge(size, 1, &plain)),
        Err(RecordError::Fill)
    );
}

/// The stored records of a three-chunk file under `key`, each data chunk
/// filled with `fill` and its position, then its padding.
fn sealed_records(key: &FileKey, fill: u8) -> (Layout, Vec<Vec<u8>>) {
    let layout = layout(2 * CHUNK_BYTES as u64 + 5);
    let records = layout
        .slots()
        .map(|slot| {
            let chunk = vec![fill ^ u8::try_from(slot.index().get()).unwrap(); slot.length()];
            key.seal(slot.chunk(&chunk).unwrap()).unwrap().to_vec()
        })
        .collect();
    (layout, records)
}

/// The commitment a sharer signs covers every record at its position, and
/// each record checks against it by its own path alone: a record
/// substituted under the same key, a record moved, a path of another
/// record, or one digest too many or too few no longer matches it.
#[test]
fn the_records_commitment_checks_each_record_at_its_position() {
    use vor_files::record::RecordLeaves;
    let (layout, records) = sealed_records(&key(4), 1);
    let stored = layout.stored();
    let mut leaves = RecordLeaves::new();
    for (slot, record) in layout.slots().zip(&records) {
        leaves.push(slot.index(), record).unwrap();
    }
    let root = leaves.root(stored).unwrap();
    let tree = leaves.clone().into_tree(stored).unwrap();
    assert_eq!(tree.root(), root);
    let path = |at: u64| tree.path(index(at)).unwrap();
    for (slot, record) in layout.slots().zip(&records) {
        assert!(root.admits(
            stored,
            slot.index(),
            record,
            &tree.path(slot.index()).unwrap()
        ));
    }
    let (_, other_records) = sealed_records(&key(4), 2);
    assert!(
        !root.admits(stored, index(1), &other_records[1], &path(1)),
        "a substitute under the file's own key"
    );
    assert!(
        !root.admits(stored, index(1), &records[0], &path(1)),
        "a record moved"
    );
    assert!(
        !root.admits(stored, index(1), &records[1], &path(2)),
        "another record's path"
    );
    let mut substituted = RecordLeaves::new();
    for (slot, record) in layout.slots().zip(
        [&records[0], &other_records[1]]
            .into_iter()
            .chain(&records[2..]),
    ) {
        substituted.push(slot.index(), record).unwrap();
    }
    assert_ne!(substituted.root(stored), Some(root));
    let mut short = RecordLeaves::new();
    short.push(index(0), &records[0]).unwrap();
    assert_eq!(short.root(stored), None, "too few digests");
    assert!(short.into_tree(stored).is_none());
    assert_eq!(
        leaves.push(index(2), &records[2]),
        Err(RecordError::Index),
        "digests are kept in order"
    );
    assert_eq!(
        RecordLeaves::from_bytes(stored, leaves.as_bytes()).unwrap(),
        leaves
    );
    assert_eq!(
        RecordLeaves::from_bytes(stored, &leaves.as_bytes()[32..]),
        Err(RecordError::Length)
    );
}

/// A record travels with its path, wrapped as one message that opens only
/// at the record's own position. A path holds one digest per level of the
/// tree, at most the largest file's 32, and travels as 32 whatever the
/// file, so a recipient checks each record holding no other record's
/// digest and every record message has one size.
#[test]
fn a_record_travels_with_its_path_and_paths_are_bounded_by_the_largest_file() {
    use vor_files::record::{ChannelKey, RecordLeaves, RecordPath, WIRE_RECORD_BYTES};
    let channel = ChannelKey::from_bytes([9; 32]);
    let (layout, records) = sealed_records(&key(4), 1);
    let stored = layout.stored();
    let mut leaves = RecordLeaves::new();
    for (slot, record) in layout.slots().zip(&records) {
        leaves.push(slot.index(), record).unwrap();
    }
    let root = leaves.root(stored).unwrap();
    let tree = leaves.into_tree(stored).unwrap();
    let path = tree.path(index(0)).unwrap();
    assert_eq!(path.as_bytes().len(), 32 * 32);
    assert!(
        path.as_bytes()[4 * 32..].iter().all(|byte| *byte == 0),
        "16 records, four levels"
    );
    let wrapped = channel.wrap(index(0), &records[0], &path).unwrap();
    assert_eq!(wrapped.len(), WIRE_RECORD_BYTES);
    assert_eq!(WIRE_RECORD_BYTES, RECORD_BYTES + 32 * 32 + 16);
    let (record, opened) = channel.open(stored, index(0), &wrapped).unwrap();
    assert_eq!((&record, &opened), (&records[0], &path));
    assert!(root.admits(stored, index(0), &record, &opened));
    assert_eq!(
        channel.open(stored, index(1), &wrapped),
        Err(RecordError::Authentication)
    );
    let mut deeper = path.as_bytes().to_vec();
    deeper[4 * 32] = 1;
    assert_eq!(
        RecordPath::from_bytes(stored, &deeper),
        Err(RecordError::Length),
        "a digest past the tree's depth"
    );
    assert_eq!(
        RecordPath::from_bytes(stored, &path.as_bytes()[32..]),
        Err(RecordError::Length)
    );
    let largest = StoredRecords::new(1 << 32).unwrap();
    assert_eq!(largest.depth(), 32);
    assert_eq!(
        self::layout(MAX_FILE_BYTES).stored(),
        largest,
        "the largest file is 2^32 records"
    );
}

/// Possession of the channel key does not authorize an out-of-file slot.
#[test]
fn authenticated_channel_record_must_fit_the_advertised_file() {
    use vor_files::record::{ChannelKey, RecordPath};
    let channel = ChannelKey::from_bytes([9; 32]);
    let stored = layout(0).stored();
    let path = RecordPath::from_bytes(stored, &[0; 32 * 32]).unwrap();
    let record = vec![0; RECORD_BYTES];
    let outside = index(stored.count().get());
    let wrapped = channel.wrap(outside, &record, &path).unwrap();
    assert_eq!(
        channel.open(stored, outside, &wrapped),
        Err(RecordError::Index)
    );
    let mut wrapped = channel.wrap(index(0), &record, &path).unwrap();
    assert_eq!(channel.open(stored, index(0), &wrapped).unwrap().0, record);
    wrapped.pop();
    assert_eq!(
        channel.open(stored, index(0), &wrapped),
        Err(RecordError::Length)
    );
    wrapped.extend_from_slice(&[0, 0]);
    assert_eq!(
        channel.open(stored, index(0), &wrapped),
        Err(RecordError::Length)
    );
}
