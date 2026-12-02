use super::*;

fn body(content: EntryContent) -> EntryBody {
    EntryBody {
        name: EntryPath::new("A".into()).unwrap(),
        saved: UnixSeconds::EPOCH,
        content,
    }
}

#[test]
fn padded_bodies_round_trip_at_bucket_edges_and_the_value_limit() {
    let mut last = 0;
    for length in [0, 1, 1007, 1008, 1009, 1024, 2048, MAX_VALUE_BYTES] {
        let original = body(EntryContent::Value(
            EntryValue::new(vec![37; length]).unwrap(),
        ));
        let encoded = original.encode();
        assert!(encoded.len() >= 1024);
        assert!(encoded.len() >= last);
        assert!(encoded.len() + vor_keys::CONTENT_TAG_BYTES <= MAX_BODY_BYTES);
        last = encoded.len();
        let opened = EntryBody::decode(&encoded).unwrap();
        assert_eq!(opened.name, original.name);
        assert_eq!(opened.saved, original.saved);
        assert_eq!(opened.content, original.content);
        assert_eq!(opened.encode(), encoded);
    }
}

#[test]
fn tombstones_and_short_values_share_the_floor_bucket() {
    let tombstone = body(EntryContent::Tombstone);
    let empty = body(EntryContent::Value(EntryValue::new(Vec::new()).unwrap()));
    assert_eq!(tombstone.encode().len(), empty.encode().len());
    assert_eq!(
        EntryBody::decode(&tombstone.encode()).unwrap().content,
        EntryContent::Tombstone
    );
}

#[test]
fn padding_must_be_zero_and_exactly_the_canonical_bucket() {
    for content in [
        EntryContent::Tombstone,
        EntryContent::Value(EntryValue::new(vec![0; 20]).unwrap()),
    ] {
        let encoded = body(content).encode();
        let mut nonzero = encoded.clone();
        *nonzero.last_mut().unwrap() = 1;
        let mut excessive = encoded.clone();
        excessive.resize(2048, 0);
        let mut short = encoded.clone();
        short.pop();
        for invalid in [nonzero, excessive, short] {
            assert!(matches!(
                EntryBody::decode(&invalid),
                Err(VaultError::InvalidEncoding)
            ));
        }
    }
}

#[test]
fn the_longest_name_and_value_still_fit_the_entry_bound() {
    let original = EntryBody {
        name: EntryPath::new("A".repeat(MAX_SECRET_NAME_BYTES)).unwrap(),
        saved: UnixSeconds::EPOCH,
        content: EntryContent::Value(EntryValue::new(vec![3; MAX_VALUE_BYTES]).unwrap()),
    };
    let encoded = original.encode();
    assert!(encoded.len() + vor_keys::CONTENT_TAG_BYTES <= MAX_BODY_BYTES);
    let decoded = EntryBody::decode(&encoded).unwrap();
    assert_eq!(decoded.content, original.content);
    assert_eq!(decoded.name, original.name);
}
