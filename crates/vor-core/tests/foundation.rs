//! The shared value types every crate decodes into at its boundary.
use std::time::Duration;
use vor_core::{text::VisibleText, NonEmpty, UnixSeconds};
use vor_ids::{hex_id, Signature};

#[test]
fn unix_seconds_cover_exactly_what_a_signed_sql_integer_holds() {
    let max = u64::try_from(i64::MAX).unwrap();
    assert_eq!(UnixSeconds::new(max).map(UnixSeconds::as_secs), Some(max));
    assert_eq!(UnixSeconds::new(max + 1), None);
    assert_eq!(UnixSeconds::new(u64::MAX), None);
    assert_eq!(UnixSeconds::MAX.as_secs(), max);
    assert_eq!(UnixSeconds::EPOCH.as_secs(), 0);
}

#[test]
fn unix_seconds_arithmetic_stays_in_range() {
    let start = UnixSeconds::new(100).unwrap();
    assert_eq!(
        start.checked_add(Duration::from_secs(5)),
        UnixSeconds::new(105)
    );
    assert_eq!(UnixSeconds::MAX.checked_add(Duration::from_secs(1)), None);
    assert_eq!(start.checked_add(Duration::MAX), None);
    assert_eq!(
        start.checked_sub(Duration::from_secs(100)),
        Some(UnixSeconds::EPOCH)
    );
    assert_eq!(start.checked_sub(Duration::from_secs(101)), None);
    let later = UnixSeconds::new(160).unwrap();
    assert_eq!(start.duration_until(later), Some(Duration::from_secs(60)));
    assert_eq!(start.duration_until(start), Some(Duration::ZERO));
    assert_eq!(later.duration_until(start), None);
}

#[test]
fn unix_seconds_decode_only_in_range() {
    let json: UnixSeconds = serde_json::from_str("1700000000").unwrap();
    assert_eq!(json.as_secs(), 1_700_000_000);
    assert_eq!(serde_json::to_string(&json).unwrap(), "1700000000");
    assert!(serde_json::from_str::<UnixSeconds>("9223372036854775808").is_err());
    assert!(serde_json::from_str::<UnixSeconds>("-1").is_err());

    let encoded = borsh::to_vec(&json).unwrap();
    assert_eq!(encoded, 1_700_000_000_u64.to_le_bytes());
    assert_eq!(borsh::from_slice::<UnixSeconds>(&encoded).unwrap(), json);
    assert!(borsh::from_slice::<UnixSeconds>(&u64::MAX.to_le_bytes()).is_err());

    assert_eq!(
        UnixSeconds::try_from(-1_i64),
        Err(vor_core::time::OutOfRange)
    );
    assert_eq!(i64::from(UnixSeconds::MAX), i64::MAX);
}

#[test]
fn signatures_are_exactly_sixty_four_bytes() {
    let signature = Signature::from_bytes([7; 64]);
    assert_eq!(signature.to_bytes(), [7; 64]);
    assert_eq!(Signature::try_from([7; 64].as_slice()), Ok(signature));
    assert!(Signature::try_from([7; 63].as_slice()).is_err());
    let encoded = borsh::to_vec(&signature).unwrap();
    assert_eq!(encoded.len(), 64);
    assert_eq!(borsh::from_slice::<Signature>(&encoded).unwrap(), signature);
}

#[test]
fn non_empty_refuses_nothing_and_keeps_order() {
    assert!(NonEmpty::<u8>::new(Vec::new()).is_none());
    let items = NonEmpty::new(vec![3, 1, 2]).unwrap();
    assert_eq!(*items.first(), 3);
    assert_eq!(items.len().get(), 3);
    assert_eq!(items.as_slice(), &[3, 1, 2]);
    assert_eq!(items.iter().copied().max(), Some(3));
    assert_eq!(NonEmpty::one(9).into_vec(), vec![9]);
    assert!(serde_json::from_str::<NonEmpty<u8>>("[]").is_err());
    let decoded: NonEmpty<u8> = serde_json::from_str("[4,5]").unwrap();
    assert_eq!(decoded.as_slice(), &[4, 5]);
    assert_eq!(serde_json::to_string(&decoded).unwrap(), "[4,5]");
}

#[test]
fn visible_text_is_nfc_and_renders_every_character() {
    assert_eq!(
        VisibleText::new("Work/GitHub".into()).unwrap().as_str(),
        "Work/GitHub"
    );
    for hidden in ["a\u{202E}b", "a\u{200B}b", "a\nb", "e\u{301}", "a\u{FFFF}"] {
        assert!(VisibleText::new(hidden.into()).is_err(), "{hidden:?}");
    }
    assert_eq!(
        VisibleText::new("\u{E9}".into()).unwrap().into_string(),
        "\u{E9}"
    );
}

#[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
struct Named {
    id: hex_id::Hex32,
    #[serde(with = "hex_id")]
    group: vor_ids::GroupId,
}

#[test]
fn ids_cross_json_as_lowercase_hex_only() {
    let named = Named {
        id: hex_id::Hex32::from_bytes([0xab; 32]),
        group: vor_ids::GroupId::from_bytes([0x01; 32]),
    };
    let text = serde_json::to_string(&named).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"id":"{}","group":"{}"}}"#,
            "ab".repeat(32),
            "01".repeat(32)
        )
    );
    assert_eq!(serde_json::from_str::<Named>(&text).unwrap(), named);
    let upper = text.replace("ab", "AB");
    assert!(serde_json::from_str::<Named>(&upper).is_err());
    let short = format!(
        r#"{{"id":"{}","group":"{}"}}"#,
        "ab".repeat(31),
        "01".repeat(32)
    );
    assert!(serde_json::from_str::<Named>(&short).is_err());
    let hash: hex_id::Hex32 = "ab".repeat(32).parse().unwrap();
    assert_eq!(hash.to_bytes(), [0xab; 32]);
    assert_eq!(hash.to_string(), "ab".repeat(32));
    assert!("AB".repeat(32).parse::<hex_id::Hex32>().is_err());
    assert!("zz".repeat(32).parse::<hex_id::Hex32>().is_err());
    let mut bytes = [7; 32];
    assert!(hex_id::decode_into(&"Ab".repeat(32), &mut bytes).is_err());
    assert_eq!(bytes, [7; 32]);
}

/// Every fixed-length byte string Vor writes as text has the one spelling,
/// whatever its length, and so does a bounded run of bytes.
#[test]
fn hex_of_any_length_has_one_lowercase_spelling() {
    assert_eq!(hex_id::decode_array::<16>(&"0f".repeat(16)), Ok([15; 16]));
    assert_eq!(hex_id::decode_array::<64>(&"ab".repeat(64)), Ok([0xab; 64]));
    for bad in [
        "0F".repeat(16),
        "0f".repeat(15),
        "0f".repeat(17),
        "zz".repeat(16),
    ] {
        assert!(hex_id::decode_array::<16>(&bad).is_err(), "{bad}");
    }
    assert_eq!(
        hex_id::decode_bounded("00ff", 2).as_deref(),
        Ok(&[0, 0xff][..])
    );
    assert_eq!(hex_id::decode_bounded("", 2).as_deref(), Ok(&[][..]));
    for bad in ["00FF", "00f", "00ff00", "zz"] {
        assert!(hex_id::decode_bounded(bad, 2).is_err(), "{bad}");
    }
}
