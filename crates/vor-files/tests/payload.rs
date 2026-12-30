//! The files an entry holds, decoded only at this boundary: attachments
//! among a document's fields, and a member's holdings at its own key.
use vor_core::vault::EntryPath;
use vor_files::{
    payload::{FileFacts, FileName, Held, SignedDescriptor},
    record::{FileSize, MAX_FILE_BYTES},
};
use vor_ids::DeviceKey;

fn sharer() -> DeviceKey {
    vor_test_fixtures::clock::fixture_device(0xab)
}

fn descriptor() -> SignedDescriptor {
    attached(&json()).expect("fixture recognized")
}

fn json() -> serde_json::Value {
    serde_json::json!({
        "type": "vor",
        "from": hex::encode(sharer().as_bytes()),
        "id": hex::encode([5u8; 32]),
        "name": "report.pdf",
        "size": 123_456,
        "sha256": hex::encode([6u8; 32]),
        "records": hex::encode([3u8; 32]),
        "key": hex::encode([8u8; 32]),
        "sig": hex::encode([7u8; 64]),
    })
}

fn ordinary() -> EntryPath {
    EntryPath::new("Work/report".into()).unwrap()
}

/// What a document at an ordinary key holds, its bytes `value`.
fn document(value: &[u8]) -> Held {
    Held::of(&ordinary(), value)
}

/// The one attachment of a document holding `value` beside a text field,
/// or `Err` when the document is damaged.
fn attached(value: &serde_json::Value) -> Result<SignedDescriptor, ()> {
    let bytes = serde_json::to_vec(&serde_json::json!({
        "fields": [{"name": "Notes", "kind": "secret", "value": "the draft"}],
        "files": [{"name": "Report", "file": value}],
    }))
    .unwrap();
    match document(&bytes) {
        Held::Fields(found) if found.len() == 1 => Ok(found.into_iter().next().unwrap()),
        Held::Fields(found) => panic!("{} attachments", found.len()),
        Held::Holdings(_) | Held::Damaged => Err(()),
    }
}

#[test]
fn descriptors_round_trip_through_the_kv_value() {
    let original = descriptor();
    assert_eq!(
        attached(&serde_json::from_slice(&original.encode().unwrap()).unwrap()),
        Ok(original.clone())
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&original.encode().unwrap()).unwrap(),
        json()
    );
    let rebuilt = vor_files::test_utils::descriptor(
        sharer(),
        original.id(),
        vor_files::record::FileKey::from_bytes([8; 32]),
        FileFacts::new(
            FileName::new("report.pdf".into()).unwrap(),
            FileSize::new(123_456).unwrap(),
            vor_files::payload::FileDigest::new([6; 32]),
            vor_files::record::RecordsRoot::from_bytes([3; 32]),
        ),
    );
    assert_eq!(rebuilt, *original);
}

/// A document is exactly an ordered list of fields and a list of files: a
/// document without files holds none, and any other shape is no document.
#[test]
fn a_document_is_its_fields_and_files_and_anything_else_is_damaged() {
    for fields in [
        &br#"{"fields":[],"files":[]}"#[..],
        br#"{"fields":[{"name":"Username","kind":"plain","value":"ada"},{"name":"Password","kind":"secret","value":"hunter2"},{"name":"2FA","kind":"totp","value":"JBSWY3DPEHPK3PXP"}],"files":[]}"#,
    ] {
        assert!(
            matches!(document(fields), Held::Fields(found) if found.is_empty()),
            "{fields:?}"
        );
    }
    for value in [
        &b"hunter2"[..],
        b"[1,2]",
        br#""vor""#,
        b"\xff\xfe",
        br"{}",
        br#"{"username":"ada","password":"hunter2"}"#,
        br#"{"fields":[]}"#,
        br#"{"files":[]}"#,
        br#"{"fields":[],"files":[],"extra":1}"#,
        br#"{"fields":[{"name":"PIN","kind":"secret","value":1234}],"files":[]}"#,
        br#"{"fields":[{"name":"PIN","kind":"hidden","value":"1234"}],"files":[]}"#,
        br#"{"fields":[{"name":"PIN","value":"1234"}],"files":[]}"#,
        br#"{"fields":[{"name":"","kind":"plain","value":"x"}],"files":[]}"#,
        br#"{"fields":[{"name":"PIN","kind":"plain","value":"1","more":true}],"files":[]}"#,
        br#"{"fields":[{"name":"A","kind":"plain","value":"1"},{"name":"A","kind":"secret","value":"2"}],"files":[]}"#,
        br#"{"fields":[{"name":"A","kind":"totp","value":"1"},{"name":"B","kind":"totp","value":"2"}],"files":[]}"#,
        br#"{"fields":[],"files":[{"name":"Notes","file":{"type":"note"}}]}"#,
        br#"{"fields":[],"files":[{"file":{"type":"vor"}}]}"#,
        br#"{"fields":[],"files":[]} trailing"#,
    ] {
        assert!(matches!(document(value), Held::Damaged), "{value:?}");
    }
}

/// A `json` field holds a JSON value written as text, such as a script's
/// settings: the one rule, here, that every document of the vault meets.
#[test]
fn a_json_field_holds_valid_json_text() {
    for value in [
        "{}",
        r#"{"retries":3,"hosts":["a","b"]}"#,
        "[1, 2, 3]",
        "\"text\"",
        "42",
        "null",
        " {\n \"a\": true\n} ",
    ] {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "fields": [{"name": "Settings", "kind": "json", "value": value}],
            "files": [],
        }))
        .unwrap();
        assert!(
            matches!(document(&bytes), Held::Fields(found) if found.is_empty()),
            "{value:?}"
        );
        assert!(vor_files::payload::is_json_text(value), "{value:?}");
    }
    for value in [
        "",
        "{",
        "{\"a\":}",
        "[1,]",
        "hunter2",
        "{\"a\":1} trailing",
        "NaN",
    ] {
        let bytes = serde_json::to_vec(&serde_json::json!({
            "fields": [{"name": "Settings", "kind": "json", "value": value}],
            "files": [],
        }))
        .unwrap();
        assert!(matches!(document(&bytes), Held::Damaged), "{value:?}");
        assert!(!vor_files::payload::is_json_text(value), "{value:?}");
    }
    // Only a json field's text must be JSON; any other field holds any text.
    let plain = br#"{"fields":[{"name":"Notes","kind":"secret","value":"{ not json"}],"files":[]}"#;
    assert!(matches!(document(plain), Held::Fields(found) if found.is_empty()));
}

/// An attachment is decoded strictly however it is spelled, so a file
/// never hides behind a second member.
#[test]
fn every_spelling_of_an_attachment_is_decoded_strictly() {
    for value in [
        serde_json::json!({"type": "vor"}),
        serde_json::json!({"type": "note"}),
    ] {
        assert!(attached(&value).is_err(), "{value}");
    }
    let doubled = br#"{"fields":[],"files":[{"name":"F","file":{"type":"note","type":"vor"}}]}"#;
    assert!(matches!(document(doubled), Held::Damaged));
    // A file's name is unique beside the fields' names too.
    let shared = serde_json::to_vec(&serde_json::json!({
        "fields": [{"name": "Report", "kind": "plain", "value": "x"}],
        "files": [{"name": "Report", "file": serde_json::from_slice::<serde_json::Value>(&descriptor().encode().unwrap()).unwrap()}],
    }))
    .unwrap();
    assert!(matches!(document(&shared), Held::Damaged));
}

#[test]
fn malformed_attachments_are_reported_not_ignored() {
    let mut cases = Vec::new();
    let mut extra = json();
    extra["extra"] = 1.into();
    cases.push(extra);
    for (field, bad) in [
        ("from", serde_json::json!("not-a-device")),
        ("from", serde_json::json!(hex::encode([9u8; 31]))),
        (
            "from",
            serde_json::json!(hex::encode(sharer().as_bytes()).to_uppercase()),
        ),
        ("id", serde_json::json!("ab")),
        ("name", serde_json::json!("../escape")),
        ("name", serde_json::json!("a/b")),
        ("name", serde_json::json!("..")),
        ("name", serde_json::json!("")),
        ("name", serde_json::json!("line\nbreak")),
        ("name", serde_json::json!("invoice\u{202E}txt.exe")),
        ("size", serde_json::json!(MAX_FILE_BYTES + 1)),
        ("sha256", serde_json::json!("ab")),
        ("records", serde_json::json!(hex::encode([3u8; 31]))),
        ("key", serde_json::json!(hex::encode([8u8; 31]))),
        (
            "key",
            serde_json::json!(hex::encode([0xabu8; 32]).to_uppercase()),
        ),
        ("expires", serde_json::json!(1_800_000_000u64)),
        ("sig", serde_json::json!(hex::encode([7u8; 63]))),
        ("sig", serde_json::json!(hex::encode([7u8; 65]))),
        (
            "sig",
            serde_json::json!(hex::encode([0xabu8; 64]).to_uppercase()),
        ),
        ("sig", serde_json::json!(7)),
        // An attachment is free: a price or a sale's content is no part
        // of one.
        ("price", serde_json::json!("250000000000")),
        ("content", serde_json::json!("text")),
    ] {
        let mut value = json();
        value[field] = bad;
        cases.push(value);
    }
    // A file is shared with every current member, so a value naming
    // recipients is invalid.
    let mut recipients = json();
    recipients["to"] = serde_json::json!([hex::encode(
        vor_test_fixtures::clock::fixture_device(3).as_bytes()
    )]);
    cases.push(recipients);
    for field in ["id", "records", "key", "sig"] {
        let mut missing = json();
        missing.as_object_mut().unwrap().remove(field);
        cases.push(missing);
    }
    let mut secret = json();
    secret["grants"] = serde_json::json!([{"to": hex::encode(vor_test_fixtures::clock::fixture_device(3).as_bytes()), "token": hex::encode([1u8; 32]), "key": hex::encode([2u8; 32])}]);
    cases.push(secret);
    for case in cases {
        assert!(attached(&case).is_err(), "{case}");
    }
}

/// Removed descriptor kinds and conditions must not become free shares.
#[test]
fn obsolete_restricted_descriptors_are_rejected() {
    let mut old = json();
    old["type"] = "vor-sale".into();
    old["price"] = "250000000000".into();
    old["content"] = "file".into();
    assert!(SignedDescriptor::parse(&serde_json::to_vec(&old).unwrap()).is_err());
    assert!(attached(&old).is_err());
    for field in ["price", "content"] {
        let mut unknown = json();
        unknown[field] = serde_json::Value::Null;
        assert!(attached(&unknown).is_err());
    }
}

#[test]
fn a_download_is_identified_by_its_copy_and_sharer() {
    let first = descriptor();
    let mut later = json();
    later["key"] = hex::encode([9u8; 32]).into();
    let later = attached(&later).unwrap();
    assert_eq!(first.download_id(), later.download_id());
    let mut other = json();
    other["id"] = hex::encode([4u8; 32]).into();
    let other = attached(&other).unwrap();
    assert_ne!(first.download_id(), other.download_id());
}

#[test]
fn file_names_are_plain_visible_names() {
    for good in [
        "a",
        "report (1).pdf",
        "日本語.txt",
        ".hidden",
        "a.b.c",
        "مرحبا.txt",
    ] {
        assert!(FileName::new(good.into()).is_ok(), "{good}");
    }
    let long = "x".repeat(256);
    for bad in [
        "",
        ".",
        "..",
        "...",
        "a/b",
        "a\\b",
        "nul\0",
        "tab\t",
        &long,
        "invoice\u{202E}txt.exe",
        "a\u{202A}b",
        "a\u{202D}b",
        "a\u{2066}b",
        "a\u{2069}b",
        "a\u{200E}b",
        "a\u{200F}b",
        "a\u{061C}b",
        "a\u{200B}b",
        "a\u{200C}b",
        "a\u{200D}b",
        "a\u{2060}b",
        "\u{FEFF}a",
    ] {
        assert!(FileName::new(bad.into()).is_err(), "{bad:?}");
    }
}

/// A shared file can be saved on every member's system, so a name Windows
/// cannot hold, or would read as a device or an alternate data stream, is
/// refused for everyone.
#[test]
fn file_names_can_be_saved_on_every_platform() {
    for good in [
        "console.txt",
        "nullify.pdf",
        "COM10.txt",
        "LPT.txt",
        "aux_notes",
        ".config",
        "a. b",
    ] {
        assert!(FileName::new(good.into()).is_ok(), "{good}");
    }
    for bad in [
        "CON",
        "con",
        "Con.txt",
        "PRN",
        "AUX.tar.gz",
        "NUL",
        "nul.txt",
        "COM1",
        "com9.log",
        "COM\u{B9}",
        "LPT1",
        "lpt9.txt",
        "LPT\u{B3}.txt",
        "CONIN$",
        "CONOUT$.txt",
        "nul ",
        "report.pdf:hidden",
        "a<b",
        "a>b",
        "a\"b",
        "a|b",
        "a?b",
        "a*b",
        "trailing.",
        "trailing ",
        "space .",
        " ",
        "C:report.pdf",
        "C:",
        "\\\\server\\share",
        "report.pdf::$DATA",
    ] {
        assert!(FileName::new(bad.into()).is_err(), "{bad:?}");
    }
}

/// File names and vault keys share one visible-text rule: NFC, with no
/// default-ignorable, bidirectional, separator, or control characters.
#[test]
fn file_names_follow_the_vault_visible_text_rule() {
    for lookalike in [
        "in\u{00AD}voice.pdf",
        "invoice\u{2064}.pdf",
        "invoice\u{3164}.pdf",
        "report\u{2028}.pdf",
        "report\u{2029}.pdf",
        "a\u{034F}b",
        "a\u{FE0F}b",
        "a\u{E0041}b",
        "a\u{180E}b",
        "a\u{115F}b",
        "e\u{301}.pdf",
    ] {
        assert!(FileName::new(lookalike.into()).is_err(), "{lookalike:?}");
        assert!(
            vor_core::vault::EntryPath::new(lookalike.into()).is_err(),
            "{lookalike:?}"
        );
    }
    assert!(FileName::new("\u{E9}.pdf".into()).is_ok());
}

fn holdings(device: DeviceKey, files: &[[u8; 32]]) -> serde_json::Value {
    serde_json::json!({
        "type": "vor-holdings",
        "device": hex::encode(device.as_bytes()),
        "files": files.iter().map(hex::encode).collect::<Vec<_>>(),
        "sig": hex::encode([7u8; 64]),
    })
}

/// A member's holdings decode strictly, name each file once and in order,
/// count only at that member's own holdings key, and carry no file, so no
/// holdings entry keeps a file current.
#[test]
fn holdings_count_only_at_their_members_own_key_and_carry_no_file() {
    use vor_files::payload::{holdings_path, SignedHoldings, MAX_HOLDINGS};
    let member = sharer();
    let value = serde_json::to_vec(&holdings(member, &[[1; 32], [2; 32]])).unwrap();
    let Held::Holdings(found) = Held::of(&holdings_path(member).unwrap(), &value) else {
        panic!("holdings at the member's own key")
    };
    assert_eq!(found.device(), member);
    assert_eq!(found.files().len(), 2);
    assert_eq!(
        SignedHoldings::parse(&found.encode().unwrap()).unwrap(),
        *found
    );
    assert_eq!(
        Held::of(&holdings_path(member).unwrap(), &value)
            .descriptors()
            .len(),
        0
    );
    for elsewhere in [
        ordinary(),
        holdings_path(vor_test_fixtures::clock::fixture_device(3)).unwrap(),
    ] {
        assert!(matches!(Held::of(&elsewhere, &value), Held::Damaged));
    }
    let too_many: Vec<[u8; 32]> = (0..=MAX_HOLDINGS)
        .map(|index| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(index as u64).to_be_bytes());
            id
        })
        .collect();
    for bad in [
        holdings(member, &[[2; 32], [1; 32]]),
        holdings(member, &[[1; 32], [1; 32]]),
        holdings(member, &too_many),
        {
            let mut extra = holdings(member, &[]);
            extra["extra"] = 1.into();
            extra
        },
        {
            let mut device = holdings(member, &[]);
            device["device"] = "not-a-device".into();
            device
        },
    ] {
        assert!(
            SignedHoldings::parse(&serde_json::to_vec(&bad).unwrap()).is_err(),
            "{bad}"
        );
    }
}

/// A listing tells a holdings entry from a person's by its name alone: only
/// a device's exact holdings key names that device.
#[test]
fn only_a_devices_exact_holdings_key_names_a_holder() {
    let device = sharer();
    let key = vor_files::payload::holdings_path(device).unwrap();
    assert_eq!(vor_files::payload::holdings_device(&key), Some(device));
    let hex = vor_ids::hex_id::encode_bytes(device.as_bytes());
    for name in [
        format!("{}/{hex}/notes", vor_files::payload::HOLDINGS_FOLDER),
        format!("{}/{}", vor_files::payload::HOLDINGS_FOLDER, &hex[..62]),
        format!(
            "{}/{}",
            vor_files::payload::HOLDINGS_FOLDER,
            hex.to_uppercase()
        ),
        format!("Work/{hex}"),
        vor_files::payload::HOLDINGS_FOLDER.to_owned(),
    ] {
        assert_eq!(
            vor_files::payload::holdings_device(&EntryPath::new(name.clone()).unwrap()),
            None,
            "{name}"
        );
    }
}
