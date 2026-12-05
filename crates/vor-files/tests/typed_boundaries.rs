use vor_files::payload::{PayloadError, SignedDescriptor};

fn wire() -> serde_json::Value {
    serde_json::json!({"type":"vor", "from":device(1), "id":hex::encode([2;32]),
        "name":"report.txt", "size":1, "sha256":hex::encode([3;32]), "records":hex::encode([5;32]), "key":hex::encode([4;32]), "sig":hex::encode([7;64])})
}
fn device(seed: u8) -> String {
    hex::encode(vor_test_fixtures::clock::fixture_device(seed).as_bytes())
}
fn recognized(value: &serde_json::Value) -> Result<SignedDescriptor, PayloadError> {
    SignedDescriptor::parse(&serde_json::to_vec(value).unwrap())
}
#[test]
fn unsafe_names_fail_at_decode_with_the_filename_error() {
    for name in ["..", "../escape", "a/b", "a\\b"] {
        let mut value = wire();
        value["name"] = name.into();
        assert!(matches!(recognized(&value), Err(PayloadError::FileName)));
    }
}
#[test]
fn a_file_key_that_is_not_32_bytes_fails_before_storage() {
    for key in [hex::encode([4; 31]), "zz".repeat(32), String::new()] {
        let mut value = wire();
        value["key"] = key.into();
        assert!(matches!(recognized(&value), Err(PayloadError::Hex)));
    }
    let mut value = wire();
    value["expires"] = 1_800_000_000u64.into();
    assert!(
        matches!(recognized(&value), Err(PayloadError::Encoding)),
        "a descriptor has no expiry"
    );
}

#[test]
fn numbered_names_stay_valid_at_the_filesystem_boundary() {
    use vor_files::payload::FileName;
    let name = FileName::new("x".repeat(255)).unwrap();
    assert_eq!(name.numbered(1), Err(PayloadError::FileName));
    assert_eq!(
        FileName::new("report.pdf".into())
            .unwrap()
            .numbered(2)
            .unwrap()
            .as_str(),
        "report (2).pdf"
    );
}

#[test]
fn corrupt_journal_rows_never_delete_an_ordinary_file() {
    let home = vor_test_fixtures::vault_directory();
    let state = vor_test_fixtures::extension_home(home.path(), 19);
    drop(vor_files::test_utils::Recipient::open(&state).unwrap());
    let ordinary = home.path().join("keep.txt");
    std::fs::write(&ordinary, b"preserve me").unwrap();
    let connection = state.raw_local_for_test().unwrap();
    connection
        .execute(
            "INSERT INTO ext_files_writing(path) VALUES (?1)",
            [ordinary.to_str().unwrap()],
        )
        .unwrap();
    drop(connection);
    assert!(matches!(
        vor_files::test_utils::Recipient::open(&state),
        Err(vor_files::store::StoreError::JournalPath)
    ));
    assert_eq!(std::fs::read(ordinary).unwrap(), b"preserve me");
}

#[test]
fn export_cleanup_paths_are_local_and_absent_from_portable_metadata() {
    let home = vor_test_fixtures::vault_directory();
    let state = vor_test_fixtures::extension_home(home.path(), 23);
    drop(vor_files::test_utils::Recipient::open(&state).unwrap());
    let portable = state.raw_for_test().unwrap();
    let count: i64 = portable
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name = 'ext_files_writing'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        count, 0,
        "portable metadata must not carry export destinations"
    );
    let local = state.raw_local_for_test().unwrap();
    let destination = home.path().join("original-machine-only");
    local
        .execute(
            "INSERT INTO ext_files_writing(path) VALUES (?1)",
            [destination.to_str().unwrap()],
        )
        .unwrap();
    drop(local);
    let reopened = state.raw_local_for_test().unwrap();
    let remembered: String = reopened
        .query_row("SELECT path FROM ext_files_writing", [], |row| row.get(0))
        .unwrap();
    assert_eq!(remembered, destination.to_str().unwrap());
    assert!(portable
        .prepare("SELECT path FROM ext_files_writing")
        .is_err());
}
