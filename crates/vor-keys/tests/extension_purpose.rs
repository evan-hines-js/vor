use vor_keys::ExtensionPurpose;

#[test]
fn extension_purpose_has_one_validated_boundary() {
    for name in ["", "Files.v1", "files/v1", "files v1", "é", "files\n"] {
        assert!(ExtensionPurpose::parse(name).is_none());
    }
    assert!(ExtensionPurpose::parse(String::leak("a".repeat(65))).is_none());
    assert_eq!(
        ExtensionPurpose::parse("files.v1").map(ExtensionPurpose::name),
        Some("files.v1")
    );
    assert_eq!(vor_keys::extension_purpose!("files.v1").name(), "files.v1");
    assert_eq!(
        vor_keys::extension_purpose!("records.v1").name(),
        "records.v1"
    );
}
