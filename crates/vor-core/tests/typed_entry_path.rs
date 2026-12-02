use vor_core::vault::EntryPath;
use vor_ids::GroupId;

#[test]
fn verified_entries_retain_the_checked_path_type() {
    let signer = vor_test_fixtures::clock_signer(GroupId::from_bytes([1; 32]), 1);
    let path = EntryPath::new("/folder/key/".into()).unwrap();
    let clock = vor_test_fixtures::clock::next(&signer, &path, [], None).unwrap();
    let entry = vor_test_fixtures::clock::seal(
        clock,
        vor_core::vault::EntryContent::Tombstone,
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap();
    let saved: &EntryPath = entry.name();
    assert_eq!(saved, &path);
    assert_eq!(vor_test_fixtures::clock::reopen(&entry).name(), &path);
}
