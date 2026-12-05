use vor_core::vault::EntryValue;
use vor_test_fixtures::RevealAllForTest;
use vor_test_fixtures::{group, test_master_key_arc, vault_group};
use vor_vault::Vault;

/// The owner removes a member that holds a conflict. The owner never meets
/// it again, so nothing written after the removal reaches it, and its own
/// Sync is refused across a restart.
#[test]
fn a_removed_member_meets_no_one_and_receives_nothing_after_its_removal() {
    let directory = vor_test_fixtures::vault_directory();
    let key = test_master_key_arc();
    let id = group(95);
    let mut vaults =
        vault_group(directory.path(), id, 2, 3306, &vor_test_fixtures::clock()).into_iter();
    let mut owner = vaults.next().unwrap();
    let mut member = vaults.next().unwrap();
    // Where `vault_group` keeps the member's vault.
    let path = directory.path().join("1.db");
    let member_device = member.device_id().unwrap();
    let original = owner
        .write(
            &vor_test_fixtures::clock::path("password"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"initial".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    owner
        .write(
            &vor_test_fixtures::clock::path("password"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"owner edit".to_vec()).unwrap()),
            &[original].into(),
        )
        .unwrap();
    member
        .write(
            &vor_test_fixtures::clock::path("password"),
            vor_core::vault::EntryContent::Value(
                EntryValue::new(b"offline edit".to_vec()).unwrap(),
            ),
            &[original].into(),
        )
        .unwrap();
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    assert_eq!(
        member
            .access()
            .unwrap()
            .reveal_all_for_test()
            .unwrap()
            .len(),
        2
    );
    vor_test_fixtures::remove(&mut owner, member_device);
    let after = owner
        .write(
            &vor_core::vault::EntryPath::new("after".into()).unwrap(),
            vor_core::vault::EntryContent::Value(
                EntryValue::new(b"written after the removal".to_vec()).unwrap(),
            ),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    assert!(
        vor_test_fixtures::connect(&mut member, &mut owner).is_err(),
        "the owner admitted a removed member"
    );
    assert!(vor_test_fixtures::sync(&mut member, &mut owner).is_err());
    drop(member);
    let mut member = Vault::open(
        &path,
        id,
        key,
        vor_test_fixtures::provider(3306, "restart", &vor_test_fixtures::clock()),
    )
    .unwrap();
    assert!(vor_test_fixtures::sync(&mut member, &mut owner).is_err());
    assert!(member.access().unwrap().reveal(after).is_err());
}
