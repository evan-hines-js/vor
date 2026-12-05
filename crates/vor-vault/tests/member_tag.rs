//! A member tag shows that some current member made a message, and not
//! which one: every member of the current address generation derives the
//! same key, a removal starts a generation the removed device cannot
//! derive, and a join carries the current one to the joiner.
use vor_ids::GroupId;
use vor_vault::{extension::MemberTagRefusal, Vault};

const GROUP: GroupId = GroupId::from_bytes([61; 32]);
const PURPOSE: vor_keys::ExtensionPurpose = vor_keys::extension_purpose!("member-tag.v1");

fn group(home: &vor_test_fixtures::TemporaryStorageDir, n: usize) -> Vec<Vault> {
    vor_test_fixtures::vault_group(home.path(), GROUP, n, 6101, &vor_test_fixtures::clock())
}

fn verify(holder: &Vault, author: &Vault, message: &[u8]) -> Result<(), MemberTagRefusal> {
    let (generation, tag) = author
        .access()
        .unwrap()
        .member_tag(PURPOSE, message)
        .unwrap();
    holder
        .access()
        .unwrap()
        .verify_member_tag(PURPOSE, generation, message, &tag)
        .map(drop)
}

#[test]
fn every_member_of_a_generation_makes_tags_the_others_accept_for_that_message_only() {
    let home = vor_test_fixtures::vault_directory();
    let vaults = group(&home, 3);
    for holder in &vaults {
        for author in &vaults {
            assert!(verify(holder, author, b"download").is_ok());
        }
    }
    let (generation, tag) = vaults[1]
        .access()
        .unwrap()
        .member_tag(PURPOSE, b"download")
        .unwrap();
    assert!(matches!(
        vaults[0]
            .access()
            .unwrap()
            .verify_member_tag(PURPOSE, generation, b"upload", &tag),
        Err(MemberTagRefusal::BadTag)
    ));
}

#[test]
fn a_removed_device_cannot_make_a_tag_after_its_removal() {
    let home = vor_test_fixtures::vault_directory();
    let mut vaults = group(&home, 3);
    let removed = vaults[2].device_id().unwrap();
    vor_test_fixtures::remove(&mut vaults[0], removed);
    assert!(verify(&vaults[0], &vaults[0], b"download").is_ok());
    assert!(matches!(
        verify(&vaults[0], &vaults[2], b"download"),
        Err(MemberTagRefusal::OtherGeneration)
    ));
    let (owner, rest) = vaults.split_at_mut(1);
    vor_test_fixtures::sync(&mut rest[0], &mut owner[0]).unwrap();
    assert!(verify(&vaults[0], &vaults[1], b"download").is_ok());
    assert!(verify(&vaults[1], &vaults[0], b"download").is_ok());
    assert!(matches!(
        verify(&vaults[1], &vaults[2], b"download"),
        Err(MemberTagRefusal::OtherGeneration)
    ));
}

#[test]
fn a_lagging_holder_refuses_a_current_tag() {
    let home = vor_test_fixtures::vault_directory();
    let mut vaults = group(&home, 3);
    let removed = vaults[2].device_id().unwrap();
    vor_test_fixtures::remove(&mut vaults[0], removed);
    assert!(matches!(
        verify(&vaults[1], &vaults[0], b"download"),
        Err(MemberTagRefusal::OtherGeneration)
    ));
}

#[test]
fn a_join_keeps_tags_valid_and_the_joiner_tags_with_the_carried_generation() {
    let home = vor_test_fixtures::vault_directory();
    let mut vaults = group(&home, 2);
    let (generation, tag) = vaults[1]
        .access()
        .unwrap()
        .member_tag(PURPOSE, b"download")
        .unwrap();
    let joiner = vor_test_fixtures::join_vault(
        &mut vaults[0],
        vor_core::vault::MemberAccess::ReadOnly,
        &home.path().join("joiner.db"),
        vor_test_fixtures::provider(6101, "joiner", &vor_test_fixtures::clock()),
        vor_test_fixtures::provider(6101, "joiner-open", &vor_test_fixtures::clock()),
    );
    assert!(vaults[0]
        .access()
        .unwrap()
        .verify_member_tag(PURPOSE, generation, b"download", &tag)
        .is_ok());
    assert!(joiner
        .access()
        .unwrap()
        .verify_member_tag(PURPOSE, generation, b"download", &tag)
        .is_ok());
    assert!(verify(&vaults[0], &joiner, b"download").is_ok());
    assert!(verify(&vaults[1], &joiner, b"download").is_ok());
}
