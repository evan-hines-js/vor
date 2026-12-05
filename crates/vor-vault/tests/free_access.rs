//! An invitation admits its joiner with the access its owner chose.
use vor_core::vault::MemberAccess;
use vor_ids::GroupId;
use vor_vault::Vault;

#[test]
fn a_free_read_only_invitation_admits_a_reader() {
    let clock = vor_test_fixtures::clock();
    let provider = |label| vor_test_fixtures::provider(2603, label, &clock);
    let group = GroupId::from_bytes([28; 32]);
    let dir = vor_test_fixtures::vault_directory();
    let mut owner = Vault::create(
        &dir.path().join("owner.db"),
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::identity(group, provider("owner")),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let attempt = vor_test_fixtures::invited_attempt(
        &mut owner,
        &vor_test_fixtures::policy(MemberAccess::ReadOnly),
        provider("reader"),
    );
    let reader = vor_test_fixtures::admit_attempt(&mut owner, &attempt);
    let device = reader.device_id().unwrap();
    assert_eq!(
        reader.member_level(device).unwrap(),
        vor_core::vault::AccessLevel::Member(MemberAccess::ReadOnly)
    );
    assert!(owner
        .membership_view()
        .unwrap()
        .members
        .iter()
        .any(|member| member.device == device
            && matches!(
                member.level,
                vor_core::vault::AccessLevel::Member(MemberAccess::ReadOnly)
            )));
}
