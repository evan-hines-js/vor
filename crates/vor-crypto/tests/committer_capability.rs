use vor_crypto::{CryptoError, GroupSession};
use vor_ids::GroupId;

#[test]
fn committer_handles_follow_the_authenticated_roster() {
    let clock = vor_test_fixtures::clock();
    let identity = |label| {
        vor_test_fixtures::identity(
            GroupId::from_bytes([18; 32]),
            vor_test_fixtures::provider(1414, label, &clock),
        )
    };
    let mut owner = GroupSession::create(
        identity("owner"),
        vor_test_fixtures::test_master_key().authority_root(),
    )
    .unwrap();
    let mut member = vor_test_fixtures::admit(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        vor_test_fixtures::provider(1414, "member", &clock),
    )
    .session;
    assert!(owner.as_committer().is_ok());
    assert!(matches!(
        member.as_committer(),
        Err(CryptoError::NotCommitter)
    ));
    assert!(matches!(
        member.as_committer_mut(),
        Err(CryptoError::NotCommitter)
    ));
    let member_key = member.device_id().unwrap();
    vor_test_fixtures::remove_member(&mut owner, member_key).unwrap();
    assert!(owner.as_committer().is_ok());
}

/// A device is never sent the commit that removes it; handed one anyway,
/// it refuses it and keeps the epoch it holds, while the owner's roster no
/// longer lists it.
#[test]
fn a_device_refuses_the_commit_that_removes_it() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([19; 32]),
        2,
        1415,
        &vor_test_fixtures::clock(),
    );
    let mut member = sessions.pop().unwrap();
    let mut owner = sessions.pop().unwrap();
    let device = member.device_id().unwrap();
    let epoch = member.epoch();
    let commit = vor_test_fixtures::remove_member(&mut owner, device).unwrap();
    assert!(matches!(
        vor_test_fixtures::apply_commit(&mut member, &commit),
        Err(CryptoError::RemovesThisDevice)
    ));
    assert_eq!(member.epoch(), epoch);
    assert_eq!(member.device_id().unwrap(), device);
    assert!(!owner.contains_device(device));
    assert!(owner.device_id().is_ok());
}
