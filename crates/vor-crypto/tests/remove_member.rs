// `GroupSession::remove_member` produces a commit that advances every
// remaining member to a new epoch, whose secrets the removed member lacks.

use vor_crypto::GroupSession;
use vor_ids::GroupId;

#[test]
fn removed_member_holds_none_of_the_next_epochs_secrets() {
    // 3-member group: alice + bob + carol.
    let mut sessions: Vec<GroupSession> = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0x9D; 32]),
        3,
        3105,
        &vor_test_fixtures::clock(),
    );
    let session_c = sessions.pop().expect("carol");
    let mut session_b = sessions.pop().expect("bob");
    let mut session_a = sessions.pop().expect("alice");

    let epoch_before = session_a.epoch();
    assert_eq!(epoch_before, session_b.epoch());
    assert_eq!(epoch_before, session_c.epoch());
    assert_eq!(
        session_c.epoch_authenticator(),
        session_a.epoch_authenticator()
    );

    // Alice evicts carol. Carol's leaf index is the third one (after
    // alice@0, bob@1).
    let carol_device = session_c.device_id().unwrap();
    let removal_commit = vor_test_fixtures::remove_member(&mut session_a, carol_device)
        .expect("alice removes carol");
    assert!(!removal_commit.is_empty(), "commit bytes must be produced");
    let new_epoch = session_a.epoch();
    assert_ne!(
        new_epoch, epoch_before,
        "alice advanced past removal commit"
    );

    // Bob processes the removal; bob also advances.
    vor_test_fixtures::apply_commit(&mut session_b, &removal_commit)
        .expect("bob processes removal commit");
    assert_eq!(session_b.epoch(), new_epoch, "bob caught up");
    assert_eq!(
        session_b.epoch_authenticator(),
        session_a.epoch_authenticator()
    );

    // Carol stays at the epoch before her removal and holds none of the new
    // epoch's secrets.
    assert_eq!(session_c.epoch(), epoch_before);
    assert_ne!(
        session_c.epoch_authenticator(),
        session_a.epoch_authenticator()
    );
}
