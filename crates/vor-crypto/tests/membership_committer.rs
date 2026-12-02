//! Membership commits are framed by the committer the roster names.
//! Another member holds none of the committer's operations.

use vor_crypto::{CryptoError, GroupSession};
use vor_ids::GroupId;

#[test]
fn a_member_holds_no_committer_operations() {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([0xB7; 32]),
        3,
        3103,
        &vor_test_fixtures::clock(),
    );
    let member: &mut GroupSession = &mut sessions[1];
    let epoch = member.epoch();
    assert!(matches!(
        member.as_committer_mut(),
        Err(CryptoError::NotCommitter)
    ));
    assert_eq!(member.epoch(), epoch);
}
