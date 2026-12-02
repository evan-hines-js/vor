//! Multi-member group end-to-end: alice creates and admits bob, then
//! carol; bob follows carol's admission, and all three share the same MLS
//! epoch and its secrets.

use vor_ids::GroupId;

fn three(group_id: GroupId, seed: u64) -> Vec<vor_crypto::GroupSession> {
    vor_test_fixtures::create_n_member_group(group_id, 3, seed, &vor_test_fixtures::clock())
}

#[test]
fn two_admissions_leave_all_three_on_one_epoch() {
    let sessions = three(GroupId::from_bytes([0x42; 32]), 3103);
    let epoch = sessions[0].epoch();
    assert_eq!(epoch.get(), 2, "one commit per admission");
    assert_eq!(sessions[1].epoch(), epoch, "bob lands on the same epoch");
    assert_eq!(sessions[2].epoch(), epoch, "carol lands on the same epoch");
    for member in &sessions[1..] {
        assert_eq!(
            member.epoch_authenticator(),
            sessions[0].epoch_authenticator()
        );
    }
}
