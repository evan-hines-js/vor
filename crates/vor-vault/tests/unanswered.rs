//! A device that dials for two weeks and that nobody answers says so, as a
//! possibility; one finished exchange with anyone clears it.
use std::time::Duration;
use vor_ids::GroupId;
use vor_vault::{unanswered::UNANSWERED_SECONDS, Vault};

const GROUP: GroupId = GroupId::from_bytes([47; 32]);

/// One dial of the owner that nobody answers.
fn dial_unanswered(member: &Vault, owner: &Vault) {
    let contact = member
        .access()
        .unwrap()
        .dial_candidates(owner.device_id().unwrap())
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    drop(member.initiate(contact).unwrap());
}

#[test]
fn two_weeks_of_unanswered_dials_say_no_one_answered_since_the_last_exchange() {
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut vaults =
        vor_test_fixtures::vault_group(directory.path(), GROUP, 2, 4701, &clock).into_iter();
    let mut owner = vaults.next().unwrap();
    let mut member = vaults.next().unwrap();
    let reached = member
        .access()
        .unwrap()
        .last_reached()
        .unwrap()
        .expect("met the owner");
    assert_eq!(member.access().unwrap().unanswered_since().unwrap(), None);

    // Time locked or offline without dialing counts for nothing.
    assert!(clock.advance(Duration::from_hours(30 * 24)));
    dial_unanswered(&member, &owner);
    assert_eq!(member.access().unwrap().unanswered_since().unwrap(), None);
    assert!(clock.advance(Duration::from_secs(UNANSWERED_SECONDS - 1)));
    dial_unanswered(&member, &owner);
    assert_eq!(member.access().unwrap().unanswered_since().unwrap(), None);
    assert!(clock.advance(Duration::from_secs(1)));
    dial_unanswered(&member, &owner);
    assert_eq!(
        member.access().unwrap().unanswered_since().unwrap(),
        Some(reached)
    );

    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    assert_eq!(member.access().unwrap().unanswered_since().unwrap(), None);
}
