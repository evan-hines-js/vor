//! The membership authority checks a joiner's key-package lifetime once, at
//! admission, against its own clock. Members apply the authority's later
//! commits whatever their own clocks read, so a skewed or long-offline member
//! still learns of each admission.
use std::{sync::Arc, time::Duration};
use vor_ids::GroupId;
use vor_sim::Clock;
use vor_test_fixtures::{admit_attempt, invitation_attempt};
use vor_vault::Vault;

const BASE: u64 = vor_test_fixtures::BASE_TIME;
const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;

/// `skew` moves the member's clock after it joins and before the authority
/// admits a joiner whose clock runs an hour fast.
fn member_applies_admission(skew: impl FnOnce(&Clock)) {
    let directory = vor_test_fixtures::vault_directory();
    let key = vor_test_fixtures::test_master_key_arc();
    let group = GroupId::from_bytes([61; 32]);
    let owner_clock = Arc::new(Clock::new(vor_core::UnixSeconds::new(BASE).unwrap()));
    let member_clock = Arc::new(Clock::new(vor_core::UnixSeconds::new(BASE).unwrap()));
    let joiner_clock = Arc::new(Clock::new(vor_core::UnixSeconds::new(BASE + HOUR).unwrap()));
    let mut owner = Vault::create(
        &directory.path().join("owner.db"),
        key.clone(),
        vor_test_fixtures::identity(
            group,
            vor_test_fixtures::provider(6107, "owner", &owner_clock),
        ),
        vor_test_fixtures::authority_root(),
    )
    .unwrap();
    let attempt = invitation_attempt(
        &mut owner,
        vor_test_fixtures::provider(6107, "member", &member_clock),
    );
    let mut member =
        vor_test_fixtures::installed(&mut owner, attempt, &directory.path().join("member.db"));
    let mut member = member.state().member().unwrap();
    skew(&member_clock);
    let joiner = invitation_attempt(
        &mut owner,
        vor_test_fixtures::provider(6107, "joiner", &joiner_clock),
    );
    let admitted = admit_attempt(&mut owner, &joiner).device_id().unwrap();
    vor_test_fixtures::sync(&mut owner, &mut member).unwrap();

    assert_eq!(member.epoch(), owner.epoch());
    assert!(member.access().unwrap().is_member(admitted));
}

#[test]
fn a_member_with_a_slow_clock_applies_a_fast_joiners_admission() {
    member_applies_admission(|clock| assert!(clock.rewind(Duration::from_secs(60))));
}

#[test]
fn a_member_returning_after_the_joiners_key_package_expired_applies_its_admission() {
    member_applies_admission(|clock| {
        assert!(clock.advance(Duration::from_secs(120 * DAY)));
    });
}
