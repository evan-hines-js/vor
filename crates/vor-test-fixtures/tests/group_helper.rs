//! `create_n_member_group` fixture: builds N paired `GroupSession`s
//! that all share the same MLS group state and the same epoch
//! secrets.

use vor_ids::GroupId;
use vor_test_fixtures::create_n_member_group;

#[test]
fn twelve_members_all_land_on_the_same_epoch() {
    let group_id = GroupId::from_bytes([0xAB; 32]);
    let sessions = create_n_member_group(group_id, 12, 3307, &vor_test_fixtures::clock());
    assert_eq!(sessions.len(), 12);
    let epoch = sessions[0].epoch();
    for (i, s) in sessions.iter().enumerate() {
        assert_eq!(s.epoch(), epoch, "member {i} epoch mismatch");
    }
}

#[test]
fn solo_group_returns_one_session() {
    let group_id = GroupId::from_bytes([0x01; 32]);
    let sessions = create_n_member_group(group_id, 1, 3307, &vor_test_fixtures::clock());
    assert_eq!(sessions.len(), 1);
}

#[test]
#[should_panic(expected = "at least one member")]
fn rejects_empty_group() {
    let _ = create_n_member_group(
        GroupId::from_bytes([0; 32]),
        0,
        3307,
        &vor_test_fixtures::clock(),
    );
}

#[test]
fn every_member_shares_the_epoch_secrets() {
    let group_id = GroupId::from_bytes([0xCD; 32]);
    let sessions = create_n_member_group(group_id, 4, 3307, &vor_test_fixtures::clock());

    for (i, s) in sessions.iter().enumerate().skip(1) {
        assert_eq!(
            s.epoch_authenticator(),
            sessions[0].epoch_authenticator(),
            "member {i} disagrees"
        );
    }
}

#[test]
fn a_vault_group_admits_every_member_through_its_invitation() {
    let dir = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut vaults = vor_test_fixtures::vault_group(
        dir.path(),
        GroupId::from_bytes([0xEF; 32]),
        4,
        3308,
        &clock,
    );
    let epoch = vaults[0].epoch();
    assert_eq!(epoch.get(), 3, "one commit per admission");
    assert_eq!(
        vaults[0].access_level().unwrap(),
        vor_core::vault::AccessLevel::Admin,
        "the owner is the vault's one admin"
    );
    for vault in &vaults {
        assert_eq!(vault.epoch(), epoch);
    }
    for vault in &vaults[1..] {
        assert_eq!(
            vault.access_level().unwrap(),
            vor_core::vault::AccessLevel::Member(vor_core::vault::MemberAccess::ReadWrite)
        );
    }
    // Every member proved the owner's epoch, so no one lags behind it.
    assert!(vaults[0]
        .access()
        .unwrap()
        .lagging_members()
        .unwrap()
        .is_empty());
    let (owner, members) = vaults.split_first_mut().unwrap();
    for member in members {
        vor_test_fixtures::sync(member, owner).unwrap();
    }
}
