//! The owner's record of who must catch up commits with each membership
//! change, and keeps exactly the epoch secrets those members still need.
use std::path::Path;
use vor_ids::GroupId;
use vor_test_fixtures::faults::raw_store;
use vor_test_fixtures::test_master_key_arc;
use vor_vault::Vault;

const GROUP: GroupId = GroupId::from_bytes([41; 32]);

struct World {
    directory: vor_test_fixtures::TemporaryStorageDir,
    owner: Vault,
    members: Vec<Vault>,
}

fn world(size: usize) -> World {
    let directory = vor_test_fixtures::vault_directory();
    let mut vaults = vor_test_fixtures::vault_group(
        directory.path(),
        GROUP,
        size,
        3303,
        &vor_test_fixtures::clock(),
    )
    .into_iter();
    let owner = vaults.next().unwrap();
    World {
        owner,
        members: vaults.collect(),
        directory,
    }
}

/// The epochs whose address secrets the owner's database holds.
fn retained(path: &Path) -> Vec<u64> {
    let connection = raw_store(path, &test_master_key_arc(), GROUP).unwrap();
    let mut statement = connection
        .prepare("SELECT epoch FROM retained_epochs ORDER BY epoch")
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[test]
fn a_member_keeps_no_catch_up_record() {
    let World {
        directory,
        mut owner,
        mut members,
    } = world(3);
    let removed = members.pop().unwrap().device_id().unwrap();
    vor_test_fixtures::remove(&mut owner, removed);
    vor_test_fixtures::sync(&mut owner, &mut members[0]).unwrap();
    assert!(members[0]
        .access()
        .and_then(|grant| grant.lagging_members())
        .is_err());
    assert_eq!(retained(&directory.path().join("1.db")).len(), 0);
}

/// The owner limits how long superseded onion routes remain hosted, not how
/// long a device may be quiet. The current route and membership remain intact.
#[test]
fn old_onions_expire_at_the_retention_deadline_without_removing_members() {
    use std::{num::NonZeroU16, time::Duration};
    use vor_crypto::OnionRetention;

    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut vaults =
        vor_test_fixtures::vault_group(directory.path(), GROUP, 3, 3311, &clock).into_iter();
    let mut owner = vaults.next().unwrap();
    let mut absent = vaults.next().unwrap();
    let removed = vaults.next().unwrap();
    vor_test_fixtures::approve_in(
        &mut owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::OnionRetention(OnionRetention::Days(
                NonZeroU16::new(2).unwrap(),
            )),
        )],
    )
    .unwrap();
    vor_test_fixtures::sync(&mut owner, &mut absent).unwrap();
    let earlier = owner
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .current()
        .address();
    vor_test_fixtures::remove(&mut owner, removed.device_id().unwrap());
    let hosts_earlier = |owner: &Vault| {
        owner
            .access()
            .unwrap()
            .service_plan()
            .unwrap()
            .services()
            .iter()
            .any(|service| service.secret().address() == earlier)
    };
    assert!(hosts_earlier(&owner));
    assert!(clock.advance(Duration::from_secs(2 * 86400 - 1)));
    assert!(hosts_earlier(&owner));
    assert!(clock.advance(Duration::from_secs(1)));
    assert!(!hosts_earlier(&owner));
    let plan = owner.access().unwrap().service_plan().unwrap();
    assert_ne!(plan.current().address(), earlier);
    assert_eq!(plan.members().len(), 1, "route expiry is not MLS removal");
}

#[test]
fn old_onions_have_no_age_limit_by_default() {
    use std::time::Duration;
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut vaults =
        vor_test_fixtures::vault_group(directory.path(), GROUP, 3, 3312, &clock).into_iter();
    let mut owner = vaults.next().unwrap();
    let _absent = vaults.next().unwrap();
    let removed = vaults.next().unwrap();
    let earlier = owner
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .current()
        .address();
    vor_test_fixtures::remove(&mut owner, removed.device_id().unwrap());
    assert!(clock.advance(Duration::from_hours(365 * 24)));
    assert!(owner
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .services()
        .iter()
        .any(|service| service.secret().address() == earlier));
}

#[test]
fn retired_onions_stay_closed_after_restart_clock_rollback_and_policy_changes() {
    use std::{num::NonZeroU16, time::Duration};
    use vor_crypto::OnionRetention;
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut vaults =
        vor_test_fixtures::vault_group(directory.path(), GROUP, 3, 3316, &clock).into_iter();
    let mut owner = vaults.next().unwrap();
    let _absent = vaults.next().unwrap();
    let removed = vaults.next().unwrap();
    vor_test_fixtures::approve_in(
        &mut owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::OnionRetention(OnionRetention::Days(
                NonZeroU16::new(1).unwrap(),
            )),
        )],
    )
    .unwrap();
    let old = owner
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .current()
        .address();
    vor_test_fixtures::remove(&mut owner, removed.device_id().unwrap());
    let deadline = clock.now().checked_add(Duration::from_hours(24)).unwrap();
    assert_eq!(
        owner
            .access()
            .unwrap()
            .service_plan()
            .unwrap()
            .next_change(),
        Some(deadline)
    );
    let reopen = |owner: Vault| {
        drop(owner);
        Vault::open(
            &directory.path().join("0.db"),
            GROUP,
            test_master_key_arc(),
            vor_test_fixtures::provider(3316, "retention-reopen", &clock),
        )
        .unwrap()
    };
    owner = reopen(owner);
    assert!(clock.advance(Duration::from_hours(24)));
    let closed = |owner: &Vault| {
        let plan = owner.access().unwrap().service_plan().unwrap();
        assert!(plan
            .services()
            .iter()
            .all(|service| service.secret().address() != old));
        assert_eq!(plan.members().len(), 1);
    };
    closed(&owner);
    owner = reopen(owner);
    assert!(clock.rewind(Duration::from_hours(24)));
    closed(&owner);
    vor_test_fixtures::approve_in(
        &mut owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::OnionRetention(OnionRetention::Indefinite),
        )],
    )
    .unwrap();
    closed(&owner);
    owner = reopen(owner);
    closed(&owner);
}

#[test]
fn only_the_owner_changes_retention_and_members_receive_the_authenticated_setting() {
    use std::num::NonZeroU16;
    use vor_crypto::OnionRetention;
    let World {
        directory: _directory,
        mut owner,
        mut members,
    } = world(2);
    let policy = OnionRetention::Days(NonZeroU16::new(7).unwrap());
    assert!(matches!(
        vor_test_fixtures::approve_as_member(
            &mut members[0],
            &[vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::OnionRetention(policy)
            )]
        ),
        Err(vor_vault::VaultError::OwnerOnly(_))
    ));
    vor_test_fixtures::approve_in(
        &mut owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::OnionRetention(policy),
        )],
    )
    .unwrap();
    vor_test_fixtures::sync(&mut owner, &mut members[0]).unwrap();
    assert_eq!(members[0].access().unwrap().onion_retention(), policy);
}

#[test]
fn changing_policy_while_offline_does_not_revive_an_elapsed_route() {
    use std::{num::NonZeroU16, time::Duration};
    use vor_crypto::OnionRetention;
    let directory = vor_test_fixtures::vault_directory();
    let clock = vor_test_fixtures::clock();
    let mut vaults =
        vor_test_fixtures::vault_group(directory.path(), GROUP, 3, 3317, &clock).into_iter();
    let mut owner = vaults.next().unwrap();
    let _absent = vaults.next().unwrap();
    let removed = vaults.next().unwrap();
    vor_test_fixtures::approve_in(
        &mut owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::OnionRetention(OnionRetention::Days(
                NonZeroU16::new(1).unwrap(),
            )),
        )],
    )
    .unwrap();
    let old = owner
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .current()
        .address();
    vor_test_fixtures::remove(&mut owner, removed.device_id().unwrap());
    assert!(clock.advance(Duration::from_hours(24)));
    // No service plan ran while offline. Applying a longer policy must first
    // retire anything that already elapsed under the preceding policy.
    vor_test_fixtures::approve_in(
        &mut owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::OnionRetention(OnionRetention::Indefinite),
        )],
    )
    .unwrap();
    assert!(owner
        .access()
        .unwrap()
        .service_plan()
        .unwrap()
        .services()
        .iter()
        .all(|service| service.secret().address() != old));
}
