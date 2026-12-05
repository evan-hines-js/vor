use vor_core::vault::{EntryValue, EntryVersion};
use vor_ids::GroupId;
use vor_test_fixtures::link::{End, Ends, Link};
use vor_test_fixtures::RevealAllForTest;
use vor_vault::{
    connection::{Payload, PeerFrame},
    Vault,
};

const GROUP: GroupId = GroupId::from_bytes([51; 32]);

/// The owner sends `payloads` inside one connection to `member`. Returns
/// whether the member took every one.
fn inject(owner: &mut Vault, member: &mut Vault, payloads: Vec<Payload>) -> bool {
    let mut link = Link::open(member, owner).unwrap();
    let mut ends = Ends {
        a: member,
        b: owner,
    };
    payloads.into_iter().all(|payload| {
        link.inject(&mut ends, End::B, PeerFrame::Data(payload))
            .is_ok()
    })
}

fn entry(version: &EntryVersion) -> Payload {
    Payload::Entry(Box::new(version.sealed().clone()))
}

#[test]
fn future_epoch_then_missing_commit_then_stale_entry_recovers_without_rollback() {
    let clock = vor_test_fixtures::clock();
    let providers: Vec<_> = (0..4)
        .map(|i| vor_test_fixtures::provider(9, &format!("device-{i}"), &clock))
        .collect();
    let key = vor_test_fixtures::test_master_key_arc();
    let dir = vor_test_fixtures::vault_directory();
    let owner_path = dir.path().join("owner.db");
    let member_path = dir.path().join("member.db");
    let mut owner =
        vor_test_fixtures::owner_vault(&owner_path, GROUP, providers[0].fresh_storage());
    let mut member = vor_test_fixtures::join_vault(
        &mut owner,
        vor_core::vault::MemberAccess::ReadWrite,
        &member_path,
        providers[1].fresh_storage(),
        providers[1].fresh_storage(),
    );
    let removed = vor_test_fixtures::invitation_attempt(&mut owner, providers[2].fresh_storage());
    let removed_key = vor_test_fixtures::admit_attempt(&mut owner, &removed)
        .device_id()
        .unwrap();
    // The member proves its epoch to the owner before the changes.
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    let initial = member.epoch().get();
    vor_test_fixtures::remove(&mut owner, removed_key);
    let newcomer = vor_test_fixtures::invitation_attempt(&mut owner, providers[3].fresh_storage());
    vor_test_fixtures::admit_attempt(&mut owner, &newcomer);
    let archived = |epoch: u64| {
        let encoded: Vec<u8> = vor_test_fixtures::faults::raw_store(&owner_path, &key, GROUP)
            .unwrap()
            .query_row(
                "SELECT encoded FROM membership_commits WHERE epoch = ?",
                [epoch],
                |row| row.get(0),
            )
            .unwrap();
        Payload::MembershipCommit(borsh::from_slice(&encoded).unwrap())
    };
    let version = owner
        .write(
            &vor_test_fixtures::clock::path("credential"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"older".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let stale = owner.access().unwrap().reveal(version).unwrap();
    let updated = owner
        .write(
            &vor_test_fixtures::clock::path("credential"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"newer".to_vec()).unwrap()),
            &[version].into(),
        )
        .unwrap();
    let newest = owner.access().unwrap().reveal(updated).unwrap();

    // The owner sends epoch N+2 and its application data before N+1 inside
    // the catch-up meeting. Neither may advance live or durable membership.
    assert!(!inject(
        &mut owner,
        &mut member,
        vec![archived(initial + 2)]
    ));
    assert!(!inject(&mut owner, &mut member, vec![entry(&newest)]));
    assert_eq!(member.epoch().get(), initial);
    drop(member);
    let mut member = Vault::open(
        &member_path,
        GROUP,
        key.clone(),
        providers[1].fresh_storage(),
    )
    .unwrap();
    assert_eq!(member.epoch().get(), initial);
    // Reconnecting crosses the gap one proved epoch at a time.
    vor_test_fixtures::sync(&mut member, &mut owner).unwrap();
    assert_eq!(member.epoch(), owner.epoch());
    // Commits travel only to a member catching up: between peers at one
    // epoch, a delayed, already accepted one is refused and changes nothing.
    assert!(!inject(
        &mut owner,
        &mut member,
        vec![archived(initial + 1)]
    ));
    assert!(!inject(
        &mut owner,
        &mut member,
        vec![archived(initial + 2)]
    ));
    assert_eq!(member.epoch(), owner.epoch());
    // Entries in the current epoch may arrive in any order. A stale version
    // must not replace a dominating version or become an artificial conflict.
    assert!(inject(
        &mut owner,
        &mut member,
        vec![entry(&newest), entry(&stale), entry(&newest)]
    ));
    let entries = member.access().unwrap().reveal_all_for_test().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].revision(), updated);
}
