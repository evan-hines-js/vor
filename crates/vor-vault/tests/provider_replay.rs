//! Real vault/MLS/SQLCipher replay. Provider entropy and time are controlled;
//! delivery and fault steps are explicit. Seeded schedules and shrinking over
//! many vaults live in `vor-sim`.
use vor_core::vault::EntryValue;
use vor_crypto::connection::ExchangeOutcome;
use vor_ids::GroupId;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_test_fixtures::link::{End, Ends, Item, Link};
use vor_test_fixtures::test_master_key_arc;
use vor_test_fixtures::RevealAllForTest;
use vor_vault::Vault;

/// Sweep `a` and `b` until a sweep finishes, recording every frame either
/// side sends, in the order it crosses.
fn recorded_sync(a: &mut Vault, b: &mut Vault, transcript: &mut Vec<Vec<u8>>) {
    loop {
        let mut link = Link::open(a, b).unwrap();
        let mut ends = Ends {
            a: &mut *a,
            b: &mut *b,
        };
        let outcome = loop {
            link.poll(&mut ends).unwrap();
            let mut moved = false;
            for end in [End::A, End::B] {
                if let Some(item) = link.side(end).queue.pop_front() {
                    if let Item::Frame(frame) = &item {
                        transcript.push(frame.encode().unwrap().to_vec());
                    }
                    link.carry(&mut ends, end, &item).unwrap();
                    moved = true;
                }
            }
            if let (Some(outcome), Some(_)) = (link.a.outcome(), link.b.outcome()) {
                break outcome;
            }
            assert!(moved, "a sweep stopped before it finished");
        };
        if outcome == ExchangeOutcome::Finished {
            return;
        }
    }
}

/// How many versions `vault` shows.
fn shown(vault: &Vault) -> usize {
    vault.access().unwrap().reveal_all_for_test().unwrap().len()
}

fn run(seed: u64) -> Vec<Vec<u8>> {
    let id = GroupId::from_bytes([19; 32]);
    let clock = vor_test_fixtures::clock();
    let providers: Vec<_> = (0..3)
        .map(|device| vor_test_fixtures::provider(seed, &format!("device-{device}"), &clock))
        .collect();
    let key = test_master_key_arc();
    let mut transcript = Vec::new();
    let directory = vor_test_fixtures::vault_directory();
    let owner_path = directory.path().join("owner.db");
    let member_path = directory.path().join("member.db");
    let mut owner = vor_test_fixtures::owner_vault(&owner_path, id, providers[0].fresh_storage());
    let join = |owner: &mut Vault, path: &std::path::Path, device: usize| {
        vor_test_fixtures::join_vault(
            owner,
            vor_core::vault::MemberAccess::ReadWrite,
            path,
            providers[device].fresh_storage(),
            providers[device].fresh_storage(),
        )
    };
    let mut member = join(&mut owner, &member_path, 1);
    let mut removed = join(&mut owner, &directory.path().join("removed.db"), 2);
    let first = owner
        .write(
            &vor_test_fixtures::clock::path("key"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"initial".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    recorded_sync(&mut member, &mut owner, &mut transcript);
    owner
        .write(
            &vor_core::vault::EntryPath::new("key".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &[first].into(),
        )
        .unwrap();
    member
        .write(
            &vor_test_fixtures::clock::path("key"),
            vor_core::vault::EntryContent::Value(
                EntryValue::new(b"offline edit".to_vec()).unwrap(),
            ),
            &[first].into(),
        )
        .unwrap();
    let request = member
        .request_removal(removed.device_id().unwrap())
        .unwrap();
    recorded_sync(&mut member, &mut owner, &mut transcript);
    let fault = raw_store(&owner_path, &key, id).unwrap();
    FaultPoint::CommitArchive.arm(&fault).unwrap();
    let before = owner.epoch();
    assert!(vor_test_fixtures::approve_in(
        &mut owner,
        &[vor_vault::approve::Ask::Removal(request)]
    )
    .is_err());
    assert_eq!(owner.epoch(), before);
    drop(owner);
    let mut owner =
        Vault::open(&owner_path, id, key.clone(), providers[0].fresh_storage()).unwrap();
    assert_eq!(owner.epoch(), before);
    FaultPoint::CommitArchive.disarm(&fault).unwrap();
    vor_test_fixtures::approve_in(&mut owner, &[vor_vault::approve::Ask::Removal(request)])
        .unwrap();
    // Catch-up, then the receipt and both sides' conflicting versions.
    recorded_sync(&mut member, &mut owner, &mut transcript);
    assert!(member
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    // Neither device that applied the removal meets the removed device.
    assert!(vor_test_fixtures::sync(&mut removed, &mut owner).is_err());
    assert!(vor_test_fixtures::sync(&mut removed, &mut member).is_err());
    assert_eq!(shown(&owner), 2);
    assert_eq!(shown(&member), 2);
    // Snapshot ciphertext also participates in replay, not only public messages.
    let sealed: Vec<u8> = fault
        .query_row("SELECT sealed FROM membership", [], |row| row.get(0))
        .unwrap();
    transcript.push(sealed);
    drop(member);
    let member = Vault::open(&member_path, id, key, providers[1].fresh_storage()).unwrap();
    assert_eq!(shown(&member), 2);
    assert!(member
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    transcript
}

#[test]
fn vault_failure_restart_and_conflicts_replay_with_the_same_provider_seed() {
    let baseline = run(7);
    assert_eq!(baseline, run(7));
    assert_ne!(baseline, run(8));
}
