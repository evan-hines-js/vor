//! Revocation lag shown to every member. The committer signs which current
//! devices have not applied the vault's latest removal, the notice travels
//! as every authority record does, and each member shows, from its own
//! record of who left, which removals each lagging device has not seen.
//! The line goes once the device catches up, and lag from key refreshes
//! alone never shows.
use std::time::Duration;
use vor_crypto::lag::Unseen;
use vor_ids::GroupId;
use vor_vault::{RevocationLag, Vault};

const GROUP: GroupId = GroupId::from_bytes([0x7A; 32]);
const OWNER: usize = 0;
const LAGGING: usize = 1;
const REMOVED: usize = 2;
const OBSERVER: usize = 3;

fn sync(vaults: &mut [Vault], a: usize, b: usize) {
    let (low, high) = vaults.split_at_mut(a.max(b));
    vor_test_fixtures::sync(&mut low[a.min(b)], &mut high[0]).unwrap();
}

fn lag(vault: &Vault) -> Vec<RevocationLag> {
    vault.revocation_lag().unwrap()
}

/// A member that syncs with the committer after a removal sees the device
/// that has not caught up, naming the removed device; the line goes once
/// that device catches up and the member syncs again. A day of key
/// refreshes leaves the lagging device behind the committer's epoch and
/// shows nothing.
#[test]
fn every_member_sees_a_device_behind_a_removal_until_it_catches_up() {
    for seed in [7101, 7102] {
        let directory = vor_test_fixtures::vault_directory();
        let clock = vor_test_fixtures::clock();
        let mut vaults = vor_test_fixtures::vault_group(directory.path(), GROUP, 4, seed, &clock);
        assert!(clock.advance(Duration::from_hours(24)));
        for _ in 0..2 {
            sync(&mut vaults, OBSERVER, OWNER);
        }
        assert!(
            lag(&vaults[OBSERVER]).is_empty(),
            "refreshes alone show nothing"
        );

        let removed = vaults[REMOVED].device_id().unwrap();
        let lagging = vaults[LAGGING].device_id().unwrap();
        vor_test_fixtures::remove(&mut vaults[OWNER], removed);
        for _ in 0..2 {
            sync(&mut vaults, OBSERVER, OWNER);
        }
        assert_eq!(
            lag(&vaults[OBSERVER]),
            [RevocationLag {
                device: lagging,
                unseen: Unseen::Removals([removed].into()),
                stranded: false,
            }],
            "seed {seed}"
        );
        assert_eq!(lag(&vaults[OWNER]).len(), 1, "seed {seed}");
        assert!(
            lag(&vaults[LAGGING]).is_empty(),
            "the lagging device holds no notice"
        );

        for _ in 0..2 {
            sync(&mut vaults, LAGGING, OWNER);
        }
        assert_eq!(vaults[LAGGING].epoch(), vaults[OWNER].epoch());
        for _ in 0..2 {
            sync(&mut vaults, OBSERVER, OWNER);
        }
        assert!(lag(&vaults[OBSERVER]).is_empty(), "seed {seed}");
        assert!(lag(&vaults[OWNER]).is_empty(), "seed {seed}");
    }
}
