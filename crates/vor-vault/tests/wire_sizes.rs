//! What an observer outside the vault sees of a Sync, measured on the
//! messages the production sweep writes: every message is whole cells, and
//! each direction of a Sync totals its bucket of cells, so an idle Sync and
//! one moving a few versions show the same sizes.
use vor_core::vault::{EntryContent, EntryValue, MemberAccess};
use vor_crypto::noise::{CELL_BYTES, FLOOR_CELLS};
use vor_ids::GroupId;
use vor_test_fixtures::link::{End, Ends, Link};
use vor_vault::Vault;

/// The cells of every message each direction of one Sync between `a` and
/// `b` wrote, `a`'s direction first.
fn cells_written(a: &mut Vault, b: &mut Vault) -> [Vec<usize>; 2] {
    let mut link = Link::open(a, b).unwrap();
    let mut vaults = Ends { a, b };
    let mut written = [Vec::new(), Vec::new()];
    loop {
        link.poll(&mut vaults).unwrap();
        let mut moved = false;
        for (direction, end) in [End::A, End::B].into_iter().enumerate() {
            let Some(item) = link.side(end).queue.pop_front() else {
                continue;
            };
            let messages = link.seal(end, &item).unwrap();
            for message in &messages {
                assert_eq!(
                    message.len() % CELL_BYTES,
                    0,
                    "a message of {} bytes",
                    message.len()
                );
                written[direction].push(message.len() / CELL_BYTES);
            }
            link.deliver(&mut vaults, end, &messages).unwrap();
            moved = true;
        }
        if link.a.outcome().is_some() && link.b.outcome().is_some() {
            return written;
        }
        assert!(moved, "the sweeps stopped before finishing");
    }
}

/// An owner and a read/write member, synced once, with `versions` new
/// entries on the owner.
fn world(directory: &std::path::Path, versions: u8) -> (Vault, Vault) {
    let clock = vor_test_fixtures::clock();
    let provider = |label| vor_test_fixtures::provider(4242, label, &clock);
    let group = GroupId::from_bytes([42; 32]);
    let mut owner =
        vor_test_fixtures::owner_vault(&directory.join("owner.db"), group, provider("owner"));
    let member = vor_test_fixtures::join_vault(
        &mut owner,
        MemberAccess::ReadWrite,
        &directory.join("member.db"),
        provider("join"),
        provider("member"),
    );
    for index in 0..versions {
        owner
            .write(
                &vor_test_fixtures::clock::path(&format!("entry {index}")),
                EntryContent::Value(EntryValue::new(vec![index; 64]).unwrap()),
                &std::collections::BTreeSet::new(),
            )
            .unwrap();
    }
    (owner, member)
}

fn floor() -> usize {
    usize::try_from(FLOOR_CELLS.get()).unwrap()
}

/// An idle Sync, where the inventories already agree, writes only whole
/// cells, and each direction totals the floor.
#[test]
fn an_idle_sync_is_the_floor_bucket() {
    let directory = vor_test_fixtures::vault_directory();
    let (mut owner, mut member) = world(directory.path(), 0);
    let written = cells_written(&mut member, &mut owner);
    for direction in &written {
        assert_eq!(direction.iter().sum::<usize>(), floor());
    }
}

/// A Sync moving a few versions and an idle one total the same cells in
/// each direction: the observer sees one bucket.
#[test]
fn sweeps_moving_different_amounts_within_one_bucket_show_the_same_sizes() {
    let idle = vor_test_fixtures::vault_directory();
    let (mut owner, mut member) = world(idle.path(), 0);
    let idle = cells_written(&mut member, &mut owner);
    let busy = vor_test_fixtures::vault_directory();
    let (mut owner, mut member) = world(busy.path(), 5);
    let busy = cells_written(&mut member, &mut owner);
    assert_ne!(idle, busy, "the busy Sync moved more frames");
    for (idle, busy) in idle.iter().zip(&busy) {
        assert_eq!(idle.iter().sum::<usize>(), busy.iter().sum::<usize>());
    }
}
