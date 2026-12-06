//! The vault's retention period: an earlier version leaves every honest
//! device N days after that device saw it replaced, and a deleted entry N
//! days after that device saw it deleted, by each device's own clock. The
//! owner's device prunes for every device with records it signs; every
//! other device, the mailbox included, erases the same from itself alone,
//! so the period holds while the owner's device is away. A current value
//! always stays, nothing pruned or erased comes back, and no author's save
//! time ages a version.
use std::{collections::BTreeSet, num::NonZeroU16, path::Path, sync::Arc, time::Duration};
use vor_core::vault::{EntryContent, MemberAccess, RevisionId};
use vor_crypto::{Retention, RetentionDays, VersionLimit};
use vor_ids::GroupId;
use vor_sim::Clock;
use vor_test_fixtures::{clock::path, value};
use vor_vault::{
    history::{HistoryRules, Removal},
    Vault,
};

const DAY: Duration = Duration::from_hours(24);

struct World {
    directory: vor_test_fixtures::TemporaryStorageDir,
    seed: u64,
    group: GroupId,
    clock: Arc<Clock>,
    owner: Vault,
    writer: Vault,
    reader: Vault,
    mailbox: Vault,
}

/// An owner, a writer, a read-only member and the vault's mailbox, each
/// reading the clock `clocks` gives its label, so a test can move one
/// device's clock alone.
fn world(seed: u8, clocks: &dyn Fn(&str) -> Arc<Clock>) -> World {
    let seed = u64::from(seed) + 9_700;
    let clock = clocks("owner");
    let provider =
        |label: &str, clock: &Arc<Clock>| vor_test_fixtures::provider(seed, label, clock);
    let directory = vor_test_fixtures::vault_directory();
    let group = GroupId::from_bytes([u8::try_from(seed % 251).unwrap(); 32]);
    let mut owner = vor_test_fixtures::owner_vault(
        &directory.path().join("owner.db"),
        group,
        provider("owner", &clock),
    );
    let mut join = |access, label: &str| {
        let clock = clocks(label);
        vor_test_fixtures::join_vault(
            &mut owner,
            access,
            &directory.path().join(format!("{label}.db")),
            provider(label, &clock),
            provider(&format!("{label}-open"), &clock),
        )
    };
    let writer = join(MemberAccess::ReadWrite, "writer");
    let reader = join(MemberAccess::ReadOnly, "reader");
    let mailbox = join(MemberAccess::Mailbox, "mailbox");
    let mut world = World {
        directory,
        seed,
        group,
        clock,
        owner,
        writer,
        reader,
        mailbox,
    };
    world.sync();
    world
}

/// A world whose devices all read one clock.
fn shared(seed: u8) -> World {
    let clock = vor_test_fixtures::clock();
    world(seed, &|_| clock.clone())
}

fn days(days: u16) -> Retention {
    Retention::Days(RetentionDays::new(days).unwrap())
}

impl World {
    fn sync(&mut self) {
        for _ in 0..2 {
            for member in [&mut self.writer, &mut self.reader, &mut self.mailbox] {
                vor_test_fixtures::sync(member, &mut self.owner).unwrap();
            }
        }
    }

    fn readers(&self) -> [&Vault; 3] {
        [&self.owner, &self.writer, &self.reader]
    }

    fn set_retention(&mut self, retention: Retention) {
        vor_test_fixtures::approve_in(
            &mut self.owner,
            &[vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::Retention(retention),
            )],
        )
        .unwrap();
        self.sync();
        for vault in self.readers() {
            assert_eq!(vault.access().unwrap().retention(), retention);
        }
    }

    /// The owner's device, the committer, sweeps its history and asks for
    /// what is due; its person approves the prune records, which remove it
    /// from every device.
    fn owner_approves(&mut self) {
        self.owner.settle_history().unwrap();
        vor_test_fixtures::approve_in(&mut self.owner, &[vor_vault::approve::Ask::DuePrunes])
            .unwrap();
    }

    /// How many versions the mailbox keeps, read from its rows, since it
    /// opens none.
    fn mailbox_keeps(&self) -> i64 {
        kept_rows(&self.directory.path().join("mailbox.db"), self.group)
    }
}

fn kept_rows(path: &Path, group: GroupId) -> i64 {
    vor_vault::raw_store_for_test(path, vor_test_fixtures::test_master_key(), group)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
        .unwrap()
}

/// Every version `vault` keeps of `name`, oldest first.
fn history(vault: &Vault, name: &str) -> Vec<RevisionId> {
    vault
        .access()
        .unwrap()
        .history(&path(name))
        .unwrap()
        .versions
        .iter()
        .map(|version| version.revision)
        .collect()
}

/// How many of `name`'s versions the owner removed, and how many more
/// `vault` erased from itself.
fn removals(vault: &Vault, name: &str) -> (usize, usize) {
    let history = vault.access().unwrap().history(&path(name)).unwrap();
    (history.removed, history.erased)
}

fn listed(vault: &Vault, name: &str) -> bool {
    vault
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .iter()
        .any(|row| row.name() == name)
}

fn current(vault: &Vault, name: &str) -> BTreeSet<RevisionId> {
    vault
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| row.name() == name)
        .map(|row| row.revisions())
        .unwrap_or_default()
}

/// `name` edited `count` times by `vault`, each edit replacing the last.
fn edits(vault: &mut Vault, name: &str, count: u8) -> Vec<RevisionId> {
    (0..count)
        .map(|byte| {
            let expected = current(vault, name);
            vault.write(&path(name), value(byte), &expected).unwrap()
        })
        .collect()
}

/// Nothing ages before N days have passed since a version was replaced;
/// at N days the owner approves its prune for everyone, every device and the
/// mailbox drop it, and every history counts it once, as the owner's. A
/// device that joins later receives only what stayed.
#[test]
fn the_owner_prunes_a_version_n_days_after_it_was_replaced() {
    let mut world = shared(1);
    let written = edits(&mut world.writer, "Bank", 2);
    world.sync();
    world.set_retention(days(1));
    assert!(world.clock.advance(Duration::from_secs(86_399)));
    world.owner.settle_history().unwrap();
    world.sync();
    for vault in world.readers() {
        assert_eq!(history(vault, "Bank"), written);
    }
    assert_eq!(world.mailbox_keeps(), 2);
    assert!(world.clock.advance(Duration::from_secs(1)));
    world.owner_approves();
    world.sync();
    for vault in world.readers() {
        assert_eq!(history(vault, "Bank"), written[1..]);
        assert_eq!(removals(vault, "Bank"), (1, 0));
    }
    assert_eq!(world.mailbox_keeps(), 1);
    let joiner = vor_test_fixtures::join_vault(
        &mut world.owner,
        MemberAccess::ReadOnly,
        &world.directory.path().join("joiner.db"),
        vor_test_fixtures::provider(world.seed, "joiner", &world.clock),
        vor_test_fixtures::provider(world.seed, "joiner-open", &world.clock),
    );
    assert_eq!(history(&joiner, "Bank"), written[1..]);
    assert_eq!(removals(&joiner, "Bank"), (1, 0));
}

/// A current value stays however long ago it was saved.
#[test]
fn a_current_value_stays_however_old() {
    let mut world = shared(2);
    let only = edits(&mut world.writer, "Bank", 1);
    world.sync();
    world.set_retention(days(1));
    assert!(world.clock.advance(DAY * 400));
    world.sync();
    for vault in world.readers() {
        world_history_is(vault, "Bank", &only);
    }
    assert_eq!(world.mailbox_keeps(), 1);
}

fn world_history_is(vault: &Vault, name: &str, expected: &[RevisionId]) {
    assert_eq!(history(vault, name), expected);
    assert_eq!(current(vault, name), expected.iter().copied().collect());
}

/// A deleted entry leaves whole N days after the deletion: from the owner,
/// the writer, the mailbox, and a read-only member that never saw the
/// deletion and still held the old value as current.
#[test]
fn a_deleted_entry_closes_on_every_device_and_the_mailbox() {
    let mut world = shared(3);
    world.set_retention(days(1));
    let first = edits(&mut world.writer, "Taxes/2024", 1)[0];
    world.sync();
    assert!(listed(&world.reader, "Taxes/2024"));
    world
        .writer
        .write(
            &path("Taxes/2024"),
            EntryContent::Tombstone,
            &[first].into(),
        )
        .unwrap();
    for _ in 0..2 {
        vor_test_fixtures::sync(&mut world.writer, &mut world.owner).unwrap();
        vor_test_fixtures::sync(&mut world.mailbox, &mut world.owner).unwrap();
    }
    assert_eq!(current(&world.reader, "Taxes/2024"), [first].into());
    assert!(world.clock.advance(DAY));
    world.owner_approves();
    for _ in 0..2 {
        vor_test_fixtures::sync(&mut world.writer, &mut world.owner).unwrap();
        vor_test_fixtures::sync(&mut world.mailbox, &mut world.owner).unwrap();
    }
    vor_test_fixtures::sync(&mut world.reader, &mut world.owner).unwrap();
    for vault in world.readers() {
        assert!(!listed(vault, "Taxes/2024"));
        assert!(history(vault, "Taxes/2024").is_empty());
    }
    assert_eq!(world.mailbox_keeps(), 0);
}

/// A device that received the deletion late still holds it when the owner
/// closes the entry: what it offers back is refused, and the owner's
/// closing record removes its copy too.
#[test]
fn a_closed_deletion_never_comes_back_from_a_lagging_peer() {
    let mut world = shared(4);
    world.set_retention(days(1));
    let first = edits(&mut world.writer, "Old", 1)[0];
    world
        .writer
        .write(&path("Old"), EntryContent::Tombstone, &[first].into())
        .unwrap();
    vor_test_fixtures::sync(&mut world.writer, &mut world.owner).unwrap();
    assert!(world.clock.advance(DAY / 2));
    vor_test_fixtures::sync(&mut world.mailbox, &mut world.writer).unwrap();
    assert_eq!(world.mailbox_keeps(), 2);
    assert!(world.clock.advance(DAY / 2));
    world.owner_approves();
    assert!(history(&world.owner, "Old").is_empty());
    vor_test_fixtures::sync(&mut world.mailbox, &mut world.owner).unwrap();
    assert!(history(&world.owner, "Old").is_empty());
    assert_eq!(world.mailbox_keeps(), 0);
    vor_test_fixtures::sync(&mut world.writer, &mut world.mailbox).unwrap();
    vor_test_fixtures::sync(&mut world.writer, &mut world.owner).unwrap();
    for vault in [&world.owner, &world.writer] {
        assert!(!listed(vault, "Old"));
        assert!(history(vault, "Old").is_empty());
    }
}

/// While the owner's device stays closed, every other device erases its
/// own expired history and sync settles on it; the record the owner later
/// approves turns each erasure into the owner's removal.
#[test]
fn a_member_erases_its_own_expired_history_while_the_owner_is_closed() {
    let mut world = shared(5);
    world.set_retention(days(1));
    let written = edits(&mut world.writer, "Bank", 2);
    world.sync();
    assert!(world.clock.advance(DAY));
    vor_test_fixtures::sync(&mut world.reader, &mut world.writer).unwrap();
    for vault in [&world.writer, &world.reader] {
        assert_eq!(history(vault, "Bank"), written[1..]);
        assert_eq!(removals(vault, "Bank"), (0, 1));
    }
    assert_eq!(history(&world.owner, "Bank"), written);
    world.owner_approves();
    world.sync();
    for vault in world.readers() {
        assert_eq!(history(vault, "Bank"), written[1..]);
        assert_eq!(removals(vault, "Bank"), (1, 0));
    }
}

/// A device closed for longer than the period erases what expired as it
/// opens, before any network.
#[test]
fn a_device_offline_past_the_period_sweeps_before_it_goes_online() {
    let mut world = shared(6);
    world.set_retention(days(1));
    let written = edits(&mut world.writer, "Bank", 2);
    world.sync();
    // The reader completes an exchange after the replacement, so the
    // replaced version has had its chance to reach another device.
    assert!(world.clock.advance(Duration::from_secs(1)));
    world.sync();
    let World {
        directory,
        seed,
        group,
        clock,
        reader,
        ..
    } = world;
    drop(reader);
    assert!(clock.advance(DAY * 3));
    {
        let mut inspection =
            vor_vault::local::LocalVault::at(&directory.path().join("reader.db"), group);
        inspection
            .state()
            .locked()
            .unwrap()
            .unlock_with_maintenance(
                vor_test_fixtures::test_master_key_arc(),
                vor_test_fixtures::provider(seed, "reader-inspect", &clock),
                vor_vault::location::OpenMaintenance::Defer,
            )
            .unwrap();
        let inspected = inspection.view().member().unwrap();
        assert_eq!(history(inspected, "Bank"), written);
        assert_eq!(removals(inspected, "Bank"), (0, 0));
    }
    let reader = Vault::open(
        &directory.path().join("reader.db"),
        group,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::provider(seed, "reader-reopen", &clock),
    )
    .unwrap();
    assert_eq!(history(&reader, "Bank"), written[1..]);
    assert_eq!(removals(&reader, "Bank"), (0, 1));
}

/// With the owner away, as in a split vault, every device still keeps its
/// history within the vault's version limit and period, each by itself,
/// and devices that read agree on which versions the limit removes.
#[test]
fn a_vault_whose_owner_stays_away_applies_its_history_rules_locally() {
    let mut world = shared(7);
    vor_test_fixtures::approve_in(
        &mut world.owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::VersionLimit(VersionLimit::AtMost(
                NonZeroU16::new(2).unwrap(),
            )),
        )],
    )
    .unwrap();
    world.set_retention(days(1));
    let written = edits(&mut world.writer, "Bank", 4);
    vor_test_fixtures::sync(&mut world.reader, &mut world.writer).unwrap();
    // Nothing leaves before an exchange completes after the replacements.
    for vault in [&world.writer, &world.reader] {
        assert_eq!(history(vault, "Bank"), written);
    }
    assert!(world.clock.advance(Duration::from_secs(1)));
    vor_test_fixtures::sync(&mut world.reader, &mut world.writer).unwrap();
    for vault in [&world.writer, &world.reader] {
        assert_eq!(history(vault, "Bank"), written[2..]);
    }
    assert!(world.clock.advance(DAY));
    vor_test_fixtures::sync(&mut world.reader, &mut world.writer).unwrap();
    for vault in [&world.writer, &world.reader] {
        assert_eq!(history(vault, "Bank"), written[3..]);
    }
}

/// A writer's edits made between exchanges stay until an exchange after
/// them completes, so a version the limit removes from the writer first
/// reaches the owner, and no device shows a conflict the writer never
/// made. The owner's device keeps what is due until it approves.
#[test]
fn edits_between_exchanges_reach_the_owner_before_the_limit_removes_them() {
    let mut world = shared(11);
    vor_test_fixtures::approve_in(
        &mut world.owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::VersionLimit(VersionLimit::AtMost(
                NonZeroU16::MIN,
            )),
        )],
    )
    .unwrap();
    world.sync();
    let first = edits(&mut world.writer, "Bank", 1);
    world.sync();
    let later = edits(&mut world.writer, "Bank", 3);
    world.sync();
    assert!(world.clock.advance(Duration::from_secs(1)));
    world.sync();
    // The owner's device, the committer, keeps them until its person
    // approves what is due.
    world.owner_approves();
    world.sync();
    for vault in world.readers() {
        assert_eq!(current(vault, "Bank"), [later[2]].into());
        assert_eq!(history(vault, "Bank"), [later[2]]);
    }
    assert_ne!(first[0], later[2]);
}

/// A writer whose clock runs days behind saves back-dated versions; they
/// age from when each device saw them replaced, never from the save time.
#[test]
fn an_authors_save_time_never_ages_a_version() {
    let owner_clock = vor_test_fixtures::clock();
    let writer_clock = vor_test_fixtures::clock();
    let mut world = world(8, &|label| {
        if label == "writer" {
            writer_clock.clone()
        } else {
            owner_clock.clone()
        }
    });
    world.set_retention(days(1));
    assert!(writer_clock.rewind(DAY * 3));
    let written = edits(&mut world.writer, "Bank", 2);
    vor_test_fixtures::sync(&mut world.writer, &mut world.owner).unwrap();
    world.owner_approves();
    assert_eq!(history(&world.owner, "Bank"), written);
    assert!(owner_clock.advance(DAY));
    world.owner_approves();
    assert_eq!(history(&world.owner, "Bank"), written[1..]);
}

/// A device whose clock runs fast removes history early on itself alone:
/// every other device keeps it until its own period ends.
#[test]
fn a_fast_clock_removes_history_on_its_own_device_only() {
    let clock = vor_test_fixtures::clock();
    let fast = vor_test_fixtures::clock();
    let mut world = world(9, &|label| {
        if label == "reader" {
            fast.clone()
        } else {
            clock.clone()
        }
    });
    world.set_retention(days(1));
    let written = edits(&mut world.writer, "Bank", 2);
    world.sync();
    assert!(fast.advance(DAY * 2));
    vor_test_fixtures::sync(&mut world.reader, &mut world.writer).unwrap();
    assert_eq!(history(&world.reader, "Bank"), written[1..]);
    world.sync();
    for vault in [&world.owner, &world.writer] {
        assert_eq!(history(vault, "Bank"), written);
    }
    assert_eq!(history(&world.reader, "Bank"), written[1..]);
}

/// Setting a period counts what it removes at once, removes it at once on
/// the owner's device, and reaches every device as its records.
#[test]
fn setting_a_period_removes_what_is_already_due() {
    let mut world = shared(10);
    let written = edits(&mut world.writer, "Bank", 3);
    let gone = edits(&mut world.writer, "Gone", 1)[0];
    world
        .writer
        .write(&path("Gone"), EntryContent::Tombstone, &[gone].into())
        .unwrap();
    world.sync();
    assert!(world.clock.advance(DAY * 10));
    let rules = HistoryRules {
        versions: VersionLimit::Unlimited,
        retention: days(7),
    };
    assert_eq!(
        world.owner.access().unwrap().removed_by(rules).unwrap(),
        Removal {
            versions: 3,
            entries: 1
        }
    );
    vor_test_fixtures::approve_in(
        &mut world.owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::Retention(days(7)),
        )],
    )
    .unwrap();
    assert_eq!(history(&world.owner, "Bank"), written[2..]);
    assert!(!listed(&world.owner, "Gone"));
    world.sync();
    for vault in world.readers() {
        assert_eq!(history(vault, "Bank"), written[2..]);
        assert!(history(vault, "Gone").is_empty());
    }
}
