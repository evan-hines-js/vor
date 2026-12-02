//! Every saved version is kept and synced, superseded ones and tombstones
//! included, until the owner prunes it. Pruning is the owner's alone and
//! reaches every device the same way; nothing a lagging or modified device
//! sends brings a pruned version back, and nothing one device drops leaves
//! anyone else's history.
use std::{collections::BTreeSet, num::NonZeroU16};
use vor_core::vault::{EntryContent, MemberAccess, RevisionId};
use vor_crypto::VersionLimit;
use vor_ids::GroupId;
use vor_test_fixtures::value;
use vor_test_fixtures::{
    clock::path,
    faults::{raw_store, FaultPoint},
    link::{End, Ends, Link},
};
use vor_vault::{
    connection::{Payload, PeerFrame},
    OwnerAction, Vault, VaultError,
};

struct World {
    directory: tempfile::TempDir,
    owner: Vault,
    writer: Vault,
    reader: Vault,
}

fn world(seed: u8) -> World {
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(u64::from(seed), label, &clock);
    let directory = tempfile::tempdir().unwrap();
    let group = GroupId::from_bytes([seed; 32]);
    let mut owner = vor_test_fixtures::owner_vault(
        &directory.path().join("owner.db"),
        group,
        provider("owner"),
    );
    let mut join = |access, label: &str| {
        vor_test_fixtures::join_vault(
            &mut owner,
            access,
            &directory.path().join(format!("{label}.db")),
            provider(label),
            provider(&format!("{label}-open")),
        )
    };
    let writer = join(MemberAccess::ReadWrite, "writer");
    let reader = join(MemberAccess::ReadOnly, "reader");
    let mut world = World {
        directory,
        owner,
        writer,
        reader,
    };
    world.sync();
    world
}

impl World {
    fn sync(&mut self) {
        for _ in 0..2 {
            for member in [&mut self.writer, &mut self.reader] {
                vor_test_fixtures::sync(member, &mut self.owner).unwrap();
            }
        }
    }
    fn vaults(&self) -> [&Vault; 3] {
        [&self.owner, &self.writer, &self.reader]
    }
}

/// The current versions of `name` the directory lists, which are always
/// exactly the ones its full history marks current.
fn current(vault: &Vault, name: &str) -> BTreeSet<RevisionId> {
    let access = vault.access().unwrap();
    let listed = access
        .directory()
        .unwrap()
        .into_iter()
        .find(|row| row.name() == name)
        .map(|row| row.revisions())
        .unwrap_or_default();
    let marked: BTreeSet<_> = access
        .history(&path(name))
        .unwrap()
        .versions
        .iter()
        .filter(|version| version.state == vor_vault::history::RowState::Current)
        .map(|version| version.revision)
        .collect();
    assert_eq!(listed, marked, "the directory and the history disagree");
    listed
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

/// `name` edited `count` times by `vault`, each edit replacing the last.
fn edits(vault: &mut Vault, name: &str, count: u8) -> Vec<RevisionId> {
    let mut written = Vec::new();
    for byte in 0..count {
        let expected = current(vault, name);
        written.push(vault.write(&path(name), value(byte), &expected).unwrap());
    }
    written
}

/// An edit and a delete add versions: every one stays, on every device, a
/// read-only member and a later joiner included, numbered in order with
/// what each replaced, and any one of them can be revealed.
#[test]
fn every_version_is_kept_and_synced_to_every_member() {
    let mut world = world(71);
    let mut written = edits(&mut world.writer, "Bank", 3);
    let expected = current(&world.writer, "Bank");
    written.push(
        world
            .writer
            .write(&path("Bank"), EntryContent::Tombstone, &expected)
            .unwrap(),
    );
    world.sync();
    let mut joiner = vor_test_fixtures::join_vault(
        &mut world.owner,
        MemberAccess::ReadOnly,
        &world.directory.path().join("joiner.db"),
        vor_test_fixtures::provider(71, "joiner", &vor_test_fixtures::clock()),
        vor_test_fixtures::provider(71, "joiner-open", &vor_test_fixtures::clock()),
    );
    vor_test_fixtures::sync(&mut joiner, &mut world.owner).unwrap();
    for vault in world.vaults().into_iter().chain([&joiner]) {
        assert_eq!(history(vault, "Bank"), written);
        let listed = vault.access().unwrap().history(&path("Bank")).unwrap();
        let numbers: Vec<_> = listed.versions.iter().map(|row| row.number).collect();
        assert_eq!(numbers, [1, 2, 3, 4]);
        assert_eq!(
            listed.versions[3].replaced,
            [vor_vault::history::Replaced::Kept(3)]
        );
        assert_eq!(
            (listed.versions[3].content, listed.versions[3].state),
            (
                vor_vault::history::RowContent::Tombstone,
                vor_vault::history::RowState::Current
            )
        );
        assert!(listed.versions[..3]
            .iter()
            .all(|row| row.state == vor_vault::history::RowState::Superseded));
        let first = vault.access().unwrap().reveal(written[0]).unwrap();
        assert_eq!(first.content().value().unwrap().as_bytes(), [0]);
    }
}

/// A device that drops versions from its own store removes them from no one
/// else's history, and the next sync gives them back to it.
#[test]
fn a_device_dropping_history_removes_it_from_no_one() {
    let mut world = world(72);
    let written = edits(&mut world.writer, "Bank", 3);
    world.sync();
    let key = vor_test_fixtures::test_master_key();
    vor_test_fixtures::faults::raw_store(
        world.directory.path().join("writer.db"),
        key,
        GroupId::from_bytes([72; 32]),
    )
    .unwrap()
    .execute(
        "DELETE FROM entries WHERE revision != ?",
        [written[2].as_bytes().as_slice()],
    )
    .unwrap();
    assert_eq!(history(&world.writer, "Bank"), [written[2]]);
    world.sync();
    for vault in world.vaults() {
        assert_eq!(history(vault, "Bank"), written);
    }
}

/// The owner removes old versions: they leave every device, the current one
/// stays, and a device that still holds a removed version cannot bring it
/// back, however it sends it.
#[test]
fn removed_versions_leave_every_device_and_never_return() {
    let mut world = world(73);
    let written = edits(&mut world.writer, "Bank", 3);
    world.sync();
    let lagging = world.writer.access().unwrap().reveal(written[0]).unwrap();
    assert!(matches!(
        vor_test_fixtures::approve_in(
            &mut world.owner,
            &[vor_vault::approve::Ask::Prune {
                name: path("Bank"),
                revisions: [written[2]].into()
            }]
        ),
        Err(VaultError::NotFound)
    ));
    vor_test_fixtures::approve_in(
        &mut world.owner,
        &[vor_vault::approve::Ask::Prune {
            name: path("Bank"),
            revisions: [written[0], written[1]].into(),
        }],
    )
    .unwrap();
    // The writer has not met the owner since: it still holds them.
    assert_eq!(history(&world.writer, "Bank"), written);
    world.sync();
    for vault in world.vaults() {
        assert_eq!(history(vault, "Bank"), [written[2]]);
        assert_eq!(current(vault, "Bank"), [written[2]].into());
        let listed = vault.access().unwrap().history(&path("Bank")).unwrap();
        assert_eq!(listed.removed, 2);
        assert_eq!(
            listed.versions[0].replaced,
            [vor_vault::history::Replaced::Removed]
        );
    }
    let mut link = Link::open(&mut world.writer, &mut world.owner).unwrap();
    link.inject(
        &mut Ends {
            a: &mut world.writer,
            b: &mut world.owner,
        },
        End::A,
        PeerFrame::Data(Payload::Entry(Box::new(lagging.into_sealed()))),
    )
    .unwrap();
    world.sync();
    for vault in world.vaults() {
        assert_eq!(history(vault, "Bank"), [written[2]]);
        assert_eq!(current(vault, "Bank"), [written[2]].into());
    }
}

/// Only the owner's device removes versions or changes how many are kept.
#[test]
fn only_the_owner_shortens_history() {
    let mut world = world(74);
    let written = edits(&mut world.writer, "Bank", 2);
    world.sync();
    for member in [&mut world.writer, &mut world.reader] {
        assert!(matches!(
            vor_test_fixtures::approve_as_member(
                member,
                &[vor_vault::approve::Ask::Prune {
                    name: path("Bank"),
                    revisions: [written[0]].into()
                }]
            ),
            Err(VaultError::OwnerOnly(OwnerAction::Membership))
        ));
        assert!(matches!(
            vor_test_fixtures::approve_as_member(
                member,
                &[vor_vault::approve::Ask::Settings(
                    vor_crypto::approvals::SettingsChange::VersionLimit(VersionLimit::AtMost(
                        NonZeroU16::MIN
                    ))
                )]
            ),
            Err(VaultError::OwnerOnly(OwnerAction::Membership))
        ));
    }
    world.sync();
    for vault in world.vaults() {
        assert_eq!(history(vault, "Bank"), written);
    }
}

/// The owner's limit on versions per entry reaches every member through its
/// settings commit, with the prunes it calls for approved beside it, and
/// every entry keeps at most that many, never dropping a current version.
/// Versions written past the limit later wait, on every device, for the
/// authority: the committer asks for their prunes, one ask per entry, the
/// owner sees how many old versions are due to leave the vault, and one
/// approval removes them from every device. None leaves before.
#[test]
fn due_prunes_are_asked_for_and_leave_every_device_once_approved() {
    let mut world = world(75);
    edits(&mut world.writer, "Bank", 5);
    let left = world
        .writer
        .write(&path("Shared"), value(1), &BTreeSet::new())
        .unwrap();
    let right = world
        .owner
        .write(&path("Shared"), value(2), &BTreeSet::new())
        .unwrap();
    world.sync();
    let limit = VersionLimit::AtMost(NonZeroU16::new(2).unwrap());
    vor_test_fixtures::approve_in(
        &mut world.owner,
        &[vor_vault::approve::Ask::Settings(
            vor_crypto::approvals::SettingsChange::VersionLimit(limit),
        )],
    )
    .unwrap();
    world.sync();
    let kept = history(&world.owner, "Bank");
    assert_eq!(kept.len(), 2);
    assert_eq!(world.owner.access().unwrap().prunes_due().unwrap(), 0);
    for vault in world.vaults() {
        assert_eq!(vault.access().unwrap().version_limit(), limit);
        assert_eq!(history(vault, "Bank"), kept);
        assert_eq!(current(vault, "Shared"), [left, right].into());
    }
    let last = edits(&mut world.writer, "Bank", 3);
    world.sync();
    assert_eq!(world.owner.access().unwrap().prunes_due().unwrap(), 3);
    for vault in world.vaults() {
        assert_eq!(
            history(vault, "Bank").len(),
            5,
            "nothing is pruned unapproved"
        );
        assert_eq!(
            vault
                .access()
                .unwrap()
                .history(&path("Bank"))
                .unwrap()
                .removed,
            3
        );
    }
    vor_test_fixtures::approve_in(&mut world.owner, &[vor_vault::approve::Ask::DuePrunes]).unwrap();
    world.sync();
    assert_eq!(world.owner.access().unwrap().prunes_due().unwrap(), 0);
    let kept = history(&world.owner, "Bank");
    assert_eq!(kept.len(), 2);
    for vault in world.vaults() {
        assert_eq!(history(vault, "Bank"), kept);
        assert_eq!(current(vault, "Bank"), [last[2]].into());
        assert_eq!(
            vault
                .access()
                .unwrap()
                .history(&path("Bank"))
                .unwrap()
                .removed,
            6
        );
    }
}

/// A read-only member has no outbound entry checkpoints to replenish its
/// incoming work budget. A long common prefix must not trap a later edit.
#[test]
fn a_read_only_member_resumes_past_a_long_common_inventory() {
    use vor_crypto::connection::ExchangeOutcome;
    use vor_vault::connection::PeerError;

    let mut world = world(85);
    for index in 0..64 {
        edits(&mut world.owner, &format!("common-{index}"), 1);
    }
    vor_test_fixtures::sync(&mut world.owner, &mut world.reader).unwrap();
    let added = edits(&mut world.owner, "common-63", 1)[0];
    let mut finished = false;
    for _ in 0..16 {
        match vor_test_fixtures::sweep(&mut world.reader, &mut world.owner) {
            Ok(ExchangeOutcome::Finished) => {
                finished = true;
                break;
            }
            Ok(ExchangeOutcome::Retry) | Err(PeerError::Yielded) => {}
            other => panic!("unexpected transfer outcome: {other:?}"),
        }
    }
    assert!(
        finished,
        "bounded rounds never finished the common inventory"
    );
    assert_eq!(current(&world.reader, "common-63"), [added].into());
}

/// Comparing already-held entries is useful bounded work, including after
/// this read-only endpoint has finished its own export. It must not require
/// several expensive Tor connections to reach one changed entry.
#[test]
fn a_long_common_inventory_finishes_in_one_exchange() {
    use vor_crypto::connection::ExchangeOutcome;
    let mut world = world(86);
    for index in 0..64 {
        edits(&mut world.owner, &format!("common-{index}"), 1);
    }
    vor_test_fixtures::sync(&mut world.owner, &mut world.reader).unwrap();
    let added = edits(&mut world.owner, "common-63", 1)[0];
    let outcome = vor_test_fixtures::sweep(&mut world.reader, &mut world.owner);
    assert!(
        matches!(outcome, Ok(ExchangeOutcome::Finished)),
        "{outcome:?}"
    );
    assert_eq!(current(&world.reader, "common-63"), [added].into());
}

/// A peer cannot keep a connection alive by replaying a known query, or
/// by making up a stream of distinct IDs which this vault does not hold.
#[test]
fn inventory_query_credit_cannot_be_replayed_or_invented() {
    use vor_core::prune::InventoryId;
    use vor_vault::connection::PeerError;
    for known in [true, false] {
        let mut world = world(87);
        let revisions = edits(&mut world.writer, "queries", 64);
        if known {
            world.sync();
        }
        let mut link = Link::open(&mut world.writer, &mut world.owner).unwrap();
        let mut yielded = false;
        for revision in &revisions {
            let item = if known { revisions[0] } else { *revision };
            match link.inject(
                &mut Ends {
                    a: &mut world.writer,
                    b: &mut world.owner,
                },
                End::A,
                PeerFrame::EntryQuery(InventoryId::Version(item)),
            ) {
                Ok(()) => {}
                Err(PeerError::Yielded) => {
                    yielded = true;
                    break;
                }
                other => panic!("unexpected query outcome: {other:?}"),
            }
        }
        assert!(
            yielded,
            "unproductive queries must remain bounded: known={known}"
        );
    }
}

/// A version whose parent has not reached a device yet leaves what that
/// parent replaced shown, and says so; once the parent arrives, the gap
/// closes.
#[test]
fn a_version_ahead_of_its_parent_hides_nothing() {
    let mut world = world(76);
    let written = edits(&mut world.writer, "Bank", 1);
    world.sync();
    let middle = edits(&mut world.writer, "Bank", 1);
    let last = edits(&mut world.writer, "Bank", 1);
    let newest = world.writer.access().unwrap().reveal(last[0]).unwrap();
    let mut link = Link::open(&mut world.writer, &mut world.owner).unwrap();
    link.inject(
        &mut Ends {
            a: &mut world.writer,
            b: &mut world.owner,
        },
        End::A,
        PeerFrame::Data(Payload::Entry(Box::new(newest.into_sealed()))),
    )
    .unwrap();
    assert_eq!(current(&world.owner, "Bank"), [written[0], last[0]].into());
    let listed = world
        .owner
        .access()
        .unwrap()
        .history(&path("Bank"))
        .unwrap();
    let ahead = listed
        .versions
        .iter()
        .find(|row| row.revision == last[0])
        .unwrap();
    assert_eq!(ahead.missing, 1);
    world.sync();
    for vault in world.vaults() {
        assert_eq!(current(vault, "Bank"), [last[0]].into());
        assert_eq!(history(vault, "Bank"), [written[0], middle[0], last[0]]);
    }
}

/// A long history is written and received in time linear in its length:
/// each saved or arriving version reads only what its key's decision needs.
#[test]
fn a_long_history_is_written_and_received_without_rereading_it() {
    const VERSIONS: u16 = 2000;
    let mut world = world(77);
    let started = std::time::Instant::now();
    let mut written = Vec::new();
    for index in 0..VERSIONS {
        let expected: BTreeSet<RevisionId> = written.last().copied().into_iter().collect();
        written.push(
            world
                .writer
                .write(&path("Bank"), value(index.to_le_bytes()[0]), &expected)
                .unwrap(),
        );
    }
    let versions: Vec<_> = written
        .iter()
        .map(|revision| world.writer.access().unwrap().reveal(*revision).unwrap())
        .collect();
    let mut link = Link::open(&mut world.writer, &mut world.owner).unwrap();
    for version in versions {
        link.inject(
            &mut Ends {
                a: &mut world.writer,
                b: &mut world.owner,
            },
            End::A,
            PeerFrame::Data(Payload::Entry(Box::new(version.into_sealed()))),
        )
        .unwrap();
    }
    let elapsed = started.elapsed();
    for vault in [&world.writer, &world.owner] {
        assert_eq!(current(vault, "Bank"), [written[written.len() - 1]].into());
        assert_eq!(history(vault, "Bank"), written);
    }
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "{VERSIONS} versions took {elapsed:?} to write and receive"
    );
}

/// One writer's long chain of edits on one key reaches a peer through sync
/// intact: the peer ends with the writer's one current version and every
/// version kept, and holds nothing against the honest writer.
#[test]
fn a_long_chain_syncs_intact_and_accuses_no_one() {
    const VERSIONS: usize = 50;
    let mut world = world(78);
    let mut written = Vec::new();
    for index in 0..VERSIONS {
        let expected: BTreeSet<RevisionId> = written.last().copied().into_iter().collect();
        written.push(
            world
                .writer
                .write(&path("Bank"), value(index.to_le_bytes()[0]), &expected)
                .unwrap(),
        );
    }
    vor_test_fixtures::sync(&mut world.writer, &mut world.owner).unwrap();
    let writer = world.writer.device_id().unwrap();
    assert!(world
        .owner
        .access()
        .unwrap()
        .evidence(writer)
        .unwrap()
        .is_empty());
    assert_eq!(
        current(&world.owner, "Bank"),
        [written[VERSIONS - 1]].into()
    );
    assert_eq!(history(&world.owner, "Bank"), written);
}

/// Every durable row a history change touches, read straight from the
/// store at `path`.
fn durable(path: &std::path::Path, group: GroupId) -> Vec<String> {
    let store = raw_store(path, vor_test_fixtures::test_master_key(), group).unwrap();
    [
        "SELECT quote(name) || quote(revision) || quote(current) FROM entries ORDER BY revision",
        "SELECT quote(entry) || quote(parent) || quote(writer) || quote(child) || quote(pruned) FROM entry_parents ORDER BY entry, parent, writer, child, pruned",
        "SELECT quote(revision) FROM pruned ORDER BY revision",
        "SELECT quote(id) FROM prune_records ORDER BY id",
        "SELECT quote(epoch) || quote(sealed) FROM membership",
        "SELECT quote(epoch) FROM membership_commits ORDER BY epoch",
        "SELECT quote(value) FROM state_generation",
    ]
    .iter()
    .flat_map(|query| {
        let mut statement = store.prepare(query).unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    })
    .collect()
}

/// The owner's device, closed and opened again as after a crash.
fn restart(owner: Vault, path: &std::path::Path, group: GroupId, label: &str) -> Vault {
    drop(owner);
    Vault::open(
        path,
        group,
        vor_test_fixtures::test_master_key_arc(),
        vor_test_fixtures::provider(77, label, &vor_test_fixtures::clock()),
    )
    .unwrap()
}

/// A write past the version limit commits alone, its history pruned by no
/// one until the authority approves: a crash at any step of it leaves the
/// store exactly as before, and the same write then succeeds and keeps
/// every version.
#[test]
fn a_crash_inside_a_write_past_the_limit_leaves_the_write_undone() {
    for point in [FaultPoint::EntryInsert, FaultPoint::Generation] {
        let directory = tempfile::tempdir().unwrap();
        let store = directory.path().join("owner.db");
        let group = GroupId::from_bytes([77; 32]);
        let mut owner = vor_test_fixtures::owner_vault(
            &store,
            group,
            vor_test_fixtures::provider(77, "owner", &vor_test_fixtures::clock()),
        );
        edits(&mut owner, "Bank", 1);
        vor_test_fixtures::approve_in(
            &mut owner,
            &[vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::VersionLimit(VersionLimit::AtMost(
                    NonZeroU16::MIN,
                )),
            )],
        )
        .unwrap();
        let expected = current(&owner, "Bank");
        let before = durable(&store, group);
        let fault = raw_store(&store, vor_test_fixtures::test_master_key(), group).unwrap();
        point.arm(&fault).unwrap();
        let failed = owner.write(&path("Bank"), value(9), &expected);
        point.disarm(&fault).unwrap();
        assert!(failed.is_err(), "{point:?} fired");
        let mut owner = restart(owner, &store, group, "owner-restart");
        assert!(
            durable(&store, group) == before,
            "{point:?} changed the store"
        );
        assert_eq!(
            history(&owner, "Bank"),
            expected.iter().copied().collect::<Vec<_>>()
        );
        let written = owner.write(&path("Bank"), value(9), &expected).unwrap();
        let mut both: Vec<_> = expected.iter().copied().collect();
        both.push(written);
        assert_eq!(history(&owner, "Bank"), both, "{point:?}");
    }
}

/// The prunes the authority approves for versions past the limit apply
/// with their records or not at all: a crash at any step leaves the store
/// exactly as before, and the same approval then prunes on every device.
#[test]
fn a_crash_inside_applying_approved_limit_prunes_leaves_them_undone() {
    for point in [
        FaultPoint::PruneRecordInsert,
        FaultPoint::PrunedInsert,
        FaultPoint::EntryDelete,
    ] {
        let mut world = world(78);
        let store = world.directory.path().join("owner.db");
        let group = GroupId::from_bytes([78; 32]);
        edits(&mut world.writer, "Bank", 1);
        world.sync();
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
        let latest = edits(&mut world.writer, "Bank", 1);
        world.sync();
        assert_eq!(history(&world.owner, "Bank").len(), 2, "{point:?}");
        let before = durable(&store, group);
        let fault = raw_store(&store, vor_test_fixtures::test_master_key(), group).unwrap();
        point.arm(&fault).unwrap();
        let failed =
            vor_test_fixtures::approve_in(&mut world.owner, &[vor_vault::approve::Ask::DuePrunes]);
        point.disarm(&fault).unwrap();
        assert!(failed.is_err(), "{point:?} fired");
        assert!(
            durable(&store, group) == before,
            "{point:?} changed the store"
        );
        vor_test_fixtures::approve_in(&mut world.owner, &[vor_vault::approve::Ask::DuePrunes])
            .unwrap();
        world.sync();
        for vault in world.vaults() {
            assert_eq!(history(vault, "Bank"), latest, "{point:?}");
        }
    }
}

/// Setting a version limit commits the setting and every prune it causes
/// together: a crash at any step leaves the old limit and the full history,
/// and setting it again prunes every entry.
#[test]
fn a_crash_inside_setting_a_limit_leaves_the_setting_and_its_prunes_undone() {
    for point in [
        FaultPoint::MembershipState,
        FaultPoint::CommitArchive,
        FaultPoint::PruneRecordInsert,
        FaultPoint::PrunedInsert,
        FaultPoint::EntryDelete,
        FaultPoint::Generation,
    ] {
        let directory = tempfile::tempdir().unwrap();
        let store = directory.path().join("owner.db");
        let group = GroupId::from_bytes([79; 32]);
        let mut owner = vor_test_fixtures::owner_vault(
            &store,
            group,
            vor_test_fixtures::provider(79, "owner", &vor_test_fixtures::clock()),
        );
        let bank = edits(&mut owner, "Bank", 3);
        let mail = edits(&mut owner, "Mail", 2);
        let limit = VersionLimit::AtMost(NonZeroU16::MIN);
        let before = durable(&store, group);
        let fault = raw_store(&store, vor_test_fixtures::test_master_key(), group).unwrap();
        point.arm(&fault).unwrap();
        let failed = vor_test_fixtures::approve_in(
            &mut owner,
            &[vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::VersionLimit(limit),
            )],
        );
        point.disarm(&fault).unwrap();
        assert!(failed.is_err(), "{point:?} fired");
        let mut owner = restart(owner, &store, group, "owner-restart");
        assert!(
            durable(&store, group) == before,
            "{point:?} changed the store"
        );
        assert_eq!(
            owner.access().unwrap().version_limit(),
            VersionLimit::Unlimited
        );
        assert_eq!(history(&owner, "Bank"), bank);
        vor_test_fixtures::approve_in(
            &mut owner,
            &[vor_vault::approve::Ask::Settings(
                vor_crypto::approvals::SettingsChange::VersionLimit(limit),
            )],
        )
        .unwrap();
        assert_eq!(history(&owner, "Bank"), bank[2..], "{point:?}");
        assert_eq!(history(&owner, "Mail"), mail[1..], "{point:?}");
    }
}
