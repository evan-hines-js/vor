//! Export, inventory, resume and catch-up through the sweep's frames over
//! a real connection.
use std::{path::PathBuf, sync::Arc};
use vor_core::vault::{EntryValue, EntryVersion, RevisionId};
use vor_crypto::connection::ExchangeOutcome;
use vor_crypto::Provider;
use vor_ids::GroupId;
use vor_sim::Seed;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_test_fixtures::link::{End, Ends, Item, Link};
use vor_test_fixtures::RevealAllForTest;
use vor_vault::{
    connection::{EntryAvailability, Payload, PeerError, PeerFrame},
    transfer::TransferError,
    Vault,
};

struct Devices {
    directory: vor_test_fixtures::TemporaryStorageDir,
    key: Arc<vor_keys::MasterKey>,
    providers: Vec<Provider>,
    vaults: Vec<Vault>,
    id: GroupId,
}
impl Devices {
    /// How many key grants the inventory holds: every device reads, so the
    /// authority grants each one the vault's keys, and a full inventory
    /// comparison queries each grant beside the entries.
    fn grants(&self) -> usize {
        self.vaults.len()
    }

    fn new(seed: Seed, count: usize) -> Self {
        let id = GroupId::from_bytes([81; 32]);
        let clock = vor_test_fixtures::clock();
        let providers: Vec<_> = (0..count)
            .map(|i| vor_test_fixtures::provider(seed.0, &format!("device-{i}"), &clock))
            .collect();
        let directory = vor_test_fixtures::vault_directory();
        let key = vor_test_fixtures::test_master_key_arc();
        let path = |i: usize| directory.path().join(format!("{i}.db"));
        let mut owner = vor_test_fixtures::owner_vault(&path(0), id, providers[0].fresh_storage());
        let mut members: Vec<Vault> = (1..count)
            .map(|i| {
                vor_test_fixtures::join_vault(
                    &mut owner,
                    vor_core::vault::MemberAccess::ReadWrite,
                    &path(i),
                    providers[i].fresh_storage(),
                    providers[i].fresh_storage(),
                )
            })
            .collect();
        // Every member holds the owner's epoch.
        for member in &mut members {
            vor_test_fixtures::sync(member, &mut owner).unwrap();
        }
        let vaults = std::iter::once(owner).chain(members).collect();
        Self {
            directory,
            key,
            providers,
            vaults,
            id,
        }
    }
    fn tombstone(&mut self, index: usize, name: &str) -> RevisionId {
        self.vaults[index]
            .write(
                &vor_test_fixtures::clock::path(name),
                vor_core::vault::EntryContent::Tombstone,
                &std::collections::BTreeSet::new(),
            )
            .unwrap()
    }
    fn path(&self, index: usize) -> PathBuf {
        self.directory.path().join(format!("{index}.db"))
    }
    fn restart(&mut self, index: usize) {
        // A restarted process has closed the previous engine first.
        drop(self.vaults.remove(index));
        let reopened = Vault::open(
            &self.path(index),
            self.id,
            self.key.clone(),
            self.providers[index].fresh_storage(),
        )
        .unwrap();
        self.vaults.insert(index, reopened);
    }
    /// Devices `a` and `b` as the two ends of a link.
    fn ends(&mut self, a: usize, b: usize) -> Ends<'_> {
        assert_ne!(a, b);
        let (low, high) = self.vaults.split_at_mut(a.max(b));
        let (first, second) = (&mut low[a.min(b)], &mut high[0]);
        if a < b {
            Ends {
                a: first,
                b: second,
            }
        } else {
            Ends {
                a: second,
                b: first,
            }
        }
    }
    /// A connection from `a` to `b`, whichever of them dials.
    fn link(&mut self, a: usize, b: usize) -> Link {
        let [first, second] = self.vaults.get_disjoint_mut([a, b]).unwrap();
        Link::open(first, second).unwrap()
    }
    /// Whether `a` and `b` can complete a handshake at all.
    fn connects(&mut self, a: usize, b: usize) -> bool {
        let [first, second] = self.vaults.get_disjoint_mut([a, b]).unwrap();
        vor_test_fixtures::connect(first, second).is_ok()
    }
    /// Whole sweeps until `a` and `b` finish one at a shared epoch.
    fn sync(&mut self, a: usize, b: usize) {
        let ends = self.ends(a, b);
        vor_test_fixtures::sync(ends.a, ends.b).unwrap();
    }
    fn entries(&self, index: usize) -> Vec<EntryVersion> {
        self.vaults[index]
            .access()
            .unwrap()
            .reveal_all_for_test()
            .unwrap()
    }
}

fn is_query(item: Option<&Item>) -> bool {
    matches!(item, Some(Item::Frame(frame)) if matches!(**frame, PeerFrame::EntryQuery(_)))
}

/// Carry everything in order until both sweeps finish, counting the entry
/// queries `counted` sends.
fn run_counting(
    link: &mut Link,
    ends: &mut Ends<'_>,
    counted: End,
) -> Result<(ExchangeOutcome, usize), PeerError> {
    let mut queries = 0;
    loop {
        let mut moved = false;
        for from in [End::A, End::B] {
            link.poll(ends)?;
            if from == counted && is_query(link.side(from).queue.front()) {
                queries += 1;
            }
            moved |= link.step(ends, from)?;
        }
        if let (Some(outcome), Some(_)) = (link.a.outcome(), link.b.outcome()) {
            return Ok((outcome, queries));
        }
        assert!(moved, "the sweep stopped moving");
    }
}

/// Whether sending `frame` from `from`, and then everything else in order,
/// ends the connection in an error.
fn fails(link: &mut Link, ends: &mut Ends<'_>, from: End, frame: PeerFrame) -> bool {
    link.inject(ends, from, frame)
        .and_then(|()| link.run(ends))
        .is_err()
}

/// How many data frames or fragments wait in `end`'s queue.
fn queued_data(link: &mut Link, end: End) -> usize {
    link.side(end)
        .queue
        .iter()
        .filter(|item| matches!(item, Item::Frame(frame) if matches!(**frame, PeerFrame::Data(_) | PeerFrame::Fragment(_))))
        .count()
}

/// Deliver one whole commit, including transport acknowledgements for its
/// fragments, but withhold the final acknowledgement proving durable ingestion.
fn deliver_commit(link: &mut Link, devices: &mut Devices, epoch: u64) {
    let frame = link
        .intercept(&mut devices.ends(0, 1), End::A, |frame| {
            matches!(
                frame,
                PeerFrame::Data(Payload::MembershipCommit(_))
                    | PeerFrame::Fragment(vor_vault::connection::frame::Fragment::Last(_))
            )
        })
        .unwrap()
        .expect("the owner sends its commit");
    assert_eq!(devices.vaults[1].epoch().get(), epoch);
    link.inject(&mut devices.ends(0, 1), End::A, frame).unwrap();
    assert_eq!(devices.vaults[1].epoch().get(), epoch + 1);
}

fn entry(version: &EntryVersion) -> PeerFrame {
    PeerFrame::Data(Payload::Entry(Box::new(version.sealed().clone())))
}

#[test]
fn queued_removal_and_receipt_use_normal_transfer_after_restart() {
    let mut devices = Devices::new(Seed(8196), 4);
    let removed = devices.vaults[2].device_id().unwrap();
    let request = devices.vaults[1].request_removal(removed).unwrap();
    devices.restart(1);
    let mut link = devices.link(1, 3);
    let sent = link
        .intercept(&mut devices.ends(1, 3), End::A, |frame| {
            matches!(frame, PeerFrame::Data(_))
        })
        .unwrap();
    assert!(sent.is_none(), "requests go only to the authority");

    // The same sweep network adapters run carries the durable queue both ways.
    devices.sync(1, 0);
    devices.sync(1, 0);
    let pending = devices.vaults[0]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap();
    assert_eq!(
        pending.len(),
        1,
        "normal sync must deliver the queued request"
    );
    assert_eq!(
        pending[0].id(),
        vor_crypto::membership::MembershipRequestId::Removal(request)
    );
    devices.restart(0);

    vor_test_fixtures::approve_in(
        &mut devices.vaults[0],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    devices.restart(0);
    devices.sync(0, 3);
    assert!(devices.vaults[3]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());

    devices.sync(0, 1);
    devices.restart(1);
    assert!(
        devices.vaults[1]
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()
            .is_empty(),
        "normal sync must deliver the receipt after membership catch-up"
    );
    assert_eq!(
        devices.vaults[1].epoch().get(),
        devices.vaults[0].epoch().get()
    );
    devices.sync(0, 1);
    assert!(devices.vaults[0]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
}

#[test]
fn removal_commands_recheck_authority_and_retry_one_durable_intent() {
    let mut devices = Devices::new(Seed(8198), 3);
    let owner = devices.vaults[0].device_id().unwrap();
    let target = devices.vaults[2].device_id().unwrap();
    assert!(devices.vaults[1].request_removal(owner).is_err());
    assert!(devices.vaults[1]
        .request_removal(vor_test_fixtures::clock::fixture_device(0))
        .is_err());
    assert!(devices.vaults[1]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    let request = devices.vaults[1].request_removal(target).unwrap();
    devices.restart(1);
    assert_eq!(devices.vaults[1].request_removal(target).unwrap(), request);
    assert_eq!(
        devices.vaults[1]
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()
            .len(),
        1
    );
    assert!(vor_test_fixtures::approve_as_member(
        &mut devices.vaults[1],
        &[vor_vault::approve::Ask::Removal(request)]
    )
    .is_err());
    let before = devices.vaults[0].epoch().get();
    devices.sync(1, 0);
    assert_eq!(devices.vaults[0].epoch().get(), before);
    vor_test_fixtures::approve_in(
        &mut devices.vaults[0],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    devices.restart(0);
    vor_test_fixtures::approve_in(
        &mut devices.vaults[0],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    assert_eq!(devices.vaults[0].epoch().get(), before + 1);
    assert!(devices.vaults[0]
        .membership_view()
        .unwrap()
        .members
        .iter()
        .all(|member| member.device != target));
    devices.sync(0, 1);
    assert!(devices.vaults[1]
        .membership_view()
        .unwrap()
        .pending
        .is_empty());
}

/// A membership request queued while a sweep is exporting replaces the
/// snapshot, so the request travels in the same sweep.
#[test]
fn queued_membership_changes_restart_the_snapshot_within_the_sweep() {
    let mut devices = Devices::new(Seed(8197), 3);
    devices.vaults[1]
        .write(
            &vor_core::vault::EntryPath::new("member".into()).unwrap(),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let removed = devices.vaults[2].device_id().unwrap();
    let mut link = devices.link(1, 0);
    link.poll(&mut devices.ends(1, 0)).unwrap();
    assert!(
        matches!(link.a.queue.front(), Some(Item::Frame(frame))
        if matches!(**frame, PeerFrame::InventorySummary(_))),
        "the export is comparing inventory"
    );
    let request = devices.vaults[1].request_removal(removed).unwrap();
    assert_eq!(
        link.run(&mut devices.ends(1, 0)).unwrap(),
        ExchangeOutcome::Finished
    );
    assert_eq!(
        devices.vaults[0]
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()[0]
            .id(),
        vor_crypto::membership::MembershipRequestId::Removal(request)
    );
    assert_eq!(devices.entries(0).len(), 1);
}

#[test]
fn eight_peers_hold_offline_conflicts_then_catch_up_after_membership_and_restart() {
    let mut devices = Devices::new(Seed(801), 8);
    let first = devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("shared"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"base".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    for index in 1..8 {
        devices.sync(0, index);
    }
    for (index, vault) in devices.vaults.iter_mut().enumerate() {
        vault
            .write(
                &vor_test_fixtures::clock::path("shared"),
                if index == 0 {
                    vor_core::vault::EntryContent::Tombstone
                } else {
                    vor_core::vault::EntryContent::Value(
                        EntryValue::new(vec![
                            u8::try_from(index).expect("fixture device index fits one byte")
                        ])
                        .unwrap(),
                    )
                },
                &[first].into(),
            )
            .unwrap();
    }
    // A removed device's offline state is not implicitly imported after removal.
    let removed = devices.vaults[7].device_id().unwrap();
    vor_test_fixtures::remove(&mut devices.vaults[0], removed);
    for index in 1..7 {
        // Entries the owner holds at its new epoch reach a member only after
        // its commit: the catch-up meeting carries the commit alone.
        let epoch = devices.vaults[index].epoch().get();
        let current = devices.entries(0)[0].clone();
        let mut link = devices.link(0, index);
        assert!(link
            .inject(&mut devices.ends(0, index), End::A, entry(&current))
            .is_err());
        assert_eq!(devices.vaults[index].epoch().get(), epoch);
        devices.restart(index);
        devices.sync(0, index);
        // The owner holds its deletion and every member's version so far.
        assert_eq!(devices.entries(0).len(), index + 1);
    }
    for index in 1..7 {
        devices.sync(0, index);
        devices.restart(index);
        let entries = devices.entries(index);
        assert_eq!(entries.len(), 7);
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.content().value().is_none())
                .count(),
            1
        );
        assert_eq!(
            entries
                .iter()
                .map(EntryVersion::revision)
                .collect::<Vec<_>>(),
            devices
                .entries(0)
                .iter()
                .map(EntryVersion::revision)
                .collect::<Vec<_>>()
        );
    }
    // The removed device meets neither the owner nor a member that applied
    // its removal.
    assert!(!devices.connects(7, 0));
    assert!(!devices.connects(7, 1));
}

/// A local write while a sweep exports replaces its snapshot, so the new
/// entry goes in the same sweep; a write that failed changes nothing and
/// the sweep never restarts for it. A membership commit ends the sweep.
#[test]
fn entry_or_epoch_changes_replace_the_snapshot_but_failed_writes_do_not() {
    let mut devices = Devices::new(Seed(802), 3);
    let revision = devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("key"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let mut link = devices.link(0, 1);
    link.poll(&mut devices.ends(0, 1)).unwrap();
    assert!(devices.vaults[0]
        .write(
            &vor_core::vault::EntryPath::new("key".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new()
        )
        .is_err());
    let (_, queries) = run_counting(&mut link, &mut devices.ends(0, 1), End::A).unwrap();
    assert_eq!(
        queries,
        1 + devices.grants(),
        "a failed write restarted the snapshot"
    );

    let mut link = devices.link(0, 1);
    link.poll(&mut devices.ends(0, 1)).unwrap();
    let written = devices.vaults[0]
        .write(
            &vor_core::vault::EntryPath::new("other".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    run_counting(&mut link, &mut devices.ends(0, 1), End::A).unwrap();
    let held: Vec<_> = devices
        .entries(1)
        .iter()
        .map(EntryVersion::revision)
        .collect();
    assert!(held.contains(&revision) && held.contains(&written));

    devices.vaults[0]
        .write(
            &vor_core::vault::EntryPath::new("key".into()).unwrap(),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![2]).unwrap()),
            &[revision].into(),
        )
        .unwrap();
    let mut link = devices.link(0, 1);
    link.poll(&mut devices.ends(0, 1)).unwrap();
    let target = devices.vaults[2].device_id().unwrap();
    vor_test_fixtures::remove(&mut devices.vaults[0], target);
    assert!(matches!(
        link.run(&mut devices.ends(0, 1)),
        Err(PeerError::MembershipChanged)
    ));
}

#[test]
fn missing_archive_never_reports_success_or_sends_entries_ahead_of_membership() {
    let mut devices = Devices::new(Seed(803), 3);
    let target = devices.vaults[2].device_id().unwrap();
    vor_test_fixtures::remove(&mut devices.vaults[0], target);
    let fault = raw_store(devices.path(0), &devices.key, devices.id).unwrap();
    fault.execute("DELETE FROM membership_commits", []).unwrap();
    devices.restart(0);
    let epoch = devices.vaults[1].epoch().get();
    let ends = devices.ends(0, 1);
    assert!(matches!(
        vor_test_fixtures::sweep(ends.a, ends.b),
        Err(PeerError::Transfer(TransferError::MissingCommit(_)))
    ));
    assert_eq!(devices.vaults[1].epoch().get(), epoch);
}

#[test]
fn failed_generation_persistence_rolls_back_entry_and_never_restarts_the_snapshot() {
    let mut devices = Devices::new(Seed(804), 2);
    devices.vaults[0]
        .write(
            &vor_core::vault::EntryPath::new("base".into()).unwrap(),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![0]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let fault = raw_store(devices.path(0), &devices.key, devices.id).unwrap();
    let mut link = devices.link(0, 1);
    link.poll(&mut devices.ends(0, 1)).unwrap();
    FaultPoint::Generation.arm(&fault).unwrap();
    assert!(devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("key"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .is_err());
    let (_, queries) = run_counting(&mut link, &mut devices.ends(0, 1), End::A).unwrap();
    assert_eq!(queries, 1 + devices.grants());
    devices.restart(0);
    assert_eq!(devices.entries(0).len(), 1);
    FaultPoint::Generation.disarm(&fault).unwrap();
    let mut link = devices.link(0, 1);
    link.poll(&mut devices.ends(0, 1)).unwrap();
    devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("key"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![2]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    link.run(&mut devices.ends(0, 1)).unwrap();
    let delivered = devices.entries(1);
    assert_eq!(delivered.len(), 2);
    assert!(delivered
        .iter()
        .any(|entry| matches!(entry.content(), vor_core::vault::EntryContent::Value(value) if value.as_bytes() == [2])));
}

/// One version of the shared key from each of three devices: a deletion
/// and two values.
fn write_three_choices(devices: &mut Devices) -> std::collections::BTreeSet<RevisionId> {
    let mut original = std::collections::BTreeSet::new();
    for (index, vault) in devices.vaults.iter_mut().enumerate() {
        original.insert(
            vault
                .write(
                    &vor_test_fixtures::clock::path("shared"),
                    if index == 0 {
                        vor_core::vault::EntryContent::Tombstone
                    } else {
                        vor_core::vault::EntryContent::Value(
                            EntryValue::new(vec![
                                u8::try_from(index).expect("fixture device index fits one byte")
                            ])
                            .unwrap(),
                        )
                    },
                    &std::collections::BTreeSet::new(),
                )
                .unwrap(),
        );
    }
    original
}

/// Every device shows the three choices as one conflict, the deletion
/// among them.
fn assert_three_choices(devices: &Devices, original: &std::collections::BTreeSet<RevisionId>) {
    for vault in &devices.vaults {
        let directory = vault.access().unwrap().directory().unwrap();
        assert_eq!(directory.len(), 1);
        assert!(matches!(
            directory[0].versions(),
            vor_vault::directory::Versions::Conflict(_)
        ));
        assert_eq!(&directory[0].revisions(), original);
        assert_eq!(directory[0].versions().shown().count(), 3);
        assert_eq!(
            directory[0]
                .versions()
                .shown()
                .filter(|v| v.kind() == vor_vault::directory::EntryKind::Deleted)
                .count(),
            1
        );
    }
}

/// A stale UI cannot discard a resolution it has not reviewed, and a
/// selection must belong to this entry's current versions.
fn refuses_stale_resolutions(
    vault: &mut Vault,
    original: &std::collections::BTreeSet<RevisionId>,
    resolutions: &std::collections::BTreeSet<RevisionId>,
    keep: RevisionId,
    b: RevisionId,
) {
    assert!(vault
        .resolve(&vor_test_fixtures::clock::path("shared"), b, original)
        .is_err());
    assert!(vault
        .resolve(&vor_test_fixtures::clock::path("shared"), keep, resolutions)
        .is_err());
    assert!(vault
        .resolve(
            &vor_test_fixtures::clock::path("other"),
            b,
            &std::collections::BTreeSet::new()
        )
        .is_err());
}

#[test]
fn concurrent_selections_conflict_until_a_resolution_observes_both() {
    for seed in [901, 902, 903] {
        let mut devices = Devices::new(Seed(seed), 3);
        let original = write_three_choices(&mut devices);
        for source in 1..3 {
            devices.sync(source, 0);
        }
        devices.sync(0, 1);
        let entries = devices.entries(0);
        assert_eq!(entries.len(), 3);
        assert_three_choices(&devices, &original);
        let deletion = entries
            .iter()
            .find(|e| e.content().value().is_none())
            .unwrap()
            .revision();
        let keep = entries
            .iter()
            .find(|e| e.content().value().is_some())
            .unwrap()
            .revision();
        let kept_value = entries
            .iter()
            .find(|e| e.revision() == keep)
            .unwrap()
            .content()
            .value()
            .unwrap()
            .as_bytes()
            .to_vec();
        // Device 2's versions before the resolutions, to be sent again later.
        let delayed = devices.entries(2);
        let a = devices.vaults[0]
            .resolve(
                &vor_test_fixtures::clock::path("shared"),
                deletion,
                &original,
            )
            .unwrap();
        let b = devices.vaults[1]
            .resolve(&vor_test_fixtures::clock::path("shared"), keep, &original)
            .unwrap();
        let resolutions: std::collections::BTreeSet<_> = [a, b].into();
        devices.sync(0, 2);
        devices.sync(1, 2);
        devices.sync(2, 0);
        for index in 0..3 {
            devices.restart(index);
            let entries = devices.entries(index);
            assert_eq!(
                entries
                    .iter()
                    .map(EntryVersion::revision)
                    .collect::<std::collections::BTreeSet<_>>(),
                resolutions
            );
            assert_eq!(
                entries
                    .iter()
                    .filter(|e| e.content().value().is_none())
                    .count(),
                1
            );
        }
        refuses_stale_resolutions(&mut devices.vaults[0], &original, &resolutions, keep, b);
        let reviewed = devices.vaults[0].access().unwrap().directory().unwrap()[0].revisions();
        let final_revision = devices.vaults[0]
            .resolve(&vor_test_fixtures::clock::path("shared"), b, &reviewed)
            .unwrap();
        for target in 1..3 {
            devices.sync(0, target);
        }
        for index in 0..2 {
            // Old versions sent again cannot resurrect the original conflicts.
            let mut link = devices.link(2, index);
            let mut ends = devices.ends(2, index);
            for version in delayed.iter().rev() {
                link.inject(&mut ends, End::A, entry(version)).unwrap();
            }
        }
        for index in 0..3 {
            devices.restart(index);
            let entries = devices.entries(index);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].revision(), final_revision);
            assert_eq!(entries[0].content().value().unwrap().as_bytes(), kept_value);
        }
    }
}

#[test]
fn failed_resolution_preserves_all_choices_for_retry_after_restart() {
    let mut devices = Devices::new(Seed(904), 2);
    let a = devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("shared"),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let b = devices.vaults[1]
        .write(
            &vor_test_fixtures::clock::path("shared"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![42]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    devices.sync(1, 0);
    let reviewed = [a, b].into();
    let fault = raw_store(devices.path(0), &devices.key, devices.id).unwrap();
    FaultPoint::Generation.arm(&fault).unwrap();
    assert!(devices.vaults[0]
        .resolve(&vor_test_fixtures::clock::path("shared"), b, &reviewed)
        .is_err());
    devices.restart(0);
    assert_eq!(
        devices
            .entries(0)
            .iter()
            .map(EntryVersion::revision)
            .collect::<std::collections::BTreeSet<_>>(),
        reviewed
    );
    FaultPoint::Generation.disarm(&fault).unwrap();
    let resolved = devices.vaults[0]
        .resolve(&vor_test_fixtures::clock::path("shared"), b, &reviewed)
        .unwrap();
    devices.sync(0, 1);
    let entries = devices.entries(1);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].revision(), resolved);
    assert_eq!(entries[0].content().value().unwrap().as_bytes(), &[42]);
}

/// Every device edits `base` of the disputed key: the owner deletes it,
/// every other device writes its own value.
fn edit_from_every_device(devices: &mut Devices, base: RevisionId) {
    for (peer, vault) in devices.vaults.iter_mut().enumerate() {
        vault
            .write(
                &vor_test_fixtures::clock::path("disputed"),
                if peer == 0 {
                    vor_core::vault::EntryContent::Tombstone
                } else {
                    vor_core::vault::EntryContent::Value(
                        EntryValue::new(vec![
                            u8::try_from(peer).expect("fixture device index fits one byte")
                        ])
                        .unwrap(),
                    )
                },
                &[base].into(),
            )
            .unwrap();
    }
}

/// The owner's seven-way conflict over the disputed key, a deletion among
/// them, which every remaining peer shows exactly.
fn shared_conflict(devices: &Devices) -> vor_vault::directory::DirectoryEntry {
    use vor_core::vault::Selection;
    let expected = devices.vaults[0]
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .remove(0);
    assert_eq!(expected.selection(), Selection::Conflict);
    assert_eq!(expected.versions().shown().count(), 7);
    assert!(expected
        .versions()
        .shown()
        .any(|v| v.kind() == vor_vault::directory::EntryKind::Deleted));
    for peer in 1..7 {
        let actual = devices.vaults[peer]
            .access()
            .unwrap()
            .directory()
            .unwrap()
            .remove(0);
        assert_eq!(actual, expected);
    }
    expected
}

#[test]
fn group_catchup_recovers_membership_and_preserves_the_conflict_without_synthetic_edits() {
    use vor_core::vault::Selection;
    let mut devices = Devices::new(Seed(818), 8);
    let base = devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("disputed"),
            vor_core::vault::EntryContent::Value(EntryValue::new(b"base".to_vec()).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    for peer in 1..8 {
        devices.sync(0, peer);
    }
    edit_from_every_device(&mut devices, base);
    let removed = devices.vaults[7].device_id().unwrap();
    vor_test_fixtures::remove(&mut devices.vaults[0], removed);
    let current = devices.entries(0)[0].clone();
    let mut link = devices.link(0, 1);
    assert!(
        link.inject(&mut devices.ends(0, 1), End::A, entry(&current))
            .is_err(),
        "future-epoch entries cannot arrive before membership recovery"
    );
    let old_epoch = devices.vaults[1].epoch().get();
    let fault = raw_store(devices.path(1), &devices.key, devices.id).unwrap();
    FaultPoint::CommitArchive.arm(&fault).unwrap();
    {
        let ends = devices.ends(0, 1);
        assert!(vor_test_fixtures::sweep(ends.a, ends.b).is_err());
    }
    assert_eq!(devices.vaults[1].epoch().get(), old_epoch);
    FaultPoint::CommitArchive.disarm(&fault).unwrap();
    drop(fault);
    devices.restart(1);
    for peer in 1..7 {
        devices.sync(0, peer);
    }
    for peer in 1..7 {
        devices.sync(0, peer);
        devices.restart(peer);
    }
    let expected = shared_conflict(&devices);
    // Repeated delivery must not author fresh revisions or lose alternatives.
    for peer in (1..7).rev() {
        devices.sync(peer, 0);
    }
    assert_eq!(
        devices.vaults[0].access().unwrap().directory().unwrap()[0],
        expected
    );
    // Two resolutions that each observed the full set remain concurrent.
    let first = devices.vaults[1]
        .write(
            &vor_test_fixtures::clock::path("disputed"),
            vor_core::vault::EntryContent::Tombstone,
            &expected.revisions(),
        )
        .unwrap();
    let second = devices.vaults[2]
        .write(
            &vor_test_fixtures::clock::path("disputed"),
            vor_core::vault::EntryContent::Value(
                EntryValue::new(b"offline edit".to_vec()).unwrap(),
            ),
            &expected.revisions(),
        )
        .unwrap();
    devices.sync(1, 0);
    devices.sync(2, 0);
    let concurrent = devices.vaults[0]
        .access()
        .unwrap()
        .directory()
        .unwrap()
        .remove(0);
    assert_eq!(concurrent.selection(), Selection::Conflict);
    assert_eq!(concurrent.revisions(), [first, second].into());
    // A resolution that observed both supersedes exactly that set.
    let resolved = devices.vaults[0]
        .resolve(
            &vor_test_fixtures::clock::path("disputed"),
            second,
            &concurrent.revisions(),
        )
        .unwrap();
    assert_eq!(
        devices.vaults[0].access().unwrap().directory().unwrap()[0].selection(),
        Selection::Single(resolved)
    );
}

/// Carry frames until `end`'s next frame is an entry availability answer,
/// then take it out unsent.
fn intercept_answer(link: &mut Link, ends: &mut Ends<'_>, end: End) -> EntryAvailability {
    let Some(PeerFrame::EntryAvailability(answer)) = link
        .intercept(ends, end, |frame| {
            matches!(frame, PeerFrame::EntryAvailability(_))
        })
        .unwrap()
    else {
        panic!("expected an availability answer");
    };
    answer
}

#[test]
fn inventory_answers_bind_presence_query_connection_and_current_authorization() {
    let mut devices = Devices::new(Seed(8202), 3);
    for name in ["secret", "second"] {
        devices.vaults[0]
            .write(
                &vor_core::vault::EntryPath::new(name.into()).unwrap(),
                vor_core::vault::EntryContent::Value(EntryValue::new(vec![7]).unwrap()),
                &std::collections::BTreeSet::new(),
            )
            .unwrap();
    }
    // A correctly encoded but unauthenticated presence claim.
    let mut link = devices.link(0, 1);
    let answer = intercept_answer(&mut link, &mut devices.ends(0, 1), End::B);
    let mut tampered = borsh::to_vec(&answer).unwrap();
    tampered[0] ^= 1;
    let tampered: EntryAvailability = borsh::from_slice(&tampered).unwrap();
    assert!(fails(
        &mut link,
        &mut devices.ends(0, 1),
        End::B,
        PeerFrame::EntryAvailability(tampered)
    ));

    // An answer from another connection.
    let mut first = devices.link(0, 1);
    let crossing = intercept_answer(&mut first, &mut devices.ends(0, 1), End::B);
    let mut second = devices.link(0, 1);
    intercept_answer(&mut second, &mut devices.ends(0, 1), End::B);
    assert!(
        fails(
            &mut second,
            &mut devices.ends(0, 1),
            End::B,
            PeerFrame::EntryAvailability(crossing)
        ),
        "answer crossed connection bindings"
    );

    // Answers swapped between the two encrypted queries of one window.
    let mut link = devices.link(0, 1);
    let first_answer = intercept_answer(&mut link, &mut devices.ends(0, 1), End::B);
    let second_answer = intercept_answer(&mut link, &mut devices.ends(0, 1), End::B);
    link.inject(
        &mut devices.ends(0, 1),
        End::B,
        PeerFrame::EntryAvailability(second_answer),
    )
    .unwrap();
    assert!(
        fails(
            &mut link,
            &mut devices.ends(0, 1),
            End::B,
            PeerFrame::EntryAvailability(first_answer)
        ),
        "answer crossed encrypted queries"
    );

    // Delivered once, an entry is present at the next sweep.
    devices.sync(0, 1);
    assert_eq!(devices.entries(1).len(), 2);
    devices.restart(1);
    let mut link = devices.link(0, 1);
    let body = link
        .intercept(&mut devices.ends(0, 1), End::A, |frame| {
            matches!(frame, PeerFrame::Data(_))
        })
        .unwrap();
    assert!(body.is_none(), "a present entry was sent again");

    // Make the inventories differ so the per-entry query path runs, then
    // change state again after its answer was issued.
    devices.tombstone(0, "before query");
    let mut link = devices.link(0, 1);
    let answer = intercept_answer(&mut link, &mut devices.ends(0, 1), End::B);
    devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("another"),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    link.inject(
        &mut devices.ends(0, 1),
        End::B,
        PeerFrame::EntryAvailability(answer),
    )
    .unwrap();
    link.run(&mut devices.ends(0, 1)).unwrap();
    assert_eq!(devices.entries(1).len(), 4);

    // A removal between query and answer releases no body.
    devices.vaults[0]
        .write(
            &vor_core::vault::EntryPath::new("late".into()).unwrap(),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let mut link = devices.link(0, 1);
    let answer = intercept_answer(&mut link, &mut devices.ends(0, 1), End::B);
    let removed = devices.vaults[1].device_id().unwrap();
    vor_test_fixtures::remove(&mut devices.vaults[0], removed);
    assert!(fails(
        &mut link,
        &mut devices.ends(0, 1),
        End::B,
        PeerFrame::EntryAvailability(answer)
    ));
    assert_eq!(devices.entries(1).len(), 4, "a removed member got a body");
}

/// Acknowledged progress of a severed sweep resumes on the next connection
/// while the snapshot is unchanged; a finished sweep, a changed snapshot or
/// a membership change discards it.
#[test]
fn resume_hints_recheck_snapshot_and_authorization_and_clear_after_completion() {
    let mut devices = Devices::new(Seed(8213), 3);
    let revision = devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("first"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![1]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    // The body is delivered and acknowledged, then the connection drops
    // just before the owner ends its export.
    let mut link = devices.link(0, 1);
    let end = link
        .intercept(&mut devices.ends(0, 1), End::A, |frame| {
            matches!(frame, PeerFrame::End { .. })
        })
        .unwrap();
    assert!(end.is_some());
    assert_eq!(devices.entries(1).len(), 1);
    // The next sweep resumes past the acknowledged entry.
    let mut link = devices.link(0, 1);
    let (outcome, queries) = run_counting(&mut link, &mut devices.ends(0, 1), End::A).unwrap();
    assert_eq!((outcome, queries), (ExchangeOutcome::Finished, 0));
    // A finished sweep discards the hint: a fresh summary must be exchanged.
    // Equal state then skips individual queries.
    let mut link = devices.link(0, 1);
    let summary = link
        .intercept(&mut devices.ends(0, 1), End::A, |frame| {
            matches!(frame, PeerFrame::InventorySummary(_))
        })
        .unwrap()
        .expect("fresh summary");
    link.inject(&mut devices.ends(0, 1), End::A, summary)
        .unwrap();
    let (_, queries) = run_counting(&mut link, &mut devices.ends(0, 1), End::A).unwrap();
    assert_eq!(queries, 0);
    // A hint from a snapshot that changed since is discarded.
    let mut link = devices.link(0, 1);
    link.intercept(&mut devices.ends(0, 1), End::A, |frame| {
        matches!(frame, PeerFrame::End { .. })
    })
    .unwrap();
    devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("first"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![2]).unwrap()),
            &[revision].into(),
        )
        .unwrap();
    let mut link = devices.link(0, 1);
    let (_, queries) = run_counting(&mut link, &mut devices.ends(0, 1), End::A).unwrap();
    // Both kept versions are offered again: the edit and the version it
    // replaced, which stays in the history, with every key grant.
    assert_eq!(queries, 2 + devices.grants());
    // A removed member keeps no hint and gets no connection.
    let mut link = devices.link(0, 1);
    link.intercept(&mut devices.ends(0, 1), End::A, |frame| {
        matches!(frame, PeerFrame::End { .. })
    })
    .unwrap();
    let removed = devices.vaults[1].device_id().unwrap();
    vor_test_fixtures::remove(&mut devices.vaults[0], removed);
    assert!(!devices.connects(0, 1));
}

/// A peer relays entries other members wrote, each under its author's
/// signature, but a commit reaches a member only from the authority, in a
/// catch-up meeting: the authority's commit relayed by a member is refused.
#[test]
fn a_member_relays_entries_and_only_the_authority_brings_commits() {
    let mut devices = Devices::new(Seed(8214), 3);
    let revision = devices.vaults[2]
        .write(
            &vor_test_fixtures::clock::path("relayed"),
            vor_core::vault::EntryContent::Value(EntryValue::new(vec![2]).unwrap()),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    let version = devices.entries(2)[0].clone();
    let mut link = devices.link(0, 1);
    link.inject(&mut devices.ends(0, 1), End::A, entry(&version))
        .unwrap();
    assert!(devices.vaults[1].access().unwrap().reveal(revision).is_ok());
    let removed = devices.vaults[2].device_id().unwrap();
    vor_test_fixtures::remove(&mut devices.vaults[0], removed);
    let encoded: Vec<u8> =
        vor_test_fixtures::faults::raw_store(devices.path(0), &devices.key, devices.id)
            .unwrap()
            .query_row(
                "SELECT encoded FROM membership_commits WHERE epoch = ?",
                [devices.vaults[0].epoch().get()],
                |row| row.get(0),
            )
            .unwrap();
    let commit: vor_crypto::MembershipCommit = borsh::from_slice(&encoded).unwrap();
    let mut link = devices.link(2, 1);
    assert!(link
        .inject(
            &mut devices.ends(2, 1),
            End::A,
            PeerFrame::Data(Payload::MembershipCommit(commit))
        )
        .is_err());
    assert_ne!(
        devices.vaults[1].epoch().get(),
        devices.vaults[0].epoch().get()
    );
    // The authority itself brings the member across in a catch-up meeting.
    devices.sync(0, 1);
    assert_eq!(
        devices.vaults[1].epoch().get(),
        devices.vaults[0].epoch().get()
    );
}

/// Two removals leave member 1 two commits behind the owner.
fn two_commits_behind(seed: Seed) -> (Devices, u64) {
    let mut devices = Devices::new(seed, 4);
    for removed in [3, 2] {
        let device = devices.vaults[removed].device_id().unwrap();
        vor_test_fixtures::remove(&mut devices.vaults[0], device);
    }
    let start = devices.vaults[1].epoch().get();
    (devices, start)
}

fn floor(vaults: &[Vault]) -> u64 {
    vaults[0].access().unwrap().lagging_members().unwrap()[0]
        .floor
        .get()
}

/// The owner sends a lagging member the commit out of the epoch the member
/// last proved and nothing past it: a member that durably applied a commit
/// whose acknowledgement was lost is never more than one commit ahead of
/// the owner's record.
#[test]
fn the_owner_never_sends_a_commit_past_an_unproved_epoch() {
    use vor_crypto::connection::{Behind, Meeting};
    let (mut devices, start) = two_commits_behind(Seed(8220));
    assert_eq!(devices.vaults[0].epoch().get(), start + 2);
    let mut link = devices.link(0, 1);
    assert_eq!(link.a.meeting(), Meeting::CatchUp(Behind::Peer));
    for epoch in [start, start + 1] {
        deliver_commit(&mut link, &mut devices, epoch);
        // Until the member proves it applied this commit, nothing further.
        assert_eq!(queued_data(&mut link, End::A), 0);
        while !matches!(link.b.queue.front(), Some(Item::Frame(frame)) if matches!(**frame, PeerFrame::Progress(_)))
        {
            assert!(link.step(&mut devices.ends(0, 1), End::B).unwrap());
        }
        assert!(link.step(&mut devices.ends(0, 1), End::B).unwrap());
    }
    assert_eq!(
        link.run(&mut devices.ends(0, 1)).unwrap(),
        ExchangeOutcome::Retry
    );
    assert!(devices.vaults[0]
        .access()
        .unwrap()
        .lagging_members()
        .unwrap()
        .is_empty());
}

/// A member that durably applied a commit whose acknowledgement was lost
/// meets the owner again at its new epoch. Its hello carries that epoch's
/// membership fingerprint, which only a device holding the epoch can
/// compute: that proves the commit, so the owner records it on admission and
/// sends the next commit.
#[test]
fn a_lost_acknowledgement_is_recovered_from_the_fingerprint_of_the_new_epoch() {
    let (mut devices, start) = two_commits_behind(Seed(8221));
    let mut link = devices.link(0, 1);
    deliver_commit(&mut link, &mut devices, start);
    // The acknowledgement is lost with the connection.
    drop(link);
    assert_eq!(floor(&devices.vaults), start);
    let mut link = devices.link(0, 1);
    assert_eq!(floor(&devices.vaults), start + 1);
    deliver_commit(&mut link, &mut devices, start + 1);
}

/// A hello that claims a later epoch without that epoch's fingerprint proves
/// nothing: the floor stays where acknowledged commits put it.
#[test]
fn a_claimed_epoch_without_its_fingerprint_proves_nothing() {
    let (mut devices, start) = two_commits_behind(Seed(8222));
    let member = &devices.vaults[1];
    let session = vor_test_fixtures::faults::stored_session(
        devices.path(1),
        &devices.key,
        devices.id,
        devices.providers[1].fresh_storage(),
    )
    .unwrap();
    let mut hello: serde_json::Value = serde_json::from_slice(
        &session
            .member_hello(&vor_crypto::connection::HelloEvidence::new(None, None))
            .unwrap(),
    )
    .unwrap();
    hello["epoch"] = serde_json::json!(start + 1);
    let forged = serde_json::to_vec(&hello).unwrap();
    let secrets = vor_crypto::device::DeviceSecrets::derive(
        &devices.key,
        devices.id,
        member.device_id().unwrap(),
    );
    let owner = member
        .access()
        .unwrap()
        .dial_candidates(devices.vaults[0].device_id().unwrap())
        .unwrap()[0]
        .clone();
    let (first, _) = vor_crypto::noise::initiate(
        secrets.noise(),
        owner.noise(),
        owner.responder(),
        &forged,
        [3; 32],
    )
    .unwrap();
    let generation = devices.vaults[0]
        .access()
        .unwrap()
        .address_generation()
        .unwrap();
    assert!(
        devices.vaults[0]
            .respond(
                &first,
                vor_vault::plan::Served::Generation(generation),
                vor_test_fixtures::unpaced_moment()
            )
            .is_ok(),
        "a member behind the owner meets it to catch up"
    );
    assert_eq!(floor(&devices.vaults), start);
}

fn device(devices: &Devices, index: usize) -> vor_ids::DeviceKey {
    devices.vaults[index].device_id().unwrap()
}

/// A finished exchange is recorded on both sides for the peer it met, and
/// tells everyone waiting for the next one. A mark taken afterwards sees
/// nothing until a later exchange finishes.
#[test]
fn a_finished_exchange_is_recorded_for_its_peer_on_both_sides() {
    use futures::FutureExt;
    let mut devices = Devices::new(Seed(8230), 2);
    let (owner, member) = (device(&devices, 0), device(&devices, 1));
    let marks = [
        devices.vaults[0].exchange_mark(),
        devices.vaults[1].exchange_mark(),
    ];
    let notice = devices.vaults[0].next_finished_exchange();
    let mut early = Box::pin(notice.arrived());
    assert!((&mut early).now_or_never().is_none());
    let mut link = devices.link(0, 1);
    assert_eq!(
        link.run(&mut devices.ends(0, 1)).unwrap(),
        ExchangeOutcome::Finished
    );
    assert!(early.now_or_never().is_some());
    assert!(devices.vaults[0].finished_since(member, marks[0]));
    assert!(devices.vaults[1].finished_since(owner, marks[1]));
    assert!(!devices.vaults[0].finished_since(owner, marks[0]));
    let later = devices.vaults[0].exchange_mark();
    assert!(!devices.vaults[0].finished_since(member, later));
    let mut link = devices.link(1, 0);
    assert_eq!(
        link.run(&mut devices.ends(1, 0)).unwrap(),
        ExchangeOutcome::Finished
    );
    assert!(devices.vaults[0].finished_since(member, later));
}

/// A meeting that only carries membership ends in Retry, and records no
/// finished exchange on either side.
#[test]
fn a_retried_exchange_records_nothing() {
    let (mut devices, _) = two_commits_behind(Seed(8231));
    let (owner, member) = (device(&devices, 0), device(&devices, 1));
    let marks = [
        devices.vaults[0].exchange_mark(),
        devices.vaults[1].exchange_mark(),
    ];
    let mut link = devices.link(0, 1);
    assert_eq!(
        link.run(&mut devices.ends(0, 1)).unwrap(),
        ExchangeOutcome::Retry
    );
    assert!(!devices.vaults[0].finished_since(member, marks[0]));
    assert!(!devices.vaults[1].finished_since(owner, marks[1]));
}

/// An exchange that stops midway records nothing, and a restarted engine
/// starts with no finished exchanges.
#[test]
fn an_unfinished_exchange_or_a_restart_records_nothing() {
    let mut devices = Devices::new(Seed(8232), 2);
    let (owner, member) = (device(&devices, 0), device(&devices, 1));
    let marks = [
        devices.vaults[0].exchange_mark(),
        devices.vaults[1].exchange_mark(),
    ];
    let mut link = devices.link(0, 1);
    link.poll(&mut devices.ends(0, 1)).unwrap();
    assert!(link.step(&mut devices.ends(0, 1), End::A).unwrap());
    assert!(link.step(&mut devices.ends(0, 1), End::B).unwrap());
    drop(link);
    assert!(!devices.vaults[0].finished_since(member, marks[0]));
    assert!(!devices.vaults[1].finished_since(owner, marks[1]));

    devices.sync(0, 1);
    assert!(devices.vaults[0].finished_since(member, marks[0]));
    devices.restart(0);
    let reopened = devices.vaults[0].exchange_mark();
    assert!(!devices.vaults[0].finished_since(member, reopened));
}

fn intercept_inventory_agreement(
    link: &mut Link,
    ends: &mut Ends<'_>,
    end: End,
) -> vor_vault::connection::InventoryAgreement {
    let Some(PeerFrame::InventoryAgreement(answer)) = link
        .intercept(ends, end, |frame| {
            matches!(frame, PeerFrame::InventoryAgreement(_))
        })
        .unwrap()
    else {
        panic!("expected an inventory agreement");
    };
    answer
}

/// Seeded, real-engine exchange simulation: decoded claims cannot skip data
/// without a proof for this exact connection and unchanged local snapshot.
#[test]
fn inventory_summary_claims_cannot_cross_connections_or_skip_new_state() {
    let mut devices = Devices::new(Seed(8802), 3);
    devices.restart(0);
    devices.restart(1);
    let mut first = devices.link(0, 1);
    let answer = intercept_inventory_agreement(&mut first, &mut devices.ends(0, 1), End::B);
    let mut tampered = borsh::to_vec(&answer).unwrap();
    tampered[0] ^= 1;
    assert!(fails(
        &mut first,
        &mut devices.ends(0, 1),
        End::B,
        PeerFrame::InventoryAgreement(borsh::from_slice(&tampered).unwrap()),
    ));

    let mut first = devices.link(0, 1);
    let crossing = intercept_inventory_agreement(&mut first, &mut devices.ends(0, 1), End::B);
    let mut second = devices.link(0, 1);
    intercept_inventory_agreement(&mut second, &mut devices.ends(0, 1), End::B);
    assert!(fails(
        &mut second,
        &mut devices.ends(0, 1),
        End::B,
        PeerFrame::InventoryAgreement(crossing),
    ));

    let mut link = devices.link(0, 1);
    let answer = intercept_inventory_agreement(&mut link, &mut devices.ends(0, 1), End::B);
    let revision = devices.vaults[0]
        .write(
            &vor_test_fixtures::clock::path("new deletion"),
            vor_core::vault::EntryContent::Tombstone,
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
    link.inject(
        &mut devices.ends(0, 1),
        End::B,
        PeerFrame::InventoryAgreement(answer),
    )
    .unwrap();
    link.run(&mut devices.ends(0, 1)).unwrap();
    assert!(devices
        .entries(1)
        .iter()
        .any(|entry| entry.revision() == revision));

    devices.restart(0);
    devices.restart(1);
    let mut link = devices.link(0, 1);
    let answer = intercept_inventory_agreement(&mut link, &mut devices.ends(0, 1), End::B);
    let removed = devices.vaults[1].device_id().unwrap();
    vor_test_fixtures::remove(&mut devices.vaults[0], removed);
    assert!(fails(
        &mut link,
        &mut devices.ends(0, 1),
        End::B,
        PeerFrame::InventoryAgreement(answer),
    ));
}

/// Dropping an exchange after its payload arrives must preserve evidence of
/// receipt, without turning either endpoint into a completed sync.
#[test]
fn interrupted_exchange_distinguishes_received_changes_from_completion() {
    let mut devices = Devices::new(Seed(8811), 3);
    let peer = devices.vaults[0].device_id().unwrap();
    let other = devices.vaults[2].device_id().unwrap();
    let mark = devices.vaults[1].exchange_mark();
    devices.tombstone(1, "local-only");
    assert!(devices.vaults[1].received_since(peer, mark).is_none());
    devices.tombstone(0, "incoming");
    let version = devices
        .entries(0)
        .into_iter()
        .find(|v| v.name().as_str() == "incoming")
        .unwrap();
    let mut link = devices.link(0, 1);
    link.inject(&mut devices.ends(0, 1), End::A, entry(&version))
        .unwrap();
    drop(link);
    assert!(devices.vaults[1].received_since(peer, mark).is_some());
    assert!(devices.vaults[1].received_since(other, mark).is_none());
    assert!(!devices.vaults[1].finished_since(peer, mark));
    let duplicate_mark = devices.vaults[1].exchange_mark();
    let mut link = devices.link(0, 1);
    link.inject(&mut devices.ends(0, 1), End::A, entry(&version))
        .unwrap();
    drop(link);
    assert!(devices.vaults[1]
        .received_since(peer, duplicate_mark)
        .is_none());
    devices.restart(1);
    let reopened = devices.vaults[1].exchange_mark();
    assert!(devices.vaults[1].received_since(peer, reopened).is_none());
    assert!(devices
        .entries(1)
        .iter()
        .any(|v| v.revision() == version.revision()));
}
