//! Removal requests that can no longer apply reach a durable rejection, so the
//! authority's queue and each requester's queue drain without a transition.
use std::{path::PathBuf, sync::Arc};
use vor_crypto::membership::{RejectionReason, RemovalId};
use vor_ids::GroupId;
use vor_keys::MasterKey;
use vor_test_fixtures::faults::{raw_store, FaultPoint};
use vor_test_fixtures::link::{copy, End, Ends, Link};
use vor_test_fixtures::{group, test_master_key_arc, vault_group};
use vor_vault::{
    connection::{PeerError, PeerFrame},
    Vault,
};

/// Why `vault`, the authority, declined removal `request`.
fn rejection(vault: &Vault, request: RemovalId) -> RejectionReason {
    vault
        .membership_view()
        .unwrap()
        .declined
        .iter()
        .find(|declined| declined.id == request)
        .expect("a declined removal")
        .reason
}

struct World {
    _directory: vor_test_fixtures::TemporaryStorageDir,
    key: Arc<MasterKey>,
    id: GroupId,
    paths: Vec<PathBuf>,
    vaults: Vec<Vault>,
    seed: u64,
    restarts: u32,
}

const OWNER: usize = 0;
const REQUESTER: usize = 1;
const TARGET: usize = 2;

impl World {
    fn new(seed: u8) -> Self {
        let directory = vor_test_fixtures::vault_directory();
        let key = test_master_key_arc();
        let id = group(seed);
        let vaults = vault_group(
            directory.path(),
            id,
            4,
            u64::from(seed),
            &vor_test_fixtures::clock(),
        );
        // Where `vault_group` keeps each device's vault.
        let paths = (0..vaults.len())
            .map(|index| directory.path().join(format!("{index}.db")))
            .collect();
        Self {
            _directory: directory,
            key,
            id,
            paths,
            vaults,
            seed: u64::from(seed),
            restarts: 0,
        }
    }

    fn device(&self, slot: usize) -> vor_ids::DeviceKey {
        self.vaults[slot].device_id().unwrap()
    }

    /// `slot` and the owner, borrowed together.
    fn with_owner(&mut self, slot: usize) -> (&mut Vault, &mut Vault) {
        assert_ne!(slot, OWNER);
        let (owner, rest) = self.vaults.split_at_mut(slot);
        (&mut rest[0], &mut owner[OWNER])
    }

    /// `slot` and the owner sweep until a sweep finishes.
    fn sync(&mut self, slot: usize) -> Result<(), PeerError> {
        let (member, owner) = self.with_owner(slot);
        vor_test_fixtures::sync(member, owner)
    }

    /// The owner's catch-up meeting with `slot`, which carries commits only.
    fn catch_up(&mut self, slot: usize) {
        let (member, owner) = self.with_owner(slot);
        vor_test_fixtures::catch_up(member, owner);
    }

    /// The requester's removal intent, delivered to the authority's queue.
    fn propose_removal(&mut self, requester: usize, target: usize) -> RemovalId {
        let target = self.device(target);
        let request = self.vaults[requester].request_removal(target).unwrap();
        self.sync(requester).unwrap();
        request
    }

    /// The owner removes `target` directly, and `slot` catches up.
    fn owner_removes(&mut self, target: usize, catch_up: &[usize]) {
        let target = self.device(target);
        vor_test_fixtures::remove(&mut self.vaults[OWNER], target);
        for slot in catch_up {
            self.catch_up(*slot);
        }
    }

    fn fault(&self, slot: usize) -> rusqlite::Connection {
        raw_store(&self.paths[slot], &self.key, self.id).unwrap()
    }

    fn restart(&mut self, slot: usize) {
        drop(self.vaults.remove(slot));
        let vault = self.reopen(slot);
        self.vaults.insert(slot, vault);
    }

    /// Open `slot`'s closed database as a new process would, with entropy of
    /// its own.
    fn reopen(&mut self, slot: usize) -> Vault {
        self.restarts += 1;
        let provider = vor_test_fixtures::provider(
            self.seed,
            &format!("restart-{}", self.restarts),
            &vor_test_fixtures::clock(),
        );
        Vault::open(&self.paths[slot], self.id, self.key.clone(), provider).unwrap()
    }

    /// Copy `slot`'s closed database from `from` to `to`, then reopen it.
    fn copy_closed(&mut self, slot: usize, from: &std::path::Path, to: &std::path::Path) {
        drop(self.vaults.remove(slot));
        std::fs::copy(from, to).unwrap();
        let vault = self.reopen(slot);
        self.vaults.insert(slot, vault);
    }
}

#[test]
fn duplicate_removal_of_an_already_removed_target_drains_both_queues() {
    let mut world = World::new(61);
    let request = world.propose_removal(REQUESTER, TARGET);
    world.owner_removes(TARGET, &[]);
    let epoch = world.vaults[OWNER].epoch();

    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    assert_eq!(
        rejection(&world.vaults[OWNER], request),
        RejectionReason::TargetNotMember
    );
    assert!(world.vaults[OWNER]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    assert_eq!(
        world.vaults[OWNER].epoch(),
        epoch,
        "a rejection is no transition"
    );
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    assert_eq!(
        world.vaults[OWNER]
            .membership_view()
            .unwrap()
            .declined
            .len(),
        1
    );

    // The requester accepts the rejection only after it has observed the epoch
    // that made it true, so its roster agrees with the outcome it displays:
    // receipts travel only between peers at one epoch, and the meeting that
    // brings the requester across carries nothing else.
    world.catch_up(REQUESTER);
    assert_eq!(
        world.vaults[REQUESTER]
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()
            .len(),
        1
    );
    // The owner's receipt arrives twice inside one connection.
    let (requester, owner) = world.with_owner(REQUESTER);
    let mut link = Link::open(requester, owner).unwrap();
    let mut ends = Ends {
        a: requester,
        b: owner,
    };
    let receipt = link
        .intercept(&mut ends, End::B, |frame| {
            matches!(frame, PeerFrame::Data(_))
        })
        .unwrap()
        .unwrap();
    link.inject(&mut ends, End::B, copy(&receipt)).unwrap();
    link.inject(&mut ends, End::B, receipt).unwrap();
    assert!(world.vaults[REQUESTER]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    world.restart(REQUESTER);
    let view = world.vaults[REQUESTER].membership_view().unwrap();
    assert!(view.pending.is_empty());
    assert_eq!(view.declined.len(), 1);
    assert_eq!(view.declined[0].id, request);
    assert_eq!(view.declined[0].device, world.device(TARGET));
    assert_eq!(view.declined[0].reason, RejectionReason::TargetNotMember);
    // Other members see only their own outcomes; the authority sees every one.
    assert!(world.vaults[3]
        .membership_view()
        .unwrap()
        .declined
        .is_empty());
    assert_eq!(
        world.vaults[OWNER]
            .membership_view()
            .unwrap()
            .declined
            .len(),
        1
    );
}

#[test]
fn approving_a_stranded_removal_through_the_ui_path_declines_it() {
    let mut world = World::new(64);
    let target = world.device(TARGET);
    let request = world.vaults[REQUESTER].request_removal(target).unwrap();
    world.sync(REQUESTER).unwrap();
    world.owner_removes(TARGET, &[]);
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    let view = world.vaults[OWNER].membership_view().unwrap();
    assert!(view.pending.is_empty());
    assert_eq!(view.declined[0].id, request);
}

#[test]
fn removal_requested_by_a_removed_member_drains_at_the_authority() {
    let mut world = World::new(62);
    let request = world.propose_removal(REQUESTER, TARGET);
    world.owner_removes(REQUESTER, &[TARGET]);
    let epoch = world.vaults[OWNER].epoch();

    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    assert_eq!(
        rejection(&world.vaults[OWNER], request),
        RejectionReason::RequesterNotMember
    );
    assert_eq!(world.vaults[OWNER].epoch(), epoch);
    assert!(world.vaults[OWNER]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    let members: Vec<_> = world.vaults[OWNER]
        .membership_view()
        .unwrap()
        .members
        .iter()
        .map(|member| member.device)
        .collect();
    assert!(members.contains(&world.device(TARGET)));
}

#[test]
fn rejection_write_failure_leaves_the_request_pending_for_an_identical_retry() {
    let mut world = World::new(63);
    let request = world.propose_removal(REQUESTER, TARGET);
    // The owner declines a stranded request the next time it acts on its
    // approvals: nothing acts before the fault is armed.
    world.owner_removes(TARGET, &[]);
    let fault = world.fault(OWNER);
    FaultPoint::RequestReceipt.arm(&fault).unwrap();
    assert!(vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)]
    )
    .is_err());
    assert_eq!(
        world.vaults[OWNER]
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()
            .len(),
        1
    );
    world.restart(OWNER);
    assert_eq!(
        world.vaults[OWNER]
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()
            .len(),
        1
    );
    FaultPoint::RequestReceipt.disarm(&fault).unwrap();

    let epoch = world.vaults[OWNER].epoch();
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    assert_eq!(
        rejection(&world.vaults[OWNER], request),
        RejectionReason::TargetNotMember
    );
    world.restart(OWNER);
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(request)],
    )
    .unwrap();
    assert_eq!(world.vaults[OWNER].epoch(), epoch);
    assert!(world.vaults[OWNER]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());

    // The requester's own durable write can fail and be retried the same way.
    let fault = world.fault(REQUESTER);
    FaultPoint::RequestReceipt.arm(&fault).unwrap();
    assert!(world.sync(REQUESTER).is_err());
    assert_eq!(
        world.vaults[REQUESTER]
            .access()
            .unwrap()
            .pending_membership()
            .unwrap()
            .len(),
        1
    );
    FaultPoint::RequestReceipt.disarm(&fault).unwrap();
    world.sync(REQUESTER).unwrap();
    assert!(world.vaults[REQUESTER]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
}

/// No member asks for the membership authority's removal; a crafted request
/// to remove it is declined by the authority (see `readonly.rs`).
#[test]
fn a_member_cannot_request_the_committers_removal() {
    let mut world = World::new(66);
    let owner = world.device(OWNER);
    let epoch = world.vaults[OWNER].epoch();
    assert!(world.vaults[REQUESTER].request_removal(owner).is_err());
    assert!(world.vaults[REQUESTER]
        .access()
        .unwrap()
        .pending_membership()
        .unwrap()
        .is_empty());
    assert_eq!(world.vaults[OWNER].epoch(), epoch);
}

#[test]
fn a_member_restored_from_backup_accepts_receipts_for_requests_it_no_longer_has() {
    let mut world = World::new(67);
    let path = world.paths[REQUESTER].clone();
    let backup = path.with_extension("backup");
    world.copy_closed(REQUESTER, &path, &backup);
    let target = world.device(TARGET);

    let applied = world.propose_removal(REQUESTER, 3);
    let declined = world.propose_removal(REQUESTER, TARGET);
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(applied)],
    )
    .unwrap();
    world.owner_removes(TARGET, &[]);
    vor_test_fixtures::approve_in(
        &mut world.vaults[OWNER],
        &[vor_vault::approve::Ask::Removal(declined)],
    )
    .unwrap();

    world.copy_closed(REQUESTER, &backup, &path);
    // Catch-up, then both receipts; then both again.
    world.sync(REQUESTER).unwrap();
    world.sync(REQUESTER).unwrap();
    let view = world.vaults[REQUESTER].membership_view().unwrap();
    assert!(view.pending.is_empty());
    assert_eq!(view.declined.len(), 1);
    assert_eq!(view.declined[0].id, declined);
    assert_eq!(view.declined[0].device, target);
    assert_eq!(view.declined[0].reason, RejectionReason::TargetNotMember);
}
