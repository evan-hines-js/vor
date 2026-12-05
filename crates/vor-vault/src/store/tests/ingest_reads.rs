//! Ingest reads only what its decision needs: a merge decodes no stored
//! version, a local write decodes only the key's current versions, and the
//! stored supersession it decides by always matches the full projection.
use crate::store::vault::{EntryStore, Merged, DECODED};
use rand::RngExt;
use std::collections::{BTreeMap, BTreeSet};
use vor_core::{
    prune::PruneRecord,
    vault::{
        Arrival, Ending, EntryContent, EntryPath, EntryValue, EntryVersion, Pruned, PrunedVersion,
        RevisionId, SecretVersion, VaultView,
    },
    version::{DeviceSigner, WriteSequence},
};
use vor_ids::DeviceKey;
use vor_test_fixtures::{clock_signer, group, test_master_key};

fn key() -> EntryPath {
    vor_test_fixtures::clock::path("k")
}

/// `writer`'s version replacing `reviewed`, after it last wrote at `written`.
fn version(
    writer: &DeviceSigner<'_>,
    reviewed: &[&EntryVersion],
    written: u64,
    byte: u8,
) -> EntryVersion {
    let clock = vor_test_fixtures::clock::next(
        writer,
        &key(),
        reviewed.iter().copied(),
        WriteSequence::new(written),
    )
    .unwrap();
    vor_test_fixtures::clock::seal(
        clock,
        EntryContent::Value(EntryValue::new(vec![byte]).unwrap()),
        vor_core::time::UnixSeconds::EPOCH,
    )
    .unwrap()
}

fn merge(store: &mut EntryStore, entry: &EntryVersion) -> Merged {
    let scoped = store
        .this_vaults(entry.sealed(), entry.clock().authority())
        .unwrap();
    let (merged, change) = store
        .merge(
            crate::store::vault::Ingest::Read(entry),
            Arrival::WhileMember,
            scoped,
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap();
    change.commit().unwrap();
    merged
}

fn decoded() -> usize {
    DECODED.with(std::cell::Cell::take)
}

fn store(directory: &vor_test_fixtures::TemporaryStorageDir, number: u8) -> EntryStore {
    EntryStore::create(
        &directory.path().join("vault.db"),
        group(number),
        test_master_key(),
    )
    .unwrap()
}

#[test]
fn a_merge_decodes_no_stored_version_and_a_write_only_the_current_ones() {
    let directory = vor_test_fixtures::vault_directory();
    let mut store = store(&directory, 5);
    let (a, b) = (clock_signer(group(5), 1), clock_signer(group(5), 2));
    let mut head = version(&a, &[], 0, 0);
    merge(&mut store, &head);
    for written in 1..64u8 {
        head = version(&a, &[&head], u64::from(written), written);
        assert_eq!(merge(&mut store, &head), Merged::Stored);
    }
    decoded();
    let concurrent = version(&b, &[], 0, 1);
    assert_eq!(merge(&mut store, &concurrent), Merged::Stored);
    head = version(&a, &[&head], 64, 64);
    assert_eq!(merge(&mut store, &head), Merged::Stored);
    assert_eq!(decoded(), 0, "a merge decoded stored versions");
    let (_, change) = store
        .write(
            &a,
            &key(),
            EntryContent::Tombstone,
            &[head.revision(), concurrent.revision()].into(),
            vor_core::time::UnixSeconds::EPOCH,
        )
        .unwrap()
        .store()
        .unwrap();
    change.commit().unwrap();
    assert_eq!(
        decoded(),
        2,
        "a write decoded more than the current versions"
    );
    assert_eq!(store.history(&key()).unwrap().0.len(), 67);
}

/// What the store held before it kept supersession and rootedness: every
/// merge and prune decided by projecting the key's full history.
#[derive(Default)]
struct Reference {
    held: BTreeMap<RevisionId, EntryVersion>,
    pruned: Pruned,
    /// The pruned versions this device erased.
    erased: BTreeSet<RevisionId>,
}

impl Reference {
    fn merge(&mut self, entry: &EntryVersion) -> Merged {
        let revision = entry.revision();
        let edge = (revision, entry.author());
        let superseded = self
            .held
            .values()
            .any(|version| version.clock().parents().any(|parent| parent == edge))
            || self
                .pruned
                .values()
                .any(|version| version.parents().any(|parent| parent == edge));
        if self.erased.contains(&revision) || (superseded && self.pruned.contains_key(&revision)) {
            return Merged::Pruned;
        }
        if self.held.contains_key(&revision) {
            return Merged::Stored;
        }
        let erased_above = self
            .pruned
            .iter()
            .filter(|(_, version)| version.parents().any(|parent| parent == edge))
            .all(|(child, _)| self.erased.contains(child))
            && !self
                .held
                .values()
                .any(|version| version.clock().parents().any(|parent| parent == edge));
        if superseded && erased_above {
            self.pruned.insert(
                revision,
                PrunedVersion::of(entry.sealed(), Ending::Replaced),
            );
            self.erased.insert(revision);
            return Merged::Pruned;
        }
        let displaced =
            vor_test_fixtures::clock::displaced(self.held.values(), entry, &self.pruned)
                .into_past();
        let merged = match (displaced.is_empty(), displaced.contains(&revision)) {
            (true, _) => Merged::Stored,
            (false, false) => Merged::Displacing,
            (false, true) => Merged::Refused,
        };
        self.held
            .retain(|revision, _| !displaced.contains(revision));
        if merged != Merged::Refused {
            self.held.insert(revision, entry.clone());
            self.drop_pruned();
        }
        merged
    }

    fn prune(&mut self, record: &PruneRecord) {
        for (revision, version) in record.pruned() {
            self.pruned
                .entry(*revision)
                .or_insert_with(|| version.clone());
        }
        self.drop_pruned();
    }

    /// This device erases `revisions`, kept versions.
    fn erase(&mut self, revisions: &BTreeSet<RevisionId>) {
        for revision in revisions {
            if let Some(version) = self.held.remove(revision) {
                self.pruned
                    .entry(*revision)
                    .or_insert_with(|| PrunedVersion::of(version.sealed(), Ending::Replaced));
                self.erased.insert(*revision);
            }
        }
    }

    fn rooted(&self) -> BTreeMap<RevisionId, DeviceKey> {
        vor_test_fixtures::clock::rooted(self.held.values(), &self.pruned)
    }

    fn current(&self) -> BTreeSet<RevisionId> {
        VaultView::project(self.held.values(), &self.pruned)
            .versions(&key())
            .iter()
            .map(SecretVersion::revision)
            .collect()
    }

    fn drop_pruned(&mut self) {
        let current = self.current();
        let pruned = &self.pruned;
        self.held
            .retain(|revision, _| !pruned.contains_key(revision) || current.contains(revision));
    }
}

/// The stored current versions of the key.
fn stored_current(store: &EntryStore) -> BTreeSet<RevisionId> {
    let (held, _) = store.history(&key()).unwrap();
    let current = store.current_revisions(&key()).unwrap();
    assert!(current
        .iter()
        .all(|revision| held.iter().any(|version| version.revision() == *revision)));
    current
}

/// Out-of-order arrivals, floods past the author bound, repeats, the
/// authority's prunes and this device's erasures leave the store exactly
/// where projecting the full history leaves it, and its stored current
/// versions are the projection's, rooted or not.
#[test]
fn stored_supersession_matches_the_full_projection() {
    for seed in 0..8 {
        let directory = vor_test_fixtures::vault_directory();
        let mut store = store(&directory, 6);
        let mut reference = Reference::default();
        let mut rng = vor_sim::Seed(seed).stream("ingest-reads");
        let writers: Vec<_> = (1..=4).map(|id| clock_signer(group(6), id)).collect();
        let mut written = [0u64; 4];
        let mut made: Vec<EntryVersion> = Vec::new();
        let mut waiting: Vec<EntryVersion> = Vec::new();
        for step in 0..240 {
            match rng.random_range(0..11) {
                0..=5 => {
                    let writer = rng.random_range(0..writers.len());
                    let count = if made.is_empty() {
                        0
                    } else {
                        rng.random_range(0..3)
                    };
                    let reviewed: Vec<&EntryVersion> = (0..count)
                        .map(|_| &made[rng.random_range(0..made.len())])
                        .collect();
                    let entry = version(&writers[writer], &reviewed, written[writer], rng.random());
                    if rng.random_bool(0.2) {
                        written[writer] += 1;
                    }
                    made.push(entry.clone());
                    waiting.push(entry);
                }
                6..=7 if !waiting.is_empty() => {
                    let entry = waiting.swap_remove(rng.random_range(0..waiting.len()));
                    assert_eq!(
                        merge(&mut store, &entry),
                        reference.merge(&entry),
                        "seed {seed} step {step}"
                    );
                }
                8 if !made.is_empty() => {
                    let entry = made[rng.random_range(0..made.len())].clone();
                    assert_eq!(
                        merge(&mut store, &entry),
                        reference.merge(&entry),
                        "seed {seed} step {step}"
                    );
                }
                9 => erase_some(&mut store, &mut reference, &mut rng),
                _ => prune_some(&mut store, &mut reference, &mut rng),
            }
            let (held, pruned) = store.history(&key()).unwrap();
            assert_eq!(
                held.iter().map(EntryVersion::revision).collect::<Vec<_>>(),
                reference.held.keys().copied().collect::<Vec<_>>(),
                "seed {seed} step {step}"
            );
            assert_eq!(pruned, reference.pruned, "seed {seed} step {step}");
            assert_eq!(
                stored_current(&store),
                reference.current(),
                "seed {seed} step {step}"
            );
            assert_eq!(
                store.rooted_revisions().unwrap(),
                reference.rooted().into_keys().collect(),
                "seed {seed} step {step}"
            );
        }
    }
}

/// Erase some held versions on this device: earlier ones alone, or the
/// whole entry when the pick touches a current version.
fn erase_some(store: &mut EntryStore, reference: &mut Reference, rng: &mut impl RngExt) {
    let chosen: BTreeSet<RevisionId> = reference
        .held
        .keys()
        .copied()
        .filter(|_| rng.random_bool(0.3))
        .collect();
    if chosen.is_empty() {
        return;
    }
    let erased: BTreeSet<RevisionId> = if chosen.is_disjoint(&reference.current()) {
        chosen
    } else {
        reference.held.keys().copied().collect()
    };
    let change = store
        .change_history(&key(), vor_core::time::UnixSeconds::EPOCH)
        .unwrap();
    change.erase(&erased).unwrap();
    change.commit().unwrap();
    reference.erase(&erased);
}

/// The owner prunes some earlier versions.
fn prune_some(store: &mut EntryStore, reference: &mut Reference, rng: &mut impl RngExt) {
    let current = reference.current();
    let prunable: Vec<&EntryVersion> = reference
        .held
        .values()
        .filter(|version| !current.contains(&version.revision()) && rng.random_bool(0.5))
        .collect();
    if prunable.is_empty() {
        return;
    }
    let prunable: Vec<_> = prunable
        .iter()
        .map(|version| (version.sealed(), Ending::Replaced))
        .collect();
    let records = PruneRecord::sign(
        group(6),
        vor_test_fixtures::clock::authority_key(),
        vor_test_fixtures::clock::authority_signing_key(),
        vor_test_fixtures::clock::entry_id(group(6), &key()),
        &prunable,
    )
    .unwrap();
    for record in &records {
        store
            .apply_prune(
                record,
                record.authority(),
                vor_core::time::UnixSeconds::EPOCH,
            )
            .unwrap();
        reference.prune(record);
    }
}
