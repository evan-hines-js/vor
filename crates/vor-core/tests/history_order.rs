//! A key's history orders and clocks its versions exactly as the plain
//! definition does: repeatedly the earliest saved version whose held
//! parents are all placed, and each version's clock counted over every
//! version reachable from it through edges whose named writer matches.
//! Building it stays near linear in the versions it holds.
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use vor_core::{
    time::UnixSeconds,
    vault::{
        Ending, EntryContent, EntryPath, EntryValue, EntryVersion, History, Pruned, PrunedVersion,
        RevisionId,
    },
    version::{DeviceSigner, WriteSequence, WriteSigner},
};
use vor_ids::{DeviceKey, GroupId};

const GROUP: GroupId = GroupId::from_bytes([1; 32]);

fn key() -> EntryPath {
    vor_test_fixtures::clock::path("k")
}

fn other_key() -> EntryPath {
    vor_test_fixtures::clock::path("other")
}

/// One row of a history: revision, current, replaced, missing, clock.
type Row = (
    RevisionId,
    bool,
    Vec<RevisionId>,
    Vec<RevisionId>,
    BTreeMap<DeviceKey, usize>,
);

fn rows(name: &EntryPath, held: &[EntryVersion], pruned: &Pruned) -> Vec<Row> {
    History::of(name, held, pruned)
        .versions()
        .iter()
        .map(|row| {
            (
                row.version().revision(),
                row.current(),
                row.replaced().to_vec(),
                row.missing().to_vec(),
                row.clock().clone(),
            )
        })
        .collect()
}

/// The plain definition: a quadratic search for the next placeable version
/// and a full graph walk for every clock.
fn oracle(name: &EntryPath, held: &[EntryVersion], pruned: &Pruned) -> Vec<Row> {
    let held: BTreeMap<RevisionId, &EntryVersion> = held
        .iter()
        .filter(|version| version.name() == name)
        .map(|version| (version.revision(), version))
        .collect();
    let mut named = BTreeSet::new();
    for version in held.values() {
        named.extend(version.clock().parents());
    }
    for version in pruned.values() {
        named.extend(version.parents());
    }
    let writer_of = |revision: &RevisionId| {
        held.get(revision)
            .map(|version| version.author())
            .or_else(|| pruned.get(revision).map(PrunedVersion::writer))
    };
    let parents_of = |revision: &RevisionId| -> Vec<(RevisionId, DeviceKey)> {
        match (held.get(revision), pruned.get(revision)) {
            (Some(version), _) => version.clock().parents().collect(),
            (None, Some(version)) => version.parents().collect(),
            (None, None) => Vec::new(),
        }
    };
    let mut ordered: Vec<(RevisionId, &EntryVersion)> = Vec::new();
    let mut placed = BTreeSet::new();
    while ordered.len() < held.len() {
        let next = held
            .iter()
            .filter(|(revision, _)| !placed.contains(*revision))
            .filter(|(_, version)| {
                version
                    .clock()
                    .parents()
                    .all(|(parent, _)| !held.contains_key(&parent) || placed.contains(&parent))
            })
            .min_by_key(|(revision, version)| (version.authorship().saved(), **revision))
            .map(|(revision, version)| (*revision, *version))
            .unwrap();
        placed.insert(next.0);
        ordered.push(next);
    }
    ordered
        .into_iter()
        .map(|(revision, version)| {
            let (mut replaced, mut missing) = (Vec::new(), Vec::new());
            for (parent, writer) in version.clock().parents() {
                match writer_of(&parent) {
                    Some(known) if known == writer => replaced.push(parent),
                    Some(_) => {}
                    None => missing.push(parent),
                }
            }
            let mut clock: BTreeMap<DeviceKey, usize> = BTreeMap::new();
            let mut seen = BTreeSet::from([revision]);
            let mut frontier = vec![(revision, version.author())];
            while let Some((at, writer)) = frontier.pop() {
                *clock.entry(writer).or_default() += 1;
                for (parent, parent_writer) in parents_of(&at) {
                    if writer_of(&parent) == Some(parent_writer) && seen.insert(parent) {
                        frontier.push((parent, parent_writer));
                    }
                }
            }
            let current = !named.contains(&(revision, version.author()));
            (revision, current, replaced, missing, clock)
        })
        .collect()
}

/// Signs versions for a set of writers, each at its next write sequence.
struct Writers {
    signers: Vec<DeviceSigner<'static>>,
    written: Vec<u64>,
}

impl Writers {
    fn new(count: u8) -> Self {
        Self {
            signers: (1..=count)
                .map(|id| vor_test_fixtures::clock_signer(GROUP, id))
                .collect(),
            written: vec![0; usize::from(count)],
        }
    }

    fn key(&self, writer: usize) -> DeviceKey {
        self.signers[writer].context().grant().writer()
    }

    fn write(
        &mut self,
        writer: usize,
        name: &EntryPath,
        reviewed: &[&EntryVersion],
        saved: u64,
    ) -> EntryVersion {
        let written = self.written[writer];
        self.written[writer] += 1;
        let clock = vor_test_fixtures::clock::next(
            &self.signers[writer],
            name,
            reviewed.iter().copied(),
            WriteSequence::new(written),
        )
        .unwrap();
        vor_test_fixtures::clock::seal(
            clock,
            EntryContent::Value(EntryValue::new(written.to_le_bytes().to_vec()).unwrap()),
            UnixSeconds::new(1_000 + saved).unwrap(),
        )
        .unwrap()
    }
}

/// What becomes of a written version on this device.
#[derive(Clone, Copy, Debug)]
enum Fate {
    Held,
    Missing,
    Pruned,
    HeldAndPruned,
}

#[derive(Clone, Debug)]
struct Spec {
    writer: usize,
    parents: Vec<usize>,
    saved: u64,
    fate: Fate,
    other_key: bool,
}

/// A pruned record the authority signed whatever the graph holds: any
/// writer, naming any versions, mostly with their own writers, so its
/// edges can point anywhere, cycles included.
#[derive(Clone, Debug)]
struct Forged {
    at: Option<usize>,
    writer: usize,
    parents: Vec<(usize, Option<usize>)>,
}

const WRITERS: u8 = 12;

fn fate() -> impl Strategy<Value = Fate> {
    prop_oneof![
        6 => Just(Fate::Held),
        1 => Just(Fate::Missing),
        2 => Just(Fate::Pruned),
        1 => Just(Fate::HeldAndPruned),
    ]
}

fn spec() -> impl Strategy<Value = Spec> {
    (
        0..usize::from(WRITERS),
        prop::collection::vec(any::<usize>(), 0..4),
        0..6u64,
        fate(),
        prop::bool::weighted(0.1),
    )
        .prop_map(|(writer, parents, saved, fate, other_key)| Spec {
            writer,
            parents,
            saved,
            fate,
            other_key,
        })
}

fn forged() -> impl Strategy<Value = Forged> {
    (
        prop::option::weighted(0.8, any::<usize>()),
        0..usize::from(WRITERS),
        prop::collection::vec(
            (
                any::<usize>(),
                prop::option::weighted(0.2, 0..usize::from(WRITERS)),
            ),
            1..4,
        ),
    )
        .prop_map(|(at, writer, parents)| Forged {
            at,
            writer,
            parents,
        })
}

fn build(specs: &[Spec], forgeries: &[Forged]) -> (Vec<EntryVersion>, Pruned) {
    let mut writers = Writers::new(WRITERS);
    let mut written: Vec<EntryVersion> = Vec::new();
    for (index, spec) in specs.iter().enumerate() {
        let name = if spec.other_key { other_key() } else { key() };
        let reviewed: BTreeMap<RevisionId, &EntryVersion> = if index == 0 {
            BTreeMap::new()
        } else {
            spec.parents
                .iter()
                .map(|pick| &written[pick % index])
                .filter(|version| version.name() == &name)
                .map(|version| (version.revision(), version))
                .collect()
        };
        let reviewed: Vec<&EntryVersion> = reviewed.into_values().collect();
        let version = writers.write(spec.writer, &name, &reviewed, spec.saved);
        written.push(version);
    }
    let mut held = Vec::new();
    let mut pruned = Pruned::new();
    for (spec, version) in specs.iter().zip(&written) {
        match spec.fate {
            Fate::Held => held.push(version.clone()),
            Fate::Missing => {}
            Fate::Pruned => {
                pruned.insert(
                    version.revision(),
                    PrunedVersion::of(version.sealed(), Ending::Replaced),
                );
            }
            Fate::HeldAndPruned => {
                held.push(version.clone());
                pruned.insert(
                    version.revision(),
                    PrunedVersion::of(version.sealed(), Ending::Replaced),
                );
            }
        }
    }
    if !written.is_empty() {
        for (number, forgery) in forgeries.iter().enumerate() {
            let at = forgery.at.map_or_else(
                || RevisionId::from_bytes([u8::try_from(number).unwrap(); 32]),
                |pick| written[pick % written.len()].revision(),
            );
            let parents = forgery
                .parents
                .iter()
                .map(|(pick, writer)| {
                    let parent = &written[pick % written.len()];
                    let writer =
                        writer.map_or_else(|| parent.author(), |writer| writers.key(writer));
                    (parent.revision(), writer)
                })
                .collect();
            pruned.insert(
                at,
                PrunedVersion::new(writers.key(forgery.writer), parents, Ending::Replaced).unwrap(),
            );
        }
    }
    // A version held twice is one version.
    if let Some(first) = held.first().cloned() {
        held.push(first);
    }
    (held, pruned)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]
    #[test]
    fn history_matches_the_plain_definition(
        specs in prop::collection::vec(spec(), 0..48),
        forgeries in prop::collection::vec(forged(), 0..6),
    ) {
        let (held, pruned) = build(&specs, &forgeries);
        for name in [key(), other_key()] {
            prop_assert_eq!(rows(&name, &held, &pruned), oracle(&name, &held, &pruned));
        }
    }
}

/// A long history of interleaved concurrent edits by many writers builds
/// well within a bound a quadratic order or per-version graph walk misses.
#[test]
fn a_long_history_of_many_writers_builds_quickly() {
    const VERSIONS: usize = 2_000;
    const MANY: u8 = 50;
    let mut writers = Writers::new(MANY);
    let mut held: Vec<EntryVersion> = Vec::with_capacity(VERSIONS);
    for index in 0..VERSIONS {
        let writer = index % usize::from(MANY);
        let reviewed: Vec<&EntryVersion> = [index.checked_sub(1), index.checked_sub(7)]
            .into_iter()
            .flatten()
            .map(|parent| &held[parent])
            .collect();
        let version = writers.write(writer, &key(), &reviewed, (index % 5) as u64);
        held.push(version);
    }
    let pruned = Pruned::new();
    let start = Instant::now();
    let history = History::of(&key(), &held, &pruned);
    let elapsed = start.elapsed();
    assert_eq!(history.versions().len(), VERSIONS);
    let last = history.versions().last().unwrap();
    assert_eq!(last.clock().values().sum::<usize>(), VERSIONS);
    assert!(
        elapsed < Duration::from_millis(500),
        "building a {VERSIONS}-version history took {elapsed:?}"
    );
}
