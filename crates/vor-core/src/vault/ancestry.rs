//! What each held version of one key's history reaches. The graph holds
//! the key's held versions and the pruned versions they reach, joined by
//! every parent edge whose named writer is the parent's own writer. A
//! version's clock counts, for each writer, the versions it reaches,
//! itself included. One pass over the graph's strongly connected
//! components, parents first, gives every version its reach as the union
//! of its parents' reaches; a component holds more than one version only
//! when prune records name each other.
use super::{Pruned, PrunedVersion, RevisionId, SecretVersion};
use std::collections::BTreeMap;
use std::ops::Range;
use vor_ids::DeviceKey;

/// The clock of every held version.
pub(super) struct Ancestry(BTreeMap<RevisionId, BTreeMap<DeviceKey, usize>>);

/// One version in the graph: its writer and the parents its edges reach.
struct Node {
    writer: DeviceKey,
    parents: Vec<RevisionId>,
}

impl Ancestry {
    pub(super) fn of(held: &BTreeMap<RevisionId, SecretVersion<'_>>, pruned: &Pruned) -> Self {
        let nodes = reached(held, pruned);
        // Indices sorted by writer, so each writer owns one range of bits.
        let mut order: Vec<(DeviceKey, RevisionId)> = nodes
            .iter()
            .map(|(revision, node)| (node.writer, *revision))
            .collect();
        order.sort_unstable();
        let index: BTreeMap<RevisionId, usize> = order
            .iter()
            .enumerate()
            .map(|(at, (_, revision))| (*revision, at))
            .collect();
        let edges: Vec<Vec<usize>> = order
            .iter()
            .map(|(_, revision)| {
                nodes[revision]
                    .parents
                    .iter()
                    .map(|parent| index[parent])
                    .collect()
            })
            .collect();
        let mut ranges: Vec<(DeviceKey, Range<usize>)> = Vec::new();
        for (at, (writer, _)) in order.iter().enumerate() {
            match ranges.last_mut() {
                Some((last, range)) if last == writer => range.end = at + 1,
                _ => ranges.push((*writer, at..at + 1)),
            }
        }
        let components = Components::of(&edges);
        // Edges into each component from the others, so a component's
        // reach is dropped once every component naming it has taken it.
        let mut waiting = vec![0usize; components.members.len()];
        for (from, parents) in edges.iter().enumerate() {
            for to in parents {
                if components.of[*to] != components.of[from] {
                    waiting[components.of[*to]] += 1;
                }
            }
        }
        let words = nodes.len().div_ceil(64);
        let mut reach: Vec<Vec<u64>> = vec![Vec::new(); components.members.len()];
        let mut clocks = BTreeMap::new();
        for (component, members) in components.members.iter().enumerate() {
            let mut bits = vec![0u64; words];
            for member in members {
                bits[member / 64] |= 1 << (member % 64);
                for parent in &edges[*member] {
                    let above = components.of[*parent];
                    if above != component {
                        for (word, theirs) in bits.iter_mut().zip(&reach[above]) {
                            *word |= theirs;
                        }
                        waiting[above] -= 1;
                        if waiting[above] == 0 {
                            reach[above] = Vec::new();
                        }
                    }
                }
            }
            for member in members {
                let (_, revision) = order[*member];
                if held.contains_key(&revision) {
                    let clock: BTreeMap<DeviceKey, usize> = ranges
                        .iter()
                        .map(|(writer, range)| (*writer, count(&bits, range.clone())))
                        .filter(|(_, count)| *count > 0)
                        .collect();
                    clocks.insert(revision, clock);
                }
            }
            if waiting[component] > 0 {
                reach[component] = bits;
            }
        }
        Self(clocks)
    }

    /// The clock of held `revision`, which this graph holds.
    pub(super) fn take(&mut self, revision: &RevisionId) -> BTreeMap<DeviceKey, usize> {
        self.0
            .remove(revision)
            .expect("the graph holds every held version")
    }
}

/// Every version reachable from the held ones, each with its writer and
/// the parents an edge reaches: a parent this device holds or knows was
/// pruned, signed by the writer the edge names.
fn reached(
    held: &BTreeMap<RevisionId, SecretVersion<'_>>,
    pruned: &Pruned,
) -> BTreeMap<RevisionId, Node> {
    let writer_of = |revision: &RevisionId| {
        held.get(revision)
            .map(|version| version.operation.author())
            .or_else(|| pruned.get(revision).map(PrunedVersion::writer))
    };
    let mut nodes = BTreeMap::new();
    let mut frontier: Vec<RevisionId> = held.keys().copied().collect();
    while let Some(revision) = frontier.pop() {
        if nodes.contains_key(&revision) {
            continue;
        }
        let (writer, named): (DeviceKey, Vec<(RevisionId, DeviceKey)>) =
            match (held.get(&revision), pruned.get(&revision)) {
                (Some(version), _) => (
                    version.operation.author(),
                    version.operation.clock().parents().collect(),
                ),
                (None, Some(version)) => (version.writer(), version.parents().collect()),
                (None, None) => continue,
            };
        let parents: Vec<RevisionId> = named
            .into_iter()
            .filter(|(parent, parent_writer)| writer_of(parent) == Some(*parent_writer))
            .map(|(parent, _)| parent)
            .collect();
        frontier.extend(parents.iter().copied());
        nodes.insert(revision, Node { writer, parents });
    }
    nodes
}

/// How many bits of `range` are set.
fn count(bits: &[u64], range: Range<usize>) -> usize {
    let mut total = 0;
    let mut at = range.start;
    while at < range.end {
        let end = (at - at % 64 + 64).min(range.end);
        let width = end - at;
        let mask = if width == 64 {
            u64::MAX
        } else {
            (1 << width) - 1
        };
        total += ((bits[at / 64] >> (at % 64)) & mask).count_ones() as usize;
        at = end;
    }
    total
}

/// A graph's strongly connected components, each after every component
/// its edges reach (Tarjan's algorithm, iteratively).
struct Components {
    /// Each node's component.
    of: Vec<usize>,
    /// Each component's nodes.
    members: Vec<Vec<usize>>,
}

impl Components {
    fn of(edges: &[Vec<usize>]) -> Self {
        let nodes = edges.len();
        let mut visited: Vec<Option<usize>> = vec![None; nodes];
        let mut low = vec![0; nodes];
        let mut on_stack = vec![false; nodes];
        let mut stack = Vec::new();
        let mut of = vec![0; nodes];
        let mut members: Vec<Vec<usize>> = Vec::new();
        let mut visits = 0;
        for root in 0..nodes {
            if visited[root].is_some() {
                continue;
            }
            let mut calls = vec![(root, 0)];
            visited[root] = Some(visits);
            low[root] = visits;
            visits += 1;
            stack.push(root);
            on_stack[root] = true;
            while let Some((node, edge)) = calls.last_mut() {
                let node = *node;
                if let Some(&next) = edges[node].get(*edge) {
                    *edge += 1;
                    match visited[next] {
                        None => {
                            visited[next] = Some(visits);
                            low[next] = visits;
                            visits += 1;
                            stack.push(next);
                            on_stack[next] = true;
                            calls.push((next, 0));
                        }
                        Some(seen) if on_stack[next] => low[node] = low[node].min(seen),
                        Some(_) => {}
                    }
                    continue;
                }
                calls.pop();
                if let Some((caller, _)) = calls.last() {
                    low[*caller] = low[*caller].min(low[node]);
                }
                if visited[node] == Some(low[node]) {
                    let component = members.len();
                    let mut group = Vec::new();
                    while let Some(member) = stack.pop() {
                        on_stack[member] = false;
                        of[member] = component;
                        group.push(member);
                        if member == node {
                            break;
                        }
                    }
                    members.push(group);
                }
            }
        }
        Self { of, members }
    }
}
