//! Discrete-event transport model of Sync goals over the production
//! selection. Every device runs Auto Sync: each goal's attempts are a rest
//! apart, and the next goal starts a rest after the previous one ends.
//! Delays are explicit scenarios, not measured Tor percentiles. The
//! real-engine tests separately cover authentication and bytes.
use rand::{seq::SliceRandom, RngExt};
use std::{
    cmp::Reverse,
    collections::{BTreeSet, BinaryHeap},
    convert::Infallible,
};
use vor_overlay::{Attempt, Exchange, Goal, PeerSet, Step, Traversal};
use vor_sim::Seed;

struct Node {
    traversal: vor_overlay::Traversal<usize>,
    entropy: rand_chacha::ChaCha20Rng,
    data: BTreeSet<usize>,
    published: u64,
    starts: Vec<u64>,
    ends: Vec<u64>,
}

enum Outcome {
    Failed,
    Snapshots {
        caller: BTreeSet<usize>,
        answerer: BTreeSet<usize>,
    },
}
enum Event {
    Ready(Goal<usize>),
    Complete {
        attempt: Attempt<usize>,
        outcome: Outcome,
    },
}

/// The rest between attempts in a vault of `count` devices, as
/// `vor_vault::pacing::Pace` draws it: a shortest window keeping the
/// introductions its members ask for within a full vault's at 25 s, never
/// under 5 s, and a longest 5 s more.
fn rest(count: usize) -> std::ops::RangeInclusive<u64> {
    let shortest = ((count as u64 - 1) * 25).div_ceil(159).max(5);
    shortest..=shortest + 5
}

fn scenario(seed: u64, count: usize) -> (u64, usize) {
    let rest = rest(count);
    let shortest = *rest.start();
    let mut timing = Seed(seed).stream("overlay-transport-delays");
    let mut nodes: Vec<_> = (0..count)
        .map(|n| Node {
            traversal: Traversal::default(),
            entropy: Seed(seed).stream(&format!("overlay-peer-choice-{n}")),
            data: BTreeSet::from([n]),
            published: timing.random_range(120..=240),
            starts: Vec::new(),
            ends: Vec::new(),
        })
        .collect();
    let mut events = BinaryHeap::new();
    let mut pending: Vec<_> = (0..count)
        .map(|n| {
            events.push(Reverse((timing.random_range(0..=35), n)));
            Some(Event::Ready(Goal::default()))
        })
        .collect();
    let mut late_write = false;
    // After faults heal, every pair has repeated opportunities. This is a
    // conservative model bound, not a production timeout or user-facing promise.
    let bound = 600 + count as u64 * 2 * 95 * 2;
    while let Some(Reverse((at, from))) = events.pop() {
        assert!(at <= bound, "seed={seed} members={count}: no convergence");
        if at >= 600 && !late_write {
            nodes[count - 1].data.insert(count);
            late_write = true;
        }
        let (next, when) = match pending[from].take().expect("one owned event per node") {
            Event::Ready(goal) => {
                let roster = PeerSet::new(from, 0..count).with_authority(0).unwrap();
                let node = &mut nodes[from];
                let entropy = &mut node.entropy;
                let step = goal
                    .next_with(&roster, &mut node.traversal, |peers| {
                        peers.shuffle(entropy);
                        Ok::<_, Infallible>(())
                    })
                    .unwrap();
                match step {
                    Step::Dial(attempt) => {
                        let peer = *attempt.peer();
                        if let Some(end) = node.ends.last() {
                            assert!(at >= end + shortest, "failed exchanges must also wait");
                        }
                        node.starts.push(at);
                        // Publication delay, an initial split and occasional
                        // lost circuits each cost one attempt; the goal moves
                        // to its next peer after the rest.
                        let failed = at < nodes[peer].published
                            || (at < 600
                                && ((from < count / 2) != (peer < count / 2)
                                    || timing.random_range(0..4) == 0));
                        let (outcome, duration) = if failed {
                            (Outcome::Failed, 60)
                        } else {
                            (
                                Outcome::Snapshots {
                                    caller: nodes[from].data.clone(),
                                    answerer: nodes[peer].data.clone(),
                                },
                                timing.random_range(5..=45),
                            )
                        };
                        (Event::Complete { attempt, outcome }, at + duration)
                    }
                    // Auto Sync starts the next goal a rest after this one.
                    Step::Complete | Step::Exhausted => (
                        Event::Ready(Goal::default()),
                        at + timing.random_range(rest.clone()),
                    ),
                }
            }
            Event::Complete { attempt, outcome } => {
                let peer = *attempt.peer();
                let exchange = match outcome {
                    Outcome::Snapshots { caller, answerer } => {
                        nodes[from].data.extend(answerer);
                        nodes[peer].data.extend(caller);
                        Exchange::Completed
                    }
                    Outcome::Failed => Exchange::Failed,
                };
                nodes[from].ends.push(at);
                (
                    Event::Ready(attempt.finished(exchange)),
                    at + timing.random_range(rest.clone()),
                )
            }
        };
        pending[from] = Some(next);
        events.push(Reverse((when, from)));
        if late_write && nodes.iter().all(|n| n.data.len() == count + 1) {
            // Observe attempts outside the scheduler, including failed dials.
            for node in &nodes {
                assert!(node.starts.len() <= node.ends.len() + 1);
                assert!(node.starts.windows(2).all(|p| p[1] >= p[0] + 5 + shortest));
            }
            return (at, nodes.iter().map(|n| n.starts.len()).sum());
        }
    }
    unreachable!("automatic participants always retain a scheduled opportunity")
}

#[test]
fn production_selection_converges_at_all_supported_scales_after_delays_and_partition() {
    for count in [3, 8, 20, 160] {
        for seed in 0..4 {
            let (seconds, attempts) = scenario(seed, count);
            eprintln!(
                "overlay model: members={count} seed={seed} virtual_seconds={seconds} attempted_connections={attempts}"
            );
        }
    }
}
