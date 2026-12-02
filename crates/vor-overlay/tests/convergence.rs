//! Simulation of Sync goals over the production selection (`Goal`,
//! `Traversal`, `AuthoritySet`), not the production wire adapter. The
//! adapter has separate real-engine and session tests.
//!
//! A person's Sync is one goal; a device with Auto Sync on starts the next
//! goal one window after the previous one ends. Incoming exchanges cannot
//! start work or reset selection. Exchanges are bidirectional. Each tick is
//! one locally paced window, holding at most one attempt per device.
use rand::seq::SliceRandom;
use std::{collections::BTreeSet, convert::Infallible};
use vor_overlay::{Attempt, Exchange, Goal, PeerSet, Step, Traversal};
use vor_sim::Seed;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Device(usize);

#[derive(Clone, Copy)]
enum Disclosure {
    Honest,
    ReceiveOnly,
}

/// Whether the device starts goals on its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Consent {
    AnswerOnly,
    Automatic,
}

struct Node {
    /// The live goal's next attempt, waiting for its window.
    next: Option<Attempt<usize>>,
    traversal: Traversal<usize>,
    entropy: rand_chacha::ChaCha20Rng,
    changes: BTreeSet<usize>,
    disclosure: Disclosure,
    consent: Consent,
    attempts: usize,
}

struct World {
    nodes: Vec<Node>,
    links: BTreeSet<(usize, usize)>,
    authority: usize,
    schedule: rand_chacha::ChaCha20Rng,
}

impl World {
    fn new(seed: u64, count: usize) -> Self {
        let nodes = (0..count)
            .map(|local| Node {
                next: None,
                traversal: Traversal::default(),
                entropy: Seed(seed).stream(&format!("catch-up-peer-order-{local}")),
                changes: BTreeSet::from([local]),
                disclosure: Disclosure::Honest,
                consent: Consent::Automatic,
                attempts: 0,
            })
            .collect();
        Self {
            nodes,
            authority: 0,
            schedule: Seed(seed).stream("overlay-window-order"),
            links: (0..count)
                .flat_map(|a| (0..count).filter(move |b| a != *b).map(move |b| (a, b)))
                .collect(),
        }
    }

    /// The goal's next attempt over the device's roster, or none once it ended.
    fn select(&mut self, from: usize, goal: Goal<usize>) -> Option<Attempt<usize>> {
        let roster = PeerSet::new(from, 0..self.nodes.len())
            .with_authority(self.authority)
            .unwrap();
        let node = &mut self.nodes[from];
        let entropy = &mut node.entropy;
        let step = goal
            .next_with(&roster, &mut node.traversal, |peers| {
                peers.shuffle(entropy);
                Ok::<_, Infallible>(())
            })
            .unwrap();
        match step {
            Step::Dial(attempt) => Some(attempt),
            Step::Complete | Step::Exhausted => None,
        }
    }

    /// The person presses Sync: a new goal, or the live one.
    fn press(&mut self, device: Device) {
        if self.nodes[device.0].next.is_none() {
            self.nodes[device.0].next = self.select(device.0, Goal::default());
        }
    }

    fn answer_only(&mut self, device: Device) {
        self.nodes[device.0].consent = Consent::AnswerOnly;
    }

    fn live(&self, device: Device) -> bool {
        self.nodes[device.0].next.is_some()
    }

    fn exchange(&mut self, from: Device, to: Device) -> Exchange {
        self.nodes[from.0].attempts += 1;
        if !self.links.contains(&(from.0, to.0)) {
            return Exchange::Failed;
        }
        // Receiving an exchange never creates an outgoing attempt.
        let from_data = self.nodes[from.0].changes.clone();
        let to_data = self.nodes[to.0].changes.clone();
        if matches!(self.nodes[from.0].disclosure, Disclosure::Honest) {
            self.nodes[to.0].changes.extend(from_data);
        }
        if matches!(self.nodes[to.0].disclosure, Disclosure::Honest) {
            self.nodes[from.0].changes.extend(to_data);
        }
        Exchange::Completed
    }

    /// One window of one device: its live goal's next attempt, or, with
    /// Auto Sync on and no goal live, the first attempt of a new goal.
    fn tick_device(&mut self, from: usize) {
        let attempt = match self.nodes[from].next.take() {
            Some(attempt) => attempt,
            None if self.nodes[from].consent == Consent::Automatic => {
                match self.select(from, Goal::default()) {
                    Some(attempt) => attempt,
                    None => return,
                }
            }
            None => return,
        };
        let exchange = self.exchange(Device(from), Device(*attempt.peer()));
        self.nodes[from].next = self.select(from, attempt.finished(exchange));
    }

    fn tick(&mut self) {
        let mut order: Vec<_> = (0..self.nodes.len()).collect();
        order.shuffle(&mut self.schedule);
        for from in order {
            self.tick_device(from);
        }
    }

    fn run(&mut self, windows: usize) {
        for _ in 0..windows {
            self.tick();
        }
    }

    /// Run the device's live goal to its end, one window per attempt.
    fn finish(&mut self, device: Device) {
        for _ in 0..self.nodes.len() {
            if !self.live(device) {
                return;
            }
            self.tick_device(device.0);
        }
        assert!(
            !self.live(device),
            "a goal ends within one attempt per peer"
        );
    }
}

#[test]
fn a_manual_goal_ends_and_the_next_press_returns_a_late_discovery() {
    let mut world = World::new(1, 3);
    world.authority = 1;
    world.links = BTreeSet::from([(0, 1), (1, 2), (2, 1)]);
    world.answer_only(Device(0));
    world.answer_only(Device(2));
    world.press(Device(0));
    world.finish(Device(0));
    assert_eq!(
        world.nodes[0].attempts, 2,
        "the committer, then the other peer"
    );
    assert!(
        !world.nodes[0].changes.contains(&2),
        "the first answer is stale"
    );
    world.run(6);
    assert_eq!(world.nodes[0].attempts, 2, "no attempt outside a live goal");
    assert!(!world.nodes[0].changes.contains(&2));
    assert!(world.nodes[1].changes.contains(&2));
    world.press(Device(0));
    world.finish(Device(0));
    assert_eq!(world.nodes[0].changes, BTreeSet::from([0, 1, 2]));
}

#[test]
fn a_one_shot_forwarding_chain_does_not_return_late_discoveries() {
    let mut world = World::new(2, 3);
    world.exchange(Device(0), Device(1));
    world.exchange(Device(1), Device(2));
    assert!(world.nodes[1].changes.contains(&2));
    assert!(!world.nodes[0].changes.contains(&2));
    // This is the counterexample to considering forwarding alone sufficient.
    world.exchange(Device(0), Device(1));
    assert!(world.nodes[0].changes.contains(&2));
}

#[test]
fn fair_goals_cover_a_sparse_component_across_seeds() {
    for count in [3, 8, 20] {
        for seed in 0..32 {
            let mut world = World::new(seed, count);
            world.links.retain(|(a, b)| a.abs_diff(*b) == 1);
            // At most n windows per goal and n-1 hops on a path.
            // Conservative bound; no Tor latency bound is inferred from this.
            world.run(3 * count * count);
            let expected: BTreeSet<_> = (0..count).collect();
            for node in &world.nodes {
                assert_eq!(node.changes, expected, "seed={seed} count={count}");
            }
        }
    }
}

#[test]
fn a_partition_heals_under_automatic_sync() {
    let mut world = World::new(3, 8);
    let healthy = world.links.clone();
    world.links.retain(|(a, b)| (*a < 4) == (*b < 4));
    world.run(32);
    assert!(!world.nodes[0].changes.contains(&7));
    world.links = healthy;
    world.run(64);
    assert_eq!(world.nodes[0].changes.len(), 8);
}

#[test]
fn an_answer_only_intermediate_relays_stored_changes_without_dialing() {
    let mut world = World::new(4, 3);
    world.links = BTreeSet::from([(0, 1), (1, 0), (1, 2), (2, 1)]);
    world.answer_only(Device(1));
    world.run(30);
    assert_eq!(world.nodes[1].attempts, 0);
    assert!(world.nodes[0].changes.contains(&2));
}

#[test]
fn repeated_presses_join_the_live_goal() {
    let mut world = World::new(5, 20);
    world.links.clear();
    for node in 0..20 {
        world.answer_only(Device(node));
    }
    for window in 0..40 {
        for _ in 0..1000 {
            world.press(Device(0));
        }
        assert_eq!(world.nodes[0].attempts, window);
        world.tick();
        assert_eq!(world.nodes[0].attempts, window + 1, "one attempt a window");
    }
    let others: usize = world.nodes[1..].iter().map(|node| node.attempts).sum();
    assert_eq!(others, 0);
}

#[test]
fn a_withholding_peer_does_not_block_a_longer_honest_route() {
    for alternative in [false, true] {
        let mut world = World::new(6, 8);
        world.nodes[1].disclosure = Disclosure::ReceiveOnly;
        world.links = BTreeSet::from([(0, 1), (1, 0), (1, 7), (7, 1)]);
        if alternative {
            for (a, b) in [(0, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7)] {
                world.links.extend([(a, b), (b, a)]);
            }
        }
        world.run(128);
        assert_eq!(world.nodes[0].changes.contains(&7), alternative);
        assert!(
            world.nodes[1].changes.contains(&0),
            "withholder still receives"
        );
        assert!(
            world.nodes[1].changes.contains(&7),
            "withholder still receives"
        );
        assert!(
            !world.nodes[0].changes.contains(&1),
            "withholding is not trusted"
        );
    }
}

#[test]
fn incoming_requests_cannot_change_either_consent_or_outgoing_budget() {
    let mut world = World::new(7, 8);
    world.answer_only(Device(0));
    for _ in 0..10 {
        let before: Vec<_> = world.nodes.iter().map(|node| node.attempts).collect();
        // Both an answer-only and an automatic participant receive the flood.
        for _ in 0..1000 {
            world.exchange(Device(7), Device(0));
            world.exchange(Device(7), Device(1));
        }
        assert_eq!(world.nodes[0].attempts, before[0]);
        assert_eq!(world.nodes[1].attempts, before[1]);
        assert_eq!(world.nodes[0].consent, Consent::AnswerOnly);
        assert!(!world.live(Device(0)));
        let before_tick: Vec<_> = world.nodes.iter().map(|node| node.attempts).collect();
        world.tick();
        for (index, node) in world.nodes.iter().enumerate() {
            assert!(node.attempts - before_tick[index] <= 1);
        }
        assert_eq!(world.nodes[0].attempts, 0);
    }
}

#[test]
fn a_directionally_reachable_edge_needs_an_initiator_on_that_side() {
    for from_active in [false, true] {
        let mut world = World::new(8, 2);
        world.links = BTreeSet::from([(1, 0)]);
        if !from_active {
            world.answer_only(Device(1));
        }
        world.run(8);
        assert_eq!(world.nodes[0].changes.contains(&1), from_active);
    }
}
