use rand::seq::SliceRandom;
use std::{collections::BTreeSet, convert::Infallible};
use vor_overlay::{PeerSet, Traversal};
use vor_sim::Seed;

/// The next peer outside `excluded`, shuffled by `entropy`.
fn next(
    traversal: &mut Traversal<i32>,
    peers: &PeerSet<i32>,
    excluded: &BTreeSet<i32>,
    entropy: &mut rand_chacha::ChaCha20Rng,
) -> Option<i32> {
    traversal
        .next_with(peers, excluded, |order| {
            order.shuffle(entropy);
            Ok::<_, Infallible>(())
        })
        .unwrap()
}

fn draw(
    traversal: &mut Traversal<i32>,
    peers: &PeerSet<i32>,
    entropy: &mut rand_chacha::ChaCha20Rng,
) -> Option<i32> {
    next(traversal, peers, &BTreeSet::new(), entropy)
}

#[test]
fn each_peer_gets_a_turn_before_any_is_repeated() {
    for seed in 0..32 {
        let mut entropy = Seed(seed).stream("overlay-traversal");
        let peers = PeerSet::new(0, 0..20);
        let mut traversal = Traversal::default();
        for _ in 0..4 {
            let seen: BTreeSet<_> = (0..19)
                .map(|_| draw(&mut traversal, &peers, &mut entropy).unwrap())
                .collect();
            assert_eq!(seen, (1..20).collect());
        }
    }
}

#[test]
fn churn_does_not_reset_existing_peers_or_select_removed_peers() {
    let mut entropy = Seed(8).stream("overlay-traversal");
    let mut traversal = Traversal::default();
    let first = draw(&mut traversal, &PeerSet::new(0, 0..20), &mut entropy).unwrap();
    let removed = (1..20).find(|peer| *peer != first).unwrap();
    let roster = PeerSet::new(0, (0..21).filter(|peer| *peer != removed));
    let rest: BTreeSet<_> = (0..17)
        .map(|_| draw(&mut traversal, &roster, &mut entropy).unwrap())
        .collect();
    assert_eq!(
        rest,
        (1..20)
            .filter(|peer| *peer != first && *peer != removed)
            .collect()
    );
    let next: BTreeSet<_> = (0..19)
        .map(|_| draw(&mut traversal, &roster, &mut entropy).unwrap())
        .collect();
    assert_eq!(next, (1..21).filter(|peer| *peer != removed).collect());
}

#[test]
fn a_new_identity_cannot_inherit_another_devices_traversal() {
    let mut entropy = Seed(9).stream("overlay-traversal");
    let mut traversal = Traversal::default();
    draw(&mut traversal, &PeerSet::new(0, 0..4), &mut entropy);
    let other = PeerSet::new(1, 0..4);
    let seen: BTreeSet<_> = (0..3)
        .map(|_| draw(&mut traversal, &other, &mut entropy).unwrap())
        .collect();
    assert_eq!(seen, BTreeSet::from([0, 2, 3]));
}

#[test]
fn duplicate_members_cannot_increase_a_peers_share() {
    let mut entropy = Seed(10).stream("overlay-traversal");
    let mut traversal = Traversal::default();
    let peers = PeerSet::new(0, [0, 1, 1, 1, 2, 2]);
    let seen: BTreeSet<_> = (0..2)
        .map(|_| draw(&mut traversal, &peers, &mut entropy).unwrap())
        .collect();
    assert_eq!(seen, BTreeSet::from([1, 2]));
}

/// A peer a goal already tried is never drawn for it, keeps its turn in the
/// traversal, and gets that turn once nothing excludes it.
#[test]
fn excluded_peers_keep_their_turn_and_are_never_drawn() {
    for seed in 0..32 {
        let mut entropy = Seed(seed).stream("overlay-excluded");
        let peers = PeerSet::new(0, 0..10);
        let mut traversal = Traversal::default();
        let excluded = BTreeSet::from([3, 7]);
        let drawn: BTreeSet<_> = (0..7)
            .map(|_| next(&mut traversal, &peers, &excluded, &mut entropy).unwrap())
            .collect();
        assert_eq!(
            drawn,
            (1..10).filter(|peer| !excluded.contains(peer)).collect()
        );
        let rest: BTreeSet<_> = (0..2)
            .map(|_| draw(&mut traversal, &peers, &mut entropy).unwrap())
            .collect();
        assert_eq!(rest, excluded, "seed {seed}: their turn waited");
        let everyone = (1..10).collect();
        assert_eq!(
            next(&mut traversal, &peers, &everyone, &mut entropy),
            None,
            "nothing outside the exclusion"
        );
    }
}

#[test]
fn unavailable_entropy_cannot_install_predictable_or_partial_order() {
    let peers = PeerSet::new(0, 0..5);
    let mut traversal = Traversal::default();
    let failed = traversal.next_with(&peers, &BTreeSet::new(), |order| {
        order.reverse();
        Err("entropy unavailable")
    });
    assert_eq!(failed, Err("entropy unavailable"));
    let mut entropy = Seed(11).stream("overlay-traversal");
    let seen: BTreeSet<_> = (0..4)
        .map(|_| draw(&mut traversal, &peers, &mut entropy).unwrap())
        .collect();
    assert_eq!(seen, (1..5).collect());
}
