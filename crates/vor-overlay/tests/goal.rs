//! A Sync's goal over the production selection: the authority first, then
//! the private fair traversal, one attempt at a time, until two distinct
//! peers completed, three were tried, or every other member was.
use rand::seq::SliceRandom;
use std::{collections::BTreeSet, convert::Infallible};
use vor_overlay::{AuthoritySet, Exchange, Goal, PeerSet, Step, Traversal};
use vor_sim::Seed;

/// How one goal ended.
#[derive(Debug, Eq, PartialEq)]
enum Ended {
    Complete,
    Exhausted,
}

/// Run one goal over `roster` to its end, each attempt ending as
/// `exchange` says for its peer: the peers it dialed, in order, and how it
/// ended.
fn run_goal(
    roster: &AuthoritySet<usize>,
    data: &mut Traversal<usize>,
    entropy: &mut rand_chacha::ChaCha20Rng,
    mut exchange: impl FnMut(usize) -> Exchange,
) -> (Vec<usize>, Ended) {
    let mut goal = Goal::default();
    let mut dialed = Vec::new();
    loop {
        let step = goal
            .next_with(roster, data, |peers| {
                peers.shuffle(entropy);
                Ok::<_, Infallible>(())
            })
            .unwrap();
        match step {
            Step::Dial(attempt) => {
                let peer = *attempt.peer();
                dialed.push(peer);
                goal = attempt.finished(exchange(peer));
            }
            Step::Complete => return (dialed, Ended::Complete),
            Step::Exhausted => return (dialed, Ended::Exhausted),
        }
    }
}

fn roster(local: usize, members: impl IntoIterator<Item = usize>) -> AuthoritySet<usize> {
    PeerSet::new(local, members).with_authority(0).unwrap()
}

#[test]
fn the_committer_is_first_in_every_goal_and_data_stays_fair() {
    for seed in 0..32 {
        let mut entropy = Seed(seed).stream("authority-selection");
        let peers = roster(1, 0..20);
        let mut traversal = Traversal::default();
        let mut data = BTreeSet::new();
        for _ in 0..18 {
            let (dialed, ended) = run_goal(&peers, &mut traversal, &mut entropy, |_| {
                Exchange::Completed
            });
            assert_eq!(ended, Ended::Complete);
            assert_eq!(dialed.len(), 2);
            assert_eq!(dialed[0], 0, "the committer first");
            data.insert(dialed[1]);
        }
        assert_eq!(data, (2..20).collect(), "seed {seed}");
    }
}

#[test]
fn missing_authority_is_rejected_at_the_roster_boundary() {
    assert!(PeerSet::new(1, [0, 1, 2]).with_authority(3).is_err());
}

#[test]
fn entropy_failure_ends_the_goal_without_an_authority_check_or_an_order() {
    let peers = roster(1, [0, 1, 2]);
    let mut traversal = Traversal::default();
    let Ok(Step::Dial(attempt)) =
        Goal::default().next_with(&peers, &mut traversal, |_| Err("unused"))
    else {
        panic!("the committer first, with no shuffle")
    };
    assert_eq!(*attempt.peer(), 0);
    let failed = attempt
        .finished(Exchange::Failed)
        .next_with(&peers, &mut traversal, |_| Err("unavailable"));
    assert!(matches!(failed, Err("unavailable")));
    let Ok(Step::Dial(attempt)) =
        Goal::default().next_with(&peers, &mut traversal, |_| Err("unused"))
    else {
        panic!("a new goal tries the committer first")
    };
    // Sorted order pops 2, so this distinguishes the data turn from authority.
    let Ok(Step::Dial(data)) =
        attempt
            .finished(Exchange::Completed)
            .next_with(&peers, &mut traversal, |_| Ok::<_, &str>(()))
    else {
        panic!("a data turn")
    };
    assert_eq!(*data.peer(), 2);
}

#[test]
fn goals_complete_with_two_distinct_peers_and_cover_the_roster() {
    for size in 2..20 {
        for local in [0, 1] {
            for seed in 0..16 {
                let mut entropy = Seed(seed).stream("distinct-authority");
                let peers = roster(local, 0..size);
                let mut traversal = Traversal::default();
                let mut seen = BTreeSet::new();
                for _ in 0..size * 2 {
                    let (dialed, ended) = run_goal(&peers, &mut traversal, &mut entropy, |_| {
                        Exchange::Completed
                    });
                    assert_eq!(ended, Ended::Complete);
                    assert_eq!(dialed.len(), (size - 1).min(2));
                    let distinct: BTreeSet<_> = dialed.iter().collect();
                    assert_eq!(distinct.len(), dialed.len());
                    if local != 0 {
                        assert_eq!(dialed[0], 0, "the committer first");
                    }
                    seen.extend(dialed);
                }
                assert_eq!(seen, (0..size).filter(|peer| *peer != local).collect());
            }
        }
    }
}

#[test]
fn failed_attempts_move_to_the_next_peer_never_back_and_three_end_the_goal() {
    for size in 2..12 {
        for local in [0, 1] {
            for seed in 0..8 {
                let mut entropy = Seed(seed).stream("failed-attempts");
                let peers = roster(local, 0..size);
                let mut traversal = Traversal::default();
                let (dialed, ended) =
                    run_goal(&peers, &mut traversal, &mut entropy, |_| Exchange::Failed);
                assert_eq!(ended, Ended::Exhausted, "no answer ends the goal");
                let distinct: BTreeSet<_> = dialed.iter().copied().collect();
                assert_eq!(distinct.len(), dialed.len(), "no peer twice");
                let others: BTreeSet<_> = (0..size).filter(|peer| *peer != local).collect();
                assert!(distinct.is_subset(&others));
                assert_eq!(dialed.len(), vor_overlay::ATTEMPTS.min(others.len()));
                if local != 0 {
                    assert_eq!(dialed[0], 0, "the committer first");
                }
            }
        }
    }
}

#[test]
fn an_offline_committer_costs_one_attempt_and_two_others_complete() {
    for seed in 0..32 {
        let mut entropy = Seed(seed).stream("offline-committer");
        let peers = roster(1, 0..4);
        let mut traversal = Traversal::default();
        let (dialed, ended) = run_goal(&peers, &mut traversal, &mut entropy, |peer| {
            if peer == 0 {
                Exchange::Failed
            } else {
                Exchange::Completed
            }
        });
        assert_eq!(ended, Ended::Complete);
        assert_eq!(dialed.len(), 3);
        assert_eq!(dialed[0], 0);
        assert_eq!(
            dialed[1..].iter().copied().collect::<BTreeSet<_>>(),
            BTreeSet::from([2, 3])
        );
    }
}

#[test]
fn a_two_member_goal_completes_after_one_exchange() {
    for local in [0, 1] {
        let mut entropy = Seed(23).stream("two-members");
        let peers = roster(local, [0, 1]);
        let (dialed, ended) = run_goal(&peers, &mut Traversal::default(), &mut entropy, |_| {
            Exchange::Completed
        });
        assert_eq!(ended, Ended::Complete);
        assert_eq!(dialed, vec![1 - local]);
        let (dialed, ended) = run_goal(&peers, &mut Traversal::default(), &mut entropy, |_| {
            Exchange::Failed
        });
        assert_eq!(ended, Ended::Exhausted);
        assert_eq!(dialed, vec![1 - local]);
    }
}

#[test]
fn a_goal_never_repeats_a_peer_even_across_traversal_boundaries() {
    for count in 2..8 {
        for seed in 0..32 {
            let peers = roster(0, 0..count);
            let mut entropy = Seed(seed).stream("overlay-distinct");
            let mut outcomes = Seed(seed).stream("overlay-outcomes");
            let mut traversal = Traversal::default();
            for _ in 0..20 {
                let (dialed, _) = run_goal(&peers, &mut traversal, &mut entropy, |_| {
                    if rand::RngExt::random_bool(&mut outcomes, 0.5) {
                        Exchange::Completed
                    } else {
                        Exchange::Failed
                    }
                });
                let distinct: BTreeSet<_> = dialed.iter().collect();
                assert_eq!(distinct.len(), dialed.len(), "count {count}, seed {seed}");
            }
        }
    }
}

#[test]
fn dropping_a_goal_mid_attempt_keeps_the_traversal_fair() {
    let mut entropy = Seed(21).stream("overlay-rounds");
    let peers = roster(0, 0..4);
    let mut traversal = Traversal::default();
    let mut seen = BTreeSet::new();
    for _ in 0..3 {
        let Ok(Step::Dial(attempt)) = Goal::default().next_with(&peers, &mut traversal, |order| {
            order.shuffle(&mut entropy);
            Ok::<_, Infallible>(())
        }) else {
            panic!("peers")
        };
        seen.insert(*attempt.peer());
    }
    assert_eq!(seen, BTreeSet::from([1, 2, 3]));
}

#[test]
fn an_empty_roster_ends_the_goal_without_an_attempt() {
    let mut entropy = Seed(22).stream("overlay-rounds");
    let (dialed, ended) = run_goal(
        &roster(0, [0]),
        &mut Traversal::default(),
        &mut entropy,
        |_| Exchange::Completed,
    );
    assert_eq!(dialed.len(), 0);
    assert_eq!(ended, Ended::Exhausted);
}
