//! Equal seeds produce equal MLS output, however many threads are running.
//! Every random draw `OpenMLS` makes comes from the supplied provider RNG in a
//! fixed order, so commits and welcomes replay exactly for the simulator.
use std::collections::BTreeSet;
use vor_crypto::GroupSession;
use vor_ids::GroupId;
use vor_sim::Seed;

const JOINERS: usize = 5;
const RUNS: usize = 24;

fn membership_output(seed: Seed) -> Vec<Vec<u8>> {
    let clock = vor_test_fixtures::clock();
    let provider = |label: &str| vor_test_fixtures::provider(seed.0, label, &clock);
    let owner = vor_test_fixtures::identity(GroupId::from_bytes([7; 32]), provider("owner"));
    let mut session =
        GroupSession::create(owner, vor_test_fixtures::test_master_key().authority_root()).unwrap();
    let mut output = Vec::new();
    for joiner in 0..JOINERS {
        let added = vor_test_fixtures::admit(
            &mut session,
            vor_core::vault::MemberAccess::ReadWrite,
            provider(&format!("joiner-{joiner}")),
        );
        output.push(added.commit);
        output.push(
            added
                .session
                .save_sealed(vor_test_fixtures::test_master_key())
                .unwrap()
                .as_bytes()
                .to_vec(),
        );
    }
    output
}

#[test]
fn equal_seeds_give_equal_membership_output_under_concurrency() {
    let outputs: BTreeSet<_> = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..RUNS)
            .map(|_| scope.spawn(|| membership_output(Seed(0))))
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    });
    assert_eq!(
        outputs.len(),
        1,
        "equal-seed MLS output depends on the thread schedule"
    );
}

/// The owner's commit of a batch of key refreshes from several members.
fn refresh_batch(seed: Seed) -> Vec<u8> {
    let mut sessions = vor_test_fixtures::create_n_member_group(
        GroupId::from_bytes([8; 32]),
        JOINERS,
        seed.0,
        &vor_test_fixtures::clock(),
    );
    let (owner, members) = sessions.split_first_mut().unwrap();
    let refreshes: Vec<_> = members
        .iter_mut()
        .map(|member| {
            let device = member.device_id().unwrap();
            (device, member.propose_refresh().unwrap())
        })
        .collect();
    owner
        .as_committer_mut()
        .unwrap()
        .commit_refreshes(&refreshes)
        .unwrap()
        .commit()
        .to_vec()
}

/// A commit carrying several members' update proposals lists them in the
/// same order in every run, so a batch of key refreshes replays exactly.
#[test]
fn equal_seeds_give_equal_refresh_batches() {
    let outputs: BTreeSet<_> = (0..RUNS).map(|_| refresh_batch(Seed(1))).collect();
    assert_eq!(
        outputs.len(),
        1,
        "equal-seed refresh batches depend on hash map order"
    );
}
