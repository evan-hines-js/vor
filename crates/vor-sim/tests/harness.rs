//! The one harness every world's seeded and committed tests share.
use std::env::VarError;
use vor_sim::regression::{seed_range_from, HarnessError, Regressions, Status};
use vor_sim::{Seed, StateDigest, World};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Action {
    Noise,
    Trigger,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Violation {
    Triggered,
}

/// A world that fails on its first trigger, unless it is built fixed.
struct Toy {
    fixed: bool,
}

impl World for Toy {
    type Action = Action;
    type Violation = Violation;
    fn step(&mut self, action: &Action) -> Result<(), Violation> {
        match action {
            Action::Trigger if !self.fixed => Err(Violation::Triggered),
            Action::Noise | Action::Trigger => Ok(()),
        }
    }
    fn check(&self) -> Result<(), Violation> {
        Ok(())
    }
    fn observe(&self) -> StateDigest {
        StateDigest::new([0; 32])
    }
}

fn settings<'a>(
    first: Option<&'a str>,
    seeds: Option<&'a str>,
) -> impl Fn(&str) -> Result<String, VarError> + 'a {
    move |name| {
        let value = match name {
            "VOR_SIM_FIRST_SEED" => first,
            "VOR_SIM_SEEDS" => seeds,
            _ => None,
        };
        value.map(str::to_owned).ok_or(VarError::NotPresent)
    }
}

#[test]
fn the_seed_range_is_the_worlds_budget_unless_set() {
    assert_eq!(seed_range_from(settings(None, None), 8).unwrap(), 0..8);
    assert_eq!(
        seed_range_from(settings(Some("40"), Some("3")), 8).unwrap(),
        40..43
    );
    assert!(seed_range_from(settings(Some(&u64::MAX.to_string()), None), 8).is_err());
    assert!(seed_range_from(settings(Some(&(u64::MAX - 1).to_string()), Some("3")), 8).is_err());
    assert_eq!(
        seed_range_from(settings(Some(&(u64::MAX - 1).to_string()), Some("1")), 8).unwrap(),
        (u64::MAX - 1)..u64::MAX
    );
    assert_eq!(
        seed_range_from(settings(Some(&u64::MAX.to_string()), Some("0")), 8).unwrap(),
        u64::MAX..u64::MAX
    );
}

/// A mistyped setting fails the run instead of silently exploring the
/// default budget.
#[test]
fn an_unparsable_seed_setting_is_an_error() {
    for (first, seeds) in [
        (None, Some("forty")),
        (None, Some("-1")),
        (None, Some("")),
        (Some("1e3"), None),
    ] {
        assert!(
            matches!(
                seed_range_from(settings(first, seeds), 8),
                Err(HarnessError::Seeds { .. })
            ),
            "{first:?} {seeds:?}"
        );
    }
}

#[test]
fn exploration_records_each_new_failure_shrunk_and_committed_ones_replay() {
    let directory = tempfile::tempdir().unwrap();
    let regressions = Regressions::new("toy", directory.path().to_owned()).unwrap();
    let schedule = |_: Seed| vec![Action::Noise, Action::Trigger, Action::Noise];
    let broken = |_| Toy { fixed: false };
    let Err(HarnessError::Recorded(failures)) = regressions.explore(2, schedule, &broken) else {
        panic!("the trigger fails")
    };
    // Both seeds fail the same way: only the first is recorded.
    assert_eq!(failures.len(), 1, "{failures:?}");
    let committed = regressions.load::<Action>().unwrap();
    assert_eq!(committed.len(), 1);
    assert_eq!(committed[0].1.actions(), [Action::Trigger]);
    assert_eq!(committed[0].1.status(), Status::Open);
    // A failure an open regression pins does not fail exploration again.
    regressions.explore(2, schedule, &broken).unwrap();
    regressions.replay_committed(&broken).unwrap();
    // An open regression that no longer reproduces must be marked fixed.
    let fixed = |_| Toy { fixed: true };
    assert!(matches!(
        regressions.replay_committed(&fixed),
        Err(HarnessError::Committed(mismatches)) if mismatches.len() == 1
    ));
}

#[test]
fn a_fixed_regression_that_fails_again_has_regressed() {
    let directory = tempfile::tempdir().unwrap();
    let regressions = Regressions::new("toy", directory.path().to_owned()).unwrap();
    let broken = |_| Toy { fixed: false };
    let _ = regressions.explore(1, |_| vec![Action::Trigger], &broken);
    let (path, _) = regressions.load::<Action>().unwrap().remove(0);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("\"open\"", "\"fixed\"")).unwrap();
    regressions
        .replay_committed(&|_| Toy { fixed: true })
        .unwrap();
    assert!(matches!(
        regressions.replay_committed(&broken),
        Err(HarnessError::Committed(mismatches)) if mismatches.len() == 1
    ));
}
