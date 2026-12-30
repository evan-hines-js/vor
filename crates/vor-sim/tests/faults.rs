use openmls_traits::clock::OpenMlsClock;
use std::time::Duration;
use vor_core::UnixSeconds;
use vor_sim::regression::{self, Regression, Status, WorldName};
use vor_sim::{Clock, Seed};

#[test]
fn device_clocks_skew_advance_and_rewind_independently() {
    let a = Clock::new(UnixSeconds::new(1_000).unwrap());
    let b = Clock::new(UnixSeconds::new(1_000 - 30).unwrap());
    assert!(a.advance(Duration::from_secs(10)));
    assert_eq!(a.unix_seconds(), Some(1_010));
    assert_eq!(b.unix_seconds(), Some(970));
    assert!(b.rewind(Duration::from_secs(70)));
    assert_eq!(b.unix_seconds(), Some(900));
    assert!(
        !b.rewind(Duration::from_secs(901)),
        "rewind below the epoch must not mutate"
    );
    assert_eq!(b.now(), UnixSeconds::new(900).unwrap());
}

#[test]
fn generated_actions_are_reproducible_per_seed() {
    use rand::RngExt;
    let draw = |rng: &mut rand_chacha::ChaCha20Rng| rng.random_range(0..1000u32);
    assert_eq!(Seed(4).generate(16, draw), Seed(4).generate(16, draw));
    assert_ne!(Seed(4).generate(16, draw), Seed(5).generate(16, draw));
}

#[test]
fn regressions_round_trip_through_readable_json() {
    let directory = tempfile::tempdir().unwrap();
    let toy = WorldName::new("toy".into()).unwrap();
    let recorded = Regression::open(toy.clone(), &failing_toy());
    assert_eq!(recorded.seed(), Seed(9));
    assert_eq!(recorded.status(), Status::Open);
    assert_eq!(recorded.violation(), "Lost(3)");
    assert_eq!(recorded.actions(), [1u8, 2, 3]);
    let path = regression::record(directory.path(), &recorded).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"violation\": \"Lost(3)\""), "{text}");
    assert_eq!(
        regression::record(directory.path(), &recorded).unwrap(),
        path
    );
    let loaded: Vec<(_, Regression<u8>)> = regression::load_all(directory.path(), &toy).unwrap();
    assert_eq!(loaded, vec![(path, recorded)]);
    let other = WorldName::new("other".into()).unwrap();
    assert_eq!(
        regression::load_all::<u8>(directory.path(), &other)
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        regression::load_all::<u8>(&directory.path().join("absent"), &toy)
            .unwrap()
            .len(),
        0
    );
}

/// A world name becomes part of a file name, so it can never leave the
/// regression directory or begin another world's file names.
#[test]
fn world_names_are_one_plain_file_name_component() {
    for name in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        "..",
        "Toy",
        "toy-two",
        "toy two",
    ] {
        assert!(WorldName::new(name.into()).is_err(), "{name:?}");
    }
    assert!(serde_json::from_str::<Regression<u8>>(
        r#"{"world":"../escape","seed":1,"status":"open","violation":"x","actions":[]}"#
    )
    .is_err());
    assert_eq!(
        WorldName::new("sim_world2".into()).unwrap().as_str(),
        "sim_world2"
    );
}

/// A world that loses the packet numbered 3.
struct Toy;
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lost(u8);
impl vor_sim::World for Toy {
    type Action = u8;
    type Violation = Lost;
    fn step(&mut self, action: &u8) -> Result<(), Lost> {
        if *action == 3 {
            Err(Lost(3))
        } else {
            Ok(())
        }
    }
    fn check(&self) -> Result<(), Lost> {
        Ok(())
    }
    fn observe(&self) -> vor_sim::StateDigest {
        vor_sim::StateDigest::new([0; 32])
    }
}

fn failing_toy() -> vor_sim::FailingTrace<u8, Lost> {
    vor_sim::run(Seed(9), &[1, 2, 3], &|_| Toy).unwrap_err()
}
