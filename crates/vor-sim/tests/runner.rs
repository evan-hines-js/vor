use openmls_traits::clock::OpenMlsClock;
use std::sync::atomic::{AtomicU8, Ordering};
use vor_core::UnixSeconds;
use vor_sim::{replay, run, shrink, Diverged, Seed, StateDigest, World};

#[test]
fn virtual_clock_retains_fractional_advances_and_rejects_overflow() {
    let clock = vor_sim::Clock::new(UnixSeconds::new(10).unwrap());
    assert!(clock.advance(std::time::Duration::from_millis(500)));
    assert_eq!(clock.unix_seconds(), Some(10));
    assert!(clock.advance(std::time::Duration::from_millis(500)));
    assert_eq!(clock.unix_seconds(), Some(11));
    assert!(!clock.advance(std::time::Duration::MAX));
    assert_eq!(clock.unix_seconds(), Some(11));
}

#[test]
fn virtual_clock_stops_at_the_last_representable_second() {
    let clock = vor_sim::Clock::new(UnixSeconds::MAX);
    assert!(!clock.advance(std::time::Duration::from_secs(1)));
    assert_eq!(clock.now(), UnixSeconds::MAX);
    assert!(clock.advance(std::time::Duration::from_millis(999)));
    assert_eq!(clock.now(), UnixSeconds::MAX);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Noise,
    Arm,
    Trigger,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Violation {
    Target,
    Different,
}
struct Machine {
    armed: bool,
    generation: u8,
}
impl World for Machine {
    type Action = Action;
    type Violation = Violation;
    fn step(&mut self, action: &Action) -> Result<(), Violation> {
        match action {
            Action::Noise => Ok(()),
            Action::Arm => {
                self.armed = true;
                Ok(())
            }
            Action::Trigger => Err(if self.armed {
                Violation::Target
            } else {
                Violation::Different
            }),
        }
    }
    fn check(&self) -> Result<(), Violation> {
        Ok(())
    }
    fn observe(&self) -> StateDigest {
        let mut digest = [0; 32];
        digest[0] = u8::from(self.armed);
        digest[1] = self.generation;
        StateDigest::new(digest)
    }
}

#[test]
fn shrink_preserves_the_original_witness_and_replays() {
    let factory = |_| Machine {
        armed: false,
        generation: 0,
    };
    let trace = run(
        Seed(3),
        &[Action::Noise, Action::Arm, Action::Noise, Action::Trigger],
        &factory,
    );
    let Err(failing) = &trace else {
        panic!("the trigger fails")
    };
    let minimized = shrink(failing, &factory).unwrap();
    assert_eq!(*minimized.violation(), Violation::Target);
    assert_eq!(
        minimized
            .steps()
            .iter()
            .map(|step| *step.action())
            .collect::<Vec<_>>(),
        [Action::Arm, Action::Trigger]
    );
    replay(&Err(minimized), &factory).unwrap();
}

#[test]
fn a_passing_run_records_every_step() {
    let factory = |_| Machine {
        armed: false,
        generation: 0,
    };
    let trace = run(Seed(3), &[Action::Noise, Action::Arm], &factory);
    let Ok(passing) = &trace else {
        panic!("no trigger, no failure")
    };
    assert_eq!(passing.seed(), Seed(3));
    assert_eq!(passing.actions(), vec![Action::Noise, Action::Arm]);
    assert_eq!(passing.steps()[1].digest().as_bytes()[0], 1);
    replay(&trace, &factory).unwrap();
}

#[test]
fn uncontrolled_input_prevents_replay_and_shrinking() {
    let generation = AtomicU8::new(0);
    let factory = |_| Machine {
        armed: false,
        generation: generation.fetch_add(1, Ordering::SeqCst),
    };
    let trace = run(Seed(3), &[Action::Arm, Action::Trigger], &factory);
    assert_eq!(replay(&trace, &factory), Err(Diverged));
    let Err(failing) = &trace else {
        panic!("the trigger fails")
    };
    assert_eq!(shrink(failing, &factory), Err(Diverged));
}
