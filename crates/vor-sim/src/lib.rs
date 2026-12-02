//! Seeded environment controls and replay/shrink machinery. Worlds invoke real
//! domain code and supply their own typed commands and invariant witnesses.
pub mod regression;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use std::{fmt::Debug, sync::Mutex, time::Duration};
use vor_core::UnixSeconds;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Seed(pub u64);

impl Seed {
    /// Independent named streams prevent scheduler choices consuming device
    /// entropy. Labels must uniquely identify the world component/device.
    #[must_use]
    pub fn stream(self, label: &str) -> ChaCha20Rng {
        ChaCha20Rng::from_seed(self.stream_seed(label))
    }

    /// The `ChaCha20` seed of stream `label`, for a generator of another
    /// `rand_chacha` version that must draw the same stream.
    #[must_use]
    pub fn stream_seed(self, label: &str) -> [u8; 32] {
        vor_ids::sign::HashDomain::SimStream.digest(&[&self.0.to_le_bytes(), label.as_bytes()])
    }

    /// Draw a typed, parameterized action list from the scheduler stream.
    pub fn generate<A>(self, length: usize, mut draw: impl FnMut(&mut ChaCha20Rng) -> A) -> Vec<A> {
        let mut rng = self.stream("scheduler");
        (0..length).map(|_| draw(&mut rng)).collect()
    }
}

/// A device's wall clock, set and moved only by the world, which can also
/// make it unreadable to the device.
pub struct Clock {
    time: Mutex<Instant>,
    /// Whether the device can read the time.
    readable: std::sync::atomic::AtomicBool,
}

/// A clock reading: whole seconds, which are always representable, and the
/// fraction of a second below them.
#[derive(Clone, Copy)]
struct Instant {
    seconds: UnixSeconds,
    fraction: Duration,
}

impl Instant {
    fn since_epoch(self) -> Duration {
        Duration::from_secs(self.seconds.as_secs()) + self.fraction
    }

    fn at(since_epoch: Duration) -> Option<Self> {
        Some(Self {
            seconds: UnixSeconds::new(since_epoch.as_secs())?,
            fraction: Duration::from_nanos(u64::from(since_epoch.subsec_nanos())),
        })
    }
}

impl Clock {
    #[must_use]
    pub fn new(start: UnixSeconds) -> Self {
        Self {
            time: Mutex::new(Instant {
                seconds: start,
                fraction: Duration::ZERO,
            }),
            readable: std::sync::atomic::AtomicBool::new(true),
        }
    }

    /// Model a device whose clock cannot be read (`false`) or can again
    /// (`true`). Time still moves with the world meanwhile.
    pub fn set_readable(&self, readable: bool) {
        self.readable
            .store(readable, std::sync::atomic::Ordering::SeqCst);
    }

    fn time(&self) -> std::sync::MutexGuard<'_, Instant> {
        self.time
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Return false without mutation if the advance cannot be represented.
    pub fn advance(&self, duration: Duration) -> bool {
        let mut time = self.time();
        match time
            .since_epoch()
            .checked_add(duration)
            .and_then(Instant::at)
        {
            Some(next) => {
                *time = next;
                true
            }
            None => false,
        }
    }

    /// Model a backwards wall-clock correction. Return false without
    /// mutation if the result would precede the Unix epoch.
    pub fn rewind(&self, duration: Duration) -> bool {
        let mut time = self.time();
        match time
            .since_epoch()
            .checked_sub(duration)
            .and_then(Instant::at)
        {
            Some(previous) => {
                *time = previous;
                true
            }
            None => false,
        }
    }

    #[must_use]
    pub fn now(&self) -> UnixSeconds {
        self.time().seconds
    }
}
impl openmls_traits::clock::OpenMlsClock for Clock {
    fn unix_seconds(&self) -> Option<u64> {
        self.readable
            .load(std::sync::atomic::Ordering::SeqCst)
            .then(|| self.now().as_secs())
    }
}

/// A digest of a world's observable state and outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateDigest([u8; 32]);
impl StateDigest {
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub trait World {
    type Action: Clone + Debug + Eq;
    /// An invariant identity plus stable witness, not a transient error string.
    type Violation: Clone + Debug + Eq;
    /// Apply one action to the world.
    ///
    /// # Errors
    /// Returns the invariant violation witnessed while applying the action.
    fn step(&mut self, action: &Self::Action) -> Result<(), Self::Violation>;
    /// Check the world's invariants without changing it.
    ///
    /// # Errors
    /// Returns the invariant violation present in the current state.
    fn check(&self) -> Result<(), Self::Violation>;
    /// Digest observable state and outputs without changing the world's state
    /// or consuming its entropy. Never put secret bytes in failure reports.
    fn observe(&self) -> StateDigest;
}

/// One action and the state it left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation<A> {
    action: A,
    digest: StateDigest,
}
impl<A> Observation<A> {
    pub fn action(&self) -> &A {
        &self.action
    }

    #[must_use]
    pub fn digest(&self) -> StateDigest {
        self.digest
    }
}

/// A run in which every action kept every invariant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassingTrace<A> {
    seed: Seed,
    initial: StateDigest,
    steps: Vec<Observation<A>>,
}

/// A run that stopped at its first violation, after the step that caused it,
/// or before any step when the world started broken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailingTrace<A, V> {
    run: PassingTrace<A>,
    violation: V,
}

impl<A: Clone> PassingTrace<A> {
    #[must_use]
    pub fn seed(&self) -> Seed {
        self.seed
    }

    #[must_use]
    pub fn steps(&self) -> &[Observation<A>] {
        &self.steps
    }

    #[must_use]
    pub fn actions(&self) -> Vec<A> {
        self.steps.iter().map(|step| step.action.clone()).collect()
    }
}

impl<A: Clone, V> FailingTrace<A, V> {
    #[must_use]
    pub fn seed(&self) -> Seed {
        self.run.seed
    }

    #[must_use]
    pub fn steps(&self) -> &[Observation<A>] {
        &self.run.steps
    }

    #[must_use]
    pub fn actions(&self) -> Vec<A> {
        self.run.actions()
    }

    pub fn violation(&self) -> &V {
        &self.violation
    }
}

/// What one run produced.
pub type Trace<A, V> = Result<PassingTrace<A>, FailingTrace<A, V>>;

/// Run the actions, checking invariants initially and after every step.
///
/// # Errors
/// Returns the trace through the first violation, including the state left
/// by a failed action, or an empty trace for an initially broken world.
pub fn run<W: World>(
    seed: Seed,
    actions: &[W::Action],
    factory: &impl Fn(Seed) -> W,
) -> Trace<W::Action, W::Violation> {
    let mut world = factory(seed);
    let mut run = PassingTrace {
        seed,
        initial: world.observe(),
        steps: Vec::new(),
    };
    if let Err(violation) = world.check() {
        return Err(FailingTrace { run, violation });
    }
    for action in actions {
        let result = world.step(action);
        // Even a failing step may have mutated durable state. Observe it and
        // check invariants before stopping so the trace includes that boundary.
        let invariant = world.check();
        run.steps.push(Observation {
            action: action.clone(),
            digest: world.observe(),
        });
        if let Err(violation) = invariant.and(result) {
            return Err(FailingTrace { run, violation });
        }
    }
    Ok(run)
}

/// The world produced a different trace from the same seed and actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Diverged;

/// Run the trace's seed and actions again and require the identical trace.
///
/// # Errors
/// Returns `Diverged` if the seed and actions produce a different trace.
pub fn replay<W: World>(
    trace: &Trace<W::Action, W::Violation>,
    factory: &impl Fn(Seed) -> W,
) -> Result<(), Diverged> {
    let recorded = match trace {
        Ok(passing) => passing,
        Err(failing) => &failing.run,
    };
    if run(recorded.seed, &recorded.actions(), factory) == *trace {
        Ok(())
    } else {
        Err(Diverged)
    }
}

/// Reduce a reproducible failure by removing chunks, then single commands.
/// Keep only candidates reproducing the same typed invariant witness, and
/// verify each retained candidate replays exactly. This yields a 1-minimal
/// trace under command deletion, not a claim of global minimality.
///
/// # Errors
/// Returns `Diverged` if the original failure or a retained smaller candidate
/// does not replay identically.
pub fn shrink<W: World>(
    trace: &FailingTrace<W::Action, W::Violation>,
    factory: &impl Fn(Seed) -> W,
) -> Result<FailingTrace<W::Action, W::Violation>, Diverged> {
    replay(&Err(trace.clone()), factory)?;
    let mut best = trace.clone();
    let mut width = best.run.steps.len().max(1);
    loop {
        let mut offset = 0;
        while offset < best.run.steps.len() {
            let actions: Vec<_> = best
                .run
                .steps
                .iter()
                .enumerate()
                .filter(|(i, _)| *i < offset || *i >= offset.saturating_add(width))
                .map(|(_, step)| step.action.clone())
                .collect();
            match run(best.run.seed, &actions, factory) {
                Err(candidate) if candidate.violation == trace.violation => {
                    replay(&Err(candidate.clone()), factory)?;
                    best = candidate;
                    offset = 0;
                }
                _ => offset += 1,
            }
        }
        if width == 1 {
            break;
        }
        width = (width / 2).max(1);
    }
    Ok(best)
}
