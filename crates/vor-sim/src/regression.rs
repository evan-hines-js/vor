//! Durable, human-readable shrunk failures. A world replays every committed
//! regression on each run: an open regression must still reproduce its recorded
//! witness, and a fixed one must run without any violation.
//!
//! [`Regressions`] is the one harness every world's seeded and committed
//! tests share: [`Regressions::explore`] runs the seed budget, shrinking and
//! recording each new failure, and [`Regressions::replay_committed`] replays
//! what is committed.
use crate::{replay, run, shrink, FailingTrace, Seed, World};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    env::VarError,
    fmt::Debug,
    io,
    ops::Range,
    path::{Path, PathBuf},
};

/// The first seed a run explores, `0` unless set.
pub const FIRST_SEED: &str = "VOR_SIM_FIRST_SEED";
/// How many seeds a run explores, the world's own budget unless set.
pub const SEEDS: &str = "VOR_SIM_SEEDS";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// A known defect. Replay must reproduce exactly `violation`.
    Open,
    /// The defect is fixed. Replay must complete without a violation.
    Fixed,
}

/// The name of a simulated world: lowercase ASCII letters, digits, and `_`,
/// so it is one file-name component and no world's name begins another's
/// file names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct WorldName(String);

/// A world name with a character outside `[a-z0-9_]`, or none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a world name is one or more of a-z, 0-9 and _")]
pub struct InvalidWorldName;

impl WorldName {
    /// Validate a world name.
    ///
    /// # Errors
    /// Returns `InvalidWorldName` for an empty name or characters outside `[a-z0-9_]`.
    pub fn new(name: String) -> Result<Self, InvalidWorldName> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(InvalidWorldName);
        }
        Ok(Self(name))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for WorldName {
    type Error = InvalidWorldName;
    fn try_from(name: String) -> Result<Self, InvalidWorldName> {
        Self::new(name)
    }
}

impl From<WorldName> for String {
    fn from(name: WorldName) -> Self {
        name.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Regression<A> {
    world: WorldName,
    seed: Seed,
    status: Status,
    /// `Debug` rendering of the typed invariant witness.
    violation: String,
    actions: Vec<A>,
}

impl<A> Regression<A> {
    #[must_use]
    pub fn world(&self) -> &WorldName {
        &self.world
    }
    #[must_use]
    pub fn seed(&self) -> Seed {
        self.seed
    }
    #[must_use]
    pub fn status(&self) -> Status {
        self.status
    }
    /// The `Debug` rendering of the recorded invariant witness.
    #[must_use]
    pub fn violation(&self) -> &str {
        &self.violation
    }
    #[must_use]
    pub fn actions(&self) -> &[A] {
        &self.actions
    }
}

impl<A: Clone> Regression<A> {
    /// An open regression for a failing trace.
    pub fn open<V: Debug>(world: WorldName, trace: &FailingTrace<A, V>) -> Self {
        Self {
            world,
            seed: trace.seed(),
            status: Status::Open,
            violation: format!("{:?}", trace.violation()),
            actions: trace.actions(),
        }
    }
}

fn invalid(error: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// Write the regression under a content-addressed name. Recording the same
/// failure again returns the existing path without rewriting it.
///
/// # Errors
/// Returns an I/O error if serialization, directory creation, or writing fails.
pub fn record<A: Serialize>(directory: &Path, regression: &Regression<A>) -> io::Result<PathBuf> {
    let mut text = serde_json::to_string_pretty(regression).map_err(invalid)?;
    text.push('\n');
    let mut hash = Sha256::new();
    hash.update(serde_json::to_vec(&regression.actions).map_err(invalid)?);
    hash.update(regression.violation.as_bytes());
    let digest = hash.finalize();
    let suffix = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    std::fs::create_dir_all(directory)?;
    let path = directory.join(format!(
        "{}-seed{}-{suffix:08x}.json",
        regression.world.as_str(),
        regression.seed.0
    ));
    if !path.exists() {
        std::fs::write(&path, text)?;
    }
    Ok(path)
}

/// Load every regression recorded for `world`, sorted by file name. A missing
/// directory has no regressions; an unreadable file is an error, never skipped.
///
/// # Errors
/// Returns an I/O error for unreadable directories or files, malformed JSON,
/// or a regression naming another world. A missing directory is empty.
pub fn load_all<A: DeserializeOwned>(
    directory: &Path,
    world: &WorldName,
) -> io::Result<Vec<(PathBuf, Regression<A>)>> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let prefix = format!("{}-seed", world.as_str());
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let matches = path
            .extension()
            .is_some_and(|extension| extension == "json")
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix));
        if matches {
            paths.push(path);
        }
    }
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let regression: Regression<A> =
                serde_json::from_str(&std::fs::read_to_string(&path)?).map_err(invalid)?;
            if regression.world != *world {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} names world {}",
                        path.display(),
                        regression.world.as_str()
                    ),
                ));
            }
            Ok((path, regression))
        })
        .collect()
}

/// Why a world's harness run failed.
#[derive(Debug, thiserror::Error)]
pub enum HarnessError {
    #[error("{name} must be a whole number, not {value:?}")]
    Seeds { name: &'static str, value: String },
    #[error("seed range starting at {first} with {count} seeds exceeds the representable range")]
    SeedRangeOverflow { first: u64, count: u64 },
    #[error("regressions could not be read or written: {0}")]
    Io(#[from] io::Error),
    #[error("seed {0:?} did not replay exactly")]
    Diverged(Seed),
    #[error("failing seed {0:?} did not replay while shrinking")]
    Unshrinkable(Seed),
    #[error("shrunk failures recorded:\n{}", .0.join("\n"))]
    Recorded(Vec<String>),
    #[error("committed regressions do not hold:\n{}", .0.join("\n"))]
    Committed(Vec<String>),
}

/// The seeds a run explores: [`FIRST_SEED`] onwards, [`SEEDS`] of them, or
/// `default` of them when that is unset. A setting that is present but not a
/// whole number is an error, never the default.
///
/// # Errors
/// Returns `Seeds` for an invalid setting or `SeedRangeOverflow` when the
/// exclusive end of the requested range cannot be represented.
pub fn seed_range(default: u64) -> Result<Range<u64>, HarnessError> {
    seed_range_from(|name| std::env::var(name), default)
}

/// [`seed_range`], reading each setting through `read`.
///
/// # Errors
/// Returns `Seeds` for a non-Unicode or non-numeric setting, or
/// `SeedRangeOverflow` if the requested range's exclusive end overflows.
pub fn seed_range_from(
    read: impl Fn(&str) -> Result<String, VarError>,
    default: u64,
) -> Result<Range<u64>, HarnessError> {
    let setting = |name: &'static str, default: u64| match read(name) {
        Err(VarError::NotPresent) => Ok(default),
        Err(VarError::NotUnicode(value)) => Err(HarnessError::Seeds {
            name,
            value: value.to_string_lossy().into_owned(),
        }),
        Ok(value) => value
            .parse()
            .map_err(|_| HarnessError::Seeds { name, value }),
    };
    let first = setting(FIRST_SEED, 0)?;
    let count = setting(SEEDS, default)?;
    let end = first
        .checked_add(count)
        .ok_or(HarnessError::SeedRangeOverflow { first, count })?;
    Ok(first..end)
}

/// One world's committed regressions, kept in one directory.
#[derive(Clone, Debug)]
pub struct Regressions {
    world: WorldName,
    directory: PathBuf,
}

impl Regressions {
    /// The regressions of the world named `world`, in `directory`.
    ///
    /// # Errors
    /// Returns `InvalidWorldName` if `world` is empty or contains characters
    /// outside `[a-z0-9_]`.
    pub fn new(world: &str, directory: PathBuf) -> Result<Self, InvalidWorldName> {
        Ok(Self {
            world: WorldName::new(world.to_owned())?,
            directory,
        })
    }

    #[must_use]
    pub fn world(&self) -> &WorldName {
        &self.world
    }

    /// Every regression committed for this world, sorted by file name.
    ///
    /// # Errors
    /// Propagates [`load_all`] errors for unreadable or invalid regressions.
    pub fn load<A: DeserializeOwned>(&self) -> io::Result<Vec<(PathBuf, Regression<A>)>> {
        load_all(&self.directory, &self.world)
    }

    /// Run every seed of [`seed_range`]`(seeds)` through `schedule`, each
    /// trace replaying exactly. Each failure that no committed open
    /// regression already pins is shrunk and recorded, and exploration goes
    /// on, so one known defect never hides the next.
    ///
    /// # Errors
    /// Returns seed configuration or regression I/O errors, `Diverged` for
    /// a non-reproducible run, `Unshrinkable` for a non-reproducible shrink,
    /// or `Recorded` when new failures have been saved.
    pub fn explore<W: World>(
        &self,
        seeds: u64,
        schedule: impl Fn(Seed) -> Vec<W::Action>,
        factory: &impl Fn(Seed) -> W,
    ) -> Result<(), HarnessError>
    where
        W::Action: Serialize + DeserializeOwned,
    {
        let mut known: BTreeSet<String> = self
            .load::<W::Action>()?
            .into_iter()
            .filter(|(_, regression)| regression.status == Status::Open)
            .map(|(_, regression)| regression.violation)
            .collect();
        let mut failures = Vec::new();
        for seed in seed_range(seeds)?.map(Seed) {
            let trace = run(seed, &schedule(seed), factory);
            replay(&trace, factory).map_err(|_| HarnessError::Diverged(seed))?;
            let Err(failing) = &trace else {
                continue;
            };
            if known.contains(&format!("{:?}", failing.violation())) {
                continue;
            }
            let minimal = shrink(failing, factory).map_err(|_| HarnessError::Unshrinkable(seed))?;
            let recorded = Regression::open(self.world.clone(), &minimal);
            let path = record(&self.directory, &recorded)?;
            failures.push(format!("{:?} -> {}", minimal.violation(), path.display()));
            known.insert(recorded.violation);
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(HarnessError::Recorded(failures))
        }
    }

    /// Replay every committed regression: each replays exactly, an open one
    /// still reproduces its recorded witness, and a fixed one runs without
    /// any violation. Every regression that does not hold is reported.
    ///
    /// # Errors
    /// Returns regression I/O errors or `Committed` when a trace diverges,
    /// an open regression no longer reproduces, or a fixed regression fails.
    pub fn replay_committed<W: World>(
        &self,
        factory: &impl Fn(Seed) -> W,
    ) -> Result<(), HarnessError>
    where
        W::Action: DeserializeOwned,
    {
        let mut mismatches = Vec::new();
        for (path, regression) in self.load::<W::Action>()? {
            let trace = run(regression.seed, &regression.actions, factory);
            let observed = trace
                .as_ref()
                .err()
                .map(|failing| format!("{:?}", failing.violation()));
            if replay(&trace, factory).is_err() {
                mismatches.push(format!(
                    "{} did not replay exactly; its first run saw {observed:?}",
                    path.display()
                ));
                continue;
            }
            match regression.status {
                Status::Open if observed.as_deref() != Some(regression.violation.as_str()) => {
                    mismatches.push(format!(
                        "{} no longer reproduces {}, it saw {observed:?}; mark it fixed",
                        path.display(),
                        regression.violation
                    ));
                }
                Status::Fixed if observed.is_some() => {
                    mismatches.push(format!("{} regressed: {observed:?}", path.display()));
                }
                Status::Open | Status::Fixed => {}
            }
        }
        if mismatches.is_empty() {
            Ok(())
        } else {
            Err(HarnessError::Committed(mismatches))
        }
    }
}
