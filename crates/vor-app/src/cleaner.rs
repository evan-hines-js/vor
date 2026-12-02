//! Cleaning a file before this device shares it with a vault's members:
//! the person's chosen program, such as exiftool, takes the file's bytes on
//! its standard input and gives the cleaned file back on its standard
//! output, and the cleaned bytes, held in memory, are what Vor encrypts and
//! shares. No copy of either touches the disk. A cleaner that fails, stops
//! responding or answers with nothing refuses the share; the original never
//! goes in its place.
//!
//! The program and its arguments are this device's own setting for one
//! home, kept sealed in the home's record and never shared with anyone.
//! A cleaner removes the details a file carries inside it, such as a
//! photo's location or a document's author, and leaves what the file shows.
use crate::refusal::{refuse, Refusal};
use crate::AppError;
use serde::{Deserialize, Serialize};
use std::{
    io::{ErrorKind, Read, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};
use vor_files::{
    cancel::Cancel,
    record::{FileSize, MAX_FILE_BYTES},
    transfer::Source,
};
use vor_vault::home::Home;
use vor_vault::{DeviceSetting, SettingName};
use zeroize::Zeroizing;

#[cfg(all(test, feature = "networked"))]
mod tests;

/// The cleaner Vor suggests when it is on this computer's `PATH`.
pub const EXIFTOOL: &str = "exiftool";

/// exiftool's arguments: remove every tag it can write, read the file
/// from standard input and write the cleaned file to standard output.
pub const EXIFTOOL_ARGUMENTS: [&str; 4] = ["-all=", "-o", "-", "-"];

/// How long a cleaner may go without taking input or giving output before
/// Vor ends it.
pub const STALL: Duration = Duration::from_secs(30);

/// How much larger than the file a cleaned file may come back: a cleaner
/// removes details, and a small margin covers one that rewrites a header.
const MARGIN: u64 = 64 * 1024;

/// The most arguments a cleaner takes, and the longest one.
const MOST_ARGUMENTS: usize = 32;
const LONGEST_ARGUMENT: usize = 1024;
const LONGEST_PROGRAM: usize = 4096;

/// How often a running cleaner is checked for a cancel or a stall.
const TICK: Duration = Duration::from_millis(50);

/// One read or write to the cleaner.
const CHUNK: usize = 64 * 1024;

/// The small photo the cleaner test runs on, carrying an author tag that
/// says [`SAMPLE_DETAIL`].
const SAMPLE: &[u8] = include_bytes!("cleaner/sample.jpg");
const SAMPLE_DETAIL: &[u8] = b"Vor sample: hidden details";

/// The full path of the program that cleans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program(String);

impl Program {
    fn new(path: String) -> Result<Self, Refusal> {
        if path.len() <= LONGEST_PROGRAM && !path.contains('\0') && Path::new(&path).is_absolute() {
            Ok(Self(path))
        } else {
            Err(Refusal::CleanerProgram)
        }
    }

    fn path(&self) -> &Path {
        Path::new(&self.0)
    }
}

/// A cleaner: its program and the arguments it runs with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cleaner {
    program: Program,
    arguments: Vec<String>,
}

/// A cleaner as a request and the setting carry it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    program: String,
    arguments: Vec<String>,
}

impl Cleaner {
    fn new(text: Text) -> Result<Self, Refusal> {
        let program = Program::new(text.program)?;
        if text.arguments.len() > MOST_ARGUMENTS
            || text
                .arguments
                .iter()
                .any(|argument| argument.len() > LONGEST_ARGUMENT || argument.contains('\0'))
        {
            return Err(Refusal::CleanerArguments);
        }
        Ok(Self {
            program,
            arguments: text.arguments,
        })
    }

    fn text(&self) -> Text {
        Text {
            program: self.program.0.clone(),
            arguments: self.arguments.clone(),
        }
    }
}

impl Serialize for Cleaner {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.text().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Cleaner {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        Self::new(Text::deserialize(decoder)?).map_err(refuse)
    }
}

/// Whether this device cleans each file before sharing it: off until the
/// person turns it on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Cleaning {
    #[default]
    Off,
    On(Cleaner),
}

impl Cleaning {
    #[must_use]
    pub fn cleaner(&self) -> Option<&Cleaner> {
        match self {
            Self::Off => None,
            Self::On(cleaner) => Some(cleaner),
        }
    }
}

impl From<Option<Cleaner>> for Cleaning {
    fn from(cleaner: Option<Cleaner>) -> Self {
        cleaner.map_or(Self::Off, Self::On)
    }
}

impl DeviceSetting for Cleaning {
    const NAME: SettingName = SettingName::Cleaner;
    type Error = InvalidSetting;
    fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(&self.cleaner().map(Cleaner::text))
            .expect("a cleaner's text always encodes")
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let text: Option<Text> = serde_json::from_slice(bytes).map_err(|_| InvalidSetting)?;
        text.map(Cleaner::new)
            .transpose()
            .map(Self::from)
            .map_err(|_| InvalidSetting)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid cleaner setting")]
pub struct InvalidSetting;

/// The open home's cleaning, or off when this device never turned it on.
///
/// # Errors
/// Returns an error if the home setting cannot be read or decoded.
pub fn load(home: &Home) -> Result<Cleaning, AppError> {
    Ok(home
        .setting::<Cleaning>()
        .map_err(AppError::from)?
        .unwrap_or_default())
}

/// Save this device’s cleaning choice in the home.
///
/// # Errors
/// Returns an error if sealing or persisting the setting fails.
pub fn save(
    home: &mut Home,
    cleaning: &Cleaning,
    provider: &vor_crypto::Provider,
) -> Result<(), AppError> {
    home.save_setting(cleaning, provider)
        .map_err(AppError::from)
}

/// exiftool, when a folder `path` names (a `PATH` value) holds it. Nothing
/// beyond those folders is searched, and nothing runs.
#[must_use]
pub fn suggestion(path: Option<&std::ffi::OsStr>) -> Option<Cleaner> {
    let found = std::env::split_paths(path?)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join(EXIFTOOL))
        .find(|candidate| runnable(candidate))?;
    Cleaner::new(Text {
        program: found.into_os_string().into_string().ok()?,
        arguments: EXIFTOOL_ARGUMENTS.map(str::to_owned).to_vec(),
    })
    .ok()
}

fn runnable(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

/// Why a cleaner did not clean a file. Every one refuses the share.
#[derive(Debug, thiserror::Error)]
pub enum CleanError {
    #[error("The cleaner program could not start, so nothing was shared. Check its full path under Clean files before sharing.")]
    Start(std::io::ErrorKind),
    #[error("The cleaner stopped with an error (exit status {0}), so nothing was shared.")]
    Failed(i32),
    #[error("The cleaner was ended before it finished, so nothing was shared.")]
    Ended,
    #[error("The cleaner gave back nothing, so nothing was shared.")]
    Empty,
    #[error("The cleaner gave back more than the file held, so nothing was shared.")]
    TooLarge,
    #[error("The cleaner stopped responding, so Vor ended it and shared nothing.")]
    Stalled,
    #[error("Vor could not pass the file to the cleaner or read back what it gave, so nothing was shared.")]
    Stream(std::io::ErrorKind),
    #[error("Cleaning was canceled.")]
    Canceled,
}

/// A cleaned file, held in memory and wiped once it is dropped.
pub struct Cleaned {
    bytes: Zeroizing<Vec<u8>>,
    size: FileSize,
}

impl Cleaned {
    #[must_use]
    pub fn size(&self) -> FileSize {
        self.size
    }

    #[must_use]
    pub fn into_source(self) -> Source {
        Source::new(Box::new(std::io::Cursor::new(self.bytes)), self.size)
    }
}

impl Cleaner {
    /// Run the cleaner on the `size` bytes `input` gives, until it ends,
    /// `cancel` or it goes `stall` without taking or giving a byte. The
    /// cleaned file is no larger than `size` and a small margin.
    ///
    /// # Errors
    /// Returns an error if the output buffer cannot be reserved, the program
    /// cannot start or exits unsuccessfully, streaming fails, output is empty
    /// or too large, or the operation is cancelled or stalls.
    ///
    /// # Panics
    /// Panics if a successfully spawned child lacks its explicitly piped
    /// standard input or output, or a worker thread cannot be spawned.
    pub fn clean(
        &self,
        input: &mut (dyn Read + Send),
        size: FileSize,
        cancel: &Cancel,
        stall: Duration,
    ) -> Result<Cleaned, CleanError> {
        let limit = usize::try_from(size.get().saturating_add(MARGIN).min(MAX_FILE_BYTES))
            .map_err(|_| CleanError::TooLarge)?;
        // Room for the whole cleaned file up front, so no copy of it is
        // left behind in memory as the buffer grows.
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(limit)
            .map_err(|_| CleanError::TooLarge)?;
        let mut command = Command::new(self.program.path());
        command
            .args(&self.arguments)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(path) = std::env::var_os("PATH") {
            command.env("PATH", path);
        }
        vor_fs::child::own_group(&mut command);
        let mut child = command
            .spawn()
            .map_err(|error| CleanError::Start(error.kind()))?;
        let stdin = child.stdin.take().expect("standard input is piped");
        let stdout = child.stdout.take().expect("standard output is piped");
        let running = Running::new(child);
        let activity = Activity::new();
        let (read, fed, ending) = std::thread::scope(|scope| {
            let watching = scope.spawn(|| running.watch(&activity, cancel, stall));
            let feeding = scope.spawn(|| feed(input, stdin, &activity));
            let read = collect(stdout, &mut bytes, limit, &activity);
            if read.is_err() {
                running.end();
            }
            let fed = feeding
                .join()
                .unwrap_or(Err(CleanError::Stream(ErrorKind::Other)));
            activity.finish();
            let ending = watching
                .join()
                .unwrap_or(Ending::Stopped(CleanError::Stream(ErrorKind::Other)));
            (read, fed, ending)
        });
        let status = match ending {
            Ending::Exited(status) => status,
            Ending::Stopped(reason) => {
                running.end();
                return Err(reason);
            }
        };
        if let Err(CleanError::TooLarge) = read {
            return Err(CleanError::TooLarge);
        }
        if !status.success() {
            return Err(status.code().map_or(CleanError::Ended, CleanError::Failed));
        }
        read?;
        fed?;
        if bytes.is_empty() {
            return Err(CleanError::Empty);
        }
        let size = FileSize::new(bytes.len() as u64).map_err(|_| CleanError::TooLarge)?;
        Ok(Cleaned { bytes, size })
    }

    /// Run the cleaner on the built-in sample photo: whether the detail
    /// it carries is gone from what came back.
    ///
    /// # Errors
    /// Returns an error if cleaning the sample fails; see [`Self::clean`].
    pub fn test_sample(&self, stall: Duration) -> Result<bool, CleanError> {
        let size = FileSize::new(SAMPLE.len() as u64).map_err(|_| CleanError::TooLarge)?;
        let cleaned = self.clean(&mut &SAMPLE[..], size, &Cancel::default(), stall)?;
        Ok(!cleaned
            .bytes
            .windows(SAMPLE_DETAIL.len())
            .any(|window| window == SAMPLE_DETAIL))
    }
}

/// When a running cleaner last took or gave a byte, and whether both its
/// streams are done.
struct Activity {
    state: Mutex<State>,
    finished: Condvar,
}

struct State {
    last: Instant,
    finished: bool,
}

impl Activity {
    fn new() -> Self {
        Self {
            state: Mutex::new(State {
                last: Instant::now(),
                finished: false,
            }),
            finished: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn moved(&self) {
        self.state().last = Instant::now();
    }

    fn finish(&self) {
        self.state().finished = true;
        self.finished.notify_all();
    }

    /// After at most `tick`: how long since the cleaner last moved, and
    /// whether its streams are done.
    fn wait(&self, tick: Duration) -> (Duration, bool) {
        let state = self.state();
        // Once the streams are done nothing notifies, so each wait takes
        // its whole tick while the cleaner exits.
        let (state, _) = if state.finished {
            self.finished.wait_timeout(state, tick)
        } else {
            self.finished
                .wait_timeout_while(state, tick, |state| !state.finished)
        }
        .unwrap_or_else(PoisonError::into_inner);
        (state.last.elapsed(), state.finished)
    }
}

/// How a cleaner's run ended.
enum Ending {
    Exited(ExitStatus),
    Stopped(CleanError),
}

/// The cleaner's process, and its exit once it was waited for.
struct Running(Mutex<(Child, Option<ExitStatus>)>);

impl Running {
    fn new(child: Child) -> Self {
        Self(Mutex::new((child, None)))
    }

    fn lock(&self) -> MutexGuard<'_, (Child, Option<ExitStatus>)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// End the cleaner and every program it started, once.
    fn end(&self) {
        let mut running = self.lock();
        let (child, exited) = &mut *running;
        if exited.is_none() {
            // A cleaner that cannot be ended or waited for has no exit to
            // keep; its share is refused either way.
            *exited = vor_fs::child::end(child).ok();
        }
    }

    /// Watch the cleaner until it exits once its streams are done, or end
    /// it on `cancel` or after `stall` without a byte moving.
    fn watch(&self, activity: &Activity, cancel: &Cancel, stall: Duration) -> Ending {
        loop {
            let (idle, finished) = activity.wait(TICK);
            if cancel.is_canceled() {
                self.end();
                return Ending::Stopped(CleanError::Canceled);
            }
            if idle > stall {
                self.end();
                return Ending::Stopped(CleanError::Stalled);
            }
            if finished {
                let mut running = self.lock();
                let (child, exited) = &mut *running;
                if let Some(status) = *exited {
                    return Ending::Exited(status);
                }
                match child.try_wait() {
                    Ok(Some(status)) => {
                        *exited = Some(status);
                        return Ending::Exited(status);
                    }
                    Ok(None) => {}
                    Err(error) => return Ending::Stopped(CleanError::Stream(error.kind())),
                }
            }
        }
    }
}

/// Pass the file to the cleaner, then close its input.
fn feed(
    input: &mut (dyn Read + Send),
    mut stdin: ChildStdin,
    activity: &Activity,
) -> Result<(), CleanError> {
    let mut chunk = Zeroizing::new(vec![0u8; CHUNK]);
    loop {
        let read = match input.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(CleanError::Stream(error.kind())),
        };
        stdin
            .write_all(&chunk[..read])
            .map_err(|error| CleanError::Stream(error.kind()))?;
        activity.moved();
    }
}

/// Take what the cleaner gives back, up to `limit` bytes, into `bytes`.
fn collect(
    mut stdout: ChildStdout,
    bytes: &mut Vec<u8>,
    limit: usize,
    activity: &Activity,
) -> Result<(), CleanError> {
    let mut chunk = Zeroizing::new(vec![0u8; CHUNK]);
    loop {
        let read = match stdout.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(CleanError::Stream(error.kind())),
        };
        if read > limit - bytes.len() {
            return Err(CleanError::TooLarge);
        }
        bytes.extend_from_slice(&chunk[..read]);
        activity.moved();
    }
}
