//! The walls around Vor's own process, so that someone who took over Vor
//! through a flaw in what it reads reaches the keys it already holds and
//! the network, and little else.
//!
//! - **macOS**: the App Sandbox, which the kernel applies at launch from
//!   the code signature's entitlements (`crates/vor-desktop/macos/
//!   entitlements.plist`). [`confine`] checks and reports it.
//! - **Linux**: Landlock limits the files Vor can open to its own folder,
//!   the drive folders, the copies folder, what the system and its
//!   window need to read and run, and the file cleaners it may run; a seccomp filter kills the process on
//!   system calls only an exploit wants, refuses raw and other unusual
//!   sockets, and keeps `clone3` out so thread flags stay filterable. Both
//!   cover every later thread and every child.
//! - **Windows**: process mitigations (no new executable memory, no remote
//!   or low-integrity or non-Microsoft DLLs, no extension points, strict
//!   handles) and a job object with UI limits.
//!
//! The rules depend only on paths known before unlock, and confinement
//! happens before the async runtime and the window start. A computer that
//! supports less gets less, said plainly ([`Walls`]), never silently.
use std::{
    fmt, io,
    path::{Path, PathBuf},
    sync::OnceLock,
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "linux", test))]
mod rules;
#[cfg(windows)]
mod windows;

/// Where bundled pluggable transports are installed, read-only and
/// runnable, on Linux.
#[cfg(target_os = "linux")]
pub const LINUX_TRANSPORTS: &str = "/usr/lib/vor/transports";

/// The person's session folders the walls need, which the caller reads
/// from the session (the footprint's one place for such reads): the
/// configuration folder (`XDG_CONFIG_HOME`) and the session's runtime
/// folder (`XDG_RUNTIME_DIR`). Only Linux names either.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionFolders {
    pub config: Option<PathBuf>,
    pub runtime: Option<PathBuf>,
}

/// The paths the walls leave open, decided before the network and before
/// any vault unlocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confinement {
    home: PathBuf,
    person: PathBuf,
    drives: Vec<PathBuf>,
    copies: PathBuf,
    transports: Option<PathBuf>,
    runtime: Option<PathBuf>,
}

impl Confinement {
    /// The confinement of a Vor whose folder is `home` (`~/.vor`), and
    /// whose person's home folder is `person`: this computer's drive
    /// folders ([`crate::system_roots`]), the Downloads folder for saved
    /// copies and outgoing bundles, the bundled transports, and the
    /// session's runtime folder of `session`.
    #[must_use]
    pub fn new(home: PathBuf, person: &Path, session: SessionFolders) -> Self {
        Self {
            home,
            person: person.to_path_buf(),
            drives: crate::system_roots(),
            copies: downloads(person, session.config.as_deref()),
            runtime: session.runtime,
            #[cfg(target_os = "linux")]
            transports: Some(PathBuf::from(LINUX_TRANSPORTS)),
            #[cfg(not(target_os = "linux"))]
            transports: None,
        }
    }

    /// The session's runtime folder, when the session names one.
    #[must_use]
    pub fn runtime(&self) -> Option<&Path> {
        self.runtime.as_deref()
    }

    /// Vor's own folder: read, write, create and remove.
    #[must_use]
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// The person's home folder: read only (owner decision D4), for the
    /// file pickers and sharing a file.
    #[must_use]
    pub fn person(&self) -> &Path {
        &self.person
    }

    /// Folders drives are mounted in: read, write, create and remove.
    #[must_use]
    pub fn drives(&self) -> &[PathBuf] {
        &self.drives
    }

    /// Where saved copies and outgoing bundles go: write and create only.
    #[must_use]
    pub fn copies(&self) -> &Path {
        &self.copies
    }

    /// The folder of bundled transports: read and run.
    #[must_use]
    pub fn transports(&self) -> Option<&Path> {
        self.transports.as_deref()
    }
}

/// The Downloads folder: on Linux the `XDG_DOWNLOAD_DIR` of the person's
/// `user-dirs.dirs`, read without running anything; elsewhere, and when it
/// names none, `Downloads` in their home folder.
fn downloads(person: &Path, config: Option<&Path>) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        let config = config.map_or_else(|| person.join(".config"), Path::to_path_buf);
        let text = std::fs::read_to_string(config.join("user-dirs.dirs")).ok();
        rules::download_dir(person, text.as_deref())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        person.join("Downloads")
    }
}

/// The confinement that applies to this process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confined {
    /// Landlock for files and seccomp for system calls, as far as this
    /// kernel supports them.
    #[cfg(target_os = "linux")]
    Linux {
        filesystem: Filesystem,
        syscalls: Syscalls,
        unix_sockets: UnixSockets,
    },
    /// The App Sandbox, from the code signature.
    #[cfg(target_os = "macos")]
    MacOs(AppSandbox),
    /// An external sandbox applies, without a verified App Sandbox entitlement.
    #[cfg(target_os = "macos")]
    ExternalMacOsSandbox,
    /// Process mitigations and a job object.
    #[cfg(windows)]
    Windows { mitigations: Mitigations, job: Job },
    /// No walls apply.
    Unconfined(Unconfined),
}

/// How Landlock limits files on this kernel.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filesystem {
    /// Landlock at this ABI version (1 to 9).
    Landlock(LandlockAbi),
    /// This kernel has no Landlock, or it is turned off.
    Unavailable,
}

/// A Landlock ABI version the kernel enforced.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LandlockAbi(u8);

#[cfg(target_os = "linux")]
impl LandlockAbi {
    /// The first ABI that limits connecting to named sockets
    /// (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`), which closes the session bus.
    pub const RESOLVE_UNIX: Self = Self(9);
    /// The first ABI that scopes signals and abstract sockets.
    pub const SCOPES: Self = Self(6);

    #[must_use]
    pub fn get(self) -> u8 {
        self.0
    }
}

/// How the seccomp filter limits system calls.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Syscalls {
    /// System calls only an exploit wants end the process, unusual socket
    /// families are refused and `clone3` reports itself missing; every
    /// other call is allowed.
    Denied,
}

/// Whether Vor can connect to named sockets outside what it was granted.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixSockets {
    /// Only the display, the system bus and Vor's own sockets.
    Restricted,
    /// Any named socket, the session bus among them.
    Open,
}

/// The macOS App Sandbox applies to this process.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppSandbox(());

/// The Windows process mitigations [`confine`] turned on, all of them.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mitigations;

/// The job object [`confine`] put this process in, with its UI limits.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job;

/// Why no walls apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unconfined {
    /// This build is not signed with Vor's entitlements, as in development.
    #[cfg(target_os = "macos")]
    Unsigned,
    /// Vor has no walls for this system.
    Unsupported,
}

/// How much the walls cover, for the person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walls {
    Full,
    Partial,
    None,
}

impl Confined {
    #[must_use]
    pub fn walls(self) -> Walls {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux {
                filesystem: Filesystem::Landlock(abi),
                unix_sockets: UnixSockets::Restricted,
                ..
            } if abi >= LandlockAbi::RESOLVE_UNIX => Walls::Full,
            #[cfg(target_os = "linux")]
            Self::Linux { .. } => Walls::Partial,
            #[cfg(target_os = "macos")]
            Self::MacOs(_) => Walls::Full,
            #[cfg(target_os = "macos")]
            Self::ExternalMacOsSandbox => Walls::Partial,
            #[cfg(windows)]
            Self::Windows { .. } => Walls::Partial,
            Self::Unconfined(_) => Walls::None,
        }
    }

    /// One plain sentence for the person.
    #[must_use]
    pub fn text(self) -> &'static str {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux {
                filesystem: Filesystem::Unavailable,
                ..
            } => "Vor's walls: partial. This Linux is too old to keep Vor out of your other files; Vor still cannot trace other programs.",
            #[cfg(target_os = "linux")]
            Self::Linux { .. } if self.walls() == Walls::Full => FULL,
            #[cfg(target_os = "linux")]
            Self::Linux { .. } => "Vor's walls: partial. This Linux keeps Vor out of your other files, but not away from your desktop's message bus, which can start other programs.",
            #[cfg(target_os = "macos")]
            Self::MacOs(_) => FULL,
            #[cfg(target_os = "macos")]
            Self::ExternalMacOsSandbox => "Vor's walls: partial. An external sandbox restricts this process, but Vor cannot verify its App Sandbox protection.",
            #[cfg(windows)]
            Self::Windows { .. } => "Vor's walls: partial. Windows keeps Vor from changing other apps and their windows, but not from reading or writing your files.",
            #[cfg(target_os = "macos")]
            Self::Unconfined(Unconfined::Unsigned) => {
                "Vor's walls: none. This copy of Vor is not a signed build, so macOS does not wall it in."
            }
            Self::Unconfined(Unconfined::Unsupported) => {
                "Vor's walls: none. Vor has no walls on this system."
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
const FULL: &str = "Vor's walls: full. Someone who took over Vor could not reach your other files, run other programs or watch other apps.";

/// A wall could not be put up, on a system that supports it.
#[derive(Debug)]
pub enum SandboxError {
    /// A path the walls must open could not be opened.
    Path(PathBuf, io::Error),
    /// The system refused the confinement itself.
    Refused(&'static str, io::Error),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(path, error) => {
                write!(formatter, "Vor could not open {}: {error}", path.display())
            }
            Self::Refused(what, error) => write!(formatter, "{what}: {error}"),
        }
    }
}

impl std::error::Error for SandboxError {}

static CONFINED: OnceLock<Confined> = OnceLock::new();

/// Put this process behind its walls. Call it once, before the async
/// runtime, the window or any other thread starts; the first call decides
/// and later calls return its result. A kernel that supports less gives
/// less, which the result names; a failure of a mechanism the system does
/// support is an error.
///
/// # Errors
/// Returns [`SandboxError::Path`] if a required path cannot be opened, or
/// [`SandboxError::Refused`] if the system refuses a confinement mechanism.
pub fn confine(confinement: &Confinement) -> Result<Confined, SandboxError> {
    if let Some(confined) = CONFINED.get() {
        return Ok(*confined);
    }
    #[cfg(target_os = "linux")]
    let confined = linux::confine(confinement)?;
    #[cfg(target_os = "macos")]
    let confined = {
        let _ = confinement;
        macos::confined()?
    };
    #[cfg(windows)]
    let confined = {
        let _ = confinement;
        windows::confine()?
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let confined = {
        let _ = confinement;
        Confined::Unconfined(Unconfined::Unsupported)
    };
    Ok(*CONFINED.get_or_init(|| confined))
}

/// The confinement [`confine`] gave this process, or `None` when it has
/// not run here.
#[must_use]
pub fn confinement() -> Option<Confined> {
    CONFINED.get().copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_confinement_opens_vor_s_folder_the_drive_folders_and_downloads() {
        let confinement = Confinement::new(
            PathBuf::from("/home/ada/.vor"),
            Path::new("/home/ada"),
            SessionFolders::default(),
        );
        assert_eq!(confinement.home(), Path::new("/home/ada/.vor"));
        assert_eq!(confinement.drives(), crate::system_roots().as_slice());
        #[cfg(not(target_os = "linux"))]
        assert_eq!(confinement.copies(), Path::new("/home/ada/Downloads"));
        #[cfg(target_os = "linux")]
        assert_eq!(confinement.transports(), Some(Path::new(LINUX_TRANSPORTS)));
    }

    #[test]
    fn no_walls_are_said_plainly() {
        let none = Confined::Unconfined(Unconfined::Unsupported);
        assert_eq!(none.walls(), Walls::None);
        assert!(none.text().starts_with("Vor's walls: none."));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_app_sandbox_is_full_and_an_unsigned_build_has_none() {
        assert_eq!(Confined::MacOs(AppSandbox(())).walls(), Walls::Full);
        assert_eq!(
            Confined::Unconfined(Unconfined::Unsigned).walls(),
            Walls::None
        );
    }

    /// A test runner can inherit an external sandbox without Vor's entitlements.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_unsigned_test_process_never_claims_full_app_sandbox_protection() {
        assert_ne!(
            macos::confined()
                .expect("the process can be inspected")
                .walls(),
            Walls::Full
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_landlock_with_named_socket_limits_is_full_on_linux() {
        let confined = |filesystem, unix_sockets| Confined::Linux {
            filesystem,
            syscalls: Syscalls::Denied,
            unix_sockets,
        };
        assert_eq!(
            confined(
                Filesystem::Landlock(LandlockAbi::RESOLVE_UNIX),
                UnixSockets::Restricted
            )
            .walls(),
            Walls::Full
        );
        assert_eq!(
            confined(Filesystem::Landlock(LandlockAbi(4)), UnixSockets::Open).walls(),
            Walls::Partial
        );
        assert_eq!(
            confined(Filesystem::Unavailable, UnixSockets::Open).walls(),
            Walls::Partial
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_walls_are_partial_and_say_files_stay_open() {
        let confined = Confined::Windows {
            mitigations: Mitigations,
            job: Job,
        };
        assert_eq!(confined.walls(), Walls::Partial);
        assert!(confined
            .text()
            .contains("not from reading or writing your files"));
    }
}
