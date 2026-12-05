//! Vor's file-system rules, one implementation per platform: directories and
//! files only the current user can open, durable directory entries, free
//! space, and a process whose memory stays out of crash dump files and swap
//! and keeps nothing it let go of ([`memory`]), with a plain account of what
//! this computer may still write of it to disk ([`this_computer`]), and the
//! system's mark on a saved file that came from elsewhere
//! ([`mark_from_elsewhere`]).
//!
//! On Unix a private directory has mode 0700 and a private file 0600,
//! whatever the umask. On Windows a private directory gets a protected access
//! list naming only the current user and SYSTEM, inherited by everything
//! created inside it, so a private file is private because it lives in a
//! private directory. A [`PrivateDir`] is that directory, checked when it is
//! issued, and private files are created only through it.
use std::{
    fs::{File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

pub mod child;
mod computer;
mod drives;
mod index;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
pub mod memory;
mod origin;
mod replace;
pub mod sandbox;
mod storage;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use computer::SwapKind;
pub use computer::{this_computer, Finding, Summary, ThisComputer};
pub use drives::{drive_holding, system_roots, Drive, Drives, SystemDrives};
pub use index::keep_out_of_search_index;
pub use origin::{mark_from_elsewhere, OriginMark};
pub use replace::{no_checkpoint, Checkpoint, ReplaceError, Replacement, Staged};
pub use storage::{
    create_new_storage_dir, create_storage_dir_all, RemovableDir, StorageDir, StorageKind,
    TemporaryStorageDir,
};
#[cfg(feature = "test-utils")]
pub use {
    drives::TestDrives,
    storage::{treat_as_removable, RemovableFolder},
};

/// A directory whose files only the current user can open or replace:
/// created private, or found so when it already existed. On Unix an existing
/// directory qualifies when the current user owns it and no one else can
/// write to it, since every file created through it is 0600 regardless; on
/// Windows, where files inherit the directory's access, it must carry the
/// private access list exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivateDir(PathBuf);

impl PrivateDir {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Options for a file directly inside this directory, which only the
    /// current user can open. Add the access and creation mode as usual.
    #[must_use]
    pub fn open_options(&self) -> DirOpenOptions<'_> {
        DirOpenOptions::new(&self.0)
    }
}

/// How to open one file directly inside a [`PrivateDir`] or a
/// [`RemovableDir`]. On Unix the file is created 0600; a removable
/// directory's file system may record less than that.
#[derive(Debug)]
pub struct DirOpenOptions<'a> {
    directory: &'a Path,
    options: OpenOptions,
}

impl<'a> DirOpenOptions<'a> {
    fn new(directory: &'a Path) -> Self {
        #[cfg_attr(windows, expect(unused_mut, reason = "access is inherited on Windows"))]
        let mut options = OpenOptions::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        Self { directory, options }
    }
}

impl DirOpenOptions<'_> {
    pub fn read(&mut self, read: bool) -> &mut Self {
        self.options.read(read);
        self
    }

    pub fn write(&mut self, write: bool) -> &mut Self {
        self.options.write(write);
        self
    }

    pub fn create(&mut self, create: bool) -> &mut Self {
        self.options.create(create);
        self
    }

    pub fn create_new(&mut self, create_new: bool) -> &mut Self {
        self.options.create_new(create_new);
        self
    }

    pub fn truncate(&mut self, truncate: bool) -> &mut Self {
        self.options.truncate(truncate);
        self
    }

    /// Open `name`, a [`FileName`] directly inside the directory.
    ///
    /// # Errors
    /// Rejects invalid filenames and returns filesystem errors from opening
    /// the file with the configured options.
    pub fn open(&self, name: &str) -> io::Result<File> {
        let name = FileName::new(name)?;
        self.options.open(self.directory.join(name.0))
    }
}

/// One file name that means the same plain file on every platform: a
/// single component of at most [`MAX_FILE_NAME_BYTES`], with no separator,
/// stream marker, control or wildcard character, no trailing dot or space
/// (so never `.` or `..`), and no Windows device name such as `CON`,
/// `CONIN$`, `COM¹` or `nul.txt`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileName<'a>(&'a str);

/// The longest file name, in bytes, that every supported file system holds.
pub const MAX_FILE_NAME_BYTES: usize = 255;

impl<'a> FileName<'a> {
    /// Validate a portable filename.
    ///
    /// # Errors
    /// Returns `InvalidInput` for names that violate the [`FileName`] rules.
    pub fn new(name: &'a str) -> io::Result<Self> {
        let plain = !name.is_empty()
            && name.len() <= MAX_FILE_NAME_BYTES
            && !name.ends_with(['.', ' '])
            && !name.chars().any(|c| {
                c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
            });
        if !plain || is_device_name(name) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        Ok(Self(name))
    }

    #[must_use]
    pub fn as_str(self) -> &'a str {
        self.0
    }
}

/// Windows opens these names as devices in every directory, with or
/// without an extension, and with spaces before the extension.
fn is_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim_end_matches(' ')
        .to_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|rest| {
            let mut rest = rest.chars();
            matches!(
                (rest.next(), rest.next()),
                (Some('0'..='9' | '\u{B9}' | '\u{B2}' | '\u{B3}'), None)
            )
        })
    };
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered("COM")
        || numbered("LPT")
}

/// Create `path` and every missing parent as private directories. An existing
/// `path` is issued only when it meets the [`PrivateDir`] rule.
///
/// # Errors
/// Returns creation or metadata errors, or rejects a directory that does not
/// meet the ownership and access requirements of [`PrivateDir`].
pub fn create_private_dir_all(path: &Path) -> io::Result<PrivateDir> {
    create_dirs_privately(path)?;
    verify_private(path)?;
    Ok(PrivateDir(path.to_owned()))
}

/// Create `path` and every missing parent as private directories, as far as
/// the file system can record that.
fn create_dirs_privately(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(windows)]
    windows::create_dir_all(path)
}

/// Create the private directory `path`, which must not exist yet, inside an
/// existing parent.
///
/// # Errors
/// Returns filesystem errors, including an existing path or missing parent.
pub fn create_private_dir(path: &Path) -> io::Result<PrivateDir> {
    create_dir_privately(path)?;
    Ok(PrivateDir(path.to_owned()))
}

/// Create the directory `path`, which must not exist yet, as private as the
/// file system records.
fn create_dir_privately(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(windows)]
    windows::create_dir(path)
}

/// The directory at `path` meets the [`PrivateDir`] rule.
fn verify_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let stat = rustix::fs::stat(path)?;
        let directory =
            rustix::fs::FileType::from_raw_mode(stat.st_mode) == rustix::fs::FileType::Directory;
        if !directory {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        if stat.st_uid != rustix::process::geteuid().as_raw() || stat.st_mode & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} can be changed by other users", path.display()),
            ));
        }
        Ok(())
    }
    #[cfg(windows)]
    windows::verify_private(path)
}

/// Create a new file at `path`, failing if anything is already there. On Unix
/// only the current user can open it; on Windows it takes the access its
/// directory gives, so a file Vor keeps private belongs in a [`PrivateDir`].
///
/// # Errors
/// Returns filesystem errors, including a path that already exists.
pub fn create_new_owner_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.read(true).write(true).create_new(true).open(path)
}

/// A Linux export with no directory entry until publication. Closing the last
/// handle discards partial contents, including when the process exits.
#[cfg(target_os = "linux")]
pub struct UnnamedExport(File);

#[cfg(target_os = "linux")]
impl UnnamedExport {
    /// Open an owner-only temporary file on the destination filesystem.
    /// Returns `None` for filesystems or kernels without `O_TMPFILE`.
    ///
    /// # Errors
    /// Returns other errors opening the destination for writing.
    pub fn new_in(directory: &Path) -> io::Result<Option<Self>> {
        use rustix::fs::{open, Mode, OFlags};
        use rustix::io::Errno;
        match open(
            directory,
            OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(fd) => Ok(Some(Self(fd.into()))),
            Err(Errno::OPNOTSUPP | Errno::ISDIR) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub fn file(&mut self) -> &mut File {
        &mut self.0
    }

    /// Give the flushed file its first name. An occupied name is never replaced.
    ///
    /// # Errors
    /// Returns the filesystem error if the name is taken or linking fails.
    pub fn publish(&self, destination: &Path) -> io::Result<()> {
        use rustix::fs::{linkat, AtFlags, CWD};
        use std::os::fd::AsRawFd;
        let source = format!("/proc/self/fd/{}", self.0.as_raw_fd());
        linkat(CWD, source, CWD, destination, AtFlags::SYMLINK_FOLLOW).map_err(Into::into)
    }
}

/// Make a directory's entries, such as a rename into it, survive a crash.
///
/// # Errors
/// Returns errors opening or flushing the directory.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(path)?.sync_all()
    }
    #[cfg(windows)]
    windows::sync_directory(path)
}

/// Bytes the current user may still write on the file system that holds
/// `directory`.
///
/// # Errors
/// Returns errors querying the volume's free space.
pub fn available_space(directory: &Path) -> io::Result<u64> {
    #[cfg(unix)]
    {
        let stat = rustix::fs::statvfs(directory)?;
        Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
    }
    #[cfg(windows)]
    windows::available_space(directory)
}

/// Bytes of memory this process may pin in RAM, or `None` when the system
/// sets no limit.
///
/// # Errors
/// Returns errors querying the Windows process working-set limits.
pub fn locked_memory_limit() -> io::Result<Option<u64>> {
    #[cfg(unix)]
    {
        Ok(rustix::process::getrlimit(rustix::process::Resource::Memlock).current)
    }
    #[cfg(windows)]
    {
        windows::locked_memory_limit().map(Some)
    }
}

/// Keep this process's memory out of crash dump files: no core file, and on
/// Linux no ptrace attach or `/proc` memory reads by other processes of the
/// same user. On Windows a crash never invokes Windows Error Reporting, which
/// is what writes crash dumps there.
///
/// # Errors
/// Returns errors setting the Unix core limit or Linux dumpable behavior.
pub fn keep_memory_out_of_crash_dumps() -> io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::process::{setrlimit, Resource, Rlimit};
        setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )?;
        #[cfg(target_os = "linux")]
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        windows::keep_crashes_local();
        Ok(())
    }
}

/// How this process keeps its memory out of swap, as
/// [`keep_memory_out_of_swap`] arranged it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapProtection {
    /// This process, and every process it starts (the window's web view
    /// among them), runs in a control group the kernel never swaps: a
    /// transient systemd scope with `MemorySwapMax=0`, or a group already
    /// set up that way.
    #[cfg(target_os = "linux")]
    NoSwapGroup,
    /// Every page of this process is locked in RAM (`mlockall`); the
    /// processes it starts can still be swapped.
    #[cfg(target_os = "linux")]
    AllLocked,
    /// Windows keeps at least `minimum` bytes of this process resident
    /// (a hard minimum working set).
    #[cfg(windows)]
    WorkingSet { minimum: u64 },
    /// macOS encrypts swap with a key it discards at every boot.
    #[cfg(target_os = "macos")]
    EncryptedSwap,
    /// Vor's keys are locked in RAM one by one, as always; the rest of its
    /// memory may be swapped.
    PinnedKeys,
}

static SWAP_PROTECTION: std::sync::OnceLock<SwapProtection> = std::sync::OnceLock::new();

/// Keep this process's memory out of swap as far as this computer allows,
/// before anything secret is in memory. On Linux the process moves itself
/// into a transient systemd user scope with `MemorySwapMax=0`, through the
/// user manager's `StartTransientUnit`; where there is no user manager, or
/// it does not control memory, every page is locked in RAM when the locked
/// memory limit is unlimited, and otherwise only the keys are. On Windows the
/// process gets a hard minimum working set. macOS encrypts swap itself.
///
/// The first call decides; later calls return the same protection, which
/// [`this_computer`] names.
#[must_use]
pub fn keep_memory_out_of_swap() -> SwapProtection {
    *SWAP_PROTECTION.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            linux::keep_out_of_swap()
        }
        #[cfg(windows)]
        {
            windows::keep_out_of_swap()
        }
        #[cfg(target_os = "macos")]
        {
            SwapProtection::EncryptedSwap
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            SwapProtection::PinnedKeys
        }
    })
}

/// The protection [`keep_memory_out_of_swap`] gave this process, or `None`
/// when it has not run here.
#[must_use]
pub fn swap_protection() -> Option<SwapProtection> {
    SWAP_PROTECTION.get().copied()
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn the_process_writes_no_core_dump_once_kept_out_of_crash_dumps() {
        super::keep_memory_out_of_crash_dumps().unwrap();
        let limit = rustix::process::getrlimit(rustix::process::Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
        #[cfg(target_os = "linux")]
        assert_eq!(
            rustix::process::dumpable_behavior().unwrap(),
            rustix::process::DumpableBehavior::NotDumpable
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_crash_never_reaches_windows_error_reporting() {
        use windows_sys::Win32::System::Diagnostics::Debug::SEM_NOGPFAULTERRORBOX;
        super::keep_memory_out_of_crash_dumps().unwrap();
        let mode = super::windows::error_mode();
        assert_eq!(mode & SEM_NOGPFAULTERRORBOX, SEM_NOGPFAULTERRORBOX);
    }
}
