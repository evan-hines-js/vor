//! What a folder's file system can promise about other people on this
//! computer. A folder on a file system that records owner-only permissions
//! must meet the [`PrivateDir`] rule exactly. A folder on one that cannot
//! record them, such as a FAT or exFAT USB stick, or a volume mounted to
//! ignore ownership, is a [`RemovableDir`]: anyone using this computer can
//! change or replace its files.
use crate::{
    create_dir_privately, create_dirs_privately, verify_private, DirOpenOptions, PrivateDir,
};
use std::{
    io,
    path::{Path, PathBuf},
};

/// Which promise a vault's folder keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageKind {
    /// Only the current user can change the folder's files.
    Private,
    /// The file system cannot keep other people on this computer from
    /// changing the folder's files.
    Removable,
}

/// A directory on a file system that cannot record owner-only permissions,
/// found so by a probe. Only [`create_storage_dir_all`] issues one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovableDir(PathBuf);

impl RemovableDir {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Options for a file directly inside this directory.
    #[must_use]
    pub fn open_options(&self) -> DirOpenOptions<'_> {
        DirOpenOptions::new(&self.0)
    }
}

/// A directory Vor keeps vault files in, of either kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageDir {
    Private(PrivateDir),
    Removable(RemovableDir),
}

impl StorageDir {
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Private(directory) => directory.path(),
            Self::Removable(directory) => directory.path(),
        }
    }

    #[must_use]
    pub fn kind(&self) -> StorageKind {
        match self {
            Self::Private(_) => StorageKind::Private,
            Self::Removable(_) => StorageKind::Removable,
        }
    }

    /// Options for a file directly inside this directory.
    #[must_use]
    pub fn open_options(&self) -> DirOpenOptions<'_> {
        DirOpenOptions::new(self.path())
    }

    /// Create the directory `name` inside this one, which must not exist
    /// yet. It is of this directory's kind.
    ///
    /// # Errors
    /// Rejects invalid filenames and returns directory creation errors,
    /// including an existing path.
    pub fn create_dir(&self, name: &str) -> io::Result<Self> {
        let path = self.path().join(crate::FileName::new(name)?.as_str());
        match self {
            Self::Private(_) => crate::create_private_dir(&path).map(Self::Private),
            Self::Removable(_) => {
                create_dir_privately(&path)?;
                Ok(Self::Removable(RemovableDir(path)))
            }
        }
    }
}

/// Temporary storage created with the volume's vault permissions. Its contents
/// are removed when the owner goes out of scope.
#[derive(Debug)]
pub struct TemporaryStorageDir(StorageDir);

impl TemporaryStorageDir {
    /// Create an exclusively owned staging directory under an existing parent.
    ///
    /// # Errors
    /// Returns random-name, directory creation, or storage verification errors.
    pub fn new_in(parent: &Path) -> io::Result<Self> {
        let path = parent.join(random_name()?);
        create_dir_privately(&path)?;
        match create_storage_dir_all(&path) {
            Ok(directory) => Ok(Self(directory)),
            Err(error) => {
                let _ = std::fs::remove_dir(&path);
                Err(error)
            }
        }
    }

    #[must_use]
    pub fn storage(&self) -> &StorageDir {
        &self.0
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

impl Drop for TemporaryStorageDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.path());
    }
}

/// Create the directory `path`, which must not exist yet, as private as its
/// file system records, inside an existing parent of any kind and any
/// owner, such as the top of a drive, then say which kind it is, as
/// [`create_storage_dir_all`] does.
///
/// # Errors
/// Returns directory creation errors, including an existing path, or errors
/// verifying the storage kind as in [`create_storage_dir_all`].
pub fn create_new_storage_dir(path: &Path) -> io::Result<StorageDir> {
    create_dir_privately(path)?;
    create_storage_dir_all(path)
}

/// Create `path` and every missing parent as private directories, then say
/// which kind it is. On a file system that records owner-only permissions an
/// existing `path` is issued only when it meets the [`PrivateDir`] rule; on
/// one that cannot record them it is a [`RemovableDir`].
///
/// # Errors
/// Returns creation, metadata, or permission-probe errors. Rejects existing
/// directories with unsafe access on filesystems that record permissions.
pub fn create_storage_dir_all(path: &Path) -> io::Result<StorageDir> {
    create_dirs_privately(path)?;
    #[cfg(target_os = "macos")]
    let shared_ownership = ignores_ownership(path)?;
    #[cfg(not(target_os = "macos"))]
    let shared_ownership = false;
    if forced_removable(path) || shared_ownership {
        return Ok(StorageDir::Removable(RemovableDir(path.to_owned())));
    }
    match verify_private(path) {
        Ok(()) => Ok(StorageDir::Private(PrivateDir(path.to_owned()))),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            if records_permissions(path)? {
                Err(error)
            } else {
                Ok(StorageDir::Removable(RemovableDir(path.to_owned())))
            }
        }
        Err(error) => Err(error),
    }
}

/// Whether the volume holding `path` treats every user as the owner of its
/// files, as macOS mounts external drives by default.
#[cfg(target_os = "macos")]
fn ignores_ownership(path: &Path) -> io::Result<bool> {
    /// `MNT_IGNORE_OWNERSHIP` from `<sys/mount.h>`.
    const IGNORE_OWNERSHIP: u32 = 0x0020_0000;
    Ok(rustix::fs::statfs(path)?.f_flags & IGNORE_OWNERSHIP != 0)
}

/// Whether the file system holding `directory` records owner-only
/// permissions: a probe directory made private inside it comes out private.
/// Any probe step the file system refuses outright means it does record
/// them, so `directory` keeps the [`PrivateDir`] rule.
fn records_permissions(directory: &Path) -> io::Result<bool> {
    let probe = directory.join(random_name()?);
    if crate::create_private_dir(&probe).is_err() {
        return Ok(true);
    }
    let recorded = probe_records(&probe);
    let removed = std::fs::remove_dir(&probe);
    let recorded = recorded?;
    removed?;
    Ok(recorded)
}

/// A random directory name that does not identify its creator.
fn random_name() -> io::Result<String> {
    let mut token = [0; 16];
    getrandom::fill(&mut token).map_err(io::Error::other)?;
    Ok(format!("{:032x}", u128::from_be_bytes(token)))
}

/// On Unix, the probe must come out owned by the current user with mode
/// 0700, and keep the mode 0500 when set to it.
#[cfg(unix)]
fn probe_records(probe: &Path) -> io::Result<bool> {
    use rustix::fs::Mode;
    use std::os::unix::fs::PermissionsExt;
    let permissions = Mode::RWXU | Mode::RWXG | Mode::RWXO;
    let mode = |path: &Path| -> io::Result<(u32, Mode)> {
        let stat = rustix::fs::stat(path)?;
        Ok((stat.st_uid, Mode::from_raw_mode(stat.st_mode) & permissions))
    };
    let user = rustix::process::geteuid().as_raw();
    if mode(probe)? != (user, Mode::RWXU) {
        return Ok(false);
    }
    match std::fs::set_permissions(probe, std::fs::Permissions::from_mode(0o500)) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return Ok(false),
        Err(error) => return Err(error),
    }
    Ok(mode(probe)? == (user, Mode::RUSR | Mode::XUSR))
}

/// On Windows, the probe must carry the private access list exactly.
#[cfg(windows)]
fn probe_records(probe: &Path) -> io::Result<bool> {
    match verify_private(probe) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(feature = "test-utils")]
static REMOVABLE: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

fn forced_removable(path: &Path) -> bool {
    #[cfg(feature = "test-utils")]
    {
        REMOVABLE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|root| path.starts_with(root))
    }
    #[cfg(not(feature = "test-utils"))]
    {
        let _ = path;
        false
    }
}

/// A folder tests treat as a file system that cannot record owner-only
/// permissions, until this is dropped.
#[cfg(feature = "test-utils")]
#[derive(Debug)]
pub struct RemovableFolder(PathBuf);

#[cfg(feature = "test-utils")]
impl Drop for RemovableFolder {
    fn drop(&mut self) {
        let mut roots = REMOVABLE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(index) = roots.iter().position(|root| *root == self.0) {
            roots.swap_remove(index);
        }
    }
}

/// Treat everything under `root` as a removable drive's file system.
#[cfg(feature = "test-utils")]
#[must_use]
pub fn treat_as_removable(root: &Path) -> RemovableFolder {
    REMOVABLE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(root.to_owned());
    RemovableFolder(root.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_on_this_computers_disk_is_private() {
        let root = tempfile::tempdir().unwrap();
        let folder = create_storage_dir_all(&root.path().join("a/b")).unwrap();
        assert_eq!(folder.kind(), StorageKind::Private);
        assert_eq!(folder.path(), root.path().join("a/b"));
        assert_eq!(
            std::fs::read_dir(folder.path()).unwrap().count(),
            0,
            "no probe is left behind"
        );
    }

    /// A file system that records permissions keeps the private rule: a
    /// folder others can write to is refused, never treated as removable.
    #[cfg(unix)]
    #[test]
    fn a_folder_others_can_change_on_a_disk_that_records_permissions_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let open = root.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let error = create_storage_dir_all(&open).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read_dir(&open).unwrap().count(), 0);
    }

    /// A new folder inside a parent anyone can change, as the top of a
    /// drive may be, is owner-only and private, and an existing folder is
    /// never taken over.
    #[cfg(unix)]
    #[test]
    fn a_new_folder_is_owner_only_whatever_its_parent() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let open = root.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let folder = create_new_storage_dir(&open.join("vault")).unwrap();
        assert_eq!(folder.kind(), StorageKind::Private);
        let mode = std::fs::metadata(folder.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        assert_eq!(
            create_new_storage_dir(&open.join("vault"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
    }

    #[cfg(feature = "test-utils")]
    #[test]
    fn a_folder_treated_as_removable_is_removable_until_released() {
        let root = tempfile::tempdir().unwrap();
        let stick = root.path().join("stick");
        let held = treat_as_removable(&stick);
        let folder = create_storage_dir_all(&stick.join("Vor")).unwrap();
        assert_eq!(folder.kind(), StorageKind::Removable);
        drop(held);
        assert_eq!(
            create_storage_dir_all(&stick.join("Vor")).unwrap().kind(),
            StorageKind::Private
        );
    }

    /// A real FAT volume. On macOS:
    /// `hdiutil create -size 20m -fs MS-DOS -volname VORFAT fat.dmg`,
    /// `hdiutil attach fat.dmg`, then run this test with `--ignored`.
    #[test]
    #[ignore = "needs a FAT volume mounted at /Volumes/VORFAT"]
    fn a_folder_on_a_fat_volume_is_removable() {
        let folder = create_storage_dir_all(Path::new("/Volumes/VORFAT/probe-test")).unwrap();
        assert_eq!(folder.kind(), StorageKind::Removable);
        std::fs::remove_dir(folder.path()).unwrap();
    }
}
