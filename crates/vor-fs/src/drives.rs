//! The drives mounted on this computer besides the one it starts from: USB
//! sticks, memory cards and other disks. Each platform lists them its own way.
use std::{
    io,
    path::{Path, PathBuf},
};

/// One mounted drive: the name the person knows it by and the folder it is
/// mounted at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drive {
    name: String,
    root: PathBuf,
}

impl Drive {
    #[must_use]
    pub fn new(name: String, root: PathBuf) -> Self {
        Self { name, root }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

/// Where the mounted drives come from.
pub trait Drives: Send + Sync {
    /// Every drive mounted now, in a stable order.
    ///
    /// # Errors
    /// Returns errors enumerating mounted drives or inspecting the system disk.
    fn mounted(&self) -> io::Result<Vec<Drive>>;
}

/// The drives this computer has mounted.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDrives;

impl Drives for SystemDrives {
    fn mounted(&self) -> io::Result<Vec<Drive>> {
        let mut drives = system_drives()?;
        drives.sort_by(|a, b| a.root.cmp(&b.root));
        Ok(drives)
    }
}

/// Drives a test plugs in and pulls out.
#[cfg(feature = "test-utils")]
#[derive(Debug, Default)]
pub struct TestDrives(std::sync::Mutex<Vec<Drive>>);

#[cfg(feature = "test-utils")]
impl TestDrives {
    pub fn plug(&self, drive: Drive) {
        self.drives().push(drive);
    }

    /// Pull out the drive at `root`.
    pub fn unplug(&self, root: &Path) {
        self.drives().retain(|drive| drive.root() != root);
    }

    fn drives(&self) -> std::sync::MutexGuard<'_, Vec<Drive>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(feature = "test-utils")]
impl Drives for TestDrives {
    fn mounted(&self) -> io::Result<Vec<Drive>> {
        Ok(self.drives().clone())
    }
}

/// The drive among `drives` whose folder holds `path`: the one with the
/// longest root `path` lies inside, by whole path components. A path on
/// the computer's own disk has none.
#[must_use]
pub fn drive_holding<'a>(drives: &'a [Drive], path: &Path) -> Option<&'a Drive> {
    drives
        .iter()
        .filter(|drive| path.starts_with(drive.root()))
        .max_by_key(|drive| drive.root().components().count())
}

/// Every directory in `parent`, each a mounted drive named after its folder,
/// except the start-up disk, which macOS links into `/Volumes`, and any
/// read-only volume.
#[cfg(unix)]
fn mount_points(parent: &Path) -> io::Result<Vec<Drive>> {
    use std::os::unix::fs::MetadataExt;
    let entries = match std::fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let system = std::fs::metadata("/")?.dev();
    let mut drives = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !kind.is_dir() || metadata.dev() == system || !holds_vaults(&entry.path()) {
            continue;
        }
        drives.push(Drive::new(
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    Ok(drives)
}

/// Whether the volume `root` is mounted at can be written, and so hold a
/// vault. A disk image opened to install an app, for one, is read-only.
#[cfg(unix)]
fn holds_vaults(root: &Path) -> bool {
    rustix::fs::statvfs(root).is_ok_and(|volume| {
        !volume
            .f_flag
            .contains(rustix::fs::StatVfsMountFlags::RDONLY)
    })
}

/// The folders this computer mounts drives in, which the drive scan lists
/// and the process's confinement opens ([`crate::sandbox`]): `/Volumes` on
/// macOS; `/media/$USER` and `/run/media/$USER` on Linux desktops. Windows
/// mounts drives as letters instead.
#[must_use]
pub fn system_roots() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        vec![PathBuf::from("/Volumes")]
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("USER").map_or_else(Vec::new, |user| {
            vec![
                Path::new("/media").join(&user),
                Path::new("/run/media").join(&user),
            ]
        })
    }
    #[cfg(windows)]
    {
        Vec::new()
    }
}

#[cfg(unix)]
fn system_drives() -> io::Result<Vec<Drive>> {
    let mut drives = Vec::new();
    for root in system_roots() {
        drives.extend(mount_points(&root)?);
    }
    Ok(drives)
}

/// Every removable or fixed drive letter except the system drive.
#[cfg(windows)]
fn system_drives() -> io::Result<Vec<Drive>> {
    let system = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_owned())
        .to_ascii_uppercase();
    Ok(crate::windows::drive_letters()?
        .into_iter()
        .filter(|name| *name != system)
        .map(|name| {
            let root = PathBuf::from(format!("{name}\\"));
            Drive::new(name, root)
        })
        .collect())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_path_lies_on_the_drive_whose_folder_holds_it() {
        let drives = [
            Drive::new("STICK".into(), PathBuf::from("/Volumes/STICK")),
            Drive::new("STICK 2".into(), PathBuf::from("/Volumes/STICK 2")),
            Drive::new("NESTED".into(), PathBuf::from("/Volumes/STICK/inner")),
        ];
        let on = |path: &str| drive_holding(&drives, Path::new(path)).map(Drive::name);
        assert_eq!(on("/Volumes/STICK/vor/vor-desktop"), Some("STICK"));
        assert_eq!(on("/Volumes/STICK 2/vor"), Some("STICK 2"));
        assert_eq!(on("/Volumes/STICK/inner/vor"), Some("NESTED"));
        assert_eq!(on("/Volumes/STICKY/vor"), None);
        assert_eq!(on("/Users/someone/vor-desktop"), None);
    }

    #[test]
    fn a_mount_folder_lists_its_drives_but_not_links_or_the_system_disk() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join("STICK")).unwrap();
        std::os::unix::fs::symlink("/", root.path().join("Macintosh HD")).unwrap();
        std::fs::write(root.path().join("file"), b"").unwrap();
        // A temporary directory lives on the system disk on most machines;
        // the listing keeps only folders on other devices.
        let drives = mount_points(root.path()).unwrap();
        assert!(drives.iter().all(|drive| drive.name() != "Macintosh HD"));
        assert!(drives.iter().all(|drive| drive.name() != "file"));
        assert!(mount_points(&root.path().join("missing"))
            .unwrap()
            .is_empty());
    }

    /// A read-only volume, such as a mounted disk image, can't hold a vault,
    /// so it is never offered as a drive. macOS keeps its system volume
    /// read-only.
    #[test]
    fn a_read_only_volume_is_not_a_drive() {
        let root = tempfile::tempdir().unwrap();
        assert!(holds_vaults(root.path()));
        #[cfg(target_os = "macos")]
        assert!(!holds_vaults(Path::new("/")));
    }
}
