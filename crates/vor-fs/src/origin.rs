//! The mark that tells the system a saved file came from someone else, so
//! the system's own checks run when the person opens it. On macOS it is the
//! `com.apple.quarantine` extended attribute, which Gatekeeper reads; on
//! Windows the `Zone.Identifier` stream naming the internet zone
//! (`ZoneId=3`), which `SmartScreen` and Office's Protected View read. Each is
//! written locally on the file and carries only the time it was set and
//! Vor's name. Linux keeps no mark that its desktops check, so a copy saved
//! there carries none.
use std::{fs::File, io, path::Path};

/// What [`mark_from_elsewhere`] left on a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginMark {
    /// The system's mark is on the file.
    Marked,
    /// The file's file system keeps no such mark, as a FAT or exFAT drive
    /// on Windows, or a network share without extended attributes, does not.
    FileSystemKeepsNone,
    /// This system has no such mark: Linux.
    SystemHasNone,
}

/// Mark `file`, open at `path`, as a file that came from elsewhere. The
/// mark moves with the file when it is renamed on the same file system.
///
/// # Errors
/// Returns errors writing the platform's origin mark. A filesystem that does
/// not support the mark is reported as [`OriginMark::FileSystemKeepsNone`].
pub fn mark_from_elsewhere(file: &File, path: &Path) -> io::Result<OriginMark> {
    #[cfg(target_os = "macos")]
    {
        let _ = path;
        quarantine(file)
    }
    #[cfg(windows)]
    {
        crate::windows::mark_internet_zone(file, path)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (file, path);
        Ok(OriginMark::SystemHasNone)
    }
}

/// The quarantine attribute's name on macOS.
#[cfg(target_os = "macos")]
pub(crate) const QUARANTINE: &str = "com.apple.quarantine";

/// The quarantine flags browsers set on a file they downloaded.
#[cfg(target_os = "macos")]
const QUARANTINE_FLAGS: &str = "0081";

#[cfg(target_os = "macos")]
fn quarantine(file: &File) -> io::Result<OriginMark> {
    use rustix::{
        fs::{fsetxattr, XattrFlags},
        io::Errno,
    };
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let value = format!("{QUARANTINE_FLAGS};{seconds:08x};Vor;");
    match fsetxattr(file, QUARANTINE, value.as_bytes(), XattrFlags::empty()) {
        Ok(()) => Ok(OriginMark::Marked),
        Err(Errno::NOTSUP | Errno::OPNOTSUPP) => Ok(OriginMark::FileSystemKeepsNone),
        Err(errno) => Err(errno.into()),
    }
}

/// The `Zone.Identifier` stream's name and content on Windows: the
/// internet zone.
#[cfg(windows)]
pub(crate) const ZONE_STREAM: &str = ":Zone.Identifier";
#[cfg(windows)]
pub(crate) const ZONE_IDENTIFIER: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";

#[cfg(test)]
mod tests {
    use super::*;

    fn saved() -> (tempfile::TempDir, File, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("saved.docm");
        let file = File::create_new(&path).unwrap();
        (dir, file, path)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_saved_file_carries_the_quarantine_attribute_after_a_rename() {
        let (dir, file, path) = saved();
        assert_eq!(
            mark_from_elsewhere(&file, &path).unwrap(),
            OriginMark::Marked
        );
        drop(file);
        let placed = dir.path().join("placed.docm");
        std::fs::rename(&path, &placed).unwrap();
        let mut buffer = [0u8; 128];
        let length = rustix::fs::getxattr(&placed, QUARANTINE, &mut buffer).unwrap();
        let value = std::str::from_utf8(&buffer[..length]).unwrap();
        let fields: Vec<&str> = value.split(';').collect();
        assert_eq!(fields.len(), 4, "{value}");
        assert_eq!(fields[0], QUARANTINE_FLAGS);
        assert!(u64::from_str_radix(fields[1], 16).is_ok(), "{value}");
        assert_eq!(&fields[2..], ["Vor", ""]);
    }

    #[cfg(windows)]
    #[test]
    fn a_saved_file_carries_the_internet_zone_after_a_rename() {
        let (dir, file, path) = saved();
        assert_eq!(
            mark_from_elsewhere(&file, &path).unwrap(),
            OriginMark::Marked
        );
        drop(file);
        let placed = dir.path().join("placed.docm");
        std::fs::rename(&path, &placed).unwrap();
        let mut stream = placed.into_os_string();
        stream.push(ZONE_STREAM);
        assert_eq!(std::fs::read_to_string(stream).unwrap(), ZONE_IDENTIFIER);
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    #[test]
    fn linux_has_no_mark_to_set() {
        let (_dir, file, path) = saved();
        assert_eq!(
            mark_from_elsewhere(&file, &path).unwrap(),
            OriginMark::SystemHasNone
        );
    }
}
