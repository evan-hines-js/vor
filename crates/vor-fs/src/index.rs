//! Keep Vor's folder out of the system's file search index. Vor's stores
//! hold only encrypted bytes under neutral names, so an index of them
//! would hold their names, sizes and dates; this keeps even that out of
//! the index's own database. On Windows the folder carries the "not content
//! indexed" attribute, which Windows Search honours and everything created
//! inside it inherits. On Linux, Vor's folder is hidden (`.vor`), and GNOME's
//! and KDE's indexers skip hidden folders unless told otherwise.
#![cfg_attr(windows, allow(unsafe_code))]
use std::{io, path::Path};

/// Keep `folder` and everything created in it out of the system's file
/// search index, where the system takes a mark for that on the folder
/// itself (Windows). Marking a folder already marked changes nothing.
///
/// # Errors
/// On Windows, rejects paths containing NUL and returns errors reading or
/// setting folder attributes. Other platforms return success without a mark.
pub fn keep_out_of_search_index(folder: &Path) -> io::Result<()> {
    #[cfg(windows)]
    not_content_indexed(folder)?;
    #[cfg(not(windows))]
    let _ = folder;
    Ok(())
}

/// Add `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED` to `folder`'s attributes.
#[cfg(windows)]
fn not_content_indexed(folder: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        INVALID_FILE_ATTRIBUTES,
    };
    let mut name: Vec<u16> = folder.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    name.push(0);
    // SAFETY: `name` is a NUL-terminated wide path that outlives the call.
    let attributes = unsafe { GetFileAttributesW(name.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(io::Error::last_os_error());
    }
    if attributes & FILE_ATTRIBUTE_NOT_CONTENT_INDEXED != 0 {
        return Ok(());
    }
    // SAFETY: as above.
    let set = unsafe {
        SetFileAttributesW(
            name.as_ptr(),
            attributes | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        )
    };
    if set == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marking_a_folder_adds_nothing_inside_it_and_can_be_repeated() {
        let folder = tempfile::tempdir().unwrap();
        keep_out_of_search_index(folder.path()).unwrap();
        keep_out_of_search_index(folder.path()).unwrap();
        assert_eq!(std::fs::read_dir(folder.path()).unwrap().count(), 0);
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            let attributes = std::fs::metadata(folder.path()).unwrap().file_attributes();
            assert_ne!(attributes & 0x2000, 0, "not content indexed");
        }
    }
}
