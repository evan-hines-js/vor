//! Win32 calls behind the private-directory, free-space, crash-dump and
//! swap rules, and the check of what Windows writes of memory to disk.
#![allow(unsafe_code)]
use std::{
    ffi::OsStr,
    io,
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        GetTokenInformation, TokenUser, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateDirectoryW, GetDiskFreeSpaceExW, GetVolumeInformationByHandleW,
        FILE_FLAG_BACKUP_SEMANTICS,
    },
    System::{
        Diagnostics::Debug::{GetErrorMode, SetErrorMode, SEM_NOGPFAULTERRORBOX},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut units: Vec<u16> = text.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    units.push(0);
    Ok(units)
}

fn check(result: windows_sys::core::BOOL) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// A kernel handle closed on drop.
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenProcessToken and is closed once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Memory the system allocated with `LocalAlloc`, freed on drop.
struct Local<T>(*mut T);
impl<T> Drop for Local<T> {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a Win32 call documented to allocate
        // it with LocalAlloc, and is freed once.
        unsafe { LocalFree(self.0.cast()) };
    }
}

/// The current user's security identifier, as `S-1-5-21-…`.
fn current_user() -> io::Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
    // closing; `token` receives an owned handle on success.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) })?;
    let token = Handle(token);
    let mut length = 0u32;
    // SAFETY: a null buffer of length 0 asks only for the required length;
    // this call fails by design and reports that length.
    unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &raw mut length) };
    // u64 words keep TOKEN_USER's pointer field aligned.
    let mut buffer = vec![0u64; (length as usize).div_ceil(8)];
    // SAFETY: the buffer holds at least `length` writable bytes.
    check(unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &raw mut length,
        )
    })?;
    // SAFETY: on success the buffer starts with an initialized, aligned
    // TOKEN_USER whose SID points into the same buffer, which outlives it.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = ptr::null_mut();
    // SAFETY: `sid` is valid (above); `text` receives a LocalAlloc string.
    check(unsafe { ConvertSidToStringSidW(sid, &raw mut text) })?;
    local_string(&Local(text))
}

/// A NUL-terminated UTF-16 string the system allocated.
fn local_string(text: &Local<u16>) -> io::Result<String> {
    // SAFETY: the string is NUL-terminated and stays allocated while `text`
    // is borrowed.
    let units = unsafe {
        let mut length = 0;
        while *text.0.add(length) != 0 {
            length += 1;
        }
        std::slice::from_raw_parts(text.0, length)
    };
    String::from_utf16(units).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// The access list `private_descriptor` sets, in the form Windows reports it:
/// protected, with exactly the current user's and SYSTEM's entries. Windows
/// may add the auto-inherited flag and order the entries its own way.
fn protected_entries(sddl: &str) -> Option<Vec<&str>> {
    let rest = sddl.strip_prefix("D:")?;
    let (flags, entries) = rest.split_once('(')?;
    if !flags.contains('P') {
        return None;
    }
    let mut entries: Vec<_> = entries.strip_suffix(')')?.split(")(").collect();
    entries.sort_unstable();
    Some(entries)
}

fn descriptor_sddl(descriptor: &Local<core::ffi::c_void>) -> io::Result<String> {
    let mut text = ptr::null_mut();
    // SAFETY: the descriptor stays allocated throughout the call and the
    // returned NUL-terminated string is owned by Local.
    check(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut text,
            ptr::null_mut(),
        )
    })?;
    local_string(&Local(text))
}

/// The directory at `path` carries exactly the private access list.
pub(crate) fn verify_private(path: &Path) -> io::Result<()> {
    if !path.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    let name = wide(path.as_os_str())?;
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `name` is NUL-terminated; only the descriptor output is
    // requested, which receives a LocalAlloc security descriptor on success.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    // Windows may format a full account SID with an alias such as LA.
    // Serialize both descriptors the same way so aliases identify precisely
    // the account to which Windows resolved them.
    let actual = descriptor_sddl(&Local(descriptor))?;
    let expected = descriptor_sddl(&private_descriptor()?)?;
    if protected_entries(&actual)
        .is_some_and(|entries| Some(entries) == protected_entries(&expected))
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is open to other users", path.display()),
        ))
    }
}

/// A protected access list (no inheritance from the parent) granting full
/// control to the current user and SYSTEM only, inherited by every file and
/// directory created inside.
fn private_descriptor() -> io::Result<Local<core::ffi::c_void>> {
    let sddl = format!("D:P(A;OICI;FA;;;{})(A;OICI;FA;;;SY)", current_user()?);
    let sddl = wide(OsStr::new(&sddl))?;
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated; `descriptor` receives a LocalAlloc
    // security descriptor on success.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    })?;
    Ok(Local(descriptor))
}

fn create_with(path: &Path, descriptor: &Local<core::ffi::c_void>) -> io::Result<()> {
    let name = wide(path.as_os_str())?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| io::ErrorKind::InvalidInput)?,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: `name` is NUL-terminated and `attributes` points at a valid
    // security descriptor for the duration of the call.
    check(unsafe { CreateDirectoryW(name.as_ptr(), &raw const attributes) })
}

pub(crate) fn create_dir(path: &Path) -> io::Result<()> {
    create_with(path, &private_descriptor()?)
}

pub(crate) fn create_dir_all(path: &Path) -> io::Result<()> {
    let descriptor = private_descriptor()?;
    let mut missing = Vec::new();
    let mut next = Some(path);
    while let Some(directory) = next.filter(|directory| !directory.is_dir()) {
        missing.push(directory);
        next = directory.parent();
    }
    for directory in missing.into_iter().rev() {
        match create_with(directory, &descriptor) {
            Err(error)
                if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS.cast_signed())
                    && directory.is_dir() => {}
            result => result?,
        }
    }
    Ok(())
}

/// `FILE_NAMED_STREAMS` (WinNT.h): the volume keeps alternate data streams.
const FILE_NAMED_STREAMS: u32 = 0x0004_0000;

/// Write the internet zone into the `Zone.Identifier` stream of `file`,
/// open at `path`, when its volume keeps streams.
pub(crate) fn mark_internet_zone(
    file: &std::fs::File,
    path: &Path,
) -> io::Result<crate::OriginMark> {
    use std::os::windows::io::AsRawHandle;
    let mut flags = 0u32;
    // SAFETY: the handle is `file`'s, open for this call; the one output
    // is a live u32, and every other buffer is null with a zero size.
    check(unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            &raw mut flags,
            ptr::null_mut(),
            0,
        )
    })?;
    if flags & FILE_NAMED_STREAMS == 0 {
        return Ok(crate::OriginMark::FileSystemKeepsNone);
    }
    let mut stream = path.as_os_str().to_owned();
    stream.push(crate::origin::ZONE_STREAM);
    std::fs::write(Path::new(&stream), crate::origin::ZONE_IDENTIFIER)?;
    Ok(crate::OriginMark::Marked)
}

/// NTFS flushes a directory's entries through a directory handle, which
/// Win32 opens only with backup semantics, and only with write access.
pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?
        .sync_all()
}

pub(crate) fn available_space(directory: &Path) -> io::Result<u64> {
    if !directory.is_dir() {
        return Err(io::ErrorKind::NotFound.into());
    }
    let name = wide(directory.as_os_str())?;
    let mut available = 0u64;
    // SAFETY: `name` is NUL-terminated; the two unused outputs may be null.
    check(unsafe {
        GetDiskFreeSpaceExW(
            name.as_ptr(),
            &raw mut available,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    })?;
    Ok(available)
}

/// Every removable or fixed drive letter, as `E:`.
pub(crate) fn drive_letters() -> io::Result<Vec<String>> {
    use windows_sys::Win32::{
        Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives},
        System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE},
    };
    // SAFETY: takes no arguments and only reads the drive bitmask.
    let letters = unsafe { GetLogicalDrives() };
    if letters == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut drives = Vec::new();
    for (index, letter) in (b'A'..=b'Z').enumerate() {
        if letters & (1 << index) == 0 {
            continue;
        }
        let name = format!("{}:", char::from(letter));
        let root = wide(OsStr::new(&format!("{name}\\")))?;
        // SAFETY: `root` is a NUL-terminated root path that outlives the call.
        let kind = unsafe { GetDriveTypeW(root.as_ptr()) };
        if kind == DRIVE_REMOVABLE || kind == DRIVE_FIXED {
            drives.push(name);
        }
    }
    Ok(drives)
}

/// The smallest working set Windows keeps for this process, which bounds
/// the memory `VirtualLock` may pin.
pub(crate) fn locked_memory_limit() -> io::Result<u64> {
    use windows_sys::Win32::System::Threading::GetProcessWorkingSetSize;
    let (mut minimum, mut maximum) = (0usize, 0usize);
    // SAFETY: the pseudo-handle needs no closing; both outputs are valid.
    check(unsafe {
        GetProcessWorkingSetSize(GetCurrentProcess(), &raw mut minimum, &raw mut maximum)
    })?;
    Ok(minimum as u64)
}

/// Keep a crash away from Windows Error Reporting.
pub(crate) fn keep_crashes_local() {
    // SAFETY: the call only replaces this process's error-mode flags; the
    // existing flags are kept.
    unsafe { SetErrorMode(error_mode() | SEM_NOGPFAULTERRORBOX) };
}

pub(crate) fn error_mode() -> u32 {
    // SAFETY: reads this process's error-mode flags.
    unsafe { GetErrorMode() }
}

/// How much more of this process Windows keeps resident than it would on
/// its own: room for Vor's working memory, its pinned keys included.
const RESIDENT_BYTES: usize = 64 * 1024 * 1024;

/// Raise this process's minimum working set by [`RESIDENT_BYTES`], as a
/// hard minimum, so that much of its memory stays in RAM and the pages Vor
/// pins with `VirtualLock` fit within it.
pub(crate) fn keep_out_of_swap() -> crate::SwapProtection {
    use windows_sys::Win32::System::{
        Memory::{
            SetProcessWorkingSetSizeEx, QUOTA_LIMITS_HARDWS_MAX_DISABLE,
            QUOTA_LIMITS_HARDWS_MIN_ENABLE,
        },
        Threading::GetProcessWorkingSetSize,
    };
    let (mut minimum, mut maximum) = (0usize, 0usize);
    // SAFETY: the pseudo-handle needs no closing; both outputs are valid.
    let read = unsafe {
        GetProcessWorkingSetSize(GetCurrentProcess(), &raw mut minimum, &raw mut maximum)
    };
    if read == 0 {
        return crate::SwapProtection::PinnedKeys;
    }
    let raised = minimum.saturating_add(RESIDENT_BYTES);
    let upper = maximum.saturating_add(RESIDENT_BYTES);
    // SAFETY: the pseudo-handle needs no closing; the sizes are plain
    // values with the maximum at least the minimum.
    let set = unsafe {
        SetProcessWorkingSetSizeEx(
            GetCurrentProcess(),
            raised,
            upper,
            QUOTA_LIMITS_HARDWS_MIN_ENABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE,
        )
    };
    if set == 0 {
        // A job or account can deny a hard working-set reservation. An
        // ordinary working-set increase still gives VirtualLock room for
        // individually pinned keys. Only report the protection they get.
        #[cfg(any(test, feature = "test-utils"))]
        eprintln!("hard working set: {}", io::Error::last_os_error());
        // SAFETY: same process and sizes as above; zero requests soft limits.
        let soft = unsafe { SetProcessWorkingSetSizeEx(GetCurrentProcess(), raised, upper, 0) };
        #[cfg(any(test, feature = "test-utils"))]
        eprintln!(
            "soft working set {soft}: {:?}",
            if soft == 0 {
                Some(io::Error::last_os_error())
            } else {
                None
            }
        );
        let _ = soft;
        crate::SwapProtection::PinnedKeys
    } else {
        crate::SwapProtection::WorkingSet {
            minimum: raised as u64,
        }
    }
}

/// Whether the paging file is encrypted and whether hibernation is on;
/// BitLocker's protectors need an administrator to read.
pub(crate) fn this_computer(
    protection: Option<crate::SwapProtection>,
) -> crate::computer::ThisComputer {
    use crate::computer::{Finding, Summary, ThisComputer};
    let paging = paging_file_encrypted();
    let hibernation = hibernation_on();
    let summary = if paging == Some(true) && hibernation == Some(false) {
        Summary::Encrypted
    } else {
        Summary::Exposed
    };
    ThisComputer::new(
        summary,
        vec![
            Finding::Protection(protection),
            Finding::PagingFileEncrypted(paging),
            Finding::Hibernation(hibernation),
            Finding::BitLockerUnread,
        ],
    )
}

/// `fsutil behavior set EncryptPagingFile 1` sets this value; without it
/// the paging file is unencrypted.
fn paging_file_encrypted() -> Option<bool> {
    use windows_sys::Win32::{
        Foundation::ERROR_FILE_NOT_FOUND,
        System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD},
    };
    let key = wide(OsStr::new(r"SYSTEM\CurrentControlSet\Control\FileSystem")).ok()?;
    let name = wide(OsStr::new("NtfsEncryptPagingFile")).ok()?;
    let mut value = 0u32;
    let mut size = u32::try_from(std::mem::size_of::<u32>()).ok()?;
    // SAFETY: both names are NUL-terminated; `value` holds the `size`
    // bytes a DWORD needs, and the type output may be null.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&raw mut value).cast(),
            &raw mut size,
        )
    };
    match status {
        ERROR_SUCCESS => Some(value != 0),
        ERROR_FILE_NOT_FOUND => Some(false),
        _ => None,
    }
}

/// Whether Windows keeps a hibernation file, which receives all memory at
/// hibernation and at fast startup.
fn hibernation_on() -> Option<bool> {
    use windows_sys::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};
    let mut capabilities = SYSTEM_POWER_CAPABILITIES::default();
    // SAFETY: `capabilities` is a writable SYSTEM_POWER_CAPABILITIES.
    let read = unsafe { GetPwrCapabilities(&raw mut capabilities) };
    read.then_some(capabilities.HiberFilePresent)
}

#[cfg(test)]
mod tests {
    use super::protected_entries;

    #[test]
    fn only_the_protected_user_and_system_list_is_private() {
        let expected =
            protected_entries("D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)").unwrap();
        for private in [
            "D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)",
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)",
        ] {
            assert_eq!(
                protected_entries(private).as_ref(),
                Some(&expected),
                "{private}"
            );
        }
        for open in [
            "D:(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)",
            "D:AI(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)",
            "D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            "D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)",
            "D:P(A;OICIID;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)",
            "D:P",
            "",
        ] {
            assert_ne!(protected_entries(open).as_ref(), Some(&expected), "{open}");
        }
    }
}
