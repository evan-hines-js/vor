//! macOS: whether FileVault encrypts the data volume, read from the I/O
//! Kit registry entry of the volume mounted there, and whether any power
//! source hibernates, read from the power management settings. Swap is
//! always encrypted with a key discarded at boot, and the sleep image is
//! encrypted with the volume.
#![allow(unsafe_code)]
use crate::{
    computer::{Finding, Summary, ThisComputer},
    SwapProtection,
};
use std::ffi::{c_char, c_void, CStr, CString};

type CFTypeRef = *const c_void;
/// A Mach port name (`io_object_t`, `mach_port_t`).
type Port = u32;
/// `kIOMainPortDefault`: the default main port.
const MAIN_PORT: Port = 0;
/// `kCFStringEncodingUTF8`.
const UTF8: u32 = 0x0800_0100;

#[link(name = "IOKit", kind = "framework")]
extern "C" {
    fn IOBSDNameMatching(main_port: Port, options: u32, name: *const c_char) -> *mut c_void;
    fn IOServiceGetMatchingService(main_port: Port, matching: *mut c_void) -> Port;
    fn IORegistryEntryCreateCFProperty(
        entry: Port,
        key: CFTypeRef,
        allocator: CFTypeRef,
        options: u32,
    ) -> CFTypeRef;
    fn IOObjectRelease(object: Port) -> i32;
    fn IOPMCopyPMPreferences() -> CFTypeRef;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFBooleanTrue: CFTypeRef;
    fn CFStringCreateWithCString(
        allocator: CFTypeRef,
        text: *const c_char,
        encoding: u32,
    ) -> CFTypeRef;
    fn CFRelease(object: CFTypeRef);
    fn CFDictionaryGetValue(dictionary: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFDictionaryGetTypeID() -> usize;
    fn CFNumberGetTypeID() -> usize;
    fn CFGetTypeID(object: CFTypeRef) -> usize;
    fn CFNumberGetValue(number: CFTypeRef, kind: isize, value: *mut c_void) -> u8;
}

/// `kCFNumberSInt32Type`.
const SINT32: isize = 3;
/// The power sources macOS keeps settings for.
const POWER_SOURCES: [&CStr; 3] = [c"AC Power", c"Battery Power", c"UPS Power"];

pub(crate) fn this_computer(protection: Option<SwapProtection>) -> ThisComputer {
    report(protection, file_vault(), hibernation())
}

fn report(
    protection: Option<SwapProtection>,
    file_vault: Option<bool>,
    hibernation: Option<bool>,
) -> ThisComputer {
    let summary = if file_vault == Some(true) {
        Summary::Encrypted
    } else {
        Summary::Exposed
    };
    ThisComputer::new(
        summary,
        vec![
            Finding::Protection(protection),
            Finding::FileVault(file_vault),
            Finding::Hibernation(hibernation),
        ],
    )
}

/// Whether any power source has a hibernate mode other than 0, which
/// writes memory to the sleep image; `None` when no source's mode could be
/// read.
fn hibernation() -> Option<bool> {
    // SAFETY: a plain call; the result is an owned dictionary, or null.
    let settings = unsafe { IOPMCopyPMPreferences() };
    if settings.is_null() {
        return None;
    }
    let modes: Vec<i32> = POWER_SOURCES
        .iter()
        .filter_map(|source| {
            let source = Text::new(source)?;
            let mode = Text::new(c"Hibernate Mode")?;
            // SAFETY: `settings` is a live dictionary, and each value read
            // is checked for its type before use; nothing read is owned.
            unsafe {
                let found = CFDictionaryGetValue(settings, source.0);
                if found.is_null() || CFGetTypeID(found) != CFDictionaryGetTypeID() {
                    return None;
                }
                let number = CFDictionaryGetValue(found, mode.0);
                if number.is_null() || CFGetTypeID(number) != CFNumberGetTypeID() {
                    return None;
                }
                let mut value: i32 = 0;
                (CFNumberGetValue(number, SINT32, (&raw mut value).cast()) != 0).then_some(value)
            }
        })
        .collect();
    // SAFETY: `settings` is owned here and released once.
    unsafe { CFRelease(settings) };
    (!modes.is_empty()).then(|| modes.iter().any(|mode| *mode != 0))
}

/// A `CFString`, released on drop.
struct Text(CFTypeRef);

impl Text {
    fn new(text: &CStr) -> Option<Self> {
        // SAFETY: `text` is NUL-terminated UTF-8; the result is an owned
        // CFString, or null.
        let string = unsafe { CFStringCreateWithCString(std::ptr::null(), text.as_ptr(), UTF8) };
        (!string.is_null()).then_some(Self(string))
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        // SAFETY: owned here and released once.
        unsafe { CFRelease(self.0) };
    }
}

/// The `Encrypted` property of the APFS volume holding the person's data:
/// `/System/Volumes/Data`, or `/` where the system has no separate data
/// volume.
fn file_vault() -> Option<bool> {
    let volume = rustix::fs::statfs("/System/Volumes/Data")
        .or_else(|_| rustix::fs::statfs("/"))
        .ok()?;
    let source: Vec<u8> = volume
        .f_mntfromname
        .iter()
        .flat_map(|c| c.to_ne_bytes())
        .collect();
    let source = CStr::from_bytes_until_nul(&source).ok()?.to_str().ok()?;
    let name = CString::new(source.strip_prefix("/dev/")?).ok()?;
    let entry = Entry::named(&name)?;
    entry.flag(c"Encrypted")
}

/// An I/O Kit registry entry, released on drop.
struct Entry(Port);

impl Entry {
    /// The entry of the BSD device `name`, such as `disk3s5`.
    fn named(name: &CStr) -> Option<Self> {
        // SAFETY: `name` is NUL-terminated and outlives the call.
        let matching = unsafe { IOBSDNameMatching(MAIN_PORT, 0, name.as_ptr()) };
        if matching.is_null() {
            return None;
        }
        // SAFETY: `matching` is a matching dictionary, which the call
        // consumes.
        let entry = unsafe { IOServiceGetMatchingService(MAIN_PORT, matching) };
        (entry != 0).then_some(Self(entry))
    }

    /// Whether the boolean property `key` is true; `None` when the entry
    /// has no such property.
    fn flag(&self, key: &CStr) -> Option<bool> {
        // SAFETY: `key` is NUL-terminated UTF-8; the result is an owned
        // CFString, or null.
        let key = unsafe { CFStringCreateWithCString(std::ptr::null(), key.as_ptr(), UTF8) };
        if key.is_null() {
            return None;
        }
        // SAFETY: the entry is live and `key` a CFString; the result is an
        // owned CF object, or null.
        let value = unsafe { IORegistryEntryCreateCFProperty(self.0, key, std::ptr::null(), 0) };
        // SAFETY: `key` is owned here and released once.
        unsafe { CFRelease(key) };
        if value.is_null() {
            return None;
        }
        // SAFETY: CFBoolean values are the two shared constants, so the
        // pointer says which one this is; `value` is owned here and
        // released once.
        let on = unsafe {
            let on = std::ptr::eq(value, kCFBooleanTrue);
            CFRelease(value);
            on
        };
        Some(on)
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        // SAFETY: the entry came from IOServiceGetMatchingService and is
        // released once.
        unsafe { IOObjectRelease(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_file_vault_and_hibernation_even_when_the_mac_has_no_reading() {
        for (file_vault, summary) in [
            (Some(true), Summary::Encrypted),
            (Some(false), Summary::Exposed),
            (None, Summary::Exposed),
        ] {
            for hibernation in [None, Some(false), Some(true)] {
                let computer = report(None, file_vault, hibernation);
                assert_eq!(computer.summary(), summary);
                assert_eq!(
                    computer.findings(),
                    &[
                        Finding::Protection(None),
                        Finding::FileVault(file_vault),
                        Finding::Hibernation(hibernation),
                    ]
                );
            }
        }
    }
}
