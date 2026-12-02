//! macOS applies the App Sandbox at launch. A generic inherited sandbox
//! alone does not establish that the application's entitlement applies.
#![allow(unsafe_code)]
use super::{AppSandbox, Confined, SandboxError, Unconfined};
use std::{
    ffi::{c_char, c_int, c_void},
    io,
    ptr::{self, NonNull},
};

#[link(name = "System", kind = "dylib")]
extern "C" {
    fn sandbox_check(pid: c_int, operation: *const c_char, filter: c_int, ...) -> c_int;
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecTaskCreateFromSelf(allocator: *const c_void) -> *const c_void;
    fn SecTaskCopyValueForEntitlement(
        task: *const c_void,
        entitlement: *const c_void,
        error: *mut *const c_void,
    ) -> *const c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFStringCreateWithCString(
        allocator: *const c_void,
        text: *const c_char,
        encoding: u32,
    ) -> *const c_void;
    fn CFGetTypeID(value: *const c_void) -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(value: *const c_void) -> u8;
    fn CFRelease(value: *const c_void);
}

/// One retained Core Foundation object, released on every return path.
struct OwnedCf(NonNull<c_void>);

impl OwnedCf {
    /// The pointer must be null or a live object returned by Create/Copy.
    unsafe fn from_owned(value: *const c_void) -> Option<Self> {
        NonNull::new(value.cast_mut()).map(Self)
    }

    fn as_ptr(&self) -> *const c_void {
        self.0.as_ptr()
    }
}

impl Drop for OwnedCf {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns exactly one retain of a live CF object.
        unsafe { CFRelease(self.as_ptr()) };
    }
}

fn refused(reason: &'static str) -> SandboxError {
    SandboxError::Refused(
        "macOS confinement could not be verified",
        io::Error::other(reason),
    )
}

fn app_sandbox_entitlement() -> Result<bool, SandboxError> {
    // SAFETY: null selects the default allocator; Create returns a retained object.
    let task = unsafe { OwnedCf::from_owned(SecTaskCreateFromSelf(ptr::null())) }
        .ok_or_else(|| refused("could not inspect this process"))?;
    // SAFETY: the string is NUL terminated and UTF-8; the returned string is retained.
    let name = unsafe {
        OwnedCf::from_owned(CFStringCreateWithCString(
            ptr::null(),
            c"com.apple.security.app-sandbox".as_ptr(),
            0x0800_0100, // kCFStringEncodingUTF8
        ))
    }
    .ok_or_else(|| refused("could not create the entitlement name"))?;
    let mut error = ptr::null();
    // SAFETY: task and name have the required CF types and remain live. Both
    // Copy's result and its optional error are retained objects we take ownership of.
    let value = unsafe {
        OwnedCf::from_owned(SecTaskCopyValueForEntitlement(
            task.as_ptr(),
            name.as_ptr(),
            &raw mut error,
        ))
    };
    // SAFETY: the error output is null or a retained CFError.
    let error = unsafe { OwnedCf::from_owned(error) };
    if error.is_some() {
        return Err(refused("could not read the App Sandbox entitlement"));
    }
    let Some(value) = value else {
        return Ok(false);
    };
    // SAFETY: value is a live CF object; type identity is checked before
    // passing it to the boolean accessor.
    unsafe {
        if CFGetTypeID(value.as_ptr()) != CFBooleanGetTypeID() {
            return Err(refused("the App Sandbox entitlement is not a boolean"));
        }
        Ok(CFBooleanGetValue(value.as_ptr()) != 0)
    }
}

fn classify(kernel: c_int, entitled: bool) -> Result<Confined, SandboxError> {
    match (kernel, entitled) {
        (1, true) => Ok(Confined::MacOs(AppSandbox(()))),
        (1, false) => Ok(Confined::ExternalMacOsSandbox),
        (0, false) => Ok(Confined::Unconfined(Unconfined::Unsigned)),
        (0, true) => Err(refused("the entitled process is not sandboxed")),
        _ => Err(refused("the kernel sandbox query failed")),
    }
}

pub(super) fn confined() -> Result<Confined, SandboxError> {
    let pid = rustix::process::getpid().as_raw_nonzero().get();
    // SAFETY: a null operation and SANDBOX_FILTER_NONE (0) take no further
    // arguments. This query reports 1 for a sandbox, 0 for none.
    let kernel = unsafe { sandbox_check(pid, ptr::null(), 0) };
    classify(kernel, app_sandbox_entitlement()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::Walls;

    #[test]
    fn full_protection_requires_both_the_entitlement_and_kernel_sandbox() {
        assert_eq!(classify(1, true).unwrap().walls(), Walls::Full);
        let external = classify(1, false).unwrap();
        assert_eq!(external, Confined::ExternalMacOsSandbox);
        assert_eq!(external.walls(), Walls::Partial);
        assert!(external.text().contains("cannot verify"));
        assert_eq!(classify(0, false).unwrap().walls(), Walls::None);
        assert!(classify(0, true).is_err());
    }

    #[test]
    fn failed_or_unknown_kernel_results_never_establish_confinement() {
        for result in [-1, 2, c_int::MIN, c_int::MAX] {
            for entitled in [false, true] {
                assert!(classify(result, entitled).is_err());
            }
        }
    }
}
