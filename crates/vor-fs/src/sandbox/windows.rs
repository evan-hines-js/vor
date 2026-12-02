//! Windows: process mitigations, set once on this process and kept for its
//! life, and a job object with UI limits that this process and every
//! process it starts belong to. They block new executable memory, DLLs
//! from remote, low-integrity or non-Microsoft sources, extension-point
//! DLLs (AppInit, Winsock providers, global hooks, legacy IMEs), invalid
//! handle use, and window handles, atoms, system settings, desktops and
//! logoff outside the job. They do not limit files: that needs an
//! AppContainer, which waits on the WebView2-host check.
#![allow(unsafe_code)]
use super::{Confined, Job, Mitigations, SandboxError};
use std::io;
use windows_sys::Win32::System::{
    JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
    },
    Threading::{
        GetCurrentProcess, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy,
        ProcessImageLoadPolicy, ProcessSignaturePolicy, ProcessStrictHandleCheckPolicy,
        SetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
    },
};

/// Each policy and its flags. Every one of these policies is a single
/// 32-bit flags word (`PROCESS_MITIGATION_*_POLICY`).
const POLICIES: [(PROCESS_MITIGATION_POLICY, u32, &str); 5] = [
    // ProhibitDynamicCode (Arbitrary Code Guard): Vor has no JIT; the
    // web view's runs in its own renderer processes.
    (ProcessDynamicCodePolicy, 1, "no new executable memory"),
    // NoRemoteImages | NoLowMandatoryLabelImages | PreferSystem32Images.
    (
        ProcessImageLoadPolicy,
        0b111,
        "DLLs only from local, trusted folders",
    ),
    // DisableExtensionPoints.
    (
        ProcessExtensionPointDisablePolicy,
        1,
        "no extension-point DLLs",
    ),
    // RaiseExceptionOnInvalidHandleReference | HandleExceptionsPermanentlyEnabled.
    (ProcessStrictHandleCheckPolicy, 0b11, "strict handle checks"),
    // MicrosoftSignedOnly (owner decision D7).
    (ProcessSignaturePolicy, 1, "Microsoft-signed DLLs only"),
];

/// The UI limits: no window handles, atoms, system settings, desktops,
/// display settings or logoff outside the job. Reading and writing the
/// clipboard stay allowed: Vor clears only its own copy, by its digest.
const UI_LIMITS: u32 = JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_EXITWINDOWS;

pub(super) fn confine() -> Result<Confined, SandboxError> {
    for (policy, flags, what) in POLICIES {
        // SAFETY: each policy buffer is one 32-bit flags word, passed with
        // its exact size, and only read during the call.
        let set = unsafe {
            SetProcessMitigationPolicy(
                policy,
                std::ptr::from_ref(&flags).cast(),
                std::mem::size_of::<u32>(),
            )
        };
        if set == 0 {
            return Err(SandboxError::Refused(what, io::Error::last_os_error()));
        }
    }
    job()?;
    Ok(Confined::Windows {
        mitigations: Mitigations,
        job: Job,
    })
}

fn job() -> Result<(), SandboxError> {
    let refused = |what| SandboxError::Refused(what, io::Error::last_os_error());
    // SAFETY: no security attributes and no name: an unnamed job with the
    // default security of this process.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(refused("Windows refused a job for Vor"));
    }
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: UI_LIMITS,
    };
    // SAFETY: `job` is the handle just created; each information buffer
    // has the class's type and its exact size, and is only read.
    let limited = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            size_of_u32::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(),
        ) != 0
            && SetInformationJobObject(
                job,
                JobObjectBasicUIRestrictions,
                std::ptr::from_ref(&ui).cast(),
                size_of_u32::<JOBOBJECT_BASIC_UI_RESTRICTIONS>(),
            ) != 0
    };
    if !limited {
        return Err(refused("Windows refused Vor's job limits"));
    }
    // SAFETY: both handles are valid: the job just created, and the
    // pseudo-handle of this process.
    if unsafe { AssignProcessToJobObject(job, GetCurrentProcess()) } == 0 {
        return Err(refused("Windows refused to put Vor in its job"));
    }
    // The job's handle stays open for the life of the process: closing it
    // would end the process (KILL_ON_JOB_CLOSE).
    Ok(())
}

fn size_of_u32<T>() -> u32 {
    u32::try_from(std::mem::size_of::<T>()).expect("a job information structure is small")
}
