//! Linux: Landlock for files and seccomp-bpf for system calls, applied to
//! this process before any other thread starts, and inherited by every
//! later thread and every child (WebKitGTK's helpers, the transports).
//! Both through safe wrappers: no `unsafe` here.
use super::{
    rules::{self, Access, Environment},
    Confined, Confinement, Filesystem, LandlockAbi, SandboxError, Syscalls, UnixSockets,
};
use landlock::{
    Access as _, AccessFs, BitFlags, LandlockStatus, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, ABI,
};
use seccompiler::{
    SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    TargetArch,
};
use std::{collections::BTreeMap, io, path::PathBuf};

/// The newest Landlock ABI Vor asks for; an older kernel enforces what it
/// knows (best effort), and [`Confined`] says which.
const LATEST: ABI = ABI::V9;

pub(super) fn confine(confinement: &Confinement) -> Result<Confined, SandboxError> {
    let environment = Environment {
        runtime: confinement.runtime().map(std::path::Path::to_path_buf),
        wayland: std::env::var_os("WAYLAND_DISPLAY").map(PathBuf::from),
        maps: std::fs::read_to_string("/proc/self/maps")
            .map_err(|error| SandboxError::Path(PathBuf::from("/proc/self/maps"), error))?,
    };
    let filesystem = landlock(confinement, &environment)?;
    let syscalls = seccomp()?;
    let unix_sockets = match filesystem {
        Filesystem::Landlock(abi) if abi >= LandlockAbi::RESOLVE_UNIX => UnixSockets::Restricted,
        _ => UnixSockets::Open,
    };
    Ok(Confined::Linux {
        filesystem,
        syscalls,
        unix_sockets,
    })
}

fn flags(access: Access) -> BitFlags<AccessFs> {
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    match access {
        Access::Own => {
            read | AccessFs::WriteFile
                | AccessFs::RemoveDir
                | AccessFs::RemoveFile
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::Refer
                | AccessFs::Truncate
        }
        Access::Deposit => AccessFs::ReadDir | AccessFs::WriteFile | AccessFs::MakeReg,
        Access::Read => read,
        Access::Run => read | AccessFs::Execute,
        Access::Devices => read | AccessFs::WriteFile | AccessFs::IoctlDev,
        Access::Session => {
            read | AccessFs::WriteFile
                | AccessFs::MakeReg
                | AccessFs::MakeDir
                | AccessFs::MakeSock
                | AccessFs::RemoveFile
                | AccessFs::RemoveDir
                | AccessFs::Truncate
        }
        Access::Connect => AccessFs::ResolveUnix.into(),
    }
}

fn refused(what: &'static str) -> impl FnOnce(landlock::RulesetError) -> SandboxError {
    move |error| SandboxError::Refused(what, io::Error::other(error))
}

fn landlock(
    confinement: &Confinement,
    environment: &Environment,
) -> Result<Filesystem, SandboxError> {
    let mut scopes: BitFlags<Scope> = Scope::Signal.into();
    // X11's display socket is abstract, so only Wayland can scope them.
    if environment.wayland.is_some() {
        scopes |= Scope::AbstractUnixSocket;
    }
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(LATEST))
        .and_then(|ruleset| ruleset.scope(scopes))
        .and_then(Ruleset::create)
        .map_err(refused("Landlock refused Vor's rules"))?;
    for rule in rules::filesystem_rules(confinement, environment) {
        let metadata = match std::fs::metadata(&rule.path) {
            Ok(metadata) => metadata,
            // Vor's own folder must exist; anything else absent here is
            // simply not opened.
            Err(error) if rule.path == confinement.home() => {
                return Err(SandboxError::Path(rule.path, error));
            }
            Err(_) => continue,
        };
        let mut access = flags(rule.access);
        if !metadata.is_dir() {
            access &= AccessFs::from_file(LATEST);
        }
        let opened = PathFd::new(&rule.path)
            .map_err(|error| SandboxError::Path(rule.path.clone(), io::Error::other(error)))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(opened, access))
            .map_err(refused("Landlock refused a path rule"))?;
    }
    let status = ruleset
        .restrict_self()
        .map_err(refused("Landlock refused to confine Vor"))?;
    Ok(match (status.ruleset, status.landlock) {
        (RulesetStatus::NotEnforced, _)
        | (_, LandlockStatus::NotEnabled | LandlockStatus::NotImplemented) => {
            Filesystem::Unavailable
        }
        (_, LandlockStatus::Available { effective_abi, .. }) => {
            Filesystem::Landlock(LandlockAbi(effective_abi as u8))
        }
    })
}

/// The number of the system call `name` on this architecture.
fn number(name: &str) -> Option<i64> {
    Some(match name {
        "ptrace" => libc::SYS_ptrace,
        "process_vm_readv" => libc::SYS_process_vm_readv,
        "process_vm_writev" => libc::SYS_process_vm_writev,
        "kexec_load" => libc::SYS_kexec_load,
        "kexec_file_load" => libc::SYS_kexec_file_load,
        "init_module" => libc::SYS_init_module,
        "finit_module" => libc::SYS_finit_module,
        "delete_module" => libc::SYS_delete_module,
        "bpf" => libc::SYS_bpf,
        "perf_event_open" => libc::SYS_perf_event_open,
        "userfaultfd" => libc::SYS_userfaultfd,
        "io_uring_setup" => libc::SYS_io_uring_setup,
        "io_uring_enter" => libc::SYS_io_uring_enter,
        "io_uring_register" => libc::SYS_io_uring_register,
        "keyctl" => libc::SYS_keyctl,
        "add_key" => libc::SYS_add_key,
        "request_key" => libc::SYS_request_key,
        "acct" => libc::SYS_acct,
        "swapon" => libc::SYS_swapon,
        "swapoff" => libc::SYS_swapoff,
        "reboot" => libc::SYS_reboot,
        #[cfg(target_arch = "x86_64")]
        "iopl" => libc::SYS_iopl,
        #[cfg(target_arch = "x86_64")]
        "ioperm" => libc::SYS_ioperm,
        _ => return None,
    })
}

fn seccomp_error(error: impl std::error::Error + Send + Sync + 'static) -> SandboxError {
    SandboxError::Refused(
        "The system call filter could not be built",
        io::Error::other(error),
    )
}

fn killed() -> Vec<&'static str> {
    rules::killed(cfg!(target_arch = "x86_64"))
}

fn condition(
    argument: u8,
    operator: SeccompCmpOp,
    value: i32,
) -> Result<SeccompCondition, SandboxError> {
    let value = u64::try_from(value).map_err(seccomp_error)?;
    SeccompCondition::new(argument, SeccompCmpArgLen::Dword, operator, value).map_err(seccomp_error)
}

/// The filters, each with one action: the kernel applies the strictest
/// action any of them returns.
fn filters(arch: TargetArch) -> Result<Vec<SeccompFilter>, SandboxError> {
    let mut kill = BTreeMap::new();
    for name in killed() {
        let number = number(name).ok_or_else(|| {
            SandboxError::Refused("A system call has no number here", io::Error::other(name))
        })?;
        kill.insert(number, Vec::new());
    }
    let kill = SeccompFilter::new(kill, SeccompAction::Allow, SeccompAction::KillProcess, arch)
        .map_err(seccomp_error)?;
    // glibc falls back to clone, whose flags a filter can read.
    let clone3 = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, Vec::new())]),
        SeccompAction::Allow,
        SeccompAction::Errno(u32::try_from(libc::ENOSYS).map_err(seccomp_error)?),
        arch,
    )
    .map_err(seccomp_error)?;
    let other_family = SeccompRule::new(
        [
            libc::AF_INET,
            libc::AF_INET6,
            libc::AF_UNIX,
            libc::AF_NETLINK,
        ]
        .into_iter()
        .map(|family| condition(0, SeccompCmpOp::Ne, family))
        .collect::<Result<_, _>>()?,
    )
    .map_err(seccomp_error)?;
    // Netlink only for routes: GTK's network monitor.
    let other_netlink = SeccompRule::new(vec![
        condition(0, SeccompCmpOp::Eq, libc::AF_NETLINK)?,
        condition(2, SeccompCmpOp::Ne, libc::NETLINK_ROUTE)?,
    ])
    .map_err(seccomp_error)?;
    let sockets = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_socket, vec![other_family, other_netlink])]),
        SeccompAction::Allow,
        SeccompAction::Errno(u32::try_from(libc::EPERM).map_err(seccomp_error)?),
        arch,
    )
    .map_err(seccomp_error)?;
    Ok(vec![kill, clone3, sockets])
}

fn seccomp() -> Result<Syscalls, SandboxError> {
    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(seccomp_error)?;
    for filter in filters(arch)? {
        let program: seccompiler::BpfProgram = filter.try_into().map_err(seccomp_error)?;
        seccompiler::apply_filter_all_threads(&program).map_err(seccomp_error)?;
    }
    Ok(Syscalls::Denied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_killed_system_call_has_a_number_here() {
        for name in killed() {
            assert!(number(name).is_some(), "{name}");
        }
    }

    #[test]
    fn the_filters_compile_for_this_architecture() {
        let arch = TargetArch::try_from(std::env::consts::ARCH).unwrap();
        for filter in filters(arch).unwrap() {
            let _: seccompiler::BpfProgram = filter.try_into().unwrap();
        }
    }

    #[test]
    fn a_rule_on_a_file_keeps_only_file_rights() {
        let file = flags(Access::Run) & AccessFs::from_file(LATEST);
        assert!(file.contains(AccessFs::Execute));
        assert!(!file.contains(AccessFs::ReadDir));
    }
}
