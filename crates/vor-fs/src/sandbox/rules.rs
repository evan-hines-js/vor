//! The Linux walls as data: which paths Vor may open and how, and which
//! system calls end the process. Kept free of system calls, so the tables
//! are tested on every host; `linux.rs` applies them.
use super::Confinement;
use std::path::{Path, PathBuf};

/// What one path rule lets Vor do beneath that path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    /// Read, write, create, remove, rename within and truncate: Vor's own
    /// folder and drives.
    Own,
    /// Create and write files, and list: where saved copies and outgoing
    /// bundles go.
    Deposit,
    /// Read files and list folders.
    Read,
    /// Read and run programs.
    Run,
    /// Open device nodes for reading and writing, and use their controls:
    /// security keys and the graphics card. File permissions still decide
    /// which nodes open.
    Devices,
    /// The session's runtime folder, cleared at logout: the window's
    /// helpers keep their sockets and settings there.
    Session,
    /// Connect to the named socket at this path.
    Connect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) path: PathBuf,
    pub(crate) access: Access,
}

fn rule(path: impl Into<PathBuf>, access: Access) -> Rule {
    Rule {
        path: path.into(),
        access,
    }
}

/// What the rules depend on besides the confinement, read from the process
/// environment and `/proc/self/maps` before confining.
#[derive(Clone, Debug, Default)]
pub(crate) struct Environment {
    /// `XDG_RUNTIME_DIR`.
    pub(crate) runtime: Option<PathBuf>,
    /// `WAYLAND_DISPLAY`, a socket name in the runtime folder or a path.
    pub(crate) wayland: Option<PathBuf>,
    /// This process's memory map, which names the shared libraries it
    /// loaded and their dynamic loader.
    pub(crate) maps: String,
}

/// Read-only system folders: libraries, settings, fonts, `/proc` and
/// `/sys` for the window and the kernel checks Vor makes itself.
const SYSTEM: [&str; 9] = [
    "/usr",
    "/lib",
    "/lib64",
    "/lib32",
    "/etc",
    "/proc",
    "/sys",
    "/run/udev",
    "/opt",
];

/// Programs `WebKitGTK` starts for its own sandbox.
const WEBKIT_PROGRAMS: [&str; 2] = ["/usr/bin/bwrap", "/usr/bin/xdg-dbus-proxy"];

/// Cleaners Vor runs on a file before sharing it, when the person turned
/// cleaning on: exiftool where Linux distributions install it, the Perl it
/// runs on, and Vor's folder for any other cleaner the person installs.
/// Each runs behind the same walls as Vor.
const CLEANERS: [&str; 3] = [
    "/usr/bin/exiftool",
    "/usr/bin/perl",
    "/usr/lib/vor/cleaners",
];

/// The system bus socket: logind's lock and sleep signals.
const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

/// The X11 sockets' folder.
const X11: &str = "/tmp/.X11-unix";

/// Every path rule, in the order applied.
pub(crate) fn filesystem_rules(confinement: &Confinement, environment: &Environment) -> Vec<Rule> {
    let mut rules = vec![
        rule(confinement.home(), Access::Own),
        rule(confinement.person(), Access::Read),
    ];
    rules.extend(
        confinement
            .drives()
            .iter()
            .map(|drive| rule(drive, Access::Own)),
    );
    rules.push(rule(confinement.copies(), Access::Deposit));
    rules.extend(SYSTEM.iter().map(|path| rule(*path, Access::Read)));
    rules.push(rule("/dev", Access::Devices));
    rules.extend(
        webkit_helpers(&environment.maps)
            .into_iter()
            .chain(WEBKIT_PROGRAMS.iter().map(PathBuf::from))
            .chain(confinement.transports().map(Path::to_path_buf))
            .chain(CLEANERS.iter().map(PathBuf::from))
            .map(|path| rule(path, Access::Run)),
    );
    if let Some(runtime) = &environment.runtime {
        rules.push(rule(runtime, Access::Session));
        rules.push(rule(runtime.join("vor-transports"), Access::Own));
        if let Some(wayland) = &environment.wayland {
            rules.push(rule(runtime.join(wayland), Access::Connect));
        }
    }
    rules.push(rule(X11, Access::Read));
    rules.push(rule(X11, Access::Connect));
    rules.push(rule(SYSTEM_BUS, Access::Connect));
    rules
}

/// The folder `WebKitGTK` keeps its helper programs in, beside its library, and
/// the dynamic loader every program runs through, from `/proc/self/maps`.
pub(crate) fn webkit_helpers(maps: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for line in maps.lines() {
        let Some(path) = line.split_whitespace().nth(5).map(Path::new) else {
            continue;
        };
        let name = path.file_name().and_then(|name| name.to_str());
        let helper = match name {
            Some(name) if name.starts_with("libwebkit2gtk-4.1.so") => {
                path.parent().map(|parent| parent.join("webkit2gtk-4.1"))
            }
            Some(name) if name.starts_with("ld-linux") => Some(path.to_path_buf()),
            _ => None,
        };
        if let Some(helper) = helper {
            if !found.contains(&helper) {
                found.push(helper);
            }
        }
    }
    found
}

/// The `XDG_DOWNLOAD_DIR` that `user-dirs.dirs` names, with `$HOME`
/// expanded, or `Downloads` in the home folder.
pub(crate) fn download_dir(person: &Path, user_dirs: Option<&str>) -> PathBuf {
    user_dirs
        .into_iter()
        .flat_map(str::lines)
        .filter_map(|line| line.trim().strip_prefix("XDG_DOWNLOAD_DIR="))
        .filter_map(|value| value.strip_prefix('"')?.strip_suffix('"'))
        .find_map(|value| match value.strip_prefix("$HOME") {
            Some("") => Some(person.to_path_buf()),
            Some(rest) => rest.strip_prefix('/').map(|rest| person.join(rest)),
            None if value.starts_with('/') => Some(PathBuf::from(value)),
            None => None,
        })
        .unwrap_or_else(|| person.join("Downloads"))
}

/// System calls only an exploit wants: tracing and reading other
/// processes, loading kernel code, BPF, perf, `userfaultfd`, `io_uring`,
/// the kernel keyring, accounting, swap, rebooting and port I/O. Each one
/// ends the process.
const KILLED: [&str; 21] = [
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "keyctl",
    "add_key",
    "request_key",
    "acct",
    "swapon",
    "swapoff",
    "reboot",
];

/// System calls that exist only on `x86_64` and also end the process.
const KILLED_X86_64: [&str; 2] = ["iopl", "ioperm"];

/// Every system call that ends the process on an architecture.
pub(crate) fn killed(x86_64: bool) -> Vec<&'static str> {
    let mut names = KILLED.to_vec();
    if x86_64 {
        names.extend(KILLED_X86_64);
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn environment() -> Environment {
        Environment {
            runtime: Some(PathBuf::from("/run/user/1000")),
            wayland: Some(PathBuf::from("wayland-0")),
            maps: [
                "7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/x86_64-linux-gnu/libwebkit2gtk-4.1.so.0.13.4",
                "7f01-7f02 r--p 00000000 08:01 1 /usr/lib/x86_64-linux-gnu/libwebkit2gtk-4.1.so.0.13.4",
                "7f02-7f03 r-xp 00000000 08:01 2 /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                "7f03-7f04 rw-p 00000000 00:00 0 [heap]",
                "7f04-7f05 rw-p 00000000 00:00 0",
            ]
            .join("\n"),
        }
    }

    fn confinement() -> Confinement {
        Confinement {
            home: PathBuf::from("/home/ada/.vor"),
            person: PathBuf::from("/home/ada"),
            drives: vec![PathBuf::from("/media/ada"), PathBuf::from("/run/media/ada")],
            copies: PathBuf::from("/home/ada/Downloads"),
            transports: Some(PathBuf::from("/usr/lib/vor/transports")),
            runtime: Some(PathBuf::from("/run/user/1000")),
        }
    }

    fn access(rules: &[Rule], path: &str) -> Vec<Access> {
        rules
            .iter()
            .filter(|rule| rule.path == Path::new(path))
            .map(|rule| rule.access)
            .collect()
    }

    #[test]
    fn vor_writes_only_its_folder_drives_copies_and_the_session_folder() {
        let rules = filesystem_rules(&confinement(), &environment());
        let writable: Vec<&Path> = rules
            .iter()
            .filter(|rule| {
                matches!(
                    rule.access,
                    Access::Own | Access::Deposit | Access::Session | Access::Devices
                )
            })
            .map(|rule| rule.path.as_path())
            .collect();
        assert_eq!(
            writable,
            [
                Path::new("/home/ada/.vor"),
                Path::new("/media/ada"),
                Path::new("/run/media/ada"),
                Path::new("/home/ada/Downloads"),
                Path::new("/dev"),
                Path::new("/run/user/1000"),
                Path::new("/run/user/1000/vor-transports"),
            ]
        );
        assert_eq!(access(&rules, "/home/ada"), [Access::Read]);
        assert_eq!(access(&rules, "/home/ada/Downloads"), [Access::Deposit]);
    }

    #[test]
    fn vor_runs_only_webkit_helpers_its_loader_bundled_transports_and_cleaners() {
        let rules = filesystem_rules(&confinement(), &environment());
        let runnable: Vec<&Path> = rules
            .iter()
            .filter(|rule| rule.access == Access::Run)
            .map(|rule| rule.path.as_path())
            .collect();
        assert_eq!(
            runnable,
            [
                Path::new("/usr/lib/x86_64-linux-gnu/webkit2gtk-4.1"),
                Path::new("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
                Path::new("/usr/bin/bwrap"),
                Path::new("/usr/bin/xdg-dbus-proxy"),
                Path::new("/usr/lib/vor/transports"),
                Path::new("/usr/bin/exiftool"),
                Path::new("/usr/bin/perl"),
                Path::new("/usr/lib/vor/cleaners"),
            ]
        );
    }

    #[test]
    fn named_sockets_reach_only_the_display_and_the_system_bus() {
        let rules = filesystem_rules(&confinement(), &environment());
        let sockets: Vec<&Path> = rules
            .iter()
            .filter(|rule| rule.access == Access::Connect)
            .map(|rule| rule.path.as_path())
            .collect();
        assert_eq!(
            sockets,
            [
                Path::new("/run/user/1000/wayland-0"),
                Path::new("/tmp/.X11-unix"),
                Path::new("/run/dbus/system_bus_socket"),
            ]
        );
        assert!(
            !sockets.contains(&Path::new("/run/user/1000/bus")),
            "the session bus starts unconfined programs"
        );
    }

    #[test]
    fn a_session_without_a_runtime_folder_gets_no_session_rules() {
        let environment = Environment {
            runtime: None,
            ..environment()
        };
        let rules = filesystem_rules(&confinement(), &environment);
        assert!(rules.iter().all(|rule| rule.access != Access::Session));
        assert!(rules.iter().all(|rule| !rule.path.starts_with("/run/user")));
    }

    #[test]
    fn the_downloads_folder_follows_user_dirs() {
        let person = Path::new("/home/ada");
        assert_eq!(download_dir(person, None), Path::new("/home/ada/Downloads"));
        let text =
            "# comment\nXDG_DESKTOP_DIR=\"$HOME/Desktop\"\nXDG_DOWNLOAD_DIR=\"$HOME/Hämtningar\"\n";
        assert_eq!(
            download_dir(person, Some(text)),
            Path::new("/home/ada/Hämtningar")
        );
        assert_eq!(
            download_dir(person, Some("XDG_DOWNLOAD_DIR=\"/srv/in\"")),
            Path::new("/srv/in")
        );
        assert_eq!(
            download_dir(person, Some("XDG_DOWNLOAD_DIR=\"relative\"")),
            Path::new("/home/ada/Downloads"),
            "a relative folder is not one user-dirs allows"
        );
    }

    #[test]
    fn port_io_ends_the_process_only_where_it_exists() {
        assert!(killed(true).contains(&"iopl"));
        assert!(!killed(false).contains(&"iopl"));
        assert_eq!(killed(true).len(), KILLED.len() + KILLED_X86_64.len());
    }

    #[test]
    fn exploit_only_system_calls_end_the_process() {
        for name in [
            "ptrace",
            "process_vm_readv",
            "bpf",
            "io_uring_setup",
            "keyctl",
        ] {
            assert!(KILLED.contains(&name), "{name}");
        }
        for allowed in ["socket", "clone", "execve", "mount", "unshare"] {
            assert!(
                !KILLED.contains(&allowed),
                "{allowed} stays for bwrap and Tor"
            );
        }
    }
}
