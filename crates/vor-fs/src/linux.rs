//! Linux: a scope that never swaps for this process, and what this
//! computer's swap and hibernation do with its memory.
use crate::{
    computer::{Finding, Summary, SwapKind, ThisComputer},
    SwapProtection,
};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const SYSTEMD: &str = "org.freedesktop.systemd1";
const SYSTEMD_PATH: &str = "/org/freedesktop/systemd1";
const SYSTEMD_MANAGER: &str = "org.freedesktop.systemd1.Manager";
/// How long the user manager's reply may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the scope's job may take to move this process, and how often
/// the move is looked for.
const MOVE_WAIT: Duration = Duration::from_secs(1);
const MOVE_POLL: Duration = Duration::from_millis(20);
const CGROUPS: &str = "/sys/fs/cgroup";
const BLOCK_DEVICES: &str = "/sys/class/block";
/// Block devices stack a few layers deep at most (partition, LUKS, LVM).
const MAX_STACK: usize = 8;

/// Run in a group that never swaps: the one this process is already in,
/// or a new transient scope. Otherwise lock every page in RAM when the
/// locked memory limit allows all of them, or leave the keys pinned alone.
pub(crate) fn keep_out_of_swap() -> SwapProtection {
    if never_swaps() || (start_no_swap_scope().is_ok() && moved(never_swaps)) {
        return SwapProtection::NoSwapGroup;
    }
    lock_all_memory()
}

/// Ask the user's systemd manager for a transient scope holding this very
/// process, with swap turned off for it. The process moves; nothing new
/// starts. The processes it starts later are born in the scope.
fn start_no_swap_scope() -> Result<(), dbus::Error> {
    use dbus::arg::{RefArg, Variant};
    /// A unit's properties, as `StartTransientUnit` takes them.
    type Properties<'a> = Vec<(&'a str, Variant<Box<dyn RefArg>>)>;
    let pid = std::process::id();
    let mut random = [0; 8];
    getrandom::fill(&mut random)
        .map_err(|_| dbus::Error::new_failed("no randomness for a name"))?;
    let properties: Properties = vec![
        ("PIDs", Variant(Box::new(vec![pid]) as Box<dyn RefArg>)),
        ("MemorySwapMax", Variant(Box::new(0u64) as Box<dyn RefArg>)),
    ];
    let auxiliary: Vec<(&str, Properties)> = Vec::new();
    let session = dbus::blocking::Connection::new_session()?;
    session
        .with_proxy(SYSTEMD, SYSTEMD_PATH, CALL_TIMEOUT)
        .method_call::<(dbus::Path<'static>,), _, _, _>(
            SYSTEMD_MANAGER,
            "StartTransientUnit",
            (scope_name(random), "fail", properties, auxiliary),
        )
        .map(drop)
}

/// The name of the scope this process asks for: `app-` and 16 random hex
/// digits, which names neither Vor nor the process, so the user journal's
/// line for it says only that some app started a scope.
fn scope_name(random: [u8; 8]) -> String {
    use std::fmt::Write;
    let mut name = String::from("app-");
    for byte in random {
        let _ = write!(name, "{byte:02x}");
    }
    name.push_str(".scope");
    name
}

/// Whether `done` holds within [`MOVE_WAIT`]: the scope's job runs after
/// the manager's reply.
fn moved(done: impl Fn() -> bool) -> bool {
    let started = Instant::now();
    loop {
        if done() {
            return true;
        }
        if started.elapsed() >= MOVE_WAIT {
            return false;
        }
        std::thread::sleep(MOVE_POLL);
    }
}

/// Whether this process's control group, or one above it, allows no swap.
fn never_swaps() -> bool {
    std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|membership| {
        unified_group(&membership).is_some_and(|group| {
            group_allows_no_swap(group, |path| std::fs::read_to_string(path).ok())
        })
    })
}

/// The process's cgroup v2 path, from its `0::` line.
fn unified_group(membership: &str) -> Option<&str> {
    membership.lines().find_map(|line| line.strip_prefix("0::"))
}

/// Whether `group`, or a group above it, has `memory.swap.max` at 0, with
/// `read` reading a control file.
fn group_allows_no_swap(group: &str, read: impl Fn(&Path) -> Option<String>) -> bool {
    Path::new(group).ancestors().any(|ancestor| {
        let relative = ancestor.strip_prefix("/").unwrap_or(ancestor);
        read(&Path::new(CGROUPS).join(relative).join("memory.swap.max"))
            .is_some_and(|limit| limit.trim() == "0")
    })
}

/// `mlockall` would make every later allocation fail once the limit is
/// reached, so it applies only when the limit is unlimited.
/// Lock pages as they become resident: eagerly faulting future mappings would
/// populate `WebKit`'s enormous address-space reservations and exhaust RAM.
/// Resident pages remain locked, including every page subsequently touched.
fn lock_all_memory() -> SwapProtection {
    use rustix::mm::{mlockall, MlockAllFlags};
    let unlimited = rustix::process::getrlimit(rustix::process::Resource::Memlock)
        .current
        .is_none();
    let flags = MlockAllFlags::CURRENT | MlockAllFlags::FUTURE | MlockAllFlags::ONFAULT;
    if unlimited && mlockall(flags).is_ok() {
        SwapProtection::AllLocked
    } else {
        SwapProtection::PinnedKeys
    }
}

pub(crate) fn this_computer(protection: Option<SwapProtection>) -> ThisComputer {
    let random = std::fs::read_to_string("/etc/crypttab")
        .map(|table| random_key_names(&table))
        .unwrap_or_default();
    let proc_mounted = std::path::Path::new("/proc/self").exists();
    let swaps = swap_list(std::fs::read_to_string("/proc/swaps"), proc_mounted).map(|list| {
        swap_entries(&list)
            .into_iter()
            .map(|(device, partition)| {
                let kind = classify(&device, partition, &random);
                (device, kind)
            })
            .collect::<Vec<_>>()
    });
    let sysfs_mounted = std::path::Path::new("/sys/kernel").exists();
    let hibernation = hibernation(std::fs::read_to_string("/sys/power/resume"), sysfs_mounted);
    let summary = summarize(swaps.as_deref(), hibernation, protection);
    let mut findings = vec![Finding::Protection(protection)];
    match swaps {
        None => findings.push(Finding::SwapUnreadable),
        Some(swaps) if swaps.is_empty() => findings.push(Finding::NoSwap),
        Some(swaps) => findings.extend(
            swaps
                .into_iter()
                .map(|(device, kind)| Finding::Swap { device, kind }),
        ),
    }
    findings.push(Finding::Hibernation(hibernation));
    ThisComputer::new(summary, findings)
}

/// What `/proc/swaps` lists: its text, empty when the kernel has no swap
/// (the file is absent while `/proc` is mounted), or `None` when it could
/// not be read.
fn swap_list(read: std::io::Result<String>, proc_mounted: bool) -> Option<String> {
    match read {
        Ok(list) => Some(list),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && proc_mounted => {
            Some(String::new())
        }
        Err(_) => None,
    }
}

/// Whether a resume device is set up: off when the kernel cannot hibernate
/// (`/sys/power/resume` is absent while `/sys` is mounted), `None` when it
/// could not be read.
fn hibernation(read: std::io::Result<String>, sysfs_mounted: bool) -> Option<bool> {
    match read {
        Ok(device) => Some(device.trim() != "0:0"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && sysfs_mounted => Some(false),
        Err(_) => None,
    }
}

/// Swap that may hold Vor's memory readable after a reboot exposes it,
/// unless Vor stays out of swap and nothing hibernates to it. An
/// unreadable list or hibernation setting counts as exposed.
fn summarize(
    swaps: Option<&[(String, SwapKind)]>,
    hibernation: Option<bool>,
    protection: Option<SwapProtection>,
) -> Summary {
    let readable = swaps.is_none_or(|swaps| {
        swaps
            .iter()
            .any(|(_, kind)| matches!(kind, SwapKind::Plain | SwapKind::Untraced))
    });
    let out_of_swap = protection == Some(SwapProtection::NoSwapGroup);
    if readable && (hibernation != Some(false) || !out_of_swap) {
        Summary::Exposed
    } else if out_of_swap || swaps.is_some_and(<[_]>::is_empty) {
        Summary::OutOfSwap
    } else {
        Summary::Encrypted
    }
}

/// Each swap device or file `/proc/swaps` lists, and whether it is a
/// partition.
fn swap_entries(list: &str) -> Vec<(String, bool)> {
    list.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let device = fields.next()?;
            let partition = fields.next()? == "partition";
            Some((device.to_owned(), partition))
        })
        .collect()
}

/// The `/etc/crypttab` names keyed from `/dev/urandom` or `/dev/random`:
/// a new key each boot.
fn random_key_names(table: &str) -> BTreeSet<String> {
    table
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            let _device = fields.next()?;
            matches!(fields.next()?, "/dev/urandom" | "/dev/random").then(|| name.to_owned())
        })
        .collect()
}

fn classify(device: &str, partition: bool, random: &BTreeSet<String>) -> SwapKind {
    if device.starts_with("/dev/zram") {
        return SwapKind::Zram;
    }
    let block = if partition {
        block_of_node(device)
    } else {
        block_of_file(device)
    };
    let Some(block) = block else {
        return SwapKind::Untraced;
    };
    match crypt_name(&block) {
        Some(name) if partition && random.contains(&name) => SwapKind::RandomKey,
        _ if encrypted_below(&block, 0) => SwapKind::EncryptedVolume,
        _ => SwapKind::Plain,
    }
}

/// The sysfs directory of the block device node `device`.
fn block_of_node(device: &str) -> Option<PathBuf> {
    let node = std::fs::canonicalize(device).ok()?;
    Some(Path::new(BLOCK_DEVICES).join(node.file_name()?))
}

/// The sysfs directory of the block device holding the file `file`.
fn block_of_file(file: &str) -> Option<PathBuf> {
    let stat = rustix::fs::stat(file).ok()?;
    let (major, minor) = (
        rustix::fs::major(stat.st_dev),
        rustix::fs::minor(stat.st_dev),
    );
    std::fs::canonicalize(format!("/sys/dev/block/{major}:{minor}")).ok()
}

/// The dm-crypt mapping's name, when `block` is one.
fn crypt_name(block: &Path) -> Option<String> {
    let uuid = std::fs::read_to_string(block.join("dm/uuid")).ok()?;
    if !uuid.starts_with("CRYPT-") {
        return None;
    }
    std::fs::read_to_string(block.join("dm/name"))
        .ok()
        .map(|name| name.trim().to_owned())
}

/// Whether `block` is dm-crypt, or stacked on a device that is.
fn encrypted_below(block: &Path, depth: usize) -> bool {
    if crypt_name(block).is_some() {
        return true;
    }
    if depth >= MAX_STACK {
        return false;
    }
    std::fs::read_dir(block.join("slaves"))
        .into_iter()
        .flatten()
        .flatten()
        .any(|slave| encrypted_below(&Path::new(BLOCK_DEVICES).join(slave.file_name()), depth + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_swap_scope_name_says_nothing() {
        let name = scope_name([0xAB, 0, 1, 2, 3, 4, 5, 0xFF]);
        assert_eq!(name, "app-ab000102030405ff.scope");
        assert!(!name.to_lowercase().contains("vor"));
        assert_ne!(scope_name([1; 8]), scope_name([2; 8]));
    }

    #[test]
    fn the_process_group_comes_from_its_unified_line() {
        assert_eq!(
            unified_group("12:memory:/old\n0::/user.slice/app-vor-7.scope\n"),
            Some("/user.slice/app-vor-7.scope")
        );
        assert_eq!(unified_group("12:memory:/old\n"), None);
    }

    #[test]
    fn a_group_never_swaps_when_it_or_a_group_above_it_allows_no_swap() {
        let limits = |zero_at: &'static str| {
            move |path: &Path| {
                let group = path.parent()?.to_str()?;
                Some(if group == zero_at { "0\n" } else { "max\n" }.to_owned())
            }
        };
        let scope = "/user.slice/app-vor-7.scope";
        assert!(group_allows_no_swap(
            scope,
            limits("/sys/fs/cgroup/user.slice/app-vor-7.scope")
        ));
        assert!(group_allows_no_swap(
            scope,
            limits("/sys/fs/cgroup/user.slice")
        ));
        assert!(!group_allows_no_swap(
            scope,
            limits("/sys/fs/cgroup/system.slice")
        ));
        assert!(!group_allows_no_swap(scope, |_: &Path| None));
    }

    #[test]
    fn swaps_list_their_devices_and_kinds() {
        let list = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
                    /dev/zram0                              partition\t8388604\t\t0\t\t100\n\
                    /swap.img                               file\t\t2097148\t\t0\t\t-2\n";
        assert_eq!(
            swap_entries(list),
            [
                ("/dev/zram0".to_owned(), true),
                ("/swap.img".to_owned(), false)
            ]
        );
        assert!(swap_entries("Filename Type Size Used Priority\n").is_empty());
    }

    #[test]
    fn only_crypttab_entries_keyed_at_random_get_a_new_key_each_boot() {
        let table = "# <name> <device> <key> <options>\n\
                     cryptswap /dev/sda3 /dev/urandom swap,cipher=aes-xts-plain64\n\
                     oldswap UUID=1234 /dev/random swap\n\
                     home UUID=5678 none luks\n\
                     \n\
                     broken\n";
        assert_eq!(
            random_key_names(table),
            ["cryptswap", "oldswap"].map(str::to_owned).into()
        );
    }

    #[test]
    fn a_kernel_without_swap_has_no_swap_and_an_unreadable_list_stays_unreadable() {
        let absent = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        let denied = || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(swap_list(absent(), true).as_deref(), Some(""));
        assert_eq!(swap_list(absent(), false), None, "/proc is not mounted");
        assert_eq!(swap_list(denied(), true), None);
        assert_eq!(
            swap_list(Ok("Filename Type\n".to_owned()), true).as_deref(),
            Some("Filename Type\n")
        );
    }

    #[test]
    fn a_kernel_without_hibernation_does_not_hibernate_and_an_unread_setting_stays_unknown() {
        let absent = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        let denied = || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(hibernation(absent(), true), Some(false));
        assert_eq!(hibernation(absent(), false), None, "/sys is not mounted");
        assert_eq!(hibernation(denied(), true), None);
        assert_eq!(hibernation(Ok("0:0\n".to_owned()), true), Some(false));
        assert_eq!(hibernation(Ok("259:3\n".to_owned()), true), Some(true));
    }

    #[test]
    fn plain_swap_exposes_memory_unless_vor_stays_out_of_it_and_nothing_hibernates() {
        let plain = [("/swap.img".to_owned(), SwapKind::Plain)];
        let zram = [("/dev/zram0".to_owned(), SwapKind::Zram)];
        let keyed = [("/dev/dm-1".to_owned(), SwapKind::RandomKey)];
        let scope = Some(SwapProtection::NoSwapGroup);
        let keys = Some(SwapProtection::PinnedKeys);
        assert_eq!(summarize(Some(&plain), Some(false), keys), Summary::Exposed);
        assert_eq!(summarize(Some(&plain), Some(true), scope), Summary::Exposed);
        assert_eq!(summarize(Some(&plain), None, scope), Summary::Exposed);
        assert_eq!(
            summarize(Some(&plain), Some(false), scope),
            Summary::OutOfSwap
        );
        assert_eq!(summarize(None, Some(false), keys), Summary::Exposed);
        assert_eq!(
            summarize(Some(&zram), Some(false), keys),
            Summary::Encrypted
        );
        assert_eq!(
            summarize(Some(&keyed), Some(true), keys),
            Summary::Encrypted
        );
        assert_eq!(summarize(Some(&[]), None, keys), Summary::OutOfSwap);
    }
}
