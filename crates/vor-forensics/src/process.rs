//! Read a live process: its mappings through `/proc/<pid>/mem`, with every
//! thread stopped, and the crash-dump hardening it runs under.
use crate::{
    checked::{Checked, Unchecked},
    maps::{self, Region},
    resident,
    scan::{Scanned, Scanner},
};
use rustix::process::{kill_process, Pid, Signal};
use std::{fs, io, num::NonZeroUsize, os::unix::fs::MetadataExt, path::PathBuf};

/// How much of a mapping one read takes.
const PIECE: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum ProcessError {
    #[error("{path}: {error}")]
    Proc {
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error(transparent)]
    Maps(#[from] maps::BadLine),
    #[error("{0} is not a process id")]
    Pid(u32),
    #[error("the process ended")]
    Ended,
    #[error(
        "this process cannot read the memory of process {pid} ({error}). The memory world \
         reads another process's memory: run it as root with CAP_SYS_PTRACE \
         (scripts/memory-world.sh does)"
    )]
    Unreadable {
        pid: u32,
        #[source]
        error: io::Error,
    },
    #[error(transparent)]
    Unchecked(Unchecked),
    #[error("{path}: no `{field}` here")]
    Missing { path: PathBuf, field: &'static str },
    #[error("process {0} runs as root, so its dumpable flag cannot be read from /proc")]
    RunsAsRoot(u32),
}

fn read(path: PathBuf) -> Result<String, ProcessError> {
    fs::read_to_string(&path).map_err(|error| ProcessError::Proc { path, error })
}

/// A process this one may read and signal.
pub struct Process {
    pid: Pid,
}

impl Process {
    /// Identify the process to inspect.
    ///
    /// # Errors
    /// Returns [`ProcessError::Pid`] for zero or an ID outside the signed
    /// process-ID range.
    pub fn new(pid: u32) -> Result<Self, ProcessError> {
        let raw = i32::try_from(pid).map_err(|_| ProcessError::Pid(pid))?;
        Ok(Self {
            pid: Pid::from_raw(raw).ok_or(ProcessError::Pid(pid))?,
        })
    }

    fn id(&self) -> u32 {
        self.pid.as_raw_nonzero().get().unsigned_abs()
    }

    fn path(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/{}/{name}", self.id()))
    }

    /// Every form of every canary in every scanned mapping, read while
    /// each of the process's threads is stopped. A page that may hold
    /// written data and cannot be read fails the scan.
    ///
    /// # Errors
    /// Returns an error if the process ends, its mappings cannot be parsed,
    /// or its thread state, page metadata or required memory cannot be read.
    pub fn scan(&self, scanner: &Scanner) -> Result<Checked, ProcessError> {
        let stopped = self.stop()?;
        let checked = self.scan_stopped(scanner);
        drop(stopped);
        checked
    }

    /// A shared mapping is read whole, since another process may have
    /// written any of its pages. A private one is read where the process
    /// put anything ([`resident`]): not at all when `smaps` gives it no
    /// page in memory or in swap, else on the pages `pagemap` marks so.
    fn scan_stopped(&self, scanner: &Scanner) -> Result<Checked, ProcessError> {
        let open = |name: &str| {
            fs::File::open(self.path(name)).map_err(|error| ProcessError::Unreadable {
                pid: self.id(),
                error,
            })
        };
        let (memory, pagemap) = (open("mem")?, open("pagemap")?);
        let regions = maps::parse(&read(self.path("maps"))?, &self.stack_pointers()?)?;
        let in_use = resident::in_use(&read(self.path("smaps"))?);
        let page = rustix::param::page_size() as u64;
        let piece = NonZeroUsize::new(PIECE).expect("a nonzero piece");
        let mut scans = Vec::new();
        for region in regions.into_iter().filter(Region::scanned) {
            let runs = if region.shared {
                std::iter::once(region.start..region.end).collect()
            } else if in_use.get(&region.start) == Some(&0) {
                Vec::new()
            } else {
                resident::runs(&pagemap, page, region.start, region.end).map_err(|error| {
                    ProcessError::Proc {
                        path: self.path("pagemap"),
                        error,
                    }
                })?
            };
            let mut findings = Scanned::default();
            for run in runs {
                findings.extend(scanner.scan(&memory, run.start, run.end, piece));
            }
            scans.push((region, findings));
        }
        Checked::judge(scans).map_err(ProcessError::Unchecked)
    }

    fn stack_pointers(&self) -> Result<Vec<(u32, u64)>, ProcessError> {
        let tasks = self.path("task");
        let entries = fs::read_dir(&tasks).map_err(|error| ProcessError::Proc {
            path: tasks.clone(),
            error,
        })?;
        let mut pointers = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| ProcessError::Proc {
                path: tasks.clone(),
                error,
            })?;
            let Some(tid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse().ok())
            else {
                continue;
            };
            if let Ok(line) = fs::read_to_string(entry.path().join("syscall")) {
                if let Some(sp) = maps::stack_pointer(&line) {
                    pointers.push((tid, sp));
                }
            }
        }
        Ok(pointers)
    }

    /// Stop every thread, and continue them when the guard drops.
    fn stop(&self) -> Result<Stopped<'_>, ProcessError> {
        kill_process(self.pid, Signal::STOP).map_err(|_| ProcessError::Ended)?;
        let stopped = Stopped { process: self };
        while !self.all_stopped()? {
            std::thread::yield_now();
        }
        Ok(stopped)
    }

    fn all_stopped(&self) -> Result<bool, ProcessError> {
        let tasks = self.path("task");
        let entries = fs::read_dir(&tasks).map_err(|_| ProcessError::Ended)?;
        for entry in entries.flatten() {
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let state = stat
                .rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next());
            match state {
                Some("T" | "t") => {}
                Some("Z" | "X") => return Err(ProcessError::Ended),
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// The crash-dump hardening the process runs under.
    ///
    /// # Errors
    /// Returns an error if the process's limits or status cannot be read,
    /// required fields are absent, or it runs as root and its dumpable flag
    /// cannot be inferred from `/proc` ownership.
    pub fn hardening(&self) -> Result<Hardening, ProcessError> {
        let limits_path = self.path("limits");
        let limits = read(limits_path.clone())?;
        let core = limits
            .lines()
            .find_map(|line| line.strip_prefix("Max core file size"))
            .ok_or(ProcessError::Missing {
                path: limits_path,
                field: "Max core file size",
            })?;
        let mut values = core
            .split_whitespace()
            .map(|value| value.parse::<u64>().ok());
        let (soft, hard) = (values.next().flatten(), values.next().flatten());
        let status_path = self.path("status");
        let status = read(status_path.clone())?;
        let uid = status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|uids| uids.split_whitespace().nth(1))
            .and_then(|uid| uid.parse::<u32>().ok())
            .ok_or(ProcessError::Missing {
                path: status_path.clone(),
                field: "Uid",
            })?;
        if uid == 0 {
            return Err(ProcessError::RunsAsRoot(self.id()));
        }
        let owner = fs::metadata(&status_path)
            .map_err(|error| ProcessError::Proc {
                path: status_path,
                error,
            })?
            .uid();
        Ok(Hardening {
            core_limit: (soft, hard),
            dumpable: owner == uid,
        })
    }
}

/// While this lives, every thread of the process is stopped.
struct Stopped<'a> {
    process: &'a Process,
}

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        let _ = kill_process(self.process.pid, Signal::CONT);
    }
}

/// What `/proc` says about a process's crash dumps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hardening {
    /// The soft and hard core-size limits in bytes; `None` is unlimited.
    pub core_limit: (Option<u64>, Option<u64>),
    /// Whether the kernel would dump it: a dumpable process owns its
    /// `/proc` files, a non-dumpable one leaves them to root.
    pub dumpable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{canary::Secret, maps::RegionKind, scan::PAGE};
    use std::{
        io::{BufRead, BufReader},
        path::Path,
        process::{Command, Stdio},
    };

    /// The canary [`hold_mapped_canaries`] maps, and the file it maps.
    const MAPPED_CANARY: &str = "VOR_FORENSICS_MAPPED_CANARY";
    const MAPPED_FILE: &str = "VOR_FORENSICS_MAPPED_FILE";
    /// The line it prints once both mappings hold the canary.
    const MAPPED: &str = "vor-forensics: the canary is mapped";

    /// Memory the kernel maps on request: a memfd, and a private mapping of
    /// a file written through the mapping.
    #[allow(unsafe_code)]
    mod mapped {
        use rustix::{
            fs::{ftruncate, memfd_create, MemfdFlags},
            mm::{mmap, MapFlags, ProtFlags},
        };
        use std::{fs::File, io, path::Path, ptr};

        /// Write `canary` into a shared mapping of a new memfd named
        /// `vor-canary` and into a writable private mapping of `file`, and
        /// keep both mapped until the process ends.
        pub fn plant(canary: &[u8], file: &Path, len: usize) -> io::Result<()> {
            assert!(canary.len() <= len);
            let memfd = memfd_create("vor-canary", MemfdFlags::CLOEXEC)?;
            ftruncate(&memfd, len as u64)?;
            let file = File::open(file)?;
            let protection = ProtFlags::READ | ProtFlags::WRITE;
            // SAFETY: each call makes a new mapping of `len` bytes at an
            // address the kernel picks, which no Rust reference points at.
            let shared = unsafe {
                mmap(
                    ptr::null_mut(),
                    len,
                    protection,
                    MapFlags::SHARED,
                    &memfd,
                    0,
                )?
            };
            // SAFETY: as above.
            let private = unsafe {
                mmap(
                    ptr::null_mut(),
                    len,
                    protection,
                    MapFlags::PRIVATE,
                    &file,
                    0,
                )?
            };
            for base in [shared, private] {
                // SAFETY: `base` starts `len` writable bytes of a mapping
                // nothing else refers to, and the canary is no longer.
                unsafe {
                    ptr::copy_nonoverlapping(canary.as_ptr(), base.cast::<u8>(), canary.len());
                }
            }
            Ok(())
        }
    }

    /// The child process that
    /// `a_canary_in_shared_memory_or_a_written_file_mapping_is_found`
    /// starts and reads.
    #[test]
    #[ignore = "run as the child of a_canary_in_shared_memory_or_a_written_file_mapping_is_found"]
    fn hold_mapped_canaries() {
        let canary = std::env::var(MAPPED_CANARY).expect("the canary to map");
        let file = std::env::var_os(MAPPED_FILE).expect("the file to map");
        let len = usize::try_from(PAGE).unwrap();
        mapped::plant(canary.as_bytes(), Path::new(&file), len).unwrap();
        println!("{MAPPED}");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
    }

    #[test]
    fn a_canary_in_shared_memory_or_a_written_file_mapping_is_found() {
        assert!(
            rustix::process::geteuid().is_root(),
            "reading another process's memory needs root with CAP_SYS_PTRACE: \
             run scripts/memory-world.sh"
        );
        let canary = "Mm4Nn5Bb6Vv7Cc8Xx9Zz0Ll1Kk2";
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(PAGE).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "process::tests::hold_mapped_canaries",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(MAPPED_CANARY, canary)
            .env(MAPPED_FILE, file.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let ready = BufReader::new(stdout)
            .lines()
            .any(|line| line.unwrap().contains(MAPPED));
        assert!(ready, "the child maps the canary");
        let scanner = Scanner::new(&[Secret::new(canary.as_bytes().to_vec()).unwrap()]).unwrap();
        let checked = Process::new(child.id()).unwrap().scan(&scanner);
        child.kill().unwrap();
        child.wait().unwrap();
        let checked = checked.unwrap();
        let found = checked.found();
        let memfd = RegionKind::SharedMemory("/memfd:vor-canary (deleted)".into());
        assert!(
            found.iter().any(|found| found.region.kind == memfd),
            "{found:?}"
        );
        let mapped = RegionKind::File(file.path().to_str().unwrap().to_owned());
        assert!(
            found
                .iter()
                .any(|found| found.region.kind == mapped && found.region.writable),
            "{found:?}"
        );
    }

    #[test]
    fn a_canary_in_a_child_process_is_found_on_its_heap_or_stack() {
        assert!(
            rustix::process::geteuid().is_root(),
            "reading another process's memory needs root with CAP_SYS_PTRACE: \
             run scripts/memory-world.sh"
        );
        let canary = "Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh1";
        let mut child = std::process::Command::new("sh")
            .args(["-c", &format!("X={canary}; read line")])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let scanner = Scanner::new(&[Secret::new(canary.as_bytes().to_vec()).unwrap()]).unwrap();
        let checked = Process::new(child.id()).unwrap().scan(&scanner).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        let found = checked.found();
        assert!(
            found.iter().any(|found| matches!(
                found.region.kind,
                RegionKind::Heap
                    | RegionKind::Stack
                    | RegionKind::ThreadStack(_)
                    | RegionKind::Anonymous(_)
            )),
            "{found:?}"
        );
    }
}
