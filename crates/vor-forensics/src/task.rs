//! Read a live macOS process through the Mach APIs: its task port
//! (`task_for_pid`), every region of its address space
//! (`mach_vm_region_recurse`), which pages of each hold anything
//! (`mach_vm_page_range_query`), and their bytes (`mach_vm_read_overwrite`),
//! with the task suspended. The caller must be root, and the process must
//! allow it: a debug build signed with `get-task-allow`, or a build without
//! the hardened runtime.
#![allow(unsafe_code)]
use crate::{
    checked::{Checked, Unchecked},
    maps::{Region, RegionKind},
    scan::{ReadAt, Scanned, Scanner},
};
use std::{ffi::c_void, io, num::NonZeroUsize, ops::Range};

/// How much of a region one read takes.
const PIECE: usize = 1 << 20;
/// How many pages one disposition query covers.
const PAGES_PER_QUERY: u64 = 1 << 14;

type KernReturn = i32;
type MachPort = u32;
const KERN_SUCCESS: KernReturn = 0;
/// `KERN_INVALID_ADDRESS`: no region at or above the address.
const KERN_INVALID_ADDRESS: KernReturn = 1;

const VM_PROT_WRITE: i32 = 0x2;
/// `VM_REGION_SUBMAP_INFO_COUNT_64`: the info's size in 32-bit words.
const SUBMAP_INFO_COUNT: u32 = 19;

/// `share_mode` values of `vm_region_submap_info_64`.
const SM_EMPTY: u8 = 3;
const SM_SHARED: u8 = 4;
const SM_TRUESHARED: u8 = 5;
const SM_SHARED_ALIASED: u8 = 7;

/// `user_tag` values: the malloc zones, and thread stacks.
const MALLOC_TAGS: [u32; 10] = [1, 2, 3, 4, 6, 7, 8, 9, 11, 12];
const STACK_TAG: u32 = 30;

/// A page holds something: in memory, or paged out to the compressor or
/// swap (`VM_PAGE_QUERY_PAGE_PRESENT`, `VM_PAGE_QUERY_PAGE_PAGED_OUT`).
const PAGE_PRESENT: i32 = 0x1;
const PAGE_PAGED_OUT: i32 = 0x10;

/// `vm_region_submap_info_64` as the 32-bit words the call fills, packed
/// to 4 bytes as `<mach/vm_region.h>` declares it, read at its fields'
/// offsets.
#[derive(Clone, Copy, Default)]
#[repr(transparent)]
struct SubmapInfo([u32; SUBMAP_INFO_COUNT as usize]);

impl SubmapInfo {
    /// `protection`, at byte 0.
    fn protection(&self) -> i32 {
        self.0[0].cast_signed()
    }

    /// `max_protection`, at byte 4.
    fn max_protection(&self) -> i32 {
        self.0[1].cast_signed()
    }

    /// `user_tag`, at byte 20, after `inheritance` and the 8-byte `offset`.
    fn user_tag(&self) -> u32 {
        self.0[5]
    }

    /// `share_mode`, the byte at 47, after `shadow_depth` and
    /// `external_pager`.
    fn share_mode(&self) -> u8 {
        self.0[11].to_le_bytes()[3]
    }

    /// `is_submap`, at byte 48.
    fn is_submap(&self) -> bool {
        self.0[12] != 0
    }
}

extern "C" {
    static mach_task_self_: MachPort;
    static vm_page_size: usize;
    fn task_for_pid(target: MachPort, pid: i32, task: *mut MachPort) -> KernReturn;
    fn task_suspend(task: MachPort) -> KernReturn;
    fn task_resume(task: MachPort) -> KernReturn;
    fn mach_port_deallocate(space: MachPort, name: MachPort) -> KernReturn;
    fn mach_vm_region_recurse(
        task: MachPort,
        address: *mut u64,
        size: *mut u64,
        depth: *mut u32,
        info: *mut SubmapInfo,
        count: *mut u32,
    ) -> KernReturn;
    fn mach_vm_read_overwrite(
        task: MachPort,
        address: u64,
        size: u64,
        data: u64,
        out_size: *mut u64,
    ) -> KernReturn;
    fn mach_vm_page_range_query(
        task: MachPort,
        address: u64,
        size: u64,
        dispositions: u64,
        count: *mut u64,
    ) -> KernReturn;
    fn proc_regionfilename(pid: i32, address: u64, buffer: *mut c_void, size: u32) -> i32;
}

fn task_self() -> MachPort {
    // SAFETY: `mach_task_self_` is set before `main` and never changes.
    unsafe { mach_task_self_ }
}

fn page_size() -> u64 {
    // SAFETY: a constant the kernel sets before `main`.
    unsafe { vm_page_size as u64 }
}

#[derive(Debug, thiserror::Error)]
pub enum TaskError {
    #[error("{0} is not a process id")]
    Pid(u32),
    #[error(
        "this process cannot read the memory of process {pid} (task_for_pid returned {code}). \
         Run as root, against a build signed with get-task-allow or without the hardened \
         runtime (scripts/memory-world.sh --macos signs one)"
    )]
    Unreadable { pid: i32, code: KernReturn },
    #[error("process {pid} could not be {action} (Mach error {code})")]
    Control {
        pid: i32,
        action: &'static str,
        code: KernReturn,
    },
    #[error("the regions of process {pid} could not be listed (Mach error {code})")]
    Regions { pid: i32, code: KernReturn },
    #[error("the pages of {start:#x}-{end:#x} could not be queried (Mach error {code})")]
    Pages {
        start: u64,
        end: u64,
        code: KernReturn,
    },
    #[error(transparent)]
    Unchecked(Unchecked),
}

/// The task port of a process this one may read, released on drop.
pub struct Task {
    pid: i32,
    port: MachPort,
}

impl Task {
    /// Obtain the task port needed to inspect a process.
    ///
    /// # Errors
    /// Returns `Pid` if the id does not fit the platform API, or `Unreadable`
    /// if the kernel refuses the task port.
    pub fn for_pid(pid: u32) -> Result<Self, TaskError> {
        let pid = i32::try_from(pid).map_err(|_| TaskError::Pid(pid))?;
        let mut port: MachPort = 0;
        // SAFETY: `port` is a live out-parameter.
        let code = unsafe { task_for_pid(task_self(), pid, &raw mut port) };
        if code != KERN_SUCCESS {
            return Err(TaskError::Unreadable { pid, code });
        }
        Ok(Self { pid, port })
    }

    /// Every form of every canary in every region the process could have
    /// written, read while the task is suspended. A page that holds
    /// anything and cannot be read fails the scan.
    ///
    /// # Errors
    /// Returns task suspension, region enumeration, page-query, or incomplete
    /// memory-read errors. An unread written page never produces a checked scan.
    pub fn scan(&self, scanner: &Scanner) -> Result<Checked, TaskError> {
        let suspended = self.suspend()?;
        let checked = self.scan_suspended(scanner);
        drop(suspended);
        checked
    }

    fn scan_suspended(&self, scanner: &Scanner) -> Result<Checked, TaskError> {
        let memory = TaskMemory { port: self.port };
        let piece = NonZeroUsize::new(PIECE).expect("a nonzero piece");
        let mut scans = Vec::new();
        for (region, info) in self.regions()? {
            if !writable_ever(&info) || info.share_mode() == SM_EMPTY {
                continue;
            }
            let mut found = Scanned::default();
            for run in self.in_use(&region)? {
                found.extend(scanner.scan(&memory, run.start, run.end, piece));
            }
            scans.push((region, found));
        }
        Checked::judge(scans).map_err(TaskError::Unchecked)
    }

    fn suspend(&self) -> Result<Suspended<'_>, TaskError> {
        // SAFETY: a task port this value holds.
        let code = unsafe { task_suspend(self.port) };
        if code != KERN_SUCCESS {
            return Err(TaskError::Control {
                pid: self.pid,
                action: "suspended",
                code,
            });
        }
        Ok(Suspended { task: self })
    }

    /// Every leaf region of the address space, submaps (the shared cache)
    /// entered, with what the kernel says of it.
    fn regions(&self) -> Result<Vec<(Region, SubmapInfo)>, TaskError> {
        let mut regions = Vec::new();
        let (mut address, mut depth) = (0u64, 0u32);
        loop {
            let (mut size, mut info, mut count) = (0u64, SubmapInfo::default(), SUBMAP_INFO_COUNT);
            // SAFETY: every pointer is a live out-parameter, and `count`
            // gives the info's size in words.
            let code = unsafe {
                mach_vm_region_recurse(
                    self.port,
                    &raw mut address,
                    &raw mut size,
                    &raw mut depth,
                    &raw mut info,
                    &raw mut count,
                )
            };
            match code {
                KERN_SUCCESS => {}
                KERN_INVALID_ADDRESS => return Ok(regions),
                code => {
                    return Err(TaskError::Regions {
                        pid: self.pid,
                        code,
                    })
                }
            }
            if info.is_submap() {
                depth += 1;
                continue;
            }
            let end = address.saturating_add(size);
            regions.push((self.region(address, end, &info), info));
            address = end;
        }
    }

    fn region(&self, start: u64, end: u64, info: &SubmapInfo) -> Region {
        let shared = matches!(
            info.share_mode(),
            SM_SHARED | SM_TRUESHARED | SM_SHARED_ALIASED
        );
        Region {
            start,
            end,
            writable: info.protection() & VM_PROT_WRITE != 0,
            shared,
            kind: kind(info.user_tag(), shared, self.file_at(start)),
        }
    }

    /// The path of the file mapped at `address`, if any.
    fn file_at(&self, address: u64) -> Option<String> {
        let mut buffer = vec![0u8; 4 * 1024];
        // SAFETY: `buffer` holds as many writable bytes as the call is told.
        let length = unsafe {
            proc_regionfilename(
                self.pid,
                address,
                buffer.as_mut_ptr().cast(),
                u32::try_from(buffer.len()).expect("fixed 4 KiB path buffer fits u32"),
            )
        };
        let length = usize::try_from(length).ok().filter(|length| *length > 0)?;
        buffer.truncate(length.min(buffer.len()));
        String::from_utf8(buffer).ok()
    }

    /// The runs of `region` whose pages hold anything.
    fn in_use(&self, region: &Region) -> Result<Vec<Range<u64>>, TaskError> {
        let page = page_size();
        let mut dispositions = Vec::new();
        let mut at = region.start;
        while at < region.end {
            let span = (region.end - at).min(PAGES_PER_QUERY * page);
            let pages = span.div_ceil(page);
            let mut found = vec![0i32; usize::try_from(pages).unwrap_or(usize::MAX)];
            let mut count = pages;
            // SAFETY: `found` holds `pages` writable dispositions, and the
            // call writes at most `count` of them.
            let code = unsafe {
                mach_vm_page_range_query(
                    self.port,
                    at,
                    span,
                    found.as_mut_ptr() as u64,
                    &raw mut count,
                )
            };
            if code != KERN_SUCCESS {
                return Err(TaskError::Pages {
                    start: region.start,
                    end: region.end,
                    code,
                });
            }
            found.truncate(usize::try_from(count).unwrap_or(usize::MAX));
            found.resize(usize::try_from(pages).unwrap_or(usize::MAX), 0);
            dispositions.extend(found);
            at += span;
        }
        Ok(runs(&dispositions, page, region.start, region.end))
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        // SAFETY: the port came from `task_for_pid` and is released once.
        unsafe { mach_port_deallocate(task_self(), self.port) };
    }
}

/// While this lives, the task is suspended.
struct Suspended<'a> {
    task: &'a Task,
}

impl Drop for Suspended<'_> {
    fn drop(&mut self) {
        // SAFETY: balances the suspension this guard took.
        unsafe { task_resume(self.task.port) };
    }
}

/// Whether the process could ever have written the region: one mapped
/// without write permission at most, such as the shared cache's code and a
/// read-only file, holds only what it was mapped with.
fn writable_ever(info: &SubmapInfo) -> bool {
    (info.protection() | info.max_protection()) & VM_PROT_WRITE != 0
}

fn kind(tag: u32, shared: bool, file: Option<String>) -> RegionKind {
    match file {
        Some(path) => RegionKind::File(path),
        None if MALLOC_TAGS.contains(&tag) => RegionKind::Heap,
        None if tag == STACK_TAG => RegionKind::Stack,
        None if shared => RegionKind::SharedMemory(format!("shared memory, tag {tag}")),
        None if tag == 0 => RegionKind::Anonymous(None),
        None => RegionKind::Anonymous(Some(format!("tag {tag}"))),
    }
}

/// The runs of `start..end` whose pages, `page` bytes each from `start`,
/// `dispositions` marks present or paged out, adjacent pages merged.
fn runs(dispositions: &[i32], page: u64, start: u64, end: u64) -> Vec<Range<u64>> {
    let mut runs: Vec<Range<u64>> = Vec::new();
    for (index, disposition) in dispositions.iter().enumerate() {
        if disposition & (PAGE_PRESENT | PAGE_PAGED_OUT) == 0 {
            continue;
        }
        let at = start + index as u64 * page;
        if at >= end {
            break;
        }
        let pages = at..(at + page).min(end);
        match runs.last_mut() {
            Some(run) if run.end == pages.start => run.end = pages.end,
            _ => runs.push(pages),
        }
    }
    runs
}

/// The task's memory as a byte source at addresses. A read that crosses a
/// page that cannot be read stops short before it, as `/proc/<pid>/mem`
/// does, so the scan skips only that page.
struct TaskMemory {
    port: MachPort,
}

impl TaskMemory {
    fn read_exactly(&self, buf: &mut [u8], address: u64) -> bool {
        let mut read = 0u64;
        // SAFETY: `buf` holds `buf.len()` writable bytes, which is all the
        // call may write.
        let code = unsafe {
            mach_vm_read_overwrite(
                self.port,
                address,
                buf.len() as u64,
                buf.as_mut_ptr() as u64,
                &raw mut read,
            )
        };
        code == KERN_SUCCESS && read == buf.len() as u64
    }
}

impl ReadAt for TaskMemory {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        if self.read_exactly(buf, offset) {
            return Ok(buf.len());
        }
        let page = usize::try_from(page_size()).unwrap_or(4096);
        let mut done = 0;
        while done < buf.len() {
            let address = offset + done as u64;
            let to_boundary = page - (usize::try_from(address).unwrap_or(0) % page);
            let take = to_boundary.min(buf.len() - done);
            if !self.read_exactly(&mut buf[done..done + take], address) {
                break;
            }
            done += take;
        }
        if done == 0 {
            Err(io::Error::other(format!("{offset:#x} cannot be read")))
        } else {
            Ok(done)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::Secret;
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };

    const PAGE: u64 = 16 * 1024;

    #[test]
    fn runs_merge_pages_that_hold_anything_and_skip_the_rest() {
        let dispositions = [
            PAGE_PRESENT,
            PAGE_PRESENT | 0x8,
            0,
            PAGE_PAGED_OUT,
            0x4,
            PAGE_PRESENT,
        ];
        let start = 0x10_0000;
        assert_eq!(
            runs(&dispositions, PAGE, start, start + 6 * PAGE),
            [
                start..start + 2 * PAGE,
                start + 3 * PAGE..start + 4 * PAGE,
                start + 5 * PAGE..start + 6 * PAGE,
            ]
        );
    }

    #[test]
    fn a_run_stops_at_the_end_of_its_region() {
        let (start, end) = (0x10_0000, 0x10_0000 + PAGE + 100);
        let whole = start..end;
        assert_eq!(runs(&[PAGE_PRESENT; 4], PAGE, start, end), [whole]);
    }

    #[test]
    fn regions_are_named_by_file_tag_and_sharing() {
        assert_eq!(
            kind(1, false, Some("/usr/lib/x".into())),
            RegionKind::File("/usr/lib/x".into())
        );
        assert_eq!(kind(7, false, None), RegionKind::Heap);
        assert_eq!(kind(11, false, None), RegionKind::Heap);
        assert_eq!(kind(STACK_TAG, false, None), RegionKind::Stack);
        assert_eq!(kind(0, false, None), RegionKind::Anonymous(None));
        assert!(matches!(kind(0, true, None), RegionKind::SharedMemory(_)));
    }

    #[test]
    fn the_fields_are_read_where_the_header_puts_them() {
        let mut info = SubmapInfo::default();
        info.0[5] = 30;
        info.0[11] = u32::from_le_bytes([9, 0, 1, SM_SHARED]);
        info.0[12] = 1;
        assert_eq!(info.user_tag(), STACK_TAG);
        assert_eq!(info.share_mode(), SM_SHARED);
        assert!(info.is_submap());
    }

    #[test]
    fn only_a_region_that_could_be_written_is_read() {
        let mut info = SubmapInfo::default();
        info.0[0] = 0x1;
        info.0[1] = 0x5;
        assert!(!writable_ever(&info), "code and read-only files");
        info.0[1] = 0x7;
        assert!(writable_ever(&info), "written, then made read-only");
    }

    /// The child `a_canary_in_a_child_process_is_found_through_its_task`
    /// reads: it holds the canary on its heap until its input ends.
    #[test]
    #[ignore = "run as the child of a_canary_in_a_child_process_is_found_through_its_task"]
    fn hold_a_canary() {
        let canary = std::env::var("VOR_FORENSICS_TASK_CANARY").expect("the canary to hold");
        let held = std::hint::black_box(canary.into_bytes());
        println!("vor-forensics: holding");
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
        drop(held);
    }

    #[test]
    #[ignore = "needs root: sudo cargo test -p vor-forensics --lib task -- --ignored"]
    fn a_canary_in_a_child_process_is_found_through_its_task() {
        let canary = "Tq8Mm4Nn5Bb6Vv7Cc8Xx9Zz0Ll1";
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "task::tests::hold_a_canary",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("VOR_FORENSICS_TASK_CANARY", canary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let ready = BufReader::new(stdout)
            .lines()
            .any(|line| line.unwrap().contains("vor-forensics: holding"));
        assert!(ready, "the child holds the canary");
        let scanner = Scanner::new(&[Secret::new(canary.as_bytes().to_vec()).unwrap()]).unwrap();
        let checked = Task::for_pid(child.id()).and_then(|task| task.scan(&scanner));
        child.kill().unwrap();
        child.wait().unwrap();
        let checked = checked.unwrap();
        assert!(
            checked
                .found()
                .iter()
                .any(|found| found.region.kind == RegionKind::Heap),
            "{:?}",
            checked.found()
        );
    }
}
