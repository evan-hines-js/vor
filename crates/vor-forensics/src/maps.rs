//! The mappings of a process, as `/proc/<pid>/maps` lists them.
use std::fmt;

/// What a mapping holds, as far as its listing tells.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegionKind {
    Heap,
    /// The main thread's stack.
    Stack,
    /// An anonymous mapping holding the stack pointer of thread `tid`.
    ThreadStack(u32),
    /// An anonymous mapping, with the name a program gave it if any.
    Anonymous(Option<String>),
    /// A mapping of the file at this path.
    File(String),
    /// Memory shared through an object no path reaches any more: a memfd
    /// (`/memfd:name (deleted)`), shared anonymous memory
    /// (`/dev/zero (deleted)`), System V shared memory or an unlinked file.
    SharedMemory(String),
    /// A mapping the kernel names, such as `[vdso]`.
    Kernel(String),
}

impl fmt::Display for RegionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Heap => f.write_str("heap"),
            Self::Stack => f.write_str("main stack"),
            Self::ThreadStack(tid) => write!(f, "stack of thread {tid}"),
            Self::Anonymous(None) => f.write_str("anonymous"),
            Self::Anonymous(Some(name)) => write!(f, "anonymous {name}"),
            Self::File(path) => write!(f, "file {path}"),
            Self::SharedMemory(name) => write!(f, "shared memory {name}"),
            Self::Kernel(name) => write!(f, "kernel {name}"),
        }
    }
}

/// One mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub writable: bool,
    /// Mapped shared (`s`), so another process may write its pages; a
    /// private mapping (`p`) holds only what this process put there.
    pub shared: bool,
    pub kind: RegionKind,
}

impl Region {
    /// Whether the scan reads this mapping: every mapping but the kernel
    /// pages that cannot be read through `/proc/<pid>/mem`. A mapping
    /// without read permission is read as well, since the process may have
    /// written it before taking the permission away, and `/proc/<pid>/mem`
    /// reads it all the same; of a private mapping, the scan reads the
    /// pages in use (`crate::resident`).
    #[must_use]
    pub fn scanned(&self) -> bool {
        !matches!(&self.kind, RegionKind::Kernel(name)
            if name.starts_with("[vvar") || name == "[vsyscall]")
    }

    /// Whether this mapping can hold bytes the process wrote, so a page of
    /// it the scan cannot read leaves the scan unfinished: everything but
    /// the kernel's pages and a file's pages mapped without write
    /// permission. A page of such a file mapping that cannot be read lies
    /// past the file's end, where nothing can be written.
    #[must_use]
    pub fn holds_written_data(&self) -> bool {
        match self.kind {
            RegionKind::Kernel(_) => false,
            RegionKind::File(_) => self.writable,
            RegionKind::Heap
            | RegionKind::Stack
            | RegionKind::ThreadStack(_)
            | RegionKind::Anonymous(_)
            | RegionKind::SharedMemory(_) => true,
        }
    }
}

/// A line of the listing that does not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unreadable maps line: {0}")]
pub struct BadLine(pub String);

/// Parse a whole listing, naming the anonymous mapping that holds each of
/// `stack_pointers` (thread id, stack pointer) as that thread's stack.
///
/// # Errors
/// Returns `BadLine` for a nonempty line whose required fields or addresses cannot be parsed.
pub fn parse(text: &str, stack_pointers: &[(u32, u64)]) -> Result<Vec<Region>, BadLine> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut region = parse_line(line).ok_or_else(|| BadLine(line.to_owned()))?;
            if matches!(region.kind, RegionKind::Anonymous(None)) {
                if let Some((tid, _)) = stack_pointers
                    .iter()
                    .find(|(_, sp)| (region.start..region.end).contains(sp))
                {
                    region.kind = RegionKind::ThreadStack(*tid);
                }
            }
            Ok(region)
        })
        .collect()
}

fn parse_line(line: &str) -> Option<Region> {
    let mut fields = line.splitn(6, ' ');
    let (range, perms) = (fields.next()?, fields.next()?);
    let (_offset, _device, _inode) = (fields.next()?, fields.next()?, fields.next()?);
    let path = fields.next().unwrap_or("").trim_start();
    let (start, end) = range.split_once('-')?;
    let (start, end) = (
        u64::from_str_radix(start, 16).ok()?,
        u64::from_str_radix(end, 16).ok()?,
    );
    let kind = match path {
        "" => RegionKind::Anonymous(None),
        "[heap]" => RegionKind::Heap,
        "[stack]" => RegionKind::Stack,
        name if name.starts_with("[anon:") => RegionKind::Anonymous(Some(
            name.trim_start_matches("[anon:")
                .trim_end_matches(']')
                .to_owned(),
        )),
        name if name.starts_with('[') => RegionKind::Kernel(name.to_owned()),
        name if name.ends_with(" (deleted)") => RegionKind::SharedMemory(name.to_owned()),
        name => RegionKind::File(name.to_owned()),
    };
    Some(Region {
        start,
        end,
        writable: perms.as_bytes().get(1) == Some(&b'w'),
        shared: perms.as_bytes().get(3) == Some(&b's'),
        kind,
    })
}

/// The stack pointer in one `/proc/<pid>/task/<tid>/syscall` line, which
/// is its second-to-last field when the thread is blocked or stopped.
#[must_use]
pub fn stack_pointer(syscall: &str) -> Option<u64> {
    let fields: Vec<&str> = syscall.split_whitespace().collect();
    if fields.len() < 3 {
        return None;
    }
    u64::from_str_radix(fields[fields.len() - 2].trim_start_matches("0x"), 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAPS: &str = "\
55d0c0a00000-55d0c0a20000 r--p 00000000 08:01 1234 /usr/bin/vor-headless
55d0c2000000-55d0c2400000 rw-p 00000000 00:00 0                          [heap]
7f0000000000-7f0000200000 rw-p 00000000 00:00 0
7f0000200000-7f0000201000 ---p 00000000 00:00 0
7f0000300000-7f0000400000 rw-p 00000000 00:00 0 [anon:glibc arena]
7ffd00000000-7ffd00021000 rw-p 00000000 00:00 0                          [stack]
7ffd00100000-7ffd00104000 r--p 00000000 00:00 0                          [vvar]
7ffd00104000-7ffd00106000 r-xp 00000000 00:00 0                          [vdso]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]
7f1000000000-7f1000001000 rw-s 00000000 00:01 77 /memfd:vor-canary (deleted)
7f1000100000-7f1000200000 rw-s 00000000 00:01 78 /dev/zero (deleted)
7f1000200000-7f1000201000 rw-p 00000000 08:01 99 /tmp/mapped file
7f1000300000-7f1000301000 r--p 00001000 08:01 1234 /usr/bin/vor-headless
";

    #[test]
    fn every_kind_of_mapping_is_named() {
        let regions = parse(MAPS, &[(42, 0x7f00_0000_1000)]).unwrap();
        let kinds: Vec<_> = regions.iter().map(|region| region.kind.clone()).collect();
        assert_eq!(
            kinds,
            [
                RegionKind::File("/usr/bin/vor-headless".into()),
                RegionKind::Heap,
                RegionKind::ThreadStack(42),
                RegionKind::Anonymous(None),
                RegionKind::Anonymous(Some("glibc arena".into())),
                RegionKind::Stack,
                RegionKind::Kernel("[vvar]".into()),
                RegionKind::Kernel("[vdso]".into()),
                RegionKind::Kernel("[vsyscall]".into()),
                RegionKind::SharedMemory("/memfd:vor-canary (deleted)".into()),
                RegionKind::SharedMemory("/dev/zero (deleted)".into()),
                RegionKind::File("/tmp/mapped file".into()),
                RegionKind::File("/usr/bin/vor-headless".into()),
            ]
        );
        assert_eq!(
            (regions[1].start, regions[1].end),
            (0x55d0_c200_0000, 0x55d0_c240_0000)
        );
    }

    #[test]
    fn every_mapping_outside_vvar_and_vsyscall_is_scanned() {
        let scanned: Vec<bool> = parse(MAPS, &[])
            .unwrap()
            .iter()
            .map(Region::scanned)
            .collect();
        assert_eq!(
            scanned,
            [true, true, true, true, true, true, false, true, false, true, true, true, true]
        );
    }

    #[test]
    fn shared_memory_and_writable_file_mappings_hold_written_data() {
        let holds: Vec<bool> = parse(MAPS, &[])
            .unwrap()
            .iter()
            .map(Region::holds_written_data)
            .collect();
        assert_eq!(
            holds,
            [false, true, true, true, true, true, false, false, false, true, true, true, false]
        );
    }

    #[test]
    fn shared_mappings_are_told_apart_from_private_ones() {
        let shared: Vec<bool> = parse(MAPS, &[])
            .unwrap()
            .iter()
            .map(|region| region.shared)
            .collect();
        assert_eq!(
            shared,
            [
                false, false, false, false, false, false, false, false, false, true, true, false,
                false
            ]
        );
    }

    #[test]
    fn a_broken_line_is_an_error() {
        assert!(parse("not a mapping\n", &[]).is_err());
    }

    #[test]
    fn the_stack_pointer_is_read_from_a_syscall_line() {
        assert_eq!(
            stack_pointer("202 0x7f 0x80 0x0 0x0 0x0 0x0 0x7f0000001000 0x7f12345678\n"),
            Some(0x7f00_0000_1000)
        );
        assert_eq!(
            stack_pointer("-1 0x7ffd00010000 0x55d0c0a01234"),
            Some(0x7ffd_0001_0000)
        );
        assert_eq!(stack_pointer("running"), None);
    }
}
