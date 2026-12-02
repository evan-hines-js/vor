//! Which pages of a private mapping hold anything the process put there:
//! those `/proc/<pid>/pagemap` marks present or swapped. A private page
//! the process never touched reads as zeros, or as the file's own bytes
//! for a file mapping, so it holds nothing the process wrote; a mapping
//! that reserves address space, as a browser's allocators do by the
//! terabyte, is read only where it is in use.
use crate::scan::ReadAt;
use std::{collections::BTreeMap, io, ops::Range};

/// The bytes of one pagemap entry.
const ENTRY: u64 = 8;
/// How many entries one read takes.
const ENTRIES_PER_READ: u64 = 1 << 16;
/// The page is in memory.
const PRESENT: u64 = 1 << 63;
/// The page is in swap.
const SWAPPED: u64 = 1 << 62;

/// The runs of `start..end` whose pages `pagemap` marks present or
/// swapped, for pages of `page` bytes, in order, adjacent pages merged.
///
/// # Errors
/// Returns `InvalidInput` for a zero page size, reversed range, or pagemap
/// offsets that do not fit in `u64`. Propagates read failures, including an
/// unexpected end of the pagemap.
pub fn runs(
    pagemap: &(impl ReadAt + ?Sized),
    page: u64,
    start: u64,
    end: u64,
) -> io::Result<Vec<Range<u64>>> {
    if page == 0 || start > end {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let (first, last) = (start / page, end.div_ceil(page));
    last.checked_mul(ENTRY).ok_or(io::ErrorKind::InvalidInput)?;
    let mut runs: Vec<Range<u64>> = Vec::new();
    let mut buffer = vec![0u8; usize::try_from(ENTRIES_PER_READ * ENTRY).unwrap_or(usize::MAX)];
    let mut index = first;
    while index < last {
        let count = (last - index).min(ENTRIES_PER_READ);
        let bytes = usize::try_from(count * ENTRY).unwrap_or(usize::MAX);
        read_exact_at(pagemap, &mut buffer[..bytes], index * ENTRY)?;
        for (offset, entry) in buffer[..bytes].as_chunks::<8>().0.iter().enumerate() {
            let entry = u64::from_le_bytes(*entry);
            if entry & (PRESENT | SWAPPED) == 0 {
                continue;
            }
            let at = (index + offset as u64) * page;
            let page_range = at.max(start)..at.saturating_add(page).min(end);
            match runs.last_mut() {
                Some(run) if run.end == page_range.start => run.end = page_range.end,
                _ => runs.push(page_range),
            }
        }
        index += count;
    }
    Ok(runs)
}

fn read_exact_at(source: &(impl ReadAt + ?Sized), buf: &mut [u8], offset: u64) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match source.read_at(&mut buf[filled..], offset + filled as u64)? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            read => filled += read,
        }
    }
    Ok(())
}

/// The bytes of each mapping, by its start, that are in memory or in swap,
/// from a `/proc/<pid>/smaps` listing: `Rss` and `Swap` added.
#[must_use]
pub fn in_use(smaps: &str) -> BTreeMap<u64, u64> {
    let mut in_use = BTreeMap::new();
    let mut current = None;
    for line in smaps.lines() {
        if let Some(start) = mapping_start(line) {
            current = Some(start);
            in_use.entry(start).or_insert(0);
        } else if let (Some(start), Some(kib)) = (current, kibibytes(line)) {
            *in_use.entry(start).or_insert(0) += kib * 1024;
        }
    }
    in_use
}

/// The start of the mapping a header line names (`start-end perms …`).
fn mapping_start(line: &str) -> Option<u64> {
    let (range, _) = line.split_once(' ')?;
    let (start, end) = range.split_once('-')?;
    u64::from_str_radix(end, 16).ok()?;
    u64::from_str_radix(start, 16).ok()
}

/// The size an `Rss:` or `Swap:` line gives, in kibibytes.
fn kibibytes(line: &str) -> Option<u64> {
    let value = line
        .strip_prefix("Rss:")
        .or_else(|| line.strip_prefix("Swap:"))?;
    value.trim().strip_suffix("kB")?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: u64 = 4096;

    /// A pagemap of pages from `base`, each present, swapped or absent.
    fn pagemap(entries: &[u64]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|entry| entry.to_le_bytes())
            .collect()
    }

    #[test]
    fn invalid_page_geometry_is_rejected_before_reading() {
        for (page, start, end) in [(0, 0, 1), (PAGE, 2, 1), (1, u64::MAX - 1, u64::MAX)] {
            let error = runs(&[][..], page, start, end).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn the_last_partial_page_is_clipped_without_overflow() {
        struct Present;
        impl ReadAt for Present {
            fn read_at(&self, buffer: &mut [u8], _: u64) -> io::Result<usize> {
                for entry in buffer.as_chunks_mut::<8>().0 {
                    *entry = PRESENT.to_le_bytes();
                }
                Ok(buffer.len())
            }
        }
        let start = u64::MAX - 100;
        assert_eq!(
            runs(&Present, PAGE, start, u64::MAX).unwrap(),
            vec![start..u64::MAX]
        );
    }

    #[test]
    fn only_present_and_swapped_pages_are_read_and_neighbours_merge() {
        // Pages 0..6: present, present, absent, swapped, absent, present.
        let map = pagemap(&[PRESENT | 5, PRESENT, 0, SWAPPED, 1, PRESENT]);
        assert_eq!(
            runs(map.as_slice(), PAGE, 0, 6 * PAGE).unwrap(),
            [0..2 * PAGE, 3 * PAGE..4 * PAGE, 5 * PAGE..6 * PAGE]
        );
    }

    #[test]
    fn a_mapping_that_starts_past_page_zero_reads_its_own_entries() {
        let mut entries = vec![PRESENT; 4];
        entries.extend([0, PRESENT]);
        let map = pagemap(&entries);
        let last = 5 * PAGE..6 * PAGE;
        assert_eq!(
            runs(map.as_slice(), PAGE, 4 * PAGE, 6 * PAGE).unwrap(),
            vec![last]
        );
    }

    #[test]
    fn an_untouched_reservation_has_no_run() {
        let map = pagemap(&[0; 300]);
        assert!(runs(map.as_slice(), PAGE, 0, 300 * PAGE)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_pagemap_that_ends_early_is_an_error() {
        let map = pagemap(&[PRESENT]);
        assert!(runs(map.as_slice(), PAGE, 0, 2 * PAGE).is_err());
    }

    #[test]
    fn rss_and_swap_add_up_per_mapping() {
        let smaps = "\
7f0000000000-7f0000200000 rw-p 00000000 00:00 0
Size:               2048 kB
Rss:                  12 kB
Pss:                  12 kB
Swap:                  8 kB
7f0000200000-7f8000200000 ---p 00000000 00:00 0
Size:         2147483648 kB
Rss:                   0 kB
Swap:                  0 kB
7f8000200000-7f8000201000 rw-s 00000000 00:01 77 /memfd:vor-canary (deleted)
Rss:                   4 kB
VmFlags: rd wr sh mr mw me ms sd
";
        assert_eq!(
            in_use(smaps),
            BTreeMap::from([
                (0x7f00_0000_0000, 20 * 1024),
                (0x7f00_0020_0000, 0),
                (0x7f80_0020_0000, 4 * 1024),
            ])
        );
    }
}
