//! The scan of a whole process: what it found, and the proof that it read
//! every byte the process could have written.
use crate::{
    maps::Region,
    scan::{Hit, Scanned, Skipped},
};
use std::fmt;

/// One canary form found in the process.
#[derive(Clone, Debug)]
pub struct Found {
    pub hit: Hit,
    pub region: Region,
}

impl Found {
    /// Where the form lies, for a report: the mapping and the offset in it.
    #[must_use]
    pub fn place(&self) -> String {
        format!(
            "{} at {:#x} (+{:#x} in {:#x}-{:#x})",
            self.region.kind,
            self.hit.offset,
            self.hit.offset - self.region.start,
            self.region.start,
            self.region.end
        )
    }
}

/// A range of one mapping the scan could not read.
#[derive(Debug)]
pub struct Unread {
    pub region: Region,
    pub skipped: Skipped,
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.region.kind, self.skipped)
    }
}

/// A scan that read every mapping able to hold written data whole. The
/// only bytes it left unread are file pages mapped without write
/// permission past their file's end, each listed.
#[derive(Debug)]
pub struct Checked {
    found: Vec<Found>,
    unread_file_pages: Vec<Unread>,
}

/// A scan that could not read memory the process may have written, so it
/// checked nothing: every range it left unread, and what it found in the
/// rest.
#[derive(Debug)]
pub struct Unchecked {
    pub unread: Vec<Unread>,
    pub found: Vec<Found>,
}

impl std::error::Error for Unchecked {}

impl fmt::Display for Unchecked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes: u64 = self
            .unread
            .iter()
            .map(|unread| unread.skipped.bytes())
            .sum();
        write!(
            f,
            "{bytes} bytes of the process's own memory could not be read, so it was not checked"
        )?;
        for unread in &self.unread {
            write!(f, "; {unread}")?;
        }
        Ok(())
    }
}

impl Checked {
    /// Judge the scans of a process's mappings: checked when every range
    /// left unread holds no written data, unchecked otherwise.
    ///
    /// # Errors
    /// Returns `Unchecked` if any unread range may hold written data, retaining
    /// both the unread ranges and matches found elsewhere.
    pub fn judge(scans: impl IntoIterator<Item = (Region, Scanned)>) -> Result<Self, Unchecked> {
        let mut found = Vec::new();
        let (mut unread, mut unread_file_pages) = (Vec::new(), Vec::new());
        for (region, scanned) in scans {
            found.extend(scanned.hits.into_iter().map(|hit| Found {
                hit,
                region: region.clone(),
            }));
            let unchecked = region.holds_written_data();
            for skipped in scanned.skipped {
                let range = Unread {
                    region: region.clone(),
                    skipped,
                };
                if unchecked {
                    unread.push(range);
                } else {
                    unread_file_pages.push(range);
                }
            }
        }
        if unread.is_empty() {
            Ok(Self {
                found,
                unread_file_pages,
            })
        } else {
            Err(Unchecked { unread, found })
        }
    }

    #[must_use]
    pub fn found(&self) -> &[Found] {
        &self.found
    }

    #[must_use]
    pub fn into_found(self) -> Vec<Found> {
        self.found
    }

    /// The file pages, mapped without write permission, the scan could not
    /// read.
    #[must_use]
    pub fn unread_file_pages(&self) -> &[Unread] {
        &self.unread_file_pages
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{canary::Encoding, maps::RegionKind};
    use std::io;

    fn region(kind: RegionKind, writable: bool) -> Region {
        Region {
            start: 0x1000,
            end: 0x5000,
            writable,
            shared: matches!(kind, RegionKind::SharedMemory(_)),
            kind,
        }
    }

    fn hit() -> Hit {
        Hit {
            canary: 0,
            encoding: Encoding::Raw,
            offset: 0x1010,
        }
    }

    fn scanned(skipped: bool) -> Scanned {
        Scanned {
            hits: vec![hit()],
            skipped: if skipped {
                vec![Skipped {
                    start: 0x2000,
                    end: 0x3000,
                    error: io::Error::other("unreadable"),
                }]
            } else {
                Vec::new()
            },
        }
    }

    #[test]
    fn a_scan_that_read_everything_is_checked() {
        let checked = Checked::judge([
            (region(RegionKind::Heap, true), scanned(false)),
            (
                region(RegionKind::SharedMemory("/memfd:x (deleted)".into()), true),
                scanned(false),
            ),
        ])
        .unwrap();
        assert_eq!(checked.found().len(), 2);
        assert!(checked.unread_file_pages().is_empty());
    }

    #[test]
    fn unread_written_memory_leaves_the_scan_unchecked() {
        for kind in [
            RegionKind::Heap,
            RegionKind::Anonymous(None),
            RegionKind::SharedMemory("/memfd:vor-canary (deleted)".into()),
            RegionKind::SharedMemory("/dev/zero (deleted)".into()),
            RegionKind::File("/tmp/mapped".into()),
        ] {
            let unchecked = Checked::judge([
                (region(RegionKind::Stack, true), scanned(false)),
                (region(kind.clone(), true), scanned(true)),
            ])
            .expect_err("unread written memory is never checked");
            assert_eq!(unchecked.unread.len(), 1, "{kind}");
            assert_eq!(unchecked.unread[0].skipped.bytes(), 0x1000, "{kind}");
            assert_eq!(unchecked.found.len(), 2, "{kind}");
            assert!(unchecked.to_string().contains("4096 bytes"), "{unchecked}");
        }
    }

    #[test]
    fn unread_pages_of_a_file_mapped_without_write_are_counted() {
        let checked = Checked::judge([
            (region(RegionKind::Heap, true), scanned(false)),
            (
                region(RegionKind::File("/usr/lib/libc.so.6".into()), false),
                scanned(true),
            ),
        ])
        .unwrap();
        assert_eq!(checked.found().len(), 2);
        let unread = checked.unread_file_pages();
        assert_eq!(unread.len(), 1);
        assert_eq!(unread[0].skipped.bytes(), 0x1000);
    }
}
