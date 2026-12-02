//! Find every form of every canary in a byte source read in pieces, such as
//! one mapping of another process's memory.
use crate::canary::{Encoding, Secret};
use aho_corasick::AhoCorasick;
use std::{io, num::NonZeroUsize};

/// A source of bytes at offsets, read in pieces.
pub trait ReadAt {
    /// Read into `buf` from `offset`; zero bytes means nothing is there.
    ///
    /// # Errors
    /// Returns the source's error when bytes at the requested offset cannot be read.
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize>;
}

impl ReadAt for [u8] {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(self.len());
        let count = buf.len().min(self.len() - start);
        buf[..count].copy_from_slice(&self[start..start + count]);
        Ok(count)
    }
}

#[cfg(unix)]
impl ReadAt for std::fs::File {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::read_at(self, buf, offset)
    }
}

/// One form of one canary, found at `offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    /// The canary's place in the list the scanner was built from.
    pub canary: usize,
    pub encoding: Encoding,
    pub offset: u64,
}

/// The smallest page a supported kernel uses. A read that fails skips to
/// the next multiple of it and the scan goes on from there, so an
/// unreadable page leaves only itself unread.
pub const PAGE: u64 = 4096;

/// A range the scan could not read and went past: `start..end`, and the
/// error reading its first byte gave.
#[derive(Debug, thiserror::Error)]
#[error("{start:#x}-{end:#x} unread: {error}")]
pub struct Skipped {
    pub start: u64,
    pub end: u64,
    #[source]
    pub error: io::Error,
}

impl Skipped {
    /// How many bytes were left unread.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.end - self.start
    }
}

/// What one scan of a range found.
#[derive(Debug, Default)]
pub struct Scanned {
    pub hits: Vec<Hit>,
    /// Every range that could not be read, in order; the hits cover every
    /// other byte.
    pub skipped: Vec<Skipped>,
}

impl Scanned {
    /// Add what a scan of a later range found.
    pub fn extend(&mut self, later: Self) {
        self.hits.extend(later.hits);
        self.skipped.extend(later.skipped);
    }

    fn skip(&mut self, start: u64, end: u64, error: io::Error) {
        match self.skipped.last_mut() {
            Some(last) if last.end == start => last.end = end,
            _ => self.skipped.push(Skipped { start, end, error }),
        }
    }
}

/// Every form of a list of canaries, searched at once.
pub struct Scanner {
    automaton: AhoCorasick,
    patterns: Vec<(usize, Encoding)>,
    longest: usize,
}

impl Scanner {
    /// Build a matcher for every supported encoding of the supplied canaries.
    ///
    /// # Errors
    /// Returns the automaton construction error if the pattern set exceeds its limits.
    pub fn new(secrets: &[Secret]) -> Result<Self, aho_corasick::BuildError> {
        let mut patterns = Vec::new();
        let mut forms = Vec::new();
        for (canary, secret) in secrets.iter().enumerate() {
            for (encoding, form) in secret.forms() {
                patterns.push((canary, encoding));
                forms.push(form);
            }
        }
        let longest = forms.iter().map(Vec::len).max().unwrap_or(1);
        Ok(Self {
            automaton: AhoCorasick::new(&forms)?,
            patterns,
            longest,
        })
    }

    /// Scan `start..end` of `source`, `chunk` bytes at a time, reporting
    /// each form once wherever it lies, across piece boundaries included.
    /// A byte that cannot be read skips the rest of its [`PAGE`], which the
    /// result names, and the scan goes on after it to `end`.
    pub fn scan(
        &self,
        source: &(impl ReadAt + ?Sized),
        start: u64,
        end: u64,
        chunk: NonZeroUsize,
    ) -> Scanned {
        let keep = self.longest - 1;
        let mut buffer = vec![0u8; keep + chunk.get()];
        let (mut carried, mut at) = (0, start);
        let mut scanned = Scanned {
            hits: Vec::new(),
            skipped: Vec::new(),
        };
        while at < end {
            let want = usize::try_from(end - at).map_or(chunk.get(), |left| left.min(chunk.get()));
            let (read, failure) = fill(source, &mut buffer[carried..carried + want], at);
            let window = &buffer[..carried + read];
            for found in self.automaton.find_overlapping_iter(window) {
                if found.end() > carried {
                    let (canary, encoding) = self.patterns[found.pattern().as_usize()];
                    scanned.hits.push(Hit {
                        canary,
                        encoding,
                        offset: at - carried as u64 + found.start() as u64,
                    });
                }
            }
            at += read as u64;
            if let Some(error) = failure {
                let next_page = (at / PAGE).saturating_add(1).saturating_mul(PAGE);
                let resume = next_page.min(end);
                scanned.skip(at, resume, error);
                at = resume;
                carried = 0;
                continue;
            }
            let total = carried + read;
            let kept = keep.min(total);
            buffer.copy_within(total - kept..total, 0);
            carried = kept;
        }
        scanned
    }
}

/// Read all of `buf` from `offset`, or as much as `source` gives before an
/// error or its end, which is then the error.
fn fill(
    source: &(impl ReadAt + ?Sized),
    buf: &mut [u8],
    offset: u64,
) -> (usize, Option<io::Error>) {
    let mut read = 0;
    while read < buf.len() {
        match source.read_at(&mut buf[read..], offset + read as u64) {
            Ok(0) => return (read, Some(io::ErrorKind::UnexpectedEof.into())),
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return (read, Some(error)),
        }
    }
    (read, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> Secret {
        Secret::new(text.as_bytes().to_vec()).unwrap()
    }

    fn chunk(bytes: usize) -> NonZeroUsize {
        NonZeroUsize::new(bytes).unwrap()
    }

    const CANARY: &str = "Kq3\"Zt8Wm2Rx6Pv9Lc4Nd7Hy5Bf";

    #[test]
    fn a_planted_canary_is_found_in_every_encoding() {
        let canary = secret(CANARY);
        let scanner = Scanner::new(std::slice::from_ref(&canary)).unwrap();
        for (encoding, form) in canary.forms() {
            let mut memory = vec![0u8; 1000];
            memory.extend_from_slice(&form);
            memory.extend_from_slice(&[0; 1000]);
            let result = scanner.scan(memory.as_slice(), 0, memory.len() as u64, chunk(4096));
            assert!(result.skipped.is_empty());
            assert!(
                result
                    .hits
                    .iter()
                    .any(|hit| hit.encoding == encoding && hit.offset == 1000),
                "{encoding:?} missed"
            );
        }
    }

    #[test]
    fn a_canary_inside_a_longer_encoded_text_is_found() {
        let canary = secret(CANARY);
        let scanner = Scanner::new(std::slice::from_ref(&canary)).unwrap();
        for prefix in 0..5 {
            let mut plain = vec![b'#'; prefix];
            plain.extend_from_slice(canary.as_bytes());
            plain.extend_from_slice(b"#####");
            for encoded in [
                data_encoding::BASE64.encode(&plain),
                data_encoding::BASE64URL.encode(&plain),
                data_encoding::BASE32.encode(&plain),
            ] {
                let result = scanner.scan(encoded.as_bytes(), 0, encoded.len() as u64, chunk(7));
                assert!(!result.hits.is_empty(), "{prefix}: {encoded}");
            }
        }
    }

    #[test]
    fn nothing_is_missed_or_repeated_across_piece_boundaries() {
        let canaries = [secret(CANARY), secret("Ww0Yy1Uu2Ii3Oo4Pp5Aa6Ss7Dd8")];
        let scanner = Scanner::new(&canaries).unwrap();
        let mut memory = vec![0u8; 300];
        let mut planted = Vec::new();
        for (canary, at) in [(0, 3usize), (1, 37), (0, 64), (1, 127), (0, 250)] {
            let raw = canaries[canary].as_bytes();
            memory[at..at + raw.len()].copy_from_slice(raw);
            planted.push(Hit {
                canary,
                encoding: Encoding::Raw,
                offset: 1000 + at as u64,
            });
        }
        let base = 1000u64;
        let mut shifted = vec![0u8; 1000];
        shifted.extend_from_slice(&memory);
        for piece in [1, 2, 5, 26, 27, 28, 63, 64, 65, 4096] {
            let mut hits = scanner
                .scan(shifted.as_slice(), base, base + 300, chunk(piece))
                .hits;
            hits.sort();
            let mut expected = planted.clone();
            expected.sort();
            assert_eq!(hits, expected, "pieces of {piece}");
        }
    }

    /// Memory that cannot be read in `holes`, a list of byte ranges, the
    /// way `/proc/<pid>/mem` refuses a page it cannot reach: a read stops
    /// short at the first unreadable byte, and a read starting on one fails.
    struct Holed {
        memory: Vec<u8>,
        holes: Vec<std::ops::Range<usize>>,
    }

    impl ReadAt for Holed {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
            let offset = usize::try_from(offset).unwrap();
            if offset >= self.memory.len() || self.holes.iter().any(|hole| hole.contains(&offset)) {
                return Err(io::Error::other("unreadable"));
            }
            let stop = self
                .holes
                .iter()
                .filter(|hole| hole.start > offset)
                .map(|hole| hole.start)
                .min()
                .unwrap_or(self.memory.len());
            let count = buf.len().min(stop - offset);
            buf[..count].copy_from_slice(&self.memory[offset..offset + count]);
            Ok(count)
        }
    }

    fn skipped(result: &Scanned) -> Vec<(u64, u64)> {
        result
            .skipped
            .iter()
            .map(|skipped| (skipped.start, skipped.end))
            .collect()
    }

    #[test]
    fn a_range_that_stops_reading_says_so_and_keeps_what_it_found() {
        let canary = secret(CANARY);
        let scanner = Scanner::new(std::slice::from_ref(&canary)).unwrap();
        let mut memory = vec![0u8; 100];
        memory[10..10 + CANARY.len()].copy_from_slice(CANARY.as_bytes());
        let source = Holed {
            memory,
            holes: Vec::new(),
        };
        let result = scanner.scan(&source, 0, 1000, chunk(16));
        assert_eq!(result.hits.len(), 1);
        assert_eq!(skipped(&result), [(100, 1000)]);
    }

    #[test]
    fn a_source_that_ends_early_is_skipped_to_the_end() {
        let scanner = Scanner::new(&[secret(CANARY)]).unwrap();
        let memory = [0u8; 50];
        let result = scanner.scan(memory.as_slice(), 0, 80, chunk(16));
        assert_eq!(skipped(&result), [(50, 80)]);
    }

    #[test]
    fn an_unreadable_page_mid_range_is_skipped_and_the_rest_is_scanned() {
        let canary = secret(CANARY);
        let scanner = Scanner::new(std::slice::from_ref(&canary)).unwrap();
        let page = usize::try_from(PAGE).unwrap();
        let mut memory = vec![0u8; 6 * page];
        for at in [100, 2 * page, 3 * page + 7, 6 * page - CANARY.len()] {
            memory[at..at + CANARY.len()].copy_from_slice(CANARY.as_bytes());
        }
        let source = Holed {
            memory,
            holes: vec![page..2 * page, 4 * page..4 * page + 1],
        };
        for piece in [16, 4096, 1 << 20] {
            let result = scanner.scan(&source, 0, 6 * PAGE, chunk(piece));
            let offsets: Vec<u64> = result.hits.iter().map(|hit| hit.offset).collect();
            assert_eq!(
                offsets,
                [100, 2 * PAGE, 3 * PAGE + 7, 6 * PAGE - CANARY.len() as u64],
                "pieces of {piece}"
            );
            assert_eq!(
                skipped(&result),
                [(PAGE, 2 * PAGE), (4 * PAGE, 5 * PAGE)],
                "pieces of {piece}"
            );
        }
    }

    #[test]
    fn adjacent_unreadable_pages_are_one_skipped_range() {
        let scanner = Scanner::new(&[secret(CANARY)]).unwrap();
        let page = usize::try_from(PAGE).unwrap();
        let hole = page..3 * page;
        let source = Holed {
            memory: vec![0u8; 4 * page],
            holes: vec![hole],
        };
        let result = scanner.scan(&source, 0, 4 * PAGE, chunk(page));
        assert_eq!(skipped(&result), [(PAGE, 3 * PAGE)]);
        assert_eq!(result.skipped[0].bytes(), 2 * PAGE);
    }
}
