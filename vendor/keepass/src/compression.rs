use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

use crate::secret::{secret, Secret};

/// Why a payload did not decompress
#[derive(Debug)]
pub(crate) enum DecompressError {
    /// The compressed data is malformed
    Io(std::io::Error),

    /// The decompressed data would be larger than `limit` bytes
    TooLarge { limit: usize },
}

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;

    /// Decompress `in_buffer`, refusing output larger than `limit` bytes.
    fn decompress(&self, in_buffer: &[u8], limit: usize) -> Result<Secret<Vec<u8>>, DecompressError>;
}

/// Read all of `reader`, at most `limit` bytes, into a buffer first sized for `expected` bytes.
///
/// The buffer grows by copying into a new one rather than by reallocating, so with the `zeroize`
/// feature each buffer it outgrows is wiped instead of freed with the plaintext still in it.
fn read_bounded(
    reader: &mut dyn Read,
    expected: usize,
    limit: usize,
) -> Result<Secret<Vec<u8>>, DecompressError> {
    let mut out = secret(vec![0u8; expected.min(limit.saturating_add(1)).max(1)]);
    let mut filled = 0;
    loop {
        if filled == out.len() {
            if filled > limit {
                return Err(DecompressError::TooLarge { limit });
            }
            let grown = filled
                .saturating_mul(2)
                .min(limit.saturating_add(1))
                .max(filled + 1);
            let mut bigger = secret(vec![0u8; grown]);
            if let (Some(to), Some(from)) = (bigger.get_mut(..filled), out.get(..filled)) {
                to.copy_from_slice(from);
            }
            out = bigger;
        }
        let read = match reader.read(out.get_mut(filled..).unwrap_or_default()) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(DecompressError::Io(e)),
        };
        filled += read;
        if filled > limit {
            return Err(DecompressError::TooLarge { limit });
        }
    }
    out.truncate(filled);
    Ok(out)
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8], limit: usize) -> Result<Secret<Vec<u8>>, DecompressError> {
        if in_buffer.len() > limit {
            return Err(DecompressError::TooLarge { limit });
        }
        Ok(secret(in_buffer.to_vec()))
    }
}

pub struct GZipCompression;

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut encoder = GzEncoder::new(&mut res, Flate2Compression::default());
        encoder.write_all(in_buffer)?;
        encoder.flush()?;
        encoder.finish()?;
        Ok(res)
    }
    fn decompress(&self, in_buffer: &[u8], limit: usize) -> Result<Secret<Vec<u8>>, DecompressError> {
        // A gzip stream can expand a thousandfold, so the output is bounded as it is read. Its
        // trailer states the decompressed size modulo 2^32, which sizes the buffer up front;
        // it is only a hint, as the stream itself decides how much is read.
        let expected = in_buffer
            .get(in_buffer.len().saturating_sub(4)..)
            .and_then(crate::format::exactly::<4>)
            .map_or(0, |size| u32::from_le_bytes(size) as usize);
        read_bounded(&mut GzDecoder::new(in_buffer), expected, limit)
    }
}
