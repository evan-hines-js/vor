//! The one rule for an Ed25519 public point arriving from outside: the
//! canonical encoding of a point of the prime-order subgroup. Device keys,
//! onion keys and onion addresses all decode through it, so a key with a
//! small-order component is refused where it is decoded.
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};

/// Bytes that are not the canonical encoding of a prime-order point.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a canonical prime-order Ed25519 point")]
pub struct InvalidPoint;

/// The point `bytes` encodes: canonical, not of small order, and with no
/// small-order component.
///
/// # Errors
/// Returns [`InvalidPoint`] if decompression fails, the encoding is
/// noncanonical, or the point has small order or a small-order component.
pub fn prime_order(bytes: &[u8; 32]) -> Result<EdwardsPoint, InvalidPoint> {
    let point = CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or(InvalidPoint)?;
    if point.compress().as_bytes() != bytes || point.is_small_order() || !point.is_torsion_free() {
        return Err(InvalidPoint);
    }
    Ok(point)
}
