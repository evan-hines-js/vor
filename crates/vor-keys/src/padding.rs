//! The one rounding of a count up to a size bucket, shared by every padded
//! layout: entry bodies, peer-channel cells, a file's stored records, a vault
//! database's pages and a bundle's bytes. Each caller owns its floor; this module owns
//! only the rounding.
//!
//! Buckets follow Padmé (Nikitin et al., PETS 2019): a count `n` with
//! exponent `E = ⌊log2 n⌋` keeps its top `⌊log2 E⌋ + 1` bits and rounds the
//! rest up. The overhead is at most an eighth of `n` and shrinks as `n`
//! grows, and a bucket reveals O(log log n) bits of the count.
use std::num::NonZeroU64;

/// The bucket `units` rounds up to: at least `floor`, then the Padmé
/// bucket of that count. A bucket rounds to itself. Counts past the
/// largest bucket a `u64` holds round to `u64::MAX`.
#[must_use]
pub fn bucket(units: u64, floor: NonZeroU64) -> NonZeroU64 {
    let count = floor.max(NonZeroU64::new(units).unwrap_or(floor));
    count.max(NonZeroU64::new(padme(count.get())).unwrap_or(count))
}

/// The Padmé bucket of `count`.
fn padme(count: u64) -> u64 {
    if count < 2 {
        return count;
    }
    let exponent = count.ilog2();
    let kept = exponent.ilog2() + 1;
    let mask = (1_u64 << (exponent - kept)) - 1;
    count
        .checked_add(mask)
        .map_or(u64::MAX, |raised| raised & !mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one() -> NonZeroU64 {
        NonZeroU64::MIN
    }

    /// The reference implementation's buckets, by hand: below 8 every
    /// count is its own bucket, then each exponent keeps its top bits.
    #[test]
    fn padme_matches_the_reference_vectors() {
        for (count, expected) in [
            (1, 1),
            (2, 2),
            (3, 3),
            (7, 7),
            (8, 8),
            (9, 10),
            (11, 12),
            (17, 18),
            (33, 36),
            (100, 104),
            (1000, 1024),
            (1025, 1088),
            (65_537, 67_584),
            (1 << 40, 1 << 40),
            ((1 << 40) + 1, (1 << 40) + (1 << 34)),
        ] {
            assert_eq!(bucket(count, one()).get(), expected, "count {count}");
        }
    }

    #[test]
    fn buckets_are_monotone_idempotent_and_within_an_eighth() {
        let mut last = 0;
        let counts = (0..70_000_u64).chain((40..64).flat_map(|shift| {
            let at = 1_u64 << shift;
            [at - 1, at, at + 1, at + at / 3]
        }));
        for count in counts {
            let rounded = bucket(count, one()).get();
            assert!(rounded >= count.max(1), "count {count}");
            assert_eq!(bucket(rounded, one()).get(), rounded, "count {count}");
            assert!(
                (rounded - count.max(1)) * 8 <= count.max(1),
                "count {count}"
            );
            if count < 70_000 {
                assert!(rounded >= last, "count {count}");
                last = rounded;
            }
        }
        assert_eq!(bucket(u64::MAX, one()).get(), u64::MAX);
    }

    #[test]
    fn a_count_below_the_floor_rounds_to_the_floors_bucket() {
        let floor = NonZeroU64::new(16).unwrap();
        for count in 0..=16 {
            assert_eq!(bucket(count, floor).get(), 16);
        }
        assert_eq!(bucket(17, floor).get(), 18);
        let unrounded = NonZeroU64::new(9).unwrap();
        assert_eq!(bucket(0, unrounded).get(), 10);
        assert_eq!(bucket(10, unrounded).get(), 10);
    }
}
