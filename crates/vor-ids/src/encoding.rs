//! The borsh encoding of a value held in memory.

/// `value`'s borsh encoding. Writing to memory fails only for a collection
/// longer than `u32::MAX` elements, which no Vor value holds: each one is
/// built by its owner or decoded from bounded bytes, whose every length
/// borsh read as a `u32`.
///
/// # Panics
/// Panics if serialization fails, including a collection longer than
/// `u32::MAX`. Callers must supply values whose serializers uphold this
/// encoding invariant.
#[must_use]
pub fn borsh<T: borsh::BorshSerialize + ?Sized>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).expect("a Vor value's every length fits u32")
}
