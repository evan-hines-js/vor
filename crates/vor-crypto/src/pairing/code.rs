//! The code both devices show after a join. It hashes the committer's
//! signed contact identity (device, invitation address, Noise key) and the
//! exact signed access request, so it binds the invitation,
//! the vault, and both devices' signing and Noise keys. A device in the
//! middle holds a different key on each leg, so the two real devices then
//! show different codes.
use super::SignedAccessRequest;
use crate::device::ContactIdentity;
use vor_ids::sign::HashDomain;

/// Digits per group a person reads aloud or writes down.
const GROUP_DIGITS: usize = 4;

/// The digest both devices compare, shown as six groups of four digits
/// (about 80 bits).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct JoinCode([u8; 32]);

impl JoinCode {
    /// The one derivation, from the contact identity the committer signed in
    /// its invitation and what the joining device signed in its request.
    pub(crate) fn derive(committer: &ContactIdentity, request: &SignedAccessRequest) -> Self {
        Self(HashDomain::JoinCode.digest(&[committer.as_bytes(), &request.encode()]))
    }
    /// A code read back from this device's own store.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Display for JoinCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_spoken(&self.0, f)
    }
}

/// The one way two people read a digest they compare: three 8-byte words
/// of it, each reduced to eight digits, shown as six groups of four (about
/// 80 bits). Join codes and pairing codes both read this way.
///
/// # Errors
/// Propagates a formatting error if `out` refuses a write.
pub fn write_spoken(digest: &[u8; 32], out: &mut impl std::fmt::Write) -> std::fmt::Result {
    use std::fmt::Write;
    let mut digits = String::with_capacity(24);
    for word in digest[..24].as_chunks::<8>().0 {
        write!(digits, "{:08}", u64::from_be_bytes(*word) % 100_000_000)?;
    }
    for (at, digit) in digits.chars().enumerate() {
        if at != 0 && at % GROUP_DIGITS == 0 {
            out.write_char(' ')?;
        }
        out.write_char(digit)?;
    }
    Ok(())
}

impl std::fmt::Debug for JoinCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "JoinCode({self})")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_digest_reads_as_six_groups_of_four_digits() {
        let mut digest = [0; 32];
        digest[7] = 1;
        digest[8..16].fill(0xff);
        let mut spoken = String::new();
        super::write_spoken(&digest, &mut spoken).unwrap();
        assert_eq!(spoken, "0000 0001 0955 1615 0000 0000");
    }
}
