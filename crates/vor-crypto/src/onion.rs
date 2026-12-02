//! Onion keys of a device in one vault. A device's long-term onion key lives
//! only in its MLS credential and is never an address. Each epoch's address is
//! that key blinded by a factor keyed with the epoch's MLS exporter secret, so
//! every current member computes it, only the device can host it, and nobody
//! without the epoch secret can compute or recognise it.
//!
//! The scalar and point arithmetic is Tor's key blinding (rend-spec-v3 A.2).
//! The nonce prefix of each blinded key is bound to its factor, so the many
//! blinded keys of one long-term key never share a prefix.
use crate::CryptoError;
use curve25519_dalek::{
    edwards::EdwardsPoint,
    montgomery::MontgomeryPoint,
    scalar::{clamp_integer, Scalar},
    traits::IsIdentity,
};
use sha2::{Digest, Sha512};
use vor_ids::OnionAddress;
use vor_ids::{DeviceKey, GroupId};
use zeroize::Zeroizing;

const FACTOR_DOMAIN: vor_ids::sign::HashDomain = vor_ids::sign::HashDomain::OnionBlind;
const PREFIX_DOMAIN: vor_ids::sign::HashDomain = vor_ids::sign::HashDomain::OnionPrefix;

/// A device's long-term onion public key in one vault: a canonical point of
/// the prime-order subgroup, by the rule onion addresses follow. Never an
/// address.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct OnionKey([u8; 32]);

impl std::fmt::Debug for OnionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnionKey([REDACTED])")
    }
}

fn point(bytes: [u8; 32]) -> Result<EdwardsPoint, CryptoError> {
    vor_ids::point::prime_order(&bytes).map_err(|_| CryptoError::InvalidTransportKeys)
}

impl TryFrom<[u8; 32]> for OnionKey {
    type Error = CryptoError;
    fn try_from(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        point(bytes)?;
        Ok(Self(bytes))
    }
}

impl BlindingFactor {
    /// Use the factor up: Tor's clamping of it into a scalar (rend-spec-v3
    /// A.2), and its bytes. A clamped integer is `8·k` with
    /// `2^251 <= k < 2^252 < l`, so the scalar is never zero.
    fn consume(self) -> (Zeroizing<Scalar>, Zeroizing<[u8; 32]>) {
        let scalar = Zeroizing::new(Scalar::from_bytes_mod_order(clamp_integer(*self.0)));
        (scalar, self.0)
    }
}

fn address_of(point: EdwardsPoint) -> Result<OnionAddress, CryptoError> {
    if point.is_identity() {
        return Err(CryptoError::InvalidTransportKeys);
    }
    OnionAddress::try_from(point.compress().0).map_err(|_| CryptoError::InvalidTransportKeys)
}

impl OnionKey {
    /// The address this key has under `factor`, which this consumes: `k·A`.
    ///
    /// # Errors
    /// Returns `InvalidTransportKeys` if the key or the resulting blinded
    /// point fails onion-address validation.
    pub fn blind(&self, factor: BlindingFactor) -> Result<OnionAddress, CryptoError> {
        let (scalar, _) = factor.consume();
        address_of(*scalar * point(self.0)?)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The standard Ed25519 expansion of `seed`: clamped scalar, nonce prefix,
/// and the address of the public key.
fn expand(seed: &[u8; 32]) -> (Zeroizing<Scalar>, Zeroizing<[u8; 32]>, OnionAddress) {
    let expanded = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(seed)));
    let mut lower = Zeroizing::new([0; 32]);
    lower.copy_from_slice(&expanded[..32]);
    let mut prefix = Zeroizing::new([0; 32]);
    prefix.copy_from_slice(&expanded[32..]);
    let scalar = Zeroizing::new(Scalar::from_bytes_mod_order(clamp_integer(*lower)));
    let address = address_of(EdwardsPoint::mul_base(&scalar))
        .expect("a clamped seed scalar is a nonzero multiple of the base point");
    (scalar, prefix, address)
}

/// A device's long-term onion secret in one vault, wiped on drop. It hosts
/// nothing itself and exposes no secret part; only its blindings are hosted.
pub(crate) struct LongTermSecret {
    scalar: Zeroizing<Scalar>,
    prefix: Zeroizing<[u8; 32]>,
    public: OnionKey,
}

impl LongTermSecret {
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        let (scalar, prefix, address) = expand(seed);
        Self {
            scalar,
            prefix,
            public: OnionKey(*address.key()),
        }
    }

    pub(crate) fn public(&self) -> OnionKey {
        self.public
    }
}

/// The secret of one address a device hosts, wiped on drop: a blinding of
/// its long-term key for one epoch, or one invitation's independent key.
/// Nothing else can be hosted.
pub struct HostedKey {
    scalar: Zeroizing<Scalar>,
    prefix: Zeroizing<[u8; 32]>,
    address: OnionAddress,
}

impl std::fmt::Debug for HostedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HostedKey([REDACTED])")
    }
}

impl HostedKey {
    /// The key of the address `long_term.public().blind(factor)`: scalar
    /// `k·a` and a nonce prefix bound to the factor, which this consumes.
    pub(crate) fn blind(
        long_term: &LongTermSecret,
        factor: BlindingFactor,
    ) -> Result<Self, CryptoError> {
        let (factor, bytes) = factor.consume();
        let scalar = Zeroizing::new(*factor * *long_term.scalar);
        let mut hash = Sha512::new();
        hash.update(&*PREFIX_DOMAIN.frame(&[long_term.prefix.as_ref(), bytes.as_ref()]));
        let digest = Zeroizing::new(<[u8; 64]>::from(hash.finalize()));
        let mut prefix = Zeroizing::new([0; 32]);
        prefix.copy_from_slice(&digest[..32]);
        let address = address_of(EdwardsPoint::mul_base(&scalar))?;
        Ok(Self {
            scalar,
            prefix,
            address,
        })
    }

    /// An independent key, for one invitation's address.
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        let (scalar, prefix, address) = expand(seed);
        Self {
            scalar,
            prefix,
            address,
        }
    }

    /// A key for transport tests, from any seed.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn for_tests(seed: &[u8; 32]) -> Self {
        Self::from_seed(seed)
    }

    /// The onion address this key hosts.
    #[must_use]
    pub fn address(&self) -> OnionAddress {
        self.address
    }

    /// `scalar ‖ prefix`, for the transport adapter only.
    #[must_use]
    pub fn expanded(&self) -> Zeroizing<[u8; 64]> {
        let mut bytes = Zeroizing::new([0; 64]);
        let scalar = Zeroizing::new(self.scalar.to_bytes());
        bytes[..32].copy_from_slice(&*scalar);
        bytes[32..].copy_from_slice(&*self.prefix);
        bytes
    }
}

/// A secret blinding factor, wiped on drop. Only an epoch address secret
/// makes one, and blinding consumes it, so no factor outlives its use.
pub struct BlindingFactor(Zeroizing<[u8; 32]>);

/// The MLS exporter output of one epoch, from which every member's address at
/// that epoch follows. Wiped on drop; never copied.
pub struct EpochAddressSecret([u8; 32]);

impl Drop for EpochAddressSecret {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl std::fmt::Debug for EpochAddressSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EpochAddressSecret([REDACTED])")
    }
}

impl EpochAddressSecret {
    /// The stored form, for the committer's retained epochs only.
    #[must_use]
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0)
    }

    /// The secret in place, for sealing it within this crate without a
    /// copy of its own.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The secret read back from the committer's retained epochs.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(*bytes)
    }

    /// The blinding factor of `device`, whose long-term key is `key`, at
    /// `epoch` of vault `group`.
    #[must_use]
    pub fn factor(
        &self,
        group: GroupId,
        epoch: vor_core::EpochId,
        device: DeviceKey,
        key: &OnionKey,
    ) -> BlindingFactor {
        BlindingFactor(FACTOR_DOMAIN.mac(
            &self.0,
            &[
                group.as_bytes(),
                &epoch.get().to_be_bytes(),
                device.as_bytes(),
                key.as_bytes(),
            ],
        ))
    }
}

/// A device's public key for discovering restricted onion services: an X25519
/// key authorised to decrypt a service's descriptor.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct DiscoveryKey([u8; 32]);

impl std::fmt::Debug for DiscoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DiscoveryKey([REDACTED])")
    }
}

impl DiscoveryKey {
    /// Decode a discovery key arriving from outside: the canonical encoding
    /// of a point of the prime-order subgroup, as every
    /// [`DiscoverySecret::public`] is. Low-order points, points of the twist
    /// and non-canonical encodings are refused.
    ///
    /// # Errors
    /// Returns `InvalidTransportKeys` for a low-order point, a point outside
    /// the prime-order subgroup, or a non-canonical encoding.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        let point = MontgomeryPoint(bytes);
        point
            .to_edwards(0)
            .filter(|edwards| {
                !edwards.is_small_order()
                    && edwards.is_torsion_free()
                    && edwards.to_montgomery().to_bytes() == bytes
            })
            .map(|_| Self(bytes))
            .ok_or(CryptoError::InvalidTransportKeys)
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Who may discover a service: anyone holding its address, or only the
/// holders of the authorised discovery keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Discovery {
    Open,
    Restricted(std::collections::BTreeSet<DiscoveryKey>),
}

impl Discovery {
    /// Whether the holder of `key` can discover the service.
    #[must_use]
    pub fn admits(&self, key: &DiscoveryKey) -> bool {
        match self {
            Self::Open => true,
            Self::Restricted(keys) => keys.contains(key),
        }
    }
}

/// The secret half of a device's discovery key, wiped on drop.
#[derive(Clone)]
pub struct DiscoverySecret(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for DiscoverySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DiscoverySecret([REDACTED])")
    }
}

impl DiscoverySecret {
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*seed))
    }
    #[must_use]
    pub fn public(&self) -> DiscoveryKey {
        DiscoveryKey(MontgomeryPoint::mul_base_clamped(*self.0).to_bytes())
    }
    /// The X25519 secret bytes, for the transport adapter only.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.0.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(byte: u8) -> EpochAddressSecret {
        EpochAddressSecret([byte; 32])
    }

    #[test]
    fn only_the_secret_holder_derives_the_blinded_private_key() {
        let mut prefixes = std::collections::BTreeSet::new();
        let mut addresses = std::collections::BTreeSet::new();
        for seed in 0..32u8 {
            let long_term = LongTermSecret::from_seed(&[seed; 32]);
            let public = long_term.public();
            for epoch in 0..4u64 {
                let factor = || {
                    secret(seed.wrapping_add(7)).factor(
                        GroupId::from_bytes([1; 32]),
                        vor_core::EpochId::new(epoch),
                        vor_test_fixtures::clock::fixture_device(seed),
                        &public,
                    )
                };
                let blinded = HostedKey::blind(&long_term, factor()).unwrap();
                assert_eq!(blinded.address(), public.blind(factor()).unwrap());
                assert_ne!(blinded.address().key(), public.as_bytes());
                assert!(prefixes.insert(blinded.expanded()[32..].to_vec()));
                assert!(addresses.insert(blinded.address()));
            }
        }
        // The identity, a small-order point, and a non-canonical encoding.
        let mut identity = [0; 32];
        identity[0] = 1;
        let small_order = curve25519_dalek::constants::EIGHT_TORSION[1].compress().0;
        let mut non_canonical = [0xff; 32];
        non_canonical[31] = 0x7f;
        for bytes in [identity, small_order, non_canonical] {
            assert!(OnionKey::try_from(bytes).is_err());
        }
    }

    #[test]
    fn factors_bind_vault_epoch_device_and_key() {
        let key = LongTermSecret::from_seed(&[3; 32]).public();
        let other = LongTermSecret::from_seed(&[4; 32]).public();
        let base = |s: &EpochAddressSecret, g: u8, e: u64, d: u8, k: &OnionKey| {
            key.blind(s.factor(
                GroupId::from_bytes([g; 32]),
                vor_core::EpochId::new(e),
                vor_test_fixtures::clock::fixture_device(d),
                k,
            ))
            .unwrap()
        };
        let reference = base(&secret(1), 1, 1, 1, &key);
        for changed in [
            base(&secret(2), 1, 1, 1, &key),
            base(&secret(1), 2, 1, 1, &key),
            base(&secret(1), 1, 2, 1, &key),
            base(&secret(1), 1, 1, 2, &key),
            base(&secret(1), 1, 1, 1, &other),
        ] {
            assert_ne!(changed, reference);
        }
    }

    /// The epoch address is exactly Tor's blinding of the long-term key.
    #[test]
    fn epoch_blinding_matches_tor_key_blinding() {
        for seed in 0..64u8 {
            let public = LongTermSecret::from_seed(&[seed; 32]).public();
            let factor = secret(seed).factor(
                GroupId::from_bytes([seed; 32]),
                vor_core::EpochId::new(u64::from(seed)),
                vor_test_fixtures::clock::fixture_device(2),
                &public,
            );
            let tor = tor_llcrypto::pk::keymanip::blind_pubkey(
                &tor_llcrypto::pk::ed25519::PublicKey::from_bytes(public.as_bytes()).unwrap(),
                *factor.0,
            )
            .unwrap();
            assert_eq!(public.blind(factor).unwrap().key(), tor.as_bytes());
        }
    }

    #[test]
    fn discovery_public_keys_follow_x25519() {
        let secret = DiscoverySecret::from_seed(&[9; 32]);
        let expected = x25519_public(&[9; 32]);
        assert_eq!(secret.public().as_bytes(), &expected);
    }

    fn x25519_public(seed: &[u8; 32]) -> [u8; 32] {
        let mut clamped = *seed;
        clamped[0] &= 0xf8;
        clamped[31] &= 0x7f;
        clamped[31] |= 0x40;
        (curve25519_dalek::constants::X25519_BASEPOINT * Scalar::from_bytes_mod_order(clamped))
            .to_bytes()
    }
}
