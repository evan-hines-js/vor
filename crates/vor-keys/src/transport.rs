//! Recover transport identities without retaining the vault's storage key.
use super::{
    open_random, seal_random, DeviceKey, GroupId, KemSeed, KeyError, MasterKey, NoiseSeed,
    OnionDiscoverySeed, OnionIdentitySeed, Sealed, SubKey, KEM_SEED_LEN, KEY_LEN, NONCE_LEN,
    TAG_LEN,
};
use zeroize::Zeroizing;

const SEED_BYTES: usize = KEY_LEN * 3 + KEM_SEED_LEN;

/// Device transport secrets only. This cannot derive database or entry keys.
/// Opening this envelope proves its storage binding, not current membership;
/// the restored MLS credential must still match and live admission must succeed.
pub struct TransportSeeds {
    group: GroupId,
    device: DeviceKey,
    noise: NoiseSeed,
    kem: KemSeed,
    onion: OnionIdentitySeed,
    discovery: OnionDiscoverySeed,
}

impl std::fmt::Debug for TransportSeeds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TransportSeeds([REDACTED])")
    }
}

impl TransportSeeds {
    #[must_use]
    pub fn derive(master: &MasterKey, group: GroupId, device: DeviceKey) -> Self {
        Self {
            group,
            device,
            noise: master.noise_seed(group, device),
            kem: master.kem_seed(group, device),
            onion: master.onion_identity_seed(group, device),
            discovery: master.onion_discovery_seed(group, device),
        }
    }

    fn context(group: GroupId, device: DeviceKey) -> Vec<u8> {
        let mut context = b"vor.transport-recovery.v1".to_vec();
        context.extend_from_slice(group.as_bytes());
        context.extend_from_slice(device.as_bytes());
        context
    }

    /// Seal under the backup or new local storage key, never the source key.
    ///
    /// # Errors
    /// Returns [`KeyError::Entropy`] if nonce generation fails, or
    /// [`KeyError::Encrypt`] if sealing fails.
    pub fn seal(
        &self,
        key: &MasterKey,
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<Sealed, KeyError> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(SEED_BYTES));
        bytes.extend_from_slice(&*self.noise);
        bytes.extend_from_slice(&*self.kem);
        bytes.extend_from_slice(&*self.onion);
        bytes.extend_from_slice(&*self.discovery);
        seal_random(
            &key.cipher(),
            &Self::context(self.group, self.device),
            &bytes,
            rng,
        )
        .map(Sealed)
    }

    /// Decode only for the expected vault and device. No generic key importer.
    ///
    /// # Errors
    /// Returns [`KeyError::WrongKeyOrTampered`] for an incorrect envelope
    /// length or a seal that does not authenticate under this key, vault,
    /// and device.
    pub fn open(
        key: &MasterKey,
        group: GroupId,
        device: DeviceKey,
        sealed: &Sealed,
    ) -> Result<Self, KeyError> {
        // Reject oversized archive fields before allocating a plaintext buffer.
        if sealed.0.len() != NONCE_LEN + SEED_BYTES + TAG_LEN {
            return Err(KeyError::WrongKeyOrTampered);
        }
        let bytes = open_random(&key.cipher(), &Self::context(group, device), &sealed.0)?;
        if bytes.len() != SEED_BYTES {
            return Err(KeyError::WrongKeyOrTampered);
        }
        let mut position = 0;
        let mut take = |target: &mut [u8]| {
            target.copy_from_slice(&bytes[position..position + target.len()]);
            position += target.len();
        };
        let mut noise = NoiseSeed(SubKey(Box::new([0; KEY_LEN])));
        let mut kem = KemSeed(Zeroizing::new([0; KEM_SEED_LEN]));
        let mut onion = OnionIdentitySeed(SubKey(Box::new([0; KEY_LEN])));
        let mut discovery = OnionDiscoverySeed(SubKey(Box::new([0; KEY_LEN])));
        take(noise.0 .0.as_mut_slice());
        take(kem.0.as_mut_slice());
        take(onion.0 .0.as_mut_slice());
        take(discovery.0 .0.as_mut_slice());
        Ok(Self {
            group,
            device,
            noise,
            kem,
            onion,
            discovery,
        })
    }

    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.device
    }
    #[must_use]
    pub fn noise(&self) -> &NoiseSeed {
        &self.noise
    }
    #[must_use]
    pub fn kem(&self) -> &KemSeed {
        &self.kem
    }
    #[must_use]
    pub fn onion(&self) -> &OnionIdentitySeed {
        &self.onion
    }
    #[must_use]
    pub fn discovery(&self) -> &OnionDiscoverySeed {
        &self.discovery
    }
}
