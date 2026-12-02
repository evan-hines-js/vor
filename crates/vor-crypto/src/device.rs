//! A device's transport keys in one vault. The secrets are derived from the
//! vault's master key or restored from a sealed recovery envelope; the public halves travel only inside
//! the device's MLS credential, which its own signature key authenticates to
//! every member through the tree hash.
use crate::kem::{KemPublic, KemSecret, ENCAPSULATION_KEY_BYTES};
use crate::noise::{InvitationPsk, NoiseKey, NoisePublic, Responder};
use crate::onion::{
    BlindingFactor, DiscoveryKey, DiscoverySecret, HostedKey, LongTermSecret, OnionKey,
};
use crate::CryptoError;
use vor_ids::OnionAddress;
use vor_ids::{DeviceKey, GroupId};
use vor_keys::InvitationSeed;
use vor_keys::MasterKey;

const CREDENTIAL_TAG: &[u8] = b"vor.device.v2\0";
const CREDENTIAL_KEYS_BYTES: usize = 32 * 3 + ENCAPSULATION_KEY_BYTES;
/// The bytes of one credential: its tag and its keys.
pub(crate) const CREDENTIAL_BYTES: usize = CREDENTIAL_TAG.len() + CREDENTIAL_KEYS_BYTES;

/// The public transport keys in a device's MLS credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportKeys {
    noise: NoisePublic,
    onion: OnionKey,
    discovery: DiscoveryKey,
    kem: KemPublic,
}

impl TransportKeys {
    #[must_use]
    pub fn noise(&self) -> NoisePublic {
        self.noise
    }
    #[must_use]
    pub fn onion(&self) -> OnionKey {
        self.onion
    }
    #[must_use]
    pub fn discovery(&self) -> DiscoveryKey {
        self.discovery
    }
    /// The static ML-KEM-768 key a caller encapsulates its pre-shared key to.
    #[must_use]
    pub fn kem(&self) -> &KemPublic {
        &self.kem
    }

    /// `"vor.device.v2\0" ‖ noise ‖ onion ‖ discovery ‖ kem`.
    pub(crate) fn credential(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(CREDENTIAL_TAG.len() + CREDENTIAL_KEYS_BYTES);
        bytes.extend_from_slice(CREDENTIAL_TAG);
        bytes.extend_from_slice(self.noise.as_bytes());
        bytes.extend_from_slice(self.onion.as_bytes());
        bytes.extend_from_slice(self.discovery.as_bytes());
        bytes.extend_from_slice(self.kem.as_bytes());
        bytes
    }

    /// The one decoder of a credential, used for every roster member and every
    /// joiner's key package.
    pub(crate) fn from_credential(bytes: &[u8]) -> Result<Self, CryptoError> {
        let body = bytes
            .strip_prefix(CREDENTIAL_TAG)
            .filter(|body| body.len() == CREDENTIAL_KEYS_BYTES)
            .ok_or(CryptoError::InvalidTransportKeys)?;
        let (keys, kem) = body.split_at(32 * 3);
        let key = |index: usize| -> [u8; 32] {
            keys[index * 32..(index + 1) * 32]
                .try_into()
                .expect("credential body holds three keys")
        };
        Ok(Self {
            noise: NoisePublic::try_from(key(0)).map_err(|_| CryptoError::InvalidTransportKeys)?,
            onion: OnionKey::try_from(key(1))?,
            discovery: DiscoveryKey::from_bytes(key(2))?,
            kem: KemPublic::try_from(kem).map_err(|_| CryptoError::InvalidTransportKeys)?,
        })
    }
}

/// The one derivation from the master key to a device's transport secrets in
/// a vault. Distinct per vault and per device.
pub struct DeviceSecrets {
    seeds: vor_keys::TransportSeeds,
    noise: NoiseKey,
    kem: KemSecret,
    onion: LongTermSecret,
    discovery: DiscoverySecret,
}

impl std::fmt::Debug for DeviceSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceSecrets([REDACTED])")
    }
}

impl DeviceSecrets {
    #[must_use]
    pub fn derive(master: &MasterKey, group: GroupId, device: DeviceKey) -> Self {
        Self::from_seeds(vor_keys::TransportSeeds::derive(master, group, device))
    }

    /// Derive and validate the local transport identity of an existing session.
    ///
    /// # Errors
    /// Propagates local-member lookup errors, or returns
    /// [`CryptoError::InvalidTransportKeys`] when the derived identity does
    /// not match the session's vault, device, and transport keys.
    pub fn derive_for(
        master: &MasterKey,
        session: &crate::GroupSession,
    ) -> Result<Self, CryptoError> {
        Self::derive(master, session.group_id(), session.device_id()?).checked_for(session)
    }

    fn checked_for(self, session: &crate::GroupSession) -> Result<Self, CryptoError> {
        self.require_session(session)?;
        Ok(self)
    }

    pub(crate) fn require_session(&self, session: &crate::GroupSession) -> Result<(), CryptoError> {
        let (device, expected) = session.local_member()?;
        if self.seeds.group() != session.group_id()
            || self.seeds.device() != device
            || self.public() != *expected
        {
            return Err(CryptoError::InvalidTransportKeys);
        }
        Ok(())
    }

    fn from_seeds(seeds: vor_keys::TransportSeeds) -> Self {
        Self {
            noise: NoiseKey::from_secret(seeds.noise()),
            kem: KemSecret::from_seed(seeds.kem()),
            onion: LongTermSecret::from_seed(seeds.onion()),
            discovery: DiscoverySecret::from_seed(seeds.discovery()),
            seeds,
        }
    }

    /// Preserve transport identity without exporting the source storage key.
    ///
    /// # Errors
    /// Propagates nonce-generation or encryption errors from sealing the
    /// transport seeds under the recovery key.
    pub fn seal_recovery(
        &self,
        key: &MasterKey,
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<vor_keys::Sealed, CryptoError> {
        Ok(self.seeds.seal(key, rng)?)
    }

    /// Recover only the transport identity authenticated by this MLS snapshot.
    /// This does not authorize access at a remote peer's current epoch.
    ///
    /// # Errors
    /// Rejects an invalid recovery envelope or a recovered identity that
    /// does not match the session, and propagates local-member lookup errors.
    pub fn restore(
        key: &MasterKey,
        sealed: &vor_keys::Sealed,
        session: &crate::GroupSession,
    ) -> Result<Self, CryptoError> {
        let (device, _) = session.local_member()?;
        let seeds = vor_keys::TransportSeeds::open(key, session.group_id(), device, sealed)?;
        Self::from_seeds(seeds).checked_for(session)
    }

    #[must_use]
    pub fn public(&self) -> TransportKeys {
        TransportKeys {
            noise: self.noise.public(),
            onion: self.onion.public(),
            discovery: self.discovery.public(),
            kem: self.kem.public().clone(),
        }
    }

    #[must_use]
    pub fn noise(&self) -> &NoiseKey {
        &self.noise
    }

    /// The static ML-KEM-768 key this device answers first messages with.
    #[must_use]
    pub fn kem(&self) -> &KemSecret {
        &self.kem
    }

    #[must_use]
    pub fn discovery(&self) -> &DiscoverySecret {
        &self.discovery
    }

    /// The key of this device's address under `factor`, which this consumes.
    ///
    /// # Errors
    /// Returns an error if blinding cannot produce a valid hosted onion key.
    pub fn epoch_service(&self, factor: BlindingFactor) -> Result<HostedKey, CryptoError> {
        HostedKey::blind(&self.onion, factor)
    }

    /// The independent key of one invitation's address.
    #[must_use]
    pub fn invitation_service(
        master: &MasterKey,
        group: GroupId,
        device: DeviceKey,
        seed: &InvitationSeed,
    ) -> HostedKey {
        HostedKey::from_seed(&master.invitation_service_seed(group, device, seed))
    }
}

/// How to dial one device: its MLS device, the address to dial, the Noise key
/// the handshake must prove, and what the first message is keyed to. Built
/// only from a roster (the member's static ML-KEM key) or an invitation (the
/// invitation's pre-shared key).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Contact {
    device: DeviceKey,
    address: OnionAddress,
    noise: NoisePublic,
    keyed: Keyed,
}

/// A contact's device, address and Noise key: its public identity, which
/// carries no key to its first message.
const CONTACT_IDENTITY_BYTES: usize = 96;

#[derive(Clone, Copy, Debug, Eq, PartialEq, borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct ContactIdentity([u8; CONTACT_IDENTITY_BYTES]);

impl ContactIdentity {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; CONTACT_IDENTITY_BYTES] {
        &self.0
    }
    /// The device this identity names, checked as a device key.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidDeviceIdentity`] if the embedded device
    /// key is not a valid canonical prime-order signing key.
    pub fn device(&self) -> Result<DeviceKey, CryptoError> {
        let bytes: &[u8; 32] = self.0[..32]
            .try_into()
            .map_err(|_| CryptoError::InvalidDeviceIdentity)?;
        DeviceKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidDeviceIdentity)
    }
}

/// What a contact's first message is keyed to.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Keyed {
    Member(KemPublic),
    Invitation(InvitationPsk),
}

const MEMBER_TAG: u8 = 0;
const INVITATION_TAG: u8 = 1;

impl Contact {
    pub(crate) fn member(
        device: DeviceKey,
        address: OnionAddress,
        noise: NoisePublic,
        kem: KemPublic,
    ) -> Self {
        Self {
            device,
            address,
            noise,
            keyed: Keyed::Member(kem),
        }
    }
    pub(crate) fn invitation(
        device: DeviceKey,
        address: OnionAddress,
        noise: NoisePublic,
        psk: InvitationPsk,
    ) -> Self {
        Self {
            device,
            address,
            noise,
            keyed: Keyed::Invitation(psk),
        }
    }
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.device
    }
    #[must_use]
    pub fn address(&self) -> OnionAddress {
        self.address
    }
    #[must_use]
    pub fn noise(&self) -> NoisePublic {
        self.noise
    }
    /// What the first message to this contact is keyed to.
    #[must_use]
    pub fn responder(&self) -> Responder<'_> {
        match &self.keyed {
            Keyed::Member(kem) => Responder::Member(kem),
            Keyed::Invitation(psk) => Responder::Invitation(psk),
        }
    }
    /// The device, address and Noise key, without what the first message is
    /// keyed to: what a join code binds and what may be shown to members.
    #[must_use]
    pub fn identity(&self) -> ContactIdentity {
        let mut bytes = [0; CONTACT_IDENTITY_BYTES];
        bytes[..32].copy_from_slice(self.device.as_bytes());
        bytes[32..64].copy_from_slice(self.address.key());
        bytes[64..].copy_from_slice(self.noise.as_bytes());
        ContactIdentity(bytes)
    }
    /// `device ‖ address ‖ noise ‖ tag ‖ key`: the member's ML-KEM key
    /// (tag 0) or the invitation's pre-shared key (tag 1).
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(97 + ENCAPSULATION_KEY_BYTES);
        bytes.extend_from_slice(self.identity().as_bytes());
        match &self.keyed {
            Keyed::Member(kem) => {
                bytes.push(MEMBER_TAG);
                bytes.extend_from_slice(kem.as_bytes());
            }
            Keyed::Invitation(psk) => {
                bytes.push(INVITATION_TAG);
                bytes.extend_from_slice(psk.as_bytes());
            }
        }
        bytes
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        let (keys, rest) = bytes
            .split_first_chunk::<96>()
            .ok_or(CryptoError::InvalidDeviceIdentity)?;
        let part = |index: usize| -> [u8; 32] {
            keys[index * 32..(index + 1) * 32]
                .try_into()
                .expect("contact holds three keys")
        };
        let device =
            DeviceKey::from_bytes(&part(0)).map_err(|_| CryptoError::InvalidDeviceIdentity)?;
        let address =
            OnionAddress::try_from(part(1)).map_err(|_| CryptoError::InvalidDeviceIdentity)?;
        let noise =
            NoisePublic::try_from(part(2)).map_err(|_| CryptoError::InvalidTransportKeys)?;
        match rest.split_first() {
            Some((&MEMBER_TAG, kem)) => Ok(Self::member(
                device,
                address,
                noise,
                KemPublic::try_from(kem).map_err(|_| CryptoError::InvalidTransportKeys)?,
            )),
            Some((&INVITATION_TAG, psk)) => Ok(Self::invitation(
                device,
                address,
                noise,
                InvitationPsk::from_bytes(
                    psk.try_into()
                        .map_err(|_| CryptoError::InvalidTransportKeys)?,
                ),
            )),
            _ => Err(CryptoError::InvalidTransportKeys),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_round_trip_and_refuse_every_malformed_shape() {
        let secrets = DeviceSecrets::derive(
            vor_test_fixtures::test_master_key(),
            GroupId::from_bytes([1; 32]),
            vor_test_fixtures::clock::fixture_device(2),
        );
        let keys = secrets.public();
        assert_eq!(
            TransportKeys::from_credential(&keys.credential()).unwrap(),
            keys
        );
        let good = keys.credential();
        let mut wrong_tag = good.clone();
        wrong_tag[0] ^= 1;
        let mut small_order = good.clone();
        small_order[14 + 32..14 + 64]
            .copy_from_slice(&curve25519_dalek::constants::EIGHT_TORSION[1].compress().0);
        let mut bad_discovery = Vec::new();
        for torsion in curve25519_dalek::constants::EIGHT_TORSION {
            let mut credential = good.clone();
            credential[14 + 64..14 + 96].copy_from_slice(&torsion.to_montgomery().to_bytes());
            bad_discovery.push(credential);
        }
        // The discovery key with its unused top bit set, and the base point
        // (u = 9) encoded as u + p.
        let mut top_bit = good.clone();
        top_bit[14 + 64 + 31] |= 0x80;
        bad_discovery.push(top_bit);
        let mut base_plus_p = [0xff; 32];
        base_plus_p[0] = 0xf6;
        base_plus_p[31] = 0x7f;
        let mut unreduced = good.clone();
        unreduced[14 + 64..14 + 96].copy_from_slice(&base_plus_p);
        bad_discovery.push(unreduced);
        let mut base = good.clone();
        base[14 + 64..14 + 96]
            .copy_from_slice(&curve25519_dalek::constants::X25519_BASEPOINT.to_bytes());
        assert!(
            TransportKeys::from_credential(&base).is_ok(),
            "the canonical base point is a valid key"
        );
        // An encapsulation key whose coefficients exceed the modulus fails
        // FIPS 203's key check.
        let mut bad_kem = good.clone();
        bad_kem[14 + 96..14 + 96 + 384].fill(0xff);
        for bad in [
            bad_kem,
            Vec::new(),
            b"Owner".to_vec(),
            good[..good.len() - 1].to_vec(),
            [good.as_slice(), &[0]].concat(),
            wrong_tag,
            small_order,
        ]
        .into_iter()
        .chain(bad_discovery)
        {
            assert!(TransportKeys::from_credential(&bad).is_err());
        }
    }
}
