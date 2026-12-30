//! Every member's address in an address generation, computed from the roster
//! and the generation's secret. A generation starts at the vault's creation
//! and at every commit that removes a device; a commit that only adds
//! devices or refreshes keys keeps it. A device that joins receives the
//! generation current at its join epoch from the owner, sealed under that
//! epoch's MLS exporter. Addresses are never stored or sent.
use crate::{
    device::Contact,
    onion::{EpochAddressSecret, HostedKey},
    CryptoError, GroupSession,
};
use borsh::{BorshDeserialize, BorshSerialize};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use openmls_traits::OpenMlsProvider;
use std::collections::BTreeSet;
use vor_core::EpochId;
use vor_ids::sign::{DeriveDomain, HashDomain};
use vor_ids::{DeviceKey, GroupId};
use zeroize::Zeroizing;

const EXPORTER_LABEL: &str = DeriveDomain::EpochAddress.tag();
const CARRY_LABEL: &str = DeriveDomain::OnionCarry.tag();

/// A carried generation's plaintext: the epoch that started it, 8 bytes
/// big-endian, then its secret.
const CARRY_PLAINTEXT_BYTES: usize = 8 + 32;
/// The ChaCha20-Poly1305 tag.
const CARRY_TAG_BYTES: usize = 16;
/// A carried generation's sealed length.
pub const CARRIED_GENERATION_BYTES: usize = CARRY_PLAINTEXT_BYTES + CARRY_TAG_BYTES;

/// The secret every address of one address generation derives from: the MLS
/// exporter output of the epoch that started it, which is equal for every
/// member of that epoch and unavailable to anyone outside it.
#[derive(Debug)]
pub struct AddressGeneration {
    epoch: EpochId,
    secret: EpochAddressSecret,
}

/// One address generation, named by the epoch that started it. Only an
/// [`AddressGeneration`] names one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct GenerationId(EpochId);

impl GenerationId {
    /// The epoch that started this generation.
    #[must_use]
    pub fn started_at(self) -> EpochId {
        self.0
    }

    /// The generation a peer names by the epoch that started it, to compare
    /// with one this device holds.
    #[must_use]
    pub fn named(epoch: EpochId) -> Self {
        Self(epoch)
    }
}

/// A current member's tag over one extension message: HMAC-SHA256 under a
/// key every member of one address generation derives from its secret, so
/// it shows that some member of that generation made it and not which
/// one. A removal starts a generation the removed device cannot derive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberTag([u8; 32]);

impl MemberTag {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AddressGeneration {
    /// A generation read back from durable storage.
    #[must_use]
    pub fn from_parts(epoch: EpochId, secret: EpochAddressSecret) -> Self {
        Self { epoch, secret }
    }

    /// The epoch that started this generation.
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }

    #[must_use]
    pub fn id(&self) -> GenerationId {
        GenerationId(self.epoch)
    }

    #[must_use]
    pub fn secret(&self) -> &EpochAddressSecret {
        &self.secret
    }

    /// This generation's member tag over `message` for extension `purpose`
    /// in vault `group`.
    #[must_use]
    pub fn member_tag(
        &self,
        group: GroupId,
        purpose: vor_keys::ExtensionPurpose,
        message: &[u8],
    ) -> MemberTag {
        let key = self.member_mac_key(group, purpose);
        MemberTag(*HashDomain::ExtensionMemberMac.mac(
            key.as_slice(),
            &[group.as_bytes(), purpose.name().as_bytes(), message],
        ))
    }

    /// Whether `tag` is this generation's member tag over `message` for
    /// `purpose` in `group`, compared in constant time.
    #[must_use]
    pub fn verifies_member_tag(
        &self,
        group: GroupId,
        purpose: vor_keys::ExtensionPurpose,
        message: &[u8],
        tag: &MemberTag,
    ) -> bool {
        let key = self.member_mac_key(group, purpose);
        HashDomain::ExtensionMemberMac.verify_mac(
            key.as_slice(),
            &[group.as_bytes(), purpose.name().as_bytes(), message],
            &tag.0,
        )
    }

    /// The key of this generation's member tags for `purpose` in `group`:
    /// HKDF of the generation's secret, so the secret itself never leaves
    /// this module.
    fn member_mac_key(
        &self,
        group: GroupId,
        purpose: vor_keys::ExtensionPurpose,
    ) -> Zeroizing<[u8; 32]> {
        vor_keys::derive_secret(
            self.secret.as_bytes(),
            DeriveDomain::ExtensionMemberMac,
            &[group.as_bytes(), purpose.name().as_bytes()],
        )
    }
}

/// The address generation current at a join epoch, sealed by the owner for
/// the device that joined there: ChaCha20-Poly1305 under the join epoch's
/// MLS exporter `vor.onion.carry.v1` with the vault and the joining device as
/// its context, so each key belongs to one join epoch and one joiner and
/// seals exactly one carry, under a zero nonce. Every member of the join
/// epoch can open it, and each of them already holds the generation.
#[derive(Clone, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct CarriedGeneration(Box<[u8; CARRIED_GENERATION_BYTES]>);

impl CarriedGeneration {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; CARRIED_GENERATION_BYTES] {
        &self.0
    }
}

/// What a carried generation is bound to: the vault, the join epoch and the
/// joining device, framed as the AEAD's associated data.
struct CarryBinding {
    group: GroupId,
    joined: EpochId,
    joiner: DeviceKey,
}

impl CarryBinding {
    fn associated_data(&self) -> Zeroizing<Vec<u8>> {
        DeriveDomain::OnionCarry.frame(&[
            self.group.as_bytes(),
            &self.joined.get().to_be_bytes(),
            self.joiner.as_bytes(),
        ])
    }

    /// Seal `generation`, which started no later than the join epoch, under
    /// `key`.
    fn seal(
        &self,
        key: &[u8; 32],
        generation: &AddressGeneration,
    ) -> Result<CarriedGeneration, CryptoError> {
        if generation.epoch > self.joined {
            return Err(CryptoError::InvalidCarriedGeneration);
        }
        let mut sealed = Zeroizing::new([0; CARRIED_GENERATION_BYTES]);
        let (body, tag_out) = sealed.split_at_mut(CARRY_PLAINTEXT_BYTES);
        body[..8].copy_from_slice(&generation.epoch.get().to_be_bytes());
        body[8..].copy_from_slice(generation.secret.as_bytes());
        let associated = self.associated_data();
        let tag = ChaCha20Poly1305::new(key.into())
            .encrypt_inout_detached(&carry_nonce(), associated.as_slice(), body.into())
            .map_err(|_| CryptoError::InvalidCarriedGeneration)?;
        tag_out.copy_from_slice(&tag);
        Ok(CarriedGeneration(Box::new(*sealed)))
    }

    /// Open `carried` under `key`: it authenticates against this binding and
    /// names a generation that started no later than the join epoch.
    fn open(
        &self,
        key: &[u8; 32],
        carried: &CarriedGeneration,
    ) -> Result<AddressGeneration, CryptoError> {
        let (sealed, tag) = carried.0.split_at(CARRY_PLAINTEXT_BYTES);
        let tag = Tag::try_from(tag).map_err(|_| CryptoError::InvalidCarriedGeneration)?;
        let mut body = Zeroizing::new([0; CARRY_PLAINTEXT_BYTES]);
        body.copy_from_slice(sealed);
        let associated = self.associated_data();
        ChaCha20Poly1305::new(key.into())
            .decrypt_inout_detached(
                &carry_nonce(),
                associated.as_slice(),
                body.as_mut_slice().into(),
                &tag,
            )
            .map_err(|_| CryptoError::InvalidCarriedGeneration)?;
        let (epoch, secret) = body.split_at(8);
        let epoch = EpochId::new(u64::from_be_bytes(
            epoch
                .try_into()
                .map_err(|_| CryptoError::InvalidCarriedGeneration)?,
        ));
        if epoch > self.joined {
            return Err(CryptoError::InvalidCarriedGeneration);
        }
        let secret: &[u8; 32] = secret
            .try_into()
            .map_err(|_| CryptoError::InvalidCarriedGeneration)?;
        Ok(AddressGeneration {
            epoch,
            secret: EpochAddressSecret::from_bytes(secret),
        })
    }
}

/// The one nonce of a carry key, which seals exactly one carry.
fn carry_nonce() -> Nonce {
    [0u8; 12].into()
}

impl GroupSession {
    /// The address generation this session's current epoch starts. Only the
    /// epoch the vault's creation or a commit that removes a device reached
    /// starts one.
    ///
    /// # Errors
    /// Returns an MLS exporter error if the current epoch secret cannot be exported.
    pub fn start_address_generation(&self) -> Result<AddressGeneration, CryptoError> {
        let secret = self.export(EXPORTER_LABEL, self.group_id().as_bytes())?;
        Ok(AddressGeneration {
            epoch: self.epoch(),
            secret: EpochAddressSecret::from_bytes(&secret),
        })
    }

    /// Seal `generation`, current at this session's epoch, for `joiner`, a
    /// member of this epoch: the carry inside the joiner's access grant.
    ///
    /// # Errors
    /// Returns `InvalidCarriedGeneration` if the joiner is not a current member,
    /// the generation starts after this epoch, or sealing fails. Propagates
    /// MLS exporter errors when deriving the carry key.
    pub fn carry_generation(
        &self,
        generation: &AddressGeneration,
        joiner: DeviceKey,
    ) -> Result<CarriedGeneration, CryptoError> {
        if !self.roster.contains(joiner) {
            return Err(CryptoError::InvalidCarriedGeneration);
        }
        self.carry_binding(joiner)
            .seal(&*self.carry_key(joiner)?, generation)
    }

    /// The generation `carried` holds, sealed for this device at this
    /// session's epoch, the epoch it joined at.
    ///
    /// # Errors
    /// Returns `InvalidCarriedGeneration` if authentication fails or the carried
    /// generation starts after this epoch. Propagates local-device lookup
    /// and MLS exporter errors.
    pub fn open_carried_generation(
        &self,
        carried: &CarriedGeneration,
    ) -> Result<AddressGeneration, CryptoError> {
        let joiner = self.device_id()?;
        self.carry_binding(joiner)
            .open(&*self.carry_key(joiner)?, carried)
    }

    fn carry_binding(&self, joiner: DeviceKey) -> CarryBinding {
        CarryBinding {
            group: self.group_id(),
            joined: self.epoch(),
            joiner,
        }
    }

    /// The key of the carry for `joiner` at this epoch: the exporter under
    /// the carry label, with the vault and the joiner, each 32 bytes, as
    /// context.
    fn carry_key(&self, joiner: DeviceKey) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let mut context = [0; 64];
        context[..32].copy_from_slice(self.group_id().as_bytes());
        context[32..].copy_from_slice(joiner.as_bytes());
        self.export(CARRY_LABEL, &context)
    }

    /// This epoch's 32-byte MLS exporter output under `label` and `context`.
    fn export(&self, label: &str, context: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        // Wiped by OpenMLS when dropped.
        let exported = self
            .group
            .export_secret(self.identity.provider.crypto(), label, context, 32)
            .map_err(|e| CryptoError::OpenMls(format!("export secret: {e:?}")))?;
        let exported = exported.as_slice();
        if exported.len() != 32 {
            return Err(CryptoError::OpenMls("exported secret length".into()));
        }
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(exported);
        Ok(secret)
    }

    /// Whether this session's roster lacks a device of `earlier`'s: the
    /// commit between them removed one, so it starts an address generation.
    /// A commit that only adds devices or refreshes keys keeps it.
    #[must_use]
    pub fn removes_from(&self, earlier: &GroupSession) -> bool {
        earlier
            .roster
            .devices()
            .any(|device| !self.roster.contains(device))
    }

    /// How to dial current member `device` in `generation`. `None` when
    /// `device` is not a current member.
    ///
    /// # Errors
    /// Returns an error if the member's onion key cannot be blinded for this
    /// generation. An absent member is `Ok(None)`.
    pub fn contact_in(
        &self,
        device: DeviceKey,
        generation: &AddressGeneration,
    ) -> Result<Option<Contact>, CryptoError> {
        let Some(keys) = self.transport_keys(device) else {
            return Ok(None);
        };
        let factor =
            generation
                .secret
                .factor(self.group_id(), generation.epoch, device, &keys.onion());
        let address = keys.onion().blind(factor)?;
        Ok(Some(Contact::member(
            device,
            address,
            keys.noise(),
            keys.kem().clone(),
        )))
    }

    /// This device's own hosted key in `generation`: its long-term onion
    /// secret blinded for that generation.
    ///
    /// # Errors
    /// Returns an error if this device is not a current member, its supplied
    /// secrets do not match its credential, or onion-key blinding fails.
    pub fn own_service_in(
        &self,
        long_term: &crate::device::DeviceSecrets,
        generation: &AddressGeneration,
    ) -> Result<HostedKey, CryptoError> {
        let (device, keys) = self.local_member()?;
        if *keys != long_term.public() {
            return Err(CryptoError::InvalidTransportKeys);
        }
        long_term.epoch_service(generation.secret.factor(
            self.group_id(),
            generation.epoch,
            device,
            &keys.onion(),
        ))
    }

    /// The epoch this device joined at and the owner's invitation contact it
    /// joined through.
    #[must_use]
    pub fn joined_through(&self) -> Option<(EpochId, &Contact)> {
        self.joined_through
            .as_ref()
            .map(|(epoch, contact)| (*epoch, contact))
    }

    /// Record that this session was joined at its current epoch through the
    /// owner's invitation `contact`.
    pub(crate) fn join_through(&mut self, contact: Contact) {
        self.joined_through = Some((self.epoch(), contact));
    }

    /// Whether `device` was in this session's roster at `epoch`. False for an
    /// epoch this session never held.
    #[must_use]
    pub fn was_member_at(&self, device: DeviceKey, epoch: EpochId) -> bool {
        self.past.was_member_at(&self.roster, device, epoch)
    }

    /// Whether `device` belonged to the address generation that started at
    /// `start`, and so holds its secret and every address in it.
    #[must_use]
    pub fn belonged_to(&self, device: DeviceKey, start: EpochId) -> bool {
        self.generation_members(start).contains(&device)
    }

    /// Devices that belonged to the generation that started at `start` and
    /// are no longer members: they can still compute every address in it.
    #[must_use]
    pub fn departed_from_generation(&self, start: EpochId) -> BTreeSet<DeviceKey> {
        self.generation_members(start)
            .into_iter()
            .filter(|device| !self.roster.contains(*device))
            .collect()
    }

    /// Every device in this session's roster at some epoch from `start` up
    /// to the next commit that removed a device, among the epochs this
    /// session held: the devices that hold the generation that started at
    /// `start`. A device that joined inside the generation received it in
    /// its grant. Empty for a generation after this session's epoch.
    fn generation_members(&self, start: EpochId) -> BTreeSet<DeviceKey> {
        self.past.generation_members(&self.roster, start)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: GroupId = GroupId::from_bytes([0x11; 32]);
    const KEY: [u8; 32] = [0x42; 32];

    fn joiner() -> DeviceKey {
        vor_test_fixtures::clock::fixture_device(7)
    }

    fn binding(group: GroupId, epoch: u64, joiner: DeviceKey) -> CarryBinding {
        CarryBinding {
            group,
            joined: EpochId::new(epoch),
            joiner,
        }
    }

    fn generation(epoch: u64) -> AddressGeneration {
        AddressGeneration::from_parts(
            EpochId::new(epoch),
            EpochAddressSecret::from_bytes(&[0x5a; 32]),
        )
    }

    /// A member tag verifies only under the generation, vault, purpose and
    /// message it was made for, and it is HMAC-SHA256 under HKDF of the
    /// generation's secret, checked against an independent derivation.
    #[test]
    fn a_member_tag_verifies_only_for_its_generation_vault_purpose_and_message() {
        use hmac::{KeyInit, Mac};
        const PURPOSE: vor_keys::ExtensionPurpose = vor_keys::extension_purpose!("test.v1");
        const OTHER: vor_keys::ExtensionPurpose = vor_keys::extension_purpose!("other.v1");
        let current = generation(4);
        let tag = current.member_tag(GROUP, PURPOSE, b"download");
        assert!(current.verifies_member_tag(GROUP, PURPOSE, b"download", &tag));
        let other_secret = AddressGeneration::from_parts(
            EpochId::new(4),
            EpochAddressSecret::from_bytes(&[0x5b; 32]),
        );
        assert!(!other_secret.verifies_member_tag(GROUP, PURPOSE, b"download", &tag));
        assert!(!current.verifies_member_tag(
            GroupId::from_bytes([0x12; 32]),
            PURPOSE,
            b"download",
            &tag
        ));
        assert!(!current.verifies_member_tag(GROUP, OTHER, b"download", &tag));
        assert!(!current.verifies_member_tag(GROUP, PURPOSE, b"downloaD", &tag));
        let key = vor_keys::derive_secret::<32>(
            &[0x5a; 32],
            DeriveDomain::ExtensionMemberMac,
            &[GROUP.as_bytes(), b"test.v1"],
        );
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_slice()).unwrap();
        mac.update(&HashDomain::ExtensionMemberMac.frame(&[
            GROUP.as_bytes(),
            b"test.v1",
            b"download",
        ]));
        assert_eq!(
            tag.as_bytes(),
            &<[u8; 32]>::from(mac.finalize().into_bytes())
        );
    }

    /// The carry is ChaCha20-Poly1305 of `g ‖ S_g` under the exporter key,
    /// with a zero nonce and the framed vault, join epoch and joiner as
    /// associated data, checked against an independent implementation.
    #[test]
    fn a_carry_matches_its_known_answer_and_opens_to_its_generation() {
        let joiner = joiner();
        let binding = binding(GROUP, 9, joiner);
        let mut associated = Vec::new();
        let fields: [&[u8]; 4] = [
            b"vor.onion.carry.v1",
            GROUP.as_bytes(),
            &9u64.to_be_bytes(),
            joiner.as_bytes(),
        ];
        for field in fields {
            associated.extend_from_slice(&(field.len() as u64).to_be_bytes());
            associated.extend_from_slice(field);
        }
        assert_eq!(binding.associated_data().as_slice(), associated);
        let carried = binding.seal(&KEY, &generation(6)).unwrap();
        assert_eq!(
            hex::encode(carried.as_bytes()),
            include_str!("../tests/vectors/onion_carry.txt").trim()
        );
        let opened = binding.open(&KEY, &carried).unwrap();
        assert_eq!(opened.epoch(), EpochId::new(6));
        assert_eq!(*opened.secret().to_bytes(), [0x5a; 32]);
    }

    #[test]
    fn a_carry_for_another_vault_epoch_or_joiner_does_not_open() {
        let carried = binding(GROUP, 9, joiner())
            .seal(&KEY, &generation(6))
            .unwrap();
        for other in [
            binding(GroupId::from_bytes([0x12; 32]), 9, joiner()),
            binding(GROUP, 10, joiner()),
            binding(GROUP, 9, vor_test_fixtures::clock::fixture_device(8)),
        ] {
            assert!(matches!(
                other.open(&KEY, &carried),
                Err(CryptoError::InvalidCarriedGeneration)
            ));
        }
        assert!(binding(GROUP, 9, joiner())
            .open(&[0x43; 32], &carried)
            .is_err());
    }

    #[test]
    fn a_tampered_carry_does_not_open() {
        let carried = binding(GROUP, 9, joiner())
            .seal(&KEY, &generation(6))
            .unwrap();
        for index in 0..CARRIED_GENERATION_BYTES {
            let mut bytes = *carried.as_bytes();
            bytes[index] ^= 1;
            assert!(matches!(
                binding(GROUP, 9, joiner()).open(&KEY, &CarriedGeneration(Box::new(bytes))),
                Err(CryptoError::InvalidCarriedGeneration)
            ));
        }
    }

    /// A generation that starts after the join epoch is neither sealed nor
    /// accepted, even when the carry itself authenticates.
    #[test]
    fn a_generation_after_the_join_epoch_is_refused() {
        assert!(matches!(
            binding(GROUP, 9, joiner()).seal(&KEY, &generation(10)),
            Err(CryptoError::InvalidCarriedGeneration)
        ));
        let later = binding(GROUP, 10, joiner())
            .seal(&KEY, &generation(10))
            .unwrap();
        assert!(binding(GROUP, 10, joiner()).open(&KEY, &later).is_ok());
        let mut forged = [0; CARRIED_GENERATION_BYTES];
        let (body, tag_out) = forged.split_at_mut(CARRY_PLAINTEXT_BYTES);
        body[..8].copy_from_slice(&10u64.to_be_bytes());
        body[8..].copy_from_slice(&[0x5a; 32]);
        let associated = binding(GROUP, 9, joiner()).associated_data();
        let tag = ChaCha20Poly1305::new((&KEY).into())
            .encrypt_inout_detached(&carry_nonce(), associated.as_slice(), body.into())
            .unwrap();
        tag_out.copy_from_slice(&tag);
        assert!(matches!(
            binding(GROUP, 9, joiner()).open(&KEY, &CarriedGeneration(Box::new(forged))),
            Err(CryptoError::InvalidCarriedGeneration)
        ));
    }
}
