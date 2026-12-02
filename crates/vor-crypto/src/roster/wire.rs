//! Bounded policy evidence. Decoding validates structure and grants only;
//! the commit's attestation and approval policy authenticate the transition.
use super::{CryptoError, DeviceKey, EpochId, GroupId, LeafIndex, Roster, TransportKeys};

const FORMAT: u8 = 1;
const MAX_ROSTER_BYTES: usize = 256 * 1024;

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], CryptoError> {
    let (value, rest) = input
        .split_first_chunk::<N>()
        .ok_or(CryptoError::InvalidPermissions)?;
    *input = rest;
    Ok(*value)
}

impl Roster {
    pub(crate) fn encode_policy(&self) -> Vec<u8> {
        let mut bytes = vec![FORMAT];
        bytes.extend(self.epoch.get().to_be_bytes());
        bytes.extend(
            u16::try_from(self.members.len())
                .expect("a roster contains at most MAX_MEMBERS")
                .to_be_bytes(),
        );
        for (leaf, member) in &self.members {
            bytes.extend(leaf.get().to_be_bytes());
            bytes.extend(member.device.as_bytes());
            bytes.extend(member.keys.credential());
        }
        bytes.extend(self.permissions().encode());
        bytes
    }

    pub(crate) fn decode_policy(mut bytes: &[u8], group: GroupId) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_ROSTER_BYTES || take::<1>(&mut bytes)? != [FORMAT] {
            return Err(CryptoError::InvalidPermissions);
        }
        let epoch = EpochId::new(u64::from_be_bytes(take(&mut bytes)?));
        let count = usize::from(u16::from_be_bytes(take(&mut bytes)?));
        if count == 0 || count > crate::MAX_MEMBERS {
            return Err(CryptoError::InvalidPermissions);
        }
        let mut members = Vec::with_capacity(count);
        let mut previous = None;
        for _ in 0..count {
            let leaf = LeafIndex::new(u32::from_be_bytes(take(&mut bytes)?));
            if previous.is_some_and(|previous| previous >= leaf) {
                return Err(CryptoError::InvalidPermissions);
            }
            previous = Some(leaf);
            let device = DeviceKey::from_bytes(&take(&mut bytes)?)
                .map_err(|_| CryptoError::InvalidDeviceIdentity)?;
            let keys = TransportKeys::from_credential(
                &take::<{ crate::device::CREDENTIAL_BYTES }>(&mut bytes)?,
            )?;
            members.push((leaf, device, keys));
        }
        Self::checked(epoch, members, bytes, group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_rosters_are_bounded_scoped_and_fully_consumed() {
        let master = vor_test_fixtures::test_master_key();
        let group = GroupId::from_bytes([0x7B; 32]);
        let session = crate::GroupSession::create(
            crate::Identity::for_vault(master, group, crate::provider::seeded(719, "roster"))
                .unwrap(),
            master.authority_root(),
        )
        .unwrap();
        let encoded = session.roster().encode_policy();
        let decoded = Roster::decode_policy(&encoded, group).unwrap();
        assert!(decoded == *session.roster());
        assert_eq!(decoded.encode_policy(), encoded);
        assert!(Roster::decode_policy(&encoded, GroupId::from_bytes([0x7C; 32])).is_err());
        for length in [0, 1, 9, 10, encoded.len() - 1] {
            assert!(Roster::decode_policy(&encoded[..length], group).is_err());
        }
        for count in [0u16, 161, u16::MAX] {
            let mut malformed = encoded.clone();
            malformed[9..11].copy_from_slice(&count.to_be_bytes());
            assert!(Roster::decode_policy(&malformed, group).is_err());
        }
        let mut trailing = encoded;
        trailing.push(0);
        assert!(Roster::decode_policy(&trailing, group).is_err());
        assert!(Roster::decode_policy(&vec![0; MAX_ROSTER_BYTES + 1], group).is_err());
    }
}
