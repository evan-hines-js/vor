//! Signatures for extensions layered on the KV store. Every statement is bound
//! to one extension purpose and one vault, so a signature made for an
//! extension never verifies as any other protocol message, purpose, or vault.
//! Current membership is checked separately at each use.
use crate::{CryptoError, GroupSession};
use vor_ids::{
    sign,
    sign::{SignDomain, Statement},
};
use vor_ids::{DeviceKey, GroupId};

use vor_keys::ExtensionPurpose;

fn statement(group: GroupId, purpose: ExtensionPurpose, message: &[u8]) -> Statement {
    Statement::new(
        SignDomain::Extension,
        &[&group.to_bytes(), purpose.name().as_bytes(), message],
    )
}

impl GroupSession {
    /// Sign `message` for extension `purpose` with this device's MLS signature key.
    ///
    /// # Errors
    /// Propagates failure to identify this device, or returns
    /// [`CryptoError::InvalidExtensionSignature`] if signing fails.
    pub fn sign_extension(
        &self,
        purpose: ExtensionPurpose,
        message: &[u8],
    ) -> Result<vor_ids::Signature, CryptoError> {
        self.device_id()?;
        sign::sign(
            &self.identity,
            &statement(self.group_id(), purpose, message),
        )
        .map_err(|_| CryptoError::InvalidExtensionSignature)
    }
}

/// Whether `device` signed `message` for extension `purpose` in vault `group`.
///
/// # Errors
/// Returns [`CryptoError::InvalidExtensionSignature`] unless the signature
/// verifies for this device, vault, purpose, and exact message.
pub fn verify_extension_signature(
    group: GroupId,
    purpose: ExtensionPurpose,
    device: DeviceKey,
    message: &[u8],
    signature: &vor_ids::Signature,
) -> Result<sign::Verified<sign::SignedStatement>, CryptoError> {
    sign::Verified::try_from((
        sign::SignedStatement::new(statement(group, purpose, message), *signature),
        &device,
    ))
    .map_err(|_| CryptoError::InvalidExtensionSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    fn identity(group: GroupId, label: &str) -> Identity {
        Identity::for_vault(
            vor_test_fixtures::test_master_key(),
            group,
            crate::provider::seeded(4401, label),
        )
        .unwrap()
    }

    #[test]
    fn a_signature_verifies_only_for_its_device_purpose_vault_and_message() {
        let group = GroupId::from_bytes([4; 32]);
        let session = GroupSession::create(
            identity(group, "session"),
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap();
        let other = GroupSession::create(
            identity(group, "other"),
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap();
        let device = session.device_id().unwrap();
        let signature = session
            .sign_extension(vor_keys::extension_purpose!("files.v1"), b"request")
            .unwrap();
        assert!(verify_extension_signature(
            group,
            vor_keys::extension_purpose!("files.v1"),
            device,
            b"request",
            &signature
        )
        .is_ok());
        for (group, purpose, device, message) in [
            (
                GroupId::from_bytes([5; 32]),
                "files.v1",
                device,
                &b"request"[..],
            ),
            (group, "files.v2", device, b"request"),
            (group, "files.v1", other.device_id().unwrap(), b"request"),
            (group, "files.v1", device, b"requesT"),
            (
                group,
                "files.v1",
                vor_test_fixtures::clock::fixture_device(0),
                b"request",
            ),
        ] {
            assert!(verify_extension_signature(
                group,
                ExtensionPurpose::parse(purpose).expect("purpose"),
                device,
                message,
                &signature
            )
            .is_err());
        }
    }

    #[test]
    fn purpose_and_message_boundaries_cannot_be_shifted() {
        let group = GroupId::from_bytes([4; 32]);
        let session = GroupSession::create(
            identity(group, "session"),
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap();
        let device = session.device_id().unwrap();
        let signature = session
            .sign_extension(vor_keys::extension_purpose!("files"), b".v1")
            .unwrap();
        assert!(verify_extension_signature(
            group,
            vor_keys::extension_purpose!("files.v1"),
            device,
            b"",
            &signature
        )
        .is_err());
    }
}
