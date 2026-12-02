//! A QR/paste invitation is a bearer capability. Wire requests carry a MAC bound
//! to one signed device request, never the reusable capability secret itself.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::device::Contact;
use crate::noise::{InvitationPsk, NoisePublic};
use crate::{CryptoError, GroupSession, Identity, Provider};
use borsh::{BorshDeserialize, BorshSerialize};
use std::time::Duration;
use vor_core::UnixSeconds;
use vor_ids::OnionAddress;
use vor_ids::Signature;
use vor_ids::{
    sign,
    sign::{HashDomain, SignDomain, Statement},
};
use vor_ids::{DeviceKey, GroupId};
use zeroize::Zeroizing;

/// Bound before parsing; a complete invitation is well under this.
const MAX_ENCODED_BYTES: usize = 1024;
/// An unused invitation can be redeemed for one day after it is made.
pub const INVITATION_LIFETIME_SECONDS: u64 = 24 * 3600;
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize,
)]
pub struct InvitationId([u8; 32]);

impl InvitationId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct InvitationProof {
    id: InvitationId,
    tag: [u8; 32],
}
impl InvitationProof {
    #[must_use]
    pub fn id(&self) -> InvitationId {
        self.id
    }
}

/// A one-use bearer capability to request access, signed by the vault's
/// committer.
/// It is shared as a typed JSON document (pasted or in a QR code).
pub struct Invitation {
    body: InvitationBody,
    signature: Signature,
}
/// The committer the invitation names: its device, the invitation's own
/// address, and the committer's Noise key.
#[derive(Clone, Copy)]
struct Issuer {
    device: DeviceKey,
    address: OnionAddress,
    noise: NoisePublic,
}

impl Issuer {
    /// `device ‖ address ‖ noise`.
    fn encode(&self) -> [u8; 96] {
        let mut bytes = [0; 96];
        bytes[..32].copy_from_slice(self.device.as_bytes());
        bytes[32..64].copy_from_slice(self.address.key());
        bytes[64..].copy_from_slice(self.noise.as_bytes());
        bytes
    }
}

struct InvitationBody {
    group: GroupId,
    issuer: Issuer,
    secret: Zeroizing<[u8; 32]>,
    expires_at: UnixSeconds,
}
impl InvitationBody {
    fn statement(&self) -> Statement {
        Statement::new(
            SignDomain::Invitation,
            &[
                &self.group.to_bytes(),
                &self.issuer.encode(),
                self.secret.as_ref(),
                &self.expires_at.as_secs().to_le_bytes(),
            ],
        )
    }
}
impl sign::Message for Invitation {
    fn statement(&self) -> Statement {
        self.body.statement()
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
}
impl std::fmt::Debug for Invitation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Invitation([REDACTED])")
    }
}

/// The one `type` an invitation document carries.
#[derive(serde::Serialize, serde::Deserialize)]
enum InvitationTag {
    #[serde(rename = "vor.invite.v2")]
    Invite,
}

#[derive(serde::Serialize, serde::Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Wire {
    #[serde(rename = "type")]
    #[zeroize(skip)]
    kind: InvitationTag,
    vault: String,
    committer: String,
    onion: String,
    noise: String,
    secret: String,
    #[zeroize(skip)]
    expires: UnixSeconds,
    signature: String,
}

fn hex_array<const N: usize>(text: &str) -> Result<[u8; N], CryptoError> {
    vor_ids::hex_id::decode_array(text).map_err(|_| CryptoError::InvalidAccessRequest)
}

impl Invitation {
    fn new(
        group: GroupId,
        identity: &Identity,
        issuer: Issuer,
        provider: &Provider,
    ) -> Result<Self, CryptoError> {
        let secret = Zeroizing::new(provider.random_array()?);
        let expires_at = provider
            .unix_seconds()?
            .checked_add(Duration::from_secs(INVITATION_LIFETIME_SECONDS))
            .ok_or(CryptoError::TimeUnavailable)?;
        let body = InvitationBody {
            group,
            issuer,
            secret,
            expires_at,
        };
        let signature = sign::sign(identity, &body.statement())
            .map_err(|_| CryptoError::InvalidAccessRequest)?;
        Ok(Self { body, signature })
    }
    #[must_use]
    pub fn expires_at(&self) -> UnixSeconds {
        self.body.expires_at
    }
    #[must_use]
    pub fn is_expired(&self, now: UnixSeconds) -> bool {
        now >= self.body.expires_at
    }
    #[must_use]
    pub fn group(&self) -> GroupId {
        self.body.group
    }
    /// How to reach the committer that issued the invitation: its device,
    /// the invitation's address and its Noise key, as it signed them, with
    /// this invitation's pre-shared key.
    #[must_use]
    pub fn committer(&self) -> Contact {
        let issuer = self.body.issuer;
        Contact::invitation(issuer.device, issuer.address, issuer.noise, self.psk())
    }
    /// The pre-shared key of every first message to this invitation's
    /// address: HKDF of the invitation's secret, bound to its id, so only
    /// the committer and the invitation's holders derive it.
    #[must_use]
    pub fn psk(&self) -> InvitationPsk {
        let psk = vor_keys::derive_secret::<32>(
            self.body.secret.as_ref(),
            vor_ids::sign::DeriveDomain::InvitationPsk,
            &[self.id().as_bytes()],
        );
        InvitationPsk::from_bytes(&psk)
    }
    #[must_use]
    pub fn id(&self) -> InvitationId {
        InvitationId(HashDomain::InvitationId.digest(&[self.body.statement().as_bytes()]))
    }
    /// Display only on explicit share. Never log or place in a public web URL.
    ///
    /// # Errors
    /// Returns `InvitationEncoding` if JSON serialization or UTF-8 conversion fails.
    pub fn encode(&self) -> Result<Zeroizing<String>, CryptoError> {
        let wire = Wire {
            kind: InvitationTag::Invite,
            vault: vor_ids::hex_id::encode(&self.body.group),
            committer: vor_ids::hex_id::encode(&self.body.issuer.device),
            onion: self.body.issuer.address.to_string(),
            noise: vor_ids::hex_id::encode_bytes(self.body.issuer.noise.as_bytes()),
            secret: vor_ids::hex_id::encode_bytes(self.body.secret.as_slice()),
            expires: self.body.expires_at,
            signature: vor_ids::hex_id::encode_bytes(self.signature.as_bytes()),
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_ENCODED_BYTES));
        serde_json::to_writer(&mut *bytes, &wire).map_err(|_| CryptoError::InvitationEncoding)?;
        String::from_utf8(std::mem::take(&mut *bytes))
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::InvitationEncoding)
    }
    /// One strict decoder for QR scans and pasted text; bounded before parsing.
    ///
    /// # Errors
    /// Returns `InvalidAccessRequest` for oversized or malformed text, invalid
    /// identifiers, or an invalid issuer signature; `InvalidTransportKeys`
    /// for an invalid Noise key. Expiry is checked when the invitation is used.
    pub fn decode(text: &str) -> Result<Self, CryptoError> {
        if text.len() > MAX_ENCODED_BYTES {
            return Err(CryptoError::InvalidAccessRequest);
        }
        let wire: Wire =
            serde_json::from_str(text.trim()).map_err(|_| CryptoError::InvalidAccessRequest)?;
        let group = GroupId::from_bytes(hex_array(&wire.vault)?);
        let issuer = Issuer {
            device: DeviceKey::from_bytes(&hex_array(&wire.committer)?)
                .map_err(|_| CryptoError::InvalidAccessRequest)?,
            address: wire
                .onion
                .parse()
                .map_err(|_| CryptoError::InvalidAccessRequest)?,
            noise: NoisePublic::try_from(hex_array(&wire.noise)?)
                .map_err(|_| CryptoError::InvalidTransportKeys)?,
        };
        let mut secret = Zeroizing::new([0; 32]);
        vor_ids::hex_id::decode_into(&wire.secret, &mut secret)
            .map_err(|_| CryptoError::InvalidAccessRequest)?;
        let signature = Signature::from_bytes(hex_array(&wire.signature)?);
        let invitation = Self {
            body: InvitationBody {
                group,
                issuer,
                secret,
                expires_at: wire.expires,
            },
            signature,
        };
        sign::Verified::try_from((&invitation, &issuer.device))
            .map_err(|_| CryptoError::InvalidAccessRequest)?;
        Ok(invitation)
    }
    /// What a request's proof binds: this invitation, the vault, the
    /// request and its key package.
    fn proof_parts<'a>(
        id: &'a InvitationId,
        group: &'a [u8; 32],
        request: &'a super::AccessRequestId,
        package: &'a [u8],
    ) -> [&'a [u8]; 4] {
        [id.as_bytes(), group, request.as_bytes(), package]
    }
    pub(super) fn authorize(
        &self,
        group: GroupId,
        request: super::AccessRequestId,
        package: &[u8],
    ) -> InvitationProof {
        InvitationProof {
            id: self.id(),
            tag: *HashDomain::InvitationRequest.mac(
                self.body.secret.as_ref(),
                &Self::proof_parts(&self.id(), group.as_bytes(), &request, package),
            ),
        }
    }
    /// Whether `request` proves it holds this invitation. How long an
    /// invitation may be redeemed is the committer's lifecycle, not the proof's.
    pub(super) fn check_proof(
        &self,
        request: &super::SignedAccessRequest,
    ) -> Result<(), CryptoError> {
        let proof = &request.body.invitation;
        if self.body.group != request.body.group || proof.id != self.id() {
            return Err(CryptoError::InvalidAccessRequest);
        }
        let parts = Self::proof_parts(
            &proof.id,
            request.body.group.as_bytes(),
            &request.body.id,
            &request.body.key_package,
        );
        if HashDomain::InvitationRequest.verify_mac(self.body.secret.as_ref(), &parts, &proof.tag) {
            Ok(())
        } else {
            Err(CryptoError::InvalidAccessRequest)
        }
    }
}

impl<S: std::borrow::Borrow<GroupSession>> crate::Committer<S> {
    /// An invitation naming `address`, the invitation's own address, and this
    /// device's Noise key from its credential.
    ///
    /// # Errors
    /// Propagates local-device lookup, entropy, and clock errors, including
    /// expiry overflow. Returns `InvalidAccessRequest` if signing fails.
    pub fn create_invitation(&self, address: OnionAddress) -> Result<Invitation, CryptoError> {
        let issuer = Issuer {
            device: self.session().device_id()?,
            address,
            noise: self.session().identity.keys.noise(),
        };
        Invitation::new(
            self.session().group_id(),
            &self.session().identity,
            issuer,
            self.session().provider(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The encoding is written into one buffer reserved at the largest
    /// invitation, so it never grows and frees a partial copy.
    #[test]
    fn the_encoding_is_written_into_one_buffer_reserved_up_front() {
        let identity = crate::Identity::for_vault(
            vor_test_fixtures::test_master_key(),
            GroupId::from_bytes([3; 32]),
            crate::provider::seeded(3, "invitation"),
        )
        .unwrap();
        let owner = crate::GroupSession::create(
            identity,
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap();
        let invitation = owner
            .as_committer()
            .unwrap()
            .create_invitation(vor_test_fixtures::onion_address(1))
            .unwrap();
        let encoded = invitation.encode().unwrap();
        assert!(encoded.len() <= MAX_ENCODED_BYTES);
        assert_eq!(encoded.capacity(), MAX_ENCODED_BYTES);
        assert_eq!(Invitation::decode(&encoded).unwrap().id(), invitation.id());
    }

    fn invitation(group: u8) -> Invitation {
        let identity = crate::Identity::for_vault(
            vor_test_fixtures::test_master_key(),
            GroupId::from_bytes([group; 32]),
            crate::provider::seeded(u64::from(group), "invitation"),
        )
        .unwrap();
        crate::GroupSession::create(
            identity,
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .unwrap()
        .as_committer()
        .unwrap()
        .create_invitation(vor_test_fixtures::onion_address(1))
        .unwrap()
    }

    /// An invitation carries no ML-KEM key, so it still fits the QR code the
    /// app shows at error-correction level Q.
    #[test]
    fn an_invitation_renders_as_a_qr_code_at_level_q() {
        let encoded = invitation(4).encode().unwrap();
        let code =
            qrcode::QrCode::with_error_correction_level(encoded.as_bytes(), qrcode::EcLevel::Q)
                .unwrap();
        assert!(code.width() <= 4 * 25 + 17, "{} modules", code.width());
    }

    /// The committer and a holder derive the same pre-shared key from the invitation,
    /// bound to that invitation: a decoded copy keys the same, another
    /// invitation does not.
    #[test]
    fn the_pre_shared_key_is_the_invitations_own() {
        let first = invitation(5);
        let decoded = Invitation::decode(&first.encode().unwrap()).unwrap();
        assert_eq!(decoded.psk(), first.psk());
        assert_eq!(decoded.committer(), first.committer());
        assert_ne!(invitation(6).psk(), first.psk());
        let expected = vor_keys::derive_secret::<32>(
            first.body.secret.as_ref(),
            vor_ids::sign::DeriveDomain::InvitationPsk,
            &[first.id().as_bytes()],
        );
        assert_eq!(first.psk().as_bytes(), &*expected);
    }
}
