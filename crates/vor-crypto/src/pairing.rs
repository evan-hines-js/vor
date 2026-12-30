//! A request proves possession of the joining device's MLS signing key. Verifying
//! it does not grant membership: explicit or one-time-invite approval is separate.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
mod code;
mod invitation;
pub use code::{write_spoken, JoinCode};
pub use invitation::{Invitation, InvitationId, InvitationProof, INVITATION_LIFETIME_SECONDS};

use crate::{CryptoError, GroupSession, Identity, Provider};
use borsh::{BorshDeserialize, BorshSerialize};
use openmls::prelude::{KeyPackage, MlsMessageBodyIn, MlsMessageIn, ProtocolVersion};
use openmls_traits::OpenMlsProvider as _;
use tls_codec::Deserialize;
use vor_core::{EpochId, UnixSeconds};
use vor_ids::Signature;
use vor_ids::{
    sign,
    sign::{HashDomain, SignDomain, Statement},
};
use vor_ids::{DeviceKey, GroupId};

pub const MAX_KEY_PACKAGE_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BYTES: usize = MAX_KEY_PACKAGE_BYTES + 197;

#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, BorshSerialize, BorshDeserialize,
)]
pub struct AccessRequestId([u8; 32]);

impl AccessRequestId {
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

/// The digest of one exact signed access request, which the owner's grant
/// names so it answers only that request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub struct RequestDigest([u8; 32]);

#[derive(Clone, BorshSerialize)]
pub struct SignedAccessRequest {
    body: RequestBody,
    signature: Signature,
}
#[derive(Clone, BorshSerialize)]
struct RequestBody {
    group: GroupId,
    id: AccessRequestId,
    key_package: Vec<u8>,
    invitation: InvitationProof,
}
impl RequestBody {
    fn statement(&self) -> Statement {
        Statement::new(
            SignDomain::AccessRequest,
            &[
                &self.group.to_bytes(),
                &self.id.0,
                &self.key_package,
                &vor_ids::encoding::borsh(&self.invitation),
            ],
        )
    }
}
impl sign::Message for SignedAccessRequest {
    fn statement(&self) -> Statement {
        self.body.statement()
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
}

/// A request verified against the invitation it redeems: the joining device
/// signed it, its key package is valid, and it proves the invitation's
/// secret. Evidence, not authorization; only `verify_access_request` makes
/// one, against the vault as it stands, whose latest removal entered
/// `removed_since`.
pub struct VerifiedAccessRequest {
    group: GroupId,
    id: AccessRequestId,
    device: DeviceKey,
    invitation: InvitationId,
    code: JoinCode,
    removed_since: EpochId,
    keys: vor_core::keys::KeyChain,
    pub(crate) package: KeyPackage,
    request: sign::Verified<SignedAccessRequest>,
}
impl VerifiedAccessRequest {
    /// The epoch the vault's latest removal entered when this request was
    /// verified: the one an admission of it names.
    #[must_use]
    pub fn removed_since(&self) -> EpochId {
        self.removed_since
    }
    /// The chain of the vault's data keys when this request was verified:
    /// the keys an admission of it grants.
    #[must_use]
    pub fn keys(&self) -> vor_core::keys::KeyChain {
        self.keys
    }
    /// The transport keys the request's key package carries: what the
    /// authority wraps the vault's data keys to.
    ///
    /// # Errors
    /// Propagates credential decoding errors for invalid transport keys.
    pub fn transport_keys(&self) -> Result<crate::device::TransportKeys, CryptoError> {
        crate::decode_credential(self.package.leaf_node().credential())
    }
    #[must_use]
    pub fn request(&self) -> &sign::Verified<SignedAccessRequest> {
        &self.request
    }
    /// The vault the request asks to join.
    #[must_use]
    pub fn group(&self) -> GroupId {
        self.group
    }
    #[must_use]
    pub fn id(&self) -> AccessRequestId {
        self.id
    }
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.device
    }
    /// The invitation the request was verified against.
    #[must_use]
    pub fn invitation(&self) -> InvitationId {
        self.invitation
    }
    /// The code the joining device shows for this request.
    #[must_use]
    pub fn join_code(&self) -> JoinCode {
        self.code
    }
}

impl SignedAccessRequest {
    /// Every request is bound to the invitation that admits it.
    fn bound(identity: &Identity, invitation: &Invitation) -> Result<Self, CryptoError> {
        let group = invitation.group();
        let id = AccessRequestId::from_bytes(identity.provider.random_array()?);
        let key_package = identity.key_package()?;
        if key_package.len() > MAX_KEY_PACKAGE_BYTES {
            return Err(CryptoError::InvalidAccessRequest);
        }
        let proof = invitation.authorize(group, id, &key_package);
        let body = RequestBody {
            group,
            id,
            key_package,
            invitation: proof,
        };
        let signature = sign::sign(identity, &body.statement())
            .map_err(|_| CryptoError::InvalidAccessRequest)?;
        Ok(Self { body, signature })
    }
    #[must_use]
    pub fn invitation(&self) -> &InvitationProof {
        &self.body.invitation
    }
    /// The digest of this exact request, which the grant answering it names.
    #[must_use]
    pub fn digest(&self) -> RequestDigest {
        RequestDigest(HashDomain::AccessRequestDigest.digest(&[&self.encode()]))
    }
    fn verify_signature(&self, device: &DeviceKey) -> Result<sign::Verified<&Self>, CryptoError> {
        sign::Verified::try_from((self, device)).map_err(|_| CryptoError::InvalidAccessRequest)
    }
    /// The vault this request asks to join.
    pub(crate) fn group(&self) -> GroupId {
        self.body.group
    }
    /// The key package this request carries, valid, and the request under
    /// the signature of the device that key package names.
    pub(crate) fn authenticate(
        &self,
        provider: &Provider,
    ) -> Result<(KeyPackage, sign::Verified<&Self>), CryptoError> {
        let package = validate_key_package(&self.body.key_package, provider)?;
        crate::decode_credential(package.leaf_node().credential())?;
        let device = DeviceKey::try_from(package.leaf_node().signature_key().as_slice())
            .map_err(|_| CryptoError::InvalidAccessRequest)?;
        let authenticated = self.verify_signature(&device)?;
        Ok((package, authenticated))
    }
    #[must_use]
    pub fn id(&self) -> AccessRequestId {
        self.body.id
    }
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }
    /// Decode the structure of an access request; authentication is separate.
    ///
    /// # Errors
    /// Returns `InvalidAccessRequest` for oversized or malformed framing,
    /// including trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(CryptoError::InvalidAccessRequest);
        }
        borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidAccessRequest)
    }
}

impl std::fmt::Debug for SignedAccessRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SignedAccessRequest([REDACTED])")
    }
}
impl BorshDeserialize for SignedAccessRequest {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let group = GroupId::deserialize_reader(reader)?;
        let id = AccessRequestId::deserialize_reader(reader)?;
        let length = usize::try_from(u32::deserialize_reader(reader)?).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid key package size")
        })?;
        if length == 0 || length > MAX_KEY_PACKAGE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid key package size",
            ));
        }
        let mut key_package = vec![0; length];
        reader.read_exact(&mut key_package)?;
        let invitation = InvitationProof::deserialize_reader(reader)?;
        let signature = Signature::deserialize_reader(reader)?;
        Ok(Self {
            body: RequestBody {
                group,
                id,
                key_package,
                invitation,
            },
            signature,
        })
    }
}

/// One bounded, exact TLS parser shared by queued membership and pairing.
pub(crate) fn validate_key_package(
    bytes: &[u8],
    provider: &Provider,
) -> Result<KeyPackage, CryptoError> {
    if bytes.is_empty() || bytes.len() > MAX_KEY_PACKAGE_BYTES {
        return Err(CryptoError::ExpectedKeyPackage);
    }
    let mut input = bytes;
    let message = MlsMessageIn::tls_deserialize(&mut input)
        .map_err(|e| CryptoError::TlsCodec(format!("deserialize key package: {e:?}")))?;
    if !input.is_empty() {
        return Err(CryptoError::ExpectedKeyPackage);
    }
    let MlsMessageBodyIn::KeyPackage(package) = message.extract() else {
        return Err(CryptoError::ExpectedKeyPackage);
    };
    package
        .validate_with_lifetime_policy(
            provider.crypto(),
            ProtocolVersion::Mls10,
            provider.lifetimes()?,
        )
        .map_err(|e| CryptoError::OpenMls(format!("validate key package: {e:?}")))
}

impl GroupSession {
    /// The one check of an access request: against `invitation`, which
    /// this vault's committer signed, and the joining device's own
    /// signature and key package.
    ///
    /// # Errors
    /// Returns `InvalidAccessRequest` for a wrong vault or committer, an invalid
    /// invitation proof, or an invalid request signature. Propagates local-device
    /// lookup, key-package validation, and credential decoding errors.
    pub fn verify_access_request(
        &self,
        request: &SignedAccessRequest,
        invitation: &Invitation,
    ) -> Result<VerifiedAccessRequest, CryptoError> {
        self.device_id()?;
        if request.body.group != self.group_id()
            || invitation.group() != self.group_id()
            || invitation.committer().device() != self.committer()
        {
            return Err(CryptoError::InvalidAccessRequest);
        }
        invitation.check_proof(request)?;
        let (package, authenticated) = request.authenticate(self.provider())?;
        let device = authenticated.signer();
        Ok(VerifiedAccessRequest {
            group: authenticated.body.group,
            id: authenticated.body.id,
            device,
            invitation: invitation.id(),
            code: JoinCode::derive(&invitation.committer().identity(), request),
            removed_since: self.roster().removed_since(),
            keys: self.data_chain(),
            package,

            request: authenticated.into_owned(),
        })
    }
}

/// Admission state is derived from the durable membership queue and receipt.
/// A recorded request waits until the owner verifies its join code. Approval
/// is queued atomically with that verification; no separate approval flag
/// can disagree with the membership transaction.
#[derive(Clone, Debug)]
pub enum AccessRequestState {
    /// Held by its invitation until the owner verifies its join code.
    AwaitingVerification(SignedAccessRequest),
    ApprovedQueued(SignedAccessRequest),
    Granted {
        request: SignedAccessRequest,
        transition: Box<crate::membership::MembershipTransition>,
    },
}
impl AccessRequestState {
    #[must_use]
    pub fn request(&self) -> &SignedAccessRequest {
        match self {
            Self::AwaitingVerification(request)
            | Self::ApprovedQueued(request)
            | Self::Granted { request, .. } => request,
        }
    }
}

// Reserve framing headroom; the grant itself adds 228 bytes around Welcome:
// 172 of ids, epoch, length and signature, and the 56-byte carried generation.
pub const MAX_ACCESS_GRANT_BYTES: usize = crate::noise::MAX_TRANSPORT_FRAME_BYTES - 256;
pub const MAX_WELCOME_BYTES: usize =
    MAX_ACCESS_GRANT_BYTES - 172 - crate::addresses::CARRIED_GENERATION_BYTES;

/// Signed approval for one exact request and Welcome, with the address
/// generation current at the join epoch carried for the joiner. Construction
/// is private; decoding supplies structure, and `JoinAttempt::accept`
/// supplies authentication.
#[derive(Clone, BorshSerialize)]
pub struct SignedAccessGrant {
    body: GrantBody,
    signature: Signature,
}
#[derive(Clone, BorshSerialize)]
struct GrantBody {
    group: GroupId,
    request: AccessRequestId,
    request_hash: RequestDigest,
    epoch: vor_core::EpochId,
    welcome: crate::Welcome,
    carry: crate::addresses::CarriedGeneration,
}
impl GrantBody {
    fn statement(&self) -> Statement {
        Statement::new(
            SignDomain::AccessGrant,
            &[
                &self.group.to_bytes(),
                &self.request.0,
                &self.request_hash.0,
                &self.epoch.get().to_le_bytes(),
                self.welcome.as_bytes(),
                self.carry.as_bytes(),
            ],
        )
    }
}
impl sign::Message for SignedAccessGrant {
    fn statement(&self) -> Statement {
        self.body.statement()
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccessGrantId([u8; 32]);

impl AccessGrantId {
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

impl SignedAccessGrant {
    #[must_use]
    pub fn id(&self) -> AccessGrantId {
        AccessGrantId::from_bytes(HashDomain::AccessGrantId.digest(&[&self.encode()]))
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        vor_ids::encoding::borsh(self)
    }
    /// Decode the structure of an access grant; authentication is separate.
    ///
    /// # Errors
    /// Returns `InvalidAccessGrant` for oversized or malformed framing,
    /// including trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() > MAX_ACCESS_GRANT_BYTES {
            return Err(CryptoError::InvalidAccessGrant);
        }
        borsh::from_slice(bytes).map_err(|_| CryptoError::InvalidAccessGrant)
    }
}
impl BorshDeserialize for SignedAccessGrant {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let group = BorshDeserialize::deserialize_reader(reader)?;
        let request = BorshDeserialize::deserialize_reader(reader)?;
        let request_hash = BorshDeserialize::deserialize_reader(reader)?;
        let epoch = BorshDeserialize::deserialize_reader(reader)?;
        let welcome = BorshDeserialize::deserialize_reader(reader)?;
        let carry = BorshDeserialize::deserialize_reader(reader)?;
        let signature = BorshDeserialize::deserialize_reader(reader)?;
        Ok(Self {
            body: GrantBody {
                group,
                request,
                request_hash,
                epoch,
                welcome,
                carry,
            },
            signature,
        })
    }
}

/// A local dispatch preference, never sent as part of the invitation proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatchWindow(u32);
impl DispatchWindow {
    pub const IMMEDIATE: Self = Self(0);
    /// A dispatch window of at most one day.
    ///
    /// # Errors
    /// Returns `InvalidAccessRequest` if the window exceeds one day.
    pub fn within_seconds(seconds: u32) -> Result<Self, CryptoError> {
        if seconds > 86_400 {
            return Err(CryptoError::InvalidAccessRequest);
        }
        Ok(Self(seconds))
    }
    fn sample(
        self,
        provider: &Provider,
        expires_at: UnixSeconds,
    ) -> Result<UnixSeconds, CryptoError> {
        let now = provider.unix_seconds()?;
        let end = now
            .checked_add(std::time::Duration::from_secs(u64::from(self.0)))
            .ok_or(CryptoError::TimeUnavailable)?;
        if now >= expires_at || end > expires_at {
            return Err(CryptoError::InvalidAccessRequest);
        }
        let Some(last) = u64::from(self.0).checked_sub(1) else {
            return Ok(now);
        };
        crate::provider::JitterWindow::between_seconds(0, last)?.due_at(provider, now)
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
struct JoinSnapshot {
    dispatch_at: UnixSeconds,
    expires_at: UnixSeconds,
    domain: [u8; 16],
    coordinator: Vec<u8>,
    request: SignedAccessRequest,
    identity: crate::IdentitySnapshot,
}
const JOIN_SNAPSHOT_DOMAIN: [u8; 16] = *b"vor.join.v3\0\0\0\0\0";

/// Persist this encrypted checkpoint before sending `request()`. A failed join or
/// local installation leaves the original key package and identity retryable.
pub struct JoinAttempt {
    dispatch_at: UnixSeconds,
    /// The invitation's signed expiry.
    expires_at: UnixSeconds,
    coordinator: crate::device::Contact,
    request: SignedAccessRequest,
    identity: Identity,
}
impl JoinAttempt {
    /// The only way to request access: from an owner-signed invitation.
    ///
    /// # Errors
    /// Returns `InvalidAccessRequest` if the dispatch window reaches beyond the
    /// invitation's expiry or the invitation has expired. Propagates clock,
    /// entropy, identity construction, and request creation errors.
    pub fn from_invitation(
        invitation: &Invitation,
        window: DispatchWindow,
        master: &vor_keys::MasterKey,
        provider: Provider,
    ) -> Result<Self, CryptoError> {
        let dispatch_at = window.sample(&provider, invitation.expires_at())?;
        let identity = Identity::for_vault(master, invitation.group(), provider)?;
        let request = SignedAccessRequest::bound(&identity, invitation)?;
        Ok(Self {
            dispatch_at,
            expires_at: invitation.expires_at(),
            coordinator: invitation.committer(),
            request,
            identity,
        })
    }

    pub fn group_id(&self) -> GroupId {
        self.request.body.group
    }
    /// Destination learned from the authenticated invitation, retained for retries.
    #[must_use]
    pub fn coordinator(&self) -> &crate::device::Contact {
        &self.coordinator
    }
    /// The attempt's controlled entropy, for its own connection handshakes.
    ///
    /// # Errors
    /// Propagates the provider's entropy-source error.
    pub fn random_array<const N: usize>(&self) -> Result<[u8; N], CryptoError> {
        self.identity.provider.random_array()
    }
    pub fn dispatch_at(&self) -> UnixSeconds {
        self.dispatch_at
    }
    /// How long this device's own clock has until the first dispatch, or
    /// `None` once it is due.
    ///
    /// # Errors
    /// Returns `TimeUnavailable` if the provider cannot read the clock.
    pub fn dispatch_wait(&self) -> Result<Option<std::time::Duration>, CryptoError> {
        let now = self.identity.provider.unix_seconds()?;
        Ok(now
            .duration_until(self.dispatch_at)
            .filter(|wait| !wait.is_zero()))
    }
    /// The signed expiry of the invitation this attempt redeems.
    #[must_use]
    pub fn invitation_expires_at(&self) -> UnixSeconds {
        self.expires_at
    }
    /// Whether this device's own clock reached `at`.
    ///
    /// # Errors
    /// Returns `TimeUnavailable` if the provider cannot read the clock.
    pub fn reached(&self, at: UnixSeconds) -> Result<bool, CryptoError> {
        Ok(self.identity.provider.unix_seconds()? >= at)
    }
    pub fn request(&self) -> &SignedAccessRequest {
        &self.request
    }
    /// The code the owner's device shows for this request.
    #[must_use]
    pub fn join_code(&self) -> JoinCode {
        JoinCode::derive(&self.coordinator.identity(), &self.request)
    }
    /// The join hello for one connection to the owner.
    #[must_use]
    pub fn hello(&self) -> Vec<u8> {
        crate::connection::join_hello(self.request.invitation().id())
    }
    #[must_use]
    pub fn device_id(&self) -> DeviceKey {
        self.identity.device()
    }
    /// Seal a retryable checkpoint of this attempt.
    ///
    /// # Errors
    /// Propagates identity snapshot, serialization, entropy, and sealing errors.
    pub fn save_sealed(
        &self,
        key: &vor_keys::MasterKey,
    ) -> Result<crate::SealedState, CryptoError> {
        crate::seal_borsh(
            key,
            &JoinSnapshot {
                dispatch_at: self.dispatch_at,
                expires_at: self.expires_at,
                domain: JOIN_SNAPSHOT_DOMAIN,
                coordinator: self.coordinator.encode(),
                request: self.request.clone(),
                identity: self.identity.snapshot()?,
            },
            vor_keys::SealPurpose::JoinAttempt,
            &self.identity.provider,
        )
    }
    /// Restore an attempt from its sealed checkpoint.
    ///
    /// # Errors
    /// Propagates unsealing, snapshot decoding, identity restoration, and request
    /// signature errors. Returns `InvalidAccessGrant` for a wrong snapshot
    /// domain or malformed coordinator contact.
    pub fn load(
        key: &vor_keys::MasterKey,
        sealed: &crate::SealedState,
        provider: Provider,
    ) -> Result<Self, CryptoError> {
        let snapshot: JoinSnapshot =
            crate::unseal_borsh(key, sealed, vor_keys::SealPurpose::JoinAttempt)?;
        if snapshot.domain != JOIN_SNAPSHOT_DOMAIN {
            return Err(CryptoError::InvalidAccessGrant);
        }
        let coordinator = crate::device::Contact::decode(&snapshot.coordinator)
            .map_err(|_| CryptoError::InvalidAccessGrant)?;
        let identity = Identity::from_snapshot(snapshot.identity, provider)?;
        snapshot.request.verify_signature(&identity.device())?;
        Ok(Self {
            dispatch_at: snapshot.dispatch_at,
            expires_at: snapshot.expires_at,
            coordinator,
            request: snapshot.request,
            identity,
        })
    }
    /// The session a verified `grant` joins, and the address generation it
    /// carries, current at the join epoch.
    ///
    /// # Errors
    /// Returns `InvalidAccessGrant` if the grant does not answer this exact
    /// request, its signature is invalid, or the joined vault, epoch, committer
    /// or device does not match. Propagates identity snapshot/restoration, MLS
    /// join, local-device lookup, and carried-generation authentication errors.
    pub fn accept(
        &self,
        grant: &SignedAccessGrant,
    ) -> Result<(GroupSession, crate::addresses::AddressGeneration), CryptoError> {
        if grant.body.group != self.request.body.group
            || grant.body.request != self.request.body.id
            || grant.body.request_hash != self.request.digest()
        {
            return Err(CryptoError::InvalidAccessGrant);
        }
        let verified = sign::Verified::try_from((grant, &self.coordinator.device()))
            .map_err(|_| CryptoError::InvalidAccessGrant)?;
        self.accept_authenticated(&verified)
    }

    fn accept_authenticated(
        &self,
        grant: &sign::Verified<&SignedAccessGrant>,
    ) -> Result<(GroupSession, crate::addresses::AddressGeneration), CryptoError> {
        let staged_identity = Identity::from_snapshot(
            self.identity.snapshot()?,
            self.identity.provider.fresh_storage(),
        )?;
        let mut joined = GroupSession::join(&grant.body.welcome, staged_identity)?;
        if joined.group_id() != grant.body.group
            || joined.epoch() != grant.body.epoch
            || joined.roster().committer() != self.coordinator.device()
            || joined.device_id()? != self.device_id()
        {
            return Err(CryptoError::InvalidAccessGrant);
        }
        let generation = joined.open_carried_generation(&grant.body.carry)?;
        joined.join_through(self.coordinator.clone());
        Ok((joined, generation))
    }
}

impl crate::Committer<&mut GroupSession> {
    /// The commit admitting `request` under the authority's `approval` of
    /// exactly that request: its id, its join code and its device, at the
    /// level the approval names.
    ///
    /// # Errors
    /// Returns `InvalidAccessRequest` for another vault or `InvalidApproval`
    /// if the approval does not name this admission. Propagates membership
    /// transaction, authority approval, and MLS commit errors.
    pub fn add_access_request(
        &mut self,
        request: &VerifiedAccessRequest,
        approval: &crate::approvals::Approval,
    ) -> Result<crate::AddMemberOutcome, CryptoError> {
        if request.group != self.session.group_id() {
            return Err(CryptoError::InvalidAccessRequest);
        }
        let crate::approvals::Action::Admit(admission) = approval.action() else {
            return Err(CryptoError::InvalidApproval);
        };
        if admission.request != request.id
            || admission.join_code != *request.code.as_bytes()
            || admission.device != request.device
        {
            return Err(CryptoError::InvalidApproval);
        }
        self.session
            .add_validated_member(request.package.clone(), approval)
    }
}

impl<S: std::borrow::Borrow<GroupSession>> crate::Committer<S> {
    /// Cryptographic wrapper; callers publish only transitions committed by the
    /// vault's membership transaction. A removed recipient cannot fetch a grant.
    ///
    /// # Errors
    /// Returns `InvalidAccessGrant` if the request is not signed by a current
    /// member, either vault differs, the transition is in the future or lacks
    /// an admission welcome/carry, or signing fails. Propagates local-device
    /// lookup errors.
    pub fn sign_access_grant(
        &self,
        request: &SignedAccessRequest,
        transition: &crate::membership::MembershipTransition,
    ) -> Result<SignedAccessGrant, CryptoError> {
        self.session().device_id()?;
        // Admission already consumed this package. Recovery authenticates the
        // request against the current MLS roster, not its expired join lifetime.
        let current_recipient = self
            .session()
            .roster()
            .members()
            .any(|(_, key)| request.verify_signature(&key).is_ok());
        if request.body.group != self.session().group_id()
            || !current_recipient
            || transition.commit().group_id() != self.session().group_id()
            || transition.epoch() > self.session().epoch()
        {
            return Err(CryptoError::InvalidAccessGrant);
        }
        let group = self.session().group_id();
        let request_hash = request.digest();
        let epoch = transition.epoch();
        let welcome = transition
            .welcome()
            .ok_or(CryptoError::InvalidAccessGrant)?
            .clone();
        let carry = transition
            .carry()
            .ok_or(CryptoError::InvalidAccessGrant)?
            .clone();
        let body = GrantBody {
            group,
            request: request.body.id,
            request_hash,
            epoch,
            welcome,
            carry,
        };
        let signature = sign::sign(&self.session().identity, &body.statement())
            .map_err(|_| CryptoError::InvalidAccessGrant)?;
        let grant = SignedAccessGrant { body, signature };
        Ok(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key package whose credential carries no valid transport keys never
    /// becomes a recorded request.
    #[test]
    fn a_key_package_with_a_malformed_credential_is_refused() {
        let master = vor_test_fixtures::test_master_key();
        let group = GroupId::from_bytes([65; 32]);
        let owner = GroupSession::create(
            Identity::for_vault(master, group, crate::provider::seeded(4404, "owner")).unwrap(),
            master.authority_root(),
        )
        .unwrap();
        let invitation = owner
            .as_committer()
            .unwrap()
            .create_invitation(
                vor_ids::OnionAddress::try_from(
                    ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                        .verifying_key()
                        .to_bytes(),
                )
                .unwrap(),
            )
            .unwrap();
        let honest =
            Identity::for_vault(master, group, crate::provider::seeded(4404, "honest")).unwrap();
        let request = SignedAccessRequest::bound(&honest, &invitation).unwrap();
        assert!(owner.verify_access_request(&request, &invitation).is_ok());
        let mut labelled =
            Identity::for_vault(master, group, crate::provider::seeded(4404, "labelled")).unwrap();
        labelled.credential_with_key.credential =
            openmls::prelude::BasicCredential::new(b"Owner".to_vec()).into();
        let request = SignedAccessRequest::bound(&labelled, &invitation).unwrap();
        assert!(matches!(
            owner.verify_access_request(&request, &invitation),
            Err(CryptoError::InvalidTransportKeys)
        ));
    }
}
