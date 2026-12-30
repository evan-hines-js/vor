#![forbid(unsafe_code)]
pub mod addresses;
pub mod approvals;
pub mod approved;
pub mod connection;
pub mod device;
pub mod extension;
pub mod kem;
pub mod keys;
pub mod lag;
pub mod membership;
pub mod noise;
pub mod onion;
pub mod pairing;
mod permissions;
pub mod policy_batch;
pub mod policy_checkpoint;
pub mod prune_ask;
pub mod prune_evidence;
pub mod prune_relay;
pub mod recovery;
mod roster;
pub use permissions::{
    OnionRetention, Retention, RetentionDays, VersionLimit, Writer, MAX_MEMBERS, MAX_RETENTION_DAYS,
};
pub mod split;
pub use roster::Roster;
pub mod provider;
pub use provider::Provider;
mod refresh;
pub use refresh::RefreshBatch;
use std::collections::BTreeMap;

mod commit;
mod welcome;
pub use welcome::{Welcome, WelcomeError};

use borsh::{BorshDeserialize, BorshSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use vor_core::{EpochId, LeafIndex};
use vor_ids::GroupId;
use vor_keys::{KeyError, MasterKey, SealPurpose};

/// Checked access to the committer's operations: the device the roster
/// names as the vault's committer, or the device an authentic committer
/// approval names in its place, for the commit carrying that approval. The
/// borrow keeps the checked session in place for the handle's lifetime.
pub struct Committer<S> {
    session: S,
}

impl<S: std::borrow::Borrow<GroupSession>> Committer<S> {
    fn session(&self) -> &GroupSession {
        self.session.borrow()
    }
}

impl GroupSession {
    /// Borrow this session for the current committer's operations.
    ///
    /// # Errors
    /// Returns `NotCommitter` unless this device is the current committer.
    pub fn as_committer(&self) -> Result<Committer<&Self>, CryptoError> {
        if self.is_committer() {
            Ok(Committer { session: self })
        } else {
            Err(CryptoError::NotCommitter)
        }
    }

    /// Borrow this session mutably for the current committer's operations.
    ///
    /// # Errors
    /// Returns `NotCommitter` unless this device is the current committer.
    pub fn as_committer_mut(&mut self) -> Result<Committer<&mut Self>, CryptoError> {
        if self.is_committer() {
            Ok(Committer { session: self })
        } else {
            Err(CryptoError::NotCommitter)
        }
    }

    /// [`GroupSession::as_named_committer_mut`], to read.
    ///
    /// # Errors
    /// Propagates local-member lookup errors. Returns `NotCommitter` unless
    /// this device is the current committer or an authentic approval names it.
    pub fn as_named_committer(
        &self,
        approval: &approvals::Approval,
    ) -> Result<Committer<&Self>, CryptoError> {
        let local = self.device_id()?;
        self.approval_policy()
            .admits_sender(local, std::slice::from_ref(approval))?;
        Ok(Committer { session: self })
    }

    /// The committer's operations for the device `approval` names in place
    /// of the current committer: the device may make the next commit,
    /// whatever the committer it replaces is doing, and that commit carries
    /// the approval. The current committer holds them as ever.
    ///
    /// # Errors
    /// Propagates local-member lookup errors. Returns `NotCommitter` unless
    /// this device is the current committer or an authentic approval names it.
    pub fn as_named_committer_mut(
        &mut self,
        approval: &approvals::Approval,
    ) -> Result<Committer<&mut Self>, CryptoError> {
        let local = self.device_id()?;
        self.approval_policy()
            .admits_sender(local, std::slice::from_ref(approval))?;
        Ok(Committer { session: self })
    }
}

/// An AEAD-sealed cryptographic checkpoint, validated at its byte boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedState(vor_keys::Sealed);
impl SealedState {
    /// Validate the framing of a sealed checkpoint; unsealing authenticates it.
    ///
    /// # Errors
    /// Returns a key error if the bytes are too short to contain a sealed state.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, KeyError> {
        vor_keys::Sealed::new(bytes).map(Self)
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

use tls_codec::Serialize;

/// Why vault policy refuses an authentic entry version, from this device or
/// from a peer.
#[derive(Clone, Copy, Debug, thiserror::Error, Eq, PartialEq)]
pub enum AuthorRefusal {
    #[error("entry author did not hold write access for the history it claims")]
    NotAWriter,
    #[error("This device can add entries and change only the ones it wrote. Another member wrote a version of this entry.")]
    OthersVersion,
    #[error("entry version is sealed under a data-key generation other than its epoch's")]
    Generation,
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error(transparent)]
    Welcome(#[from] WelcomeError),
    #[error("invalid scheduling window")]
    InvalidSchedule,
    #[error("invalid or missing vault permissions")]
    InvalidPermissions,
    #[error("invalid device transport keys")]
    InvalidTransportKeys,
    #[error("provider clock is unavailable")]
    TimeUnavailable,
    #[error("invalid or unauthenticated access grant")]
    InvalidAccessGrant,
    #[error("address generation carried for another vault, epoch or device, or altered")]
    InvalidCarriedGeneration,
    #[error("invalid or unauthenticated access request")]
    InvalidAccessRequest,
    #[error("invalid or unauthenticated extension signature")]
    InvalidExtensionSignature,
    #[error("local MLS identity is not a current device")]
    InvalidDeviceIdentity,
    #[error("entropy unavailable")]
    EntropyUnavailable,
    #[error("openmls: {0}")]
    OpenMls(String),
    #[error("tls codec: {0}")]
    TlsCodec(String),
    #[error("borsh: {0}")]
    Borsh(String),
    #[error("the invitation could not be written as text")]
    InvitationEncoding,
    #[error("master key: {0}")]
    Key(#[from] KeyError),
    #[error("MLS storage lock poisoned by a panicked thread")]
    StoragePoisoned,
    #[error("snapshot missing signature key for stored identity")]
    SnapshotMissingSignatureKey,
    #[error("snapshot missing group state for stored group id")]
    SnapshotMissingGroup,
    #[error("expected key package")]
    ExpectedKeyPackage,
    #[error("expected welcome")]
    ExpectedWelcome,
    #[error("expected a commit message, got {0}")]
    NotACommit(&'static str),
    #[error("device {0:?} is not a current member of this group")]
    MemberNotFound(vor_ids::DeviceKey),
    #[error("cannot remove this device ({0:?})")]
    CannotRemoveSelf(vor_ids::DeviceKey),
    #[error("this commit removes this device, which never applies its own removal")]
    RemovesThisDevice,
    #[error("group id must be 32 bytes")]
    InvalidGroupId,
    #[error("the vault's committer frames its commits")]
    NotCommitter,
    #[error("invalid key refresh proposal")]
    InvalidRefresh,
    #[error("invalid or unauthenticated commit attestation")]
    InvalidAttestation,
    #[error("an action without the vault authority's approval of exactly that action")]
    InvalidApproval,
}

/// Output of `Committer::add_access_request`. The welcome goes to the new
/// member inside its access grant; the commit is broadcast to every
/// existing member so they advance to the new epoch.
///
/// ```compile_fail
/// fn replace_welcome(outcome: &mut vor_crypto::AddMemberOutcome, welcome: vor_crypto::Welcome) {
///     outcome.welcome = welcome;
/// }
/// ```
pub struct AddMemberOutcome {
    welcome: Welcome,
    commit: Vec<u8>,
}

impl AddMemberOutcome {
    #[must_use]
    pub fn welcome(&self) -> &Welcome {
        &self.welcome
    }
    #[must_use]
    pub fn commit(&self) -> &[u8] {
        &self.commit
    }
}

/// Structurally decoded MLS commit with the refresh proposals it references,
/// the committer's attestation of both, checked as the signature of the
/// device it names, and the authority's approvals of the actions it
/// performs. Its vault and epoch are readable from the MLS framing; its
/// sender, its signature and its epoch are authenticated by MLS when it is
/// applied to a session, which accepts it only as the vault's
/// [`approvals::ApprovalPolicy`] requires. Callers cannot substitute an
/// application frame.
#[derive(Clone)]
pub struct MembershipCommit {
    protocol: Box<ProtocolMessage>,
    group: GroupId,
    epoch: EpochId,
    encoded: Vec<u8>,
    refreshes: Vec<(vor_ids::DeviceKey, membership::KeyRefresh)>,
    committer: vor_ids::DeviceKey,
    attestation: split::CommitAttestation,
    approvals: Vec<approvals::Approval>,
    after: Box<Roster>,
}

impl PartialEq for MembershipCommit {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}
impl Eq for MembershipCommit {}

impl std::fmt::Debug for MembershipCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MembershipCommit")
            .field("group", &self.group)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl BorshSerialize for MembershipCommit {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        self.encoded.serialize(writer)
    }
}

impl BorshDeserialize for MembershipCommit {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let encoded: Vec<u8> = BorshDeserialize::deserialize_reader(reader)?;
        Self::decode(&encoded).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid membership commit")
        })
    }
}

/// The wire commit (`commit::WireCommit`) as this device encodes it.
#[derive(BorshSerialize)]
struct OutgoingCommit<'a> {
    commit: &'a [u8],
    refreshes: &'a [([u8; 32], membership::KeyRefresh)],
    approvals: &'a [approvals::Approval],
    after: &'a [u8],
    committer: vor_ids::DeviceKey,
    attestation: split::CommitAttestation,
}

/// What an attestation signs of a commit: the MLS commit, its refreshes,
/// its approvals and the resulting policy roster.
fn commit_digest(
    commit: &[u8],
    refreshes: &[([u8; 32], membership::KeyRefresh)],
    approvals: &[approvals::Approval],
    after: &[u8],
) -> [u8; 32] {
    let refreshes = borsh::to_vec(refreshes).expect("fixed refresh encoding");
    let approvals = borsh::to_vec(approvals).expect("fixed approval encoding");
    vor_ids::sign::HashDomain::CommitBody.digest(&[commit, &refreshes, &approvals, after])
}

impl MembershipCommit {
    /// The vault the commit's MLS framing names.
    #[must_use]
    pub fn group_id(&self) -> GroupId {
        self.group
    }

    /// The epoch the commit leaves, from its MLS framing.
    #[must_use]
    pub fn epoch(&self) -> EpochId {
        self.epoch
    }

    /// Encode `commit` with the refresh proposals it references and the
    /// authority's `approvals` of its actions, attested by `signer`, whose
    /// leaf framed it.
    pub(crate) fn wire(
        signer: &Identity,
        commit: &MlsMessageOut,
        refreshes: Vec<(vor_ids::DeviceKey, membership::KeyRefresh)>,
        approvals: &[approvals::Approval],
        after: &Roster,
    ) -> Result<Vec<u8>, CryptoError> {
        let after = after.encode_policy();
        let commit = commit
            .tls_serialize_detached()
            .map_err(|e| CryptoError::TlsCodec(format!("serialize commit: {e:?}")))?;
        let refreshes: Vec<_> = refreshes
            .into_iter()
            .map(|(device, refresh)| (device.to_bytes(), refresh))
            .collect();
        let (_, group, epoch) = commit::framing(&commit)?;
        let attestation = split::CommitAttestation::sign(
            signer,
            group,
            epoch,
            commit_digest(&commit, &refreshes, approvals, &after),
        )?;
        borsh::to_vec(&OutgoingCommit {
            commit: &commit,
            refreshes: &refreshes,
            approvals,
            after: &after,
            committer: signer.device(),
            attestation,
        })
        .map_err(|e| CryptoError::Borsh(format!("serialize commit: {e}")))
    }

    /// The authority's approvals of the actions the commit performs. The
    /// receiving session's policy decides whether they are exactly those.
    #[must_use]
    pub fn approvals(&self) -> &[approvals::Approval] {
        &self.approvals
    }

    /// The device whose attestation the commit carries, checked as its
    /// signature.
    #[must_use]
    pub fn committer(&self) -> vor_ids::DeviceKey {
        self.committer
    }

    /// The committer's signature on the commit: the evidence a split is
    /// proved from.
    #[must_use]
    pub fn attestation(&self) -> split::CommitAttestation {
        self.attestation
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        self.encoded.clone()
    }

    /// The refresh of `device`'s leaf this commit references, if any.
    #[must_use]
    pub fn refresh_of(&self, device: vor_ids::DeviceKey) -> Option<&membership::KeyRefresh> {
        self.refreshes
            .iter()
            .find(|(proposer, _)| *proposer == device)
            .map(|(_, refresh)| refresh)
    }

    /// Validate and apply every referenced refresh and its commit
    /// atomically, as the vault's approval policy requires: the one check
    /// of a received commit.
    ///
    /// # Errors
    /// Propagates session staging and MLS processing/storage errors. Refuses
    /// invalid refreshes, unauthorized committers, mismatched attestations,
    /// self-removal, invalid rosters, or changes lacking the required approvals.
    /// Failure leaves the original session unchanged.
    pub fn apply(&self, session: &mut GroupSession) -> Result<(), CryptoError> {
        session.transaction(move |staged| {
            let local = staged.device_id()?;
            for (device, refresh) in &self.refreshes {
                if *device != local && staged.store_refresh(*device, refresh)?.is_err() {
                    return Err(CryptoError::InvalidRefresh);
                }
            }
            staged.apply_decoded_commit(self)
        })
    }
}

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// How a member's session frames and accepts MLS messages. Every session
/// sends encrypted handshakes and accepts plaintext ones as well, which only
/// a key refresh proposal is (`membership::KeyRefresh`, `MembershipCommit`).
/// `GroupSession::create` sets the same policy and ratchet-tree extension.
pub(crate) fn join_config(policy: WireFormatPolicy) -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(policy)
        .build()
}

pub struct Identity {
    provider: Provider,
    signature_keys: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    keys: device::TransportKeys,
    /// The vault this device's keys were derived for.
    group: GroupId,
    /// The device key of `signature_keys`, decoded once.
    device: vor_ids::DeviceKey,
}

/// Borsh-serializable snapshot of an `Identity`. The provider's
/// `MemoryStorage` keyed bytes round-trip via `storage_values`; the
/// credential reconstructs the `BasicCredential`; the public key + scheme let
/// us re-hydrate the `SignatureKeyPair` from storage on load.
#[derive(BorshSerialize, BorshDeserialize)]
struct IdentitySnapshot {
    group: GroupId,
    credential: Vec<u8>,
    signature_public: Vec<u8>,
    storage_values: StorageValues,
}

/// A copy of the provider's `MemoryStorage`: MLS secrets among its values,
/// each wiped on drop. Encoded as borsh encodes a map of byte strings.
struct StorageValues(BTreeMap<Vec<u8>, zeroize::Zeroizing<Vec<u8>>>);

/// The bytes read into one wiped buffer before it grows. Growing copies into
/// a new wiped buffer, so no partial copy is freed unwiped.
const STORAGE_VALUE_CHUNK: usize = 4096;

fn borsh_length(length: usize) -> std::io::Result<u32> {
    u32::try_from(length).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))
}

impl BorshSerialize for StorageValues {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        borsh_length(self.0.len())?.serialize(writer)?;
        for (key, value) in &self.0 {
            key.serialize(writer)?;
            borsh_length(value.len())?.serialize(writer)?;
            writer.write_all(value)?;
        }
        Ok(())
    }
}

impl BorshDeserialize for StorageValues {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let count = u32::deserialize_reader(reader)?;
        let mut values = BTreeMap::new();
        for _ in 0..count {
            let key = Vec::<u8>::deserialize_reader(reader)?;
            let length = u32::deserialize_reader(reader)? as usize;
            values.insert(key, read_wiped(reader, length)?);
        }
        Ok(Self(values))
    }
}

/// Read `length` bytes into wiped memory. The buffer starts at one chunk and
/// doubles as bytes arrive, so a corrupt length cannot reserve memory the
/// input lacks.
fn read_wiped<R: std::io::Read>(
    reader: &mut R,
    length: usize,
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(length.min(STORAGE_VALUE_CHUNK)));
    while out.len() < length {
        if out.len() == out.capacity() {
            let mut grown = zeroize::Zeroizing::new(Vec::with_capacity(
                length.min(out.capacity().saturating_mul(2)),
            ));
            grown.extend_from_slice(&out);
            out = grown;
        }
        let start = out.len();
        let end = out.capacity().min(length);
        out.resize(end, 0);
        reader.read_exact(&mut out[start..end])?;
    }
    Ok(out)
}

#[derive(BorshSerialize, BorshDeserialize)]
struct GroupSessionSnapshot {
    identity: IdentitySnapshot,
    past: roster::PastMembership,
    /// The epoch this device joined at and the invitation contact it joined
    /// through.
    joined_through: Option<(EpochId, Vec<u8>)>,
}

impl Identity {
    /// A new device in vault `group`. Its credential carries the transport
    /// keys the master key derives for this vault and the new device id.
    ///
    /// # Errors
    /// Returns `OpenMls` if generating or storing the signing key fails, or
    /// `InvalidDeviceIdentity` if the resulting public key is invalid.
    pub fn for_vault(
        master: &MasterKey,
        group: GroupId,
        provider: Provider,
    ) -> Result<Self, CryptoError> {
        let (private, public) = provider
            .crypto()
            .signature_key_gen(SignatureScheme::ED25519)
            .map_err(|e| CryptoError::OpenMls(format!("signature keypair: {e:?}")))?;
        let signature_keys = SignatureKeyPair::from_raw(SignatureScheme::ED25519, private, public);
        signature_keys
            .store(provider.storage())
            .map_err(|e| CryptoError::OpenMls(format!("store sig keys: {e:?}")))?;
        let keys = |device| device::DeviceSecrets::derive(master, group, device).public();
        Self::assemble(provider, signature_keys, keys, group)
    }

    /// The identity of `signature_keys`, whose device key is decoded here
    /// once, with the transport keys `keys` gives that device.
    fn assemble(
        provider: Provider,
        signature_keys: SignatureKeyPair,
        keys: impl FnOnce(vor_ids::DeviceKey) -> device::TransportKeys,
        group: GroupId,
    ) -> Result<Self, CryptoError> {
        let device = vor_ids::DeviceKey::try_from(signature_keys.public())
            .map_err(|_| CryptoError::InvalidDeviceIdentity)?;
        let keys = keys(device);
        let credential_with_key = CredentialWithKey {
            credential: BasicCredential::new(keys.credential()).into(),
            signature_key: signature_keys.public().into(),
        };
        Ok(Self {
            provider,
            signature_keys,
            credential_with_key,
            keys,
            group,
            device,
        })
    }

    /// The transport keys in this device's credential.
    #[must_use]
    pub fn transport_keys(&self) -> &device::TransportKeys {
        &self.keys
    }

    /// This identity's device key: its MLS leaf signing public key, which
    /// binds vault access requests and authenticated connections to it.
    #[must_use]
    pub fn device(&self) -> vor_ids::DeviceKey {
        self.device
    }

    /// Seal this identity (only — not a group session) under `key`.
    /// An invitee needs an identity before joining a group, so it can
    /// produce a signed access request containing a `KeyPackage`; the group
    /// session arrives later via `GroupSession::join(welcome, identity)`.
    ///
    /// # Errors
    /// Propagates poisoned storage, snapshot serialization, entropy, and
    /// sealing errors.
    pub fn save_sealed(&self, key: &MasterKey) -> Result<SealedState, CryptoError> {
        seal_borsh(
            key,
            &self.snapshot()?,
            SealPurpose::Identity,
            &self.provider,
        )
    }

    /// Inverse of `save_sealed`. The reconstructed identity holds the
    /// same signature keypair and credential as the original, so any
    /// later `KeyPackage` or `GroupSession::join` consumes a `Welcome`
    /// destined for the original.
    ///
    /// # Errors
    /// Propagates unsealing and snapshot decoding errors, poisoned storage,
    /// missing signing keys, invalid transport credentials, and invalid
    /// device identities.
    pub fn load(
        key: &MasterKey,
        sealed: &SealedState,
        provider: Provider,
    ) -> Result<Self, CryptoError> {
        let snapshot: IdentitySnapshot = unseal_borsh(key, sealed, SealPurpose::Identity)?;
        Self::from_snapshot(snapshot, provider)
    }

    /// This identity and its MLS storage, to seal or to stage. A storage
    /// lock that a panicking thread left poisoned is refused as
    /// [`CryptoError::StoragePoisoned`].
    pub(crate) fn snapshot(&self) -> Result<IdentitySnapshot, CryptoError> {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .map_err(|_| CryptoError::StoragePoisoned)?;
        let storage_values = StorageValues(
            values
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        );
        Ok(IdentitySnapshot {
            group: self.group,
            credential: self.keys.credential(),
            signature_public: self.signature_keys.public().to_vec(),
            storage_values,
        })
    }

    fn from_snapshot(snapshot: IdentitySnapshot, provider: Provider) -> Result<Self, CryptoError> {
        {
            let mut values = provider
                .storage()
                .values
                .write()
                .map_err(|_| CryptoError::StoragePoisoned)?;
            values.clear();
            values.extend(snapshot.storage_values.0);
        }
        let signature_keys = SignatureKeyPair::read(
            provider.storage(),
            &snapshot.signature_public,
            SignatureScheme::ED25519,
        )
        .ok_or(CryptoError::SnapshotMissingSignatureKey)?;
        let keys = device::TransportKeys::from_credential(&snapshot.credential)?;
        Self::assemble(provider, signature_keys, |_| keys, snapshot.group)
    }

    /// Build and encode a fresh MLS key package for this identity.
    ///
    /// # Errors
    /// Returns `OpenMls` if building the key package fails, or `TlsCodec`
    /// if serializing it fails.
    pub fn key_package(&self) -> Result<Vec<u8>, CryptoError> {
        let kp_bundle = KeyPackage::builder()
            .key_package_lifetime(self.provider.key_package_lifetime()?)
            .leaf_node_capabilities(permissions::capabilities())
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signature_keys,
                self.credential_with_key.clone(),
            )
            .map_err(|e| CryptoError::OpenMls(format!("key package build: {e:?}")))?;
        let msg_out: MlsMessageOut = kp_bundle.key_package().clone().into();
        msg_out
            .tls_serialize_detached()
            .map_err(|e| CryptoError::TlsCodec(format!("serialize key package: {e:?}")))
    }
}

pub struct GroupSession {
    identity: Identity,
    group: MlsGroup,
    /// Validated copy of the MLS group id. Every constructor checks the
    /// length before a session exists, so reading it is infallible.
    group_id: GroupId,
    roster: Roster,
    /// The stays this session saw end since its first epoch.
    past: roster::PastMembership,
    /// The epoch this device joined at and the owner's invitation contact it
    /// joined through.
    joined_through: Option<(EpochId, device::Contact)>,
}

impl GroupSession {
    /// Replace the MLS state and its checked roster together after a successful edit.
    fn transaction<T>(
        &mut self,
        edit: impl FnOnce(&mut Self) -> Result<T, CryptoError>,
    ) -> Result<T, CryptoError> {
        let mut staged = self.staged()?;
        let result = edit(&mut staged)?;
        *self = staged;
        Ok(result)
    }

    /// A copy of this session in fresh storage, which an edit changes alone.
    fn staged(&self) -> Result<Self, CryptoError> {
        let identity =
            Identity::from_snapshot(self.identity.snapshot()?, self.provider().fresh_storage())?;
        let group = MlsGroup::load(identity.provider.storage(), self.group.group_id())
            .map_err(|error| CryptoError::OpenMls(format!("stage group: {error:?}")))?
            .ok_or(CryptoError::SnapshotMissingGroup)?;
        Ok(Self {
            identity,
            group,
            group_id: self.group_id,
            roster: self.roster.clone(),
            past: self.past.clone(),
            joined_through: self.joined_through.clone(),
        })
    }

    /// Create the vault this identity's keys were derived for, with this
    /// device as its committer and the authority key `root` derives for the
    /// vault fixed in its settings.
    ///
    /// # Errors
    /// Propagates permission construction, clock, MLS group creation, and
    /// roster validation errors.
    pub fn create(
        identity: Identity,
        root: vor_keys::AuthorityRoot<'_>,
    ) -> Result<Self, CryptoError> {
        let group_id = identity.group;
        let authority = approvals::AuthoritySigner::derive(root, group_id);
        let openmls_group_id = openmls::group::GroupId::from_slice(group_id.as_bytes());
        let config = MlsGroupCreateConfig::builder()
            .capabilities(permissions::capabilities())
            .with_group_context_extensions(
                permissions::Permissions::creator(&identity, &authority)?.extensions()?,
            )
            .lifetime(identity.provider.key_package_lifetime()?)
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .build();
        let group = MlsGroup::new_with_group_id(
            &identity.provider,
            &identity.signature_keys,
            &config,
            openmls_group_id,
            identity.credential_with_key.clone(),
        )
        .map_err(|e| CryptoError::OpenMls(format!("create group: {e:?}")))?;
        let roster = Roster::from_group(&group, group_id)?;
        Ok(Self {
            identity,
            group,
            group_id,
            past: roster::PastMembership::from_epoch(roster.epoch()),
            roster,
            joined_through: None,
        })
    }

    /// Join the vault named by an authenticated MLS welcome.
    ///
    /// # Errors
    /// Returns `InvalidGroupId` if the welcome names an invalid vault identifier
    /// or another vault. Propagates MLS welcome processing and roster validation
    /// errors.
    pub fn join(welcome: &Welcome, identity: Identity) -> Result<Self, CryptoError> {
        let welcome = welcome.message();
        // `use_ratchet_tree_extension` must match the value the creator
        // configured (see `GroupSession::create`). Without this, a
        // joined group's own future welcomes ship without the ratchet
        // tree, and the next-hop joiner rejects with `MissingRatchetTree`.
        // Visible end-to-end as "alice invites bob, bob invites carol →
        // carol's accept_invite errors out" — the second-hop invite
        // path falls apart entirely.
        let join_config = join_config(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY);
        // Lifetimes gate new admission in `pairing::validate_key_package`.
        // Existing tree members need not refresh their original key packages,
        // and an already approved Welcome can arrive after those packages expire.
        // Skip only tree lifetime checks; MLS still authenticates the tree and
        // Welcome. The access-grant boundary also binds the expected committer.
        let staged = StagedWelcome::build_from_welcome(&identity.provider, &join_config, welcome)
            .map_err(|e| CryptoError::OpenMls(format!("process welcome: {e:?}")))?
            .skip_lifetime_validation()
            .build()
            .map_err(|e| CryptoError::OpenMls(format!("staged welcome: {e:?}")))?;
        let group_id = GroupId::try_from(staged.group_context().group_id().as_slice())
            .map_err(|_| CryptoError::InvalidGroupId)?;
        if group_id != identity.group {
            return Err(CryptoError::InvalidGroupId);
        }
        let group = staged
            .into_group(&identity.provider)
            .map_err(|e| CryptoError::OpenMls(format!("join group: {e:?}")))?;
        let roster = Roster::from_group(&group, group_id)?;
        Ok(Self {
            identity,
            group,
            group_id,
            past: roster::PastMembership::from_epoch(roster.epoch()),
            roster,
            joined_through: None,
        })
    }

    #[cfg(any(test, feature = "test-utils"))]
    fn pending_roster(&self) -> Result<Roster, CryptoError> {
        let mut staged = self.staged()?;
        staged
            .group
            .merge_pending_commit(&staged.identity.provider)
            .map_err(|error| CryptoError::OpenMls(format!("merge test commit: {error:?}")))?;
        Roster::from_group(&staged.group, staged.group_id)
    }

    /// Take the roster a merged commit produced, recording each stay it
    /// ended.
    fn snapshot_current_roster(&mut self) -> Result<(), CryptoError> {
        let roster = Roster::from_group(&self.group, self.group_id)?;
        self.past.record(&self.roster, &roster);
        self.roster = roster;
        Ok(())
    }

    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    /// The removal of current member `device`'s stay: the one action every
    /// removal approval of it approves.
    ///
    /// # Errors
    /// Returns `MemberNotFound` if `device` is not in the current roster.
    pub fn removal_of(&self, device: vor_ids::DeviceKey) -> Result<approvals::Action, CryptoError> {
        let admitted = self
            .roster
            .admitted(device)
            .ok_or(CryptoError::MemberNotFound(device))?;
        Ok(approvals::Action::Remove { device, admitted })
    }

    /// The transport keys authenticated by the current roster.
    pub fn transport_keys(&self, device: vor_ids::DeviceKey) -> Option<&device::TransportKeys> {
        self.roster.keys(device)
    }

    /// Merge the commit this device staged from `before`, check it as every
    /// member checks a received one, and frame it with `approvals`. Every
    /// commit this device makes ends here.
    fn finish_commit(
        &mut self,
        before: &Roster,
        commit: &MlsMessageOut,
        refreshes: Vec<(vor_ids::DeviceKey, membership::KeyRefresh)>,
        approvals: &[approvals::Approval],
    ) -> Result<Vec<u8>, CryptoError> {
        self.group
            .merge_pending_commit(&self.identity.provider)
            .map_err(|e| CryptoError::OpenMls(format!("merge pending commit: {e:?}")))?;
        self.snapshot_current_roster()?;
        approvals::ApprovalPolicy::new(self.group_id, before).accepts(
            self.device_id()?,
            &self.roster,
            approvals,
        )?;
        MembershipCommit::wire(&self.identity, commit, refreshes, approvals, &self.roster)
    }

    fn add_validated_member(
        &mut self,
        package: KeyPackage,
        approval: &approvals::Approval,
    ) -> Result<AddMemberOutcome, CryptoError> {
        self.transaction(move |staged| {
            let device =
                vor_ids::DeviceKey::try_from(package.leaf_node().signature_key().as_slice())
                    .map_err(|_| CryptoError::InvalidPermissions)?;
            if staged.roster.contains(device) {
                return Err(CryptoError::InvalidPermissions);
            }
            let permission = staged.admitted(approval)?;
            if permission.device() != device {
                return Err(CryptoError::InvalidApproval);
            }
            let before = staged.roster.clone();
            let mut permissions = staged.permissions();
            permissions.add(permission)?;
            let bundle = staged
                .group
                .commit_builder()
                .leaf_node_lifetime_policy(staged.identity.provider.lifetimes()?)
                .propose_adds([package])
                .propose_group_context_extensions(permissions.extensions()?)
                .map_err(|e| CryptoError::OpenMls(format!("permission proposal: {e:?}")))?
                .force_self_update(true)
                .load_psks(staged.identity.provider.storage())
                .map_err(|e| CryptoError::OpenMls(format!("load commit PSKs: {e:?}")))?
                .build(
                    staged.identity.provider.rand(),
                    staged.identity.provider.crypto(),
                    &staged.identity.signature_keys,
                    |_| true,
                )
                .map_err(|e| CryptoError::OpenMls(format!("build membership: {e:?}")))?
                .stage_commit(&staged.identity.provider)
                .map_err(|e| CryptoError::OpenMls(format!("stage membership: {e:?}")))?;
            let welcome = bundle
                .to_welcome_msg()
                .ok_or(CryptoError::ExpectedWelcome)?;
            let (commit, _, _) = bundle.into_contents();
            let commit = staged.finish_commit(
                &before,
                &commit,
                Vec::new(),
                std::slice::from_ref(approval),
            )?;
            let welcome_bytes = welcome
                .tls_serialize_detached()
                .map_err(|e| CryptoError::TlsCodec(format!("serialize welcome: {e:?}")))?;
            Ok(AddMemberOutcome {
                welcome: Welcome::try_from(welcome_bytes)?,
                commit,
            })
        })
    }

    fn apply_decoded_commit(&mut self, commit: &MembershipCommit) -> Result<(), CryptoError> {
        let before = self.roster.clone();
        let provider = &self.identity.provider;
        let group = &mut self.group;
        // The committer checked each added key package's lifetime against
        // its own clock at admission (`pairing::validate_key_package`).
        // Members apply its commits whatever their clocks read and however
        // late.
        let processed = catch_openmls_panic("process_commit", || {
            group
                .process_message_with_lifetime_policy(
                    provider,
                    (*commit.protocol).clone(),
                    LeafNodeLifetimePolicy::Skip,
                )
                .map_err(|e| CryptoError::OpenMls(format!("process commit: {e:?}")))
        })?;
        let Sender::Member(leaf) = processed.sender() else {
            return Err(CryptoError::NotCommitter);
        };
        let sender = before
            .device(LeafIndex::new(leaf.u32()))
            .ok_or(CryptoError::NotCommitter)?;
        if sender != commit.committer {
            return Err(CryptoError::InvalidAttestation);
        }
        let policy = approvals::ApprovalPolicy::new(self.group_id, &before);
        policy.admits_sender(sender, &commit.approvals)?;

        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // Only current members receive commits, so no device is
                // ever handed the one that removes it; one that is refused.
                if staged.self_removed() {
                    return Err(CryptoError::RemovesThisDevice);
                }
                self.group
                    .merge_staged_commit(&self.identity.provider, *staged)
                    .map_err(|e| CryptoError::OpenMls(format!("merge staged commit: {e:?}")))?;
                self.snapshot_current_roster()?;
                policy.accepts(sender, &self.roster, &commit.approvals)?;
                if self.roster != *commit.after {
                    return Err(CryptoError::InvalidAttestation);
                }
                Ok(())
            }
            // ApplicationMessage + Proposal + ExternalJoinProposal —
            // non-commit MLS message types we don't author. A peer
            // sending one through `WireFrame::Commit` is malformed;
            // reject. The bare-`_` also satisfies `#[non_exhaustive]`
            // on `ProcessedMessageContent` for future MLS additions.
            _ => Err(CryptoError::NotACommit("non-commit MLS message")),
        }
    }

    pub fn epoch(&self) -> EpochId {
        EpochId::new(self.group.epoch().as_u64())
    }

    /// MLS-derived per-epoch fingerprint. By RFC 9420 § 8.2 every
    /// member that reached the current epoch by processing the same
    /// commit chain produces the same value; two members at the same
    /// epoch via different histories produce different values. It is the
    /// input to `connection::ChainDigest`, which admission compares to reject forks.
    /// Spec language said `confirmation_tag`; openmls 0.6's public
    /// API exposes `epoch_authenticator` (label "authentication" off
    /// the same `epoch_secret`) which is the equivalent per-epoch
    /// agreement primitive.
    #[must_use]
    pub fn epoch_authenticator(&self) -> Vec<u8> {
        self.group.epoch_authenticator().as_slice().to_vec()
    }

    /// This member's MLS leaf index within the current ratchet tree.
    pub fn author_index(&self) -> LeafIndex {
        LeafIndex::new(self.group.own_leaf_index().u32())
    }

    /// The local device in the current roster.
    ///
    /// # Errors
    /// Returns `InvalidDeviceIdentity` if this device's leaf is absent from
    /// the current roster.
    pub fn device_id(&self) -> Result<vor_ids::DeviceKey, CryptoError> {
        self.local_member().map(|(device, _)| device)
    }

    /// This device in the current roster, with the transport keys its
    /// credential carries.
    ///
    /// # Errors
    /// Returns `InvalidDeviceIdentity` if this device's leaf is absent from
    /// the current roster.
    pub fn local_member(
        &self,
    ) -> Result<(vor_ids::DeviceKey, &device::TransportKeys), CryptoError> {
        self.roster
            .member_at(self.author_index())
            .ok_or(CryptoError::InvalidDeviceIdentity)
    }

    pub fn contains_device(&self, device: vor_ids::DeviceKey) -> bool {
        self.roster.contains(device)
    }

    /// Why no removal can name `target` now, or `None` when one may: the one
    /// removal-eligibility rule, for a request and for the committer's
    /// decision alike. The committer is never removed; the authority names
    /// another first.
    #[must_use]
    pub fn removal_target_rejection(
        &self,
        target: vor_ids::DeviceKey,
    ) -> Option<membership::RejectionReason> {
        if target == self.committer() {
            Some(membership::RejectionReason::TargetIsCommitter)
        } else if !self.contains_device(target) {
            Some(membership::RejectionReason::TargetNotMember)
        } else {
            None
        }
    }

    /// The 32-byte group id this session is bound to.
    #[must_use]
    pub fn group_id(&self) -> GroupId {
        self.group_id
    }

    /// Serialize and AEAD-seal the full session state under `key`. The
    /// snapshot captures the identity and the stays this session saw end.
    /// Current membership is reconstructed from the MLS state in the
    /// provider storage.
    ///
    /// # Errors
    /// Propagates poisoned storage, snapshot serialization, entropy, and
    /// sealing errors.
    pub fn save_sealed(&self, key: &MasterKey) -> Result<SealedState, CryptoError> {
        seal_borsh(
            key,
            &self.snapshot()?,
            SealPurpose::GroupSession,
            self.provider(),
        )
    }

    fn snapshot(&self) -> Result<GroupSessionSnapshot, CryptoError> {
        Ok(GroupSessionSnapshot {
            identity: self.identity.snapshot()?,
            past: self.past.clone(),
            joined_through: self
                .joined_through
                .as_ref()
                .map(|(epoch, contact)| (*epoch, contact.encode())),
        })
    }

    pub fn provider(&self) -> &Provider {
        &self.identity.provider
    }

    /// Inverse of `save_sealed`. Calls `MlsGroup::load` against the
    /// restored provider to reconstruct the group state.
    ///
    /// # Errors
    /// Propagates unsealing, snapshot decoding, identity restoration and MLS
    /// group loading errors. Refuses a missing group, a wrong vault identifier,
    /// invalid roster/history, or malformed invitation contact.
    pub fn load(
        key: &MasterKey,
        sealed: &SealedState,
        provider: Provider,
    ) -> Result<Self, CryptoError> {
        let snapshot: GroupSessionSnapshot = unseal_borsh(key, sealed, SealPurpose::GroupSession)?;
        Self::from_snapshot(snapshot, provider)
    }

    fn from_snapshot(
        snapshot: GroupSessionSnapshot,
        provider: Provider,
    ) -> Result<Self, CryptoError> {
        let identity = Identity::from_snapshot(snapshot.identity, provider)?;
        let openmls_group_id = openmls::group::GroupId::from_slice(identity.group.as_bytes());
        let group = MlsGroup::load(identity.provider.storage(), &openmls_group_id)
            .map_err(|e| CryptoError::OpenMls(format!("load group: {e:?}")))?
            .ok_or(CryptoError::SnapshotMissingGroup)?;
        let group_id = identity.group;
        if group.group_id().as_slice() != group_id.as_bytes() {
            return Err(CryptoError::InvalidGroupId);
        }
        let roster = Roster::from_group(&group, group_id)?;
        let past = snapshot.past.checked(&roster)?;
        Ok(Self {
            identity,
            group,
            group_id,
            roster,
            past,
            joined_through: snapshot
                .joined_through
                .map(|(epoch, contact)| {
                    Ok::<_, CryptoError>((epoch, device::Contact::decode(&contact)?))
                })
                .transpose()?,
        })
    }
}

/// The transport keys a member's MLS credential carries.
pub(crate) fn decode_credential(
    credential: &Credential,
) -> Result<device::TransportKeys, CryptoError> {
    if credential.credential_type() != CredentialType::Basic {
        return Err(CryptoError::InvalidTransportKeys);
    }
    device::TransportKeys::from_credential(credential.serialized_content())
}

/// Run `f` (openmls processing a commit received from a peer) under
/// `catch_unwind`. The approval policy's check runs on the processed
/// result, so any current member can deliver a commit that reaches commit
/// staging. Vendored openmls 0.10 checks several staging conditions with
/// `debug_assert!` before it returns the typed error, for example the
/// update-path length in `treesync/diff.rs` (`PathLengthMismatch`), and
/// Vor's dev and test builds keep dependency debug assertions on. A
/// malformed commit would otherwise unwind the exchange task.
///
/// Scope: only `process_message_with_lifetime_policy` in
/// `apply_decoded_commit`. Processing stages the commit and leaves the
/// epoch unchanged; at most it consumes the handshake ratchet key that
/// decrypted the commit, as a rejected commit does. The epoch changes in
/// `merge_staged_commit`. Calls that change group state (`add_members`,
/// `join`, `merge_*`) stay outside this wrapper: catching a panic midway
/// through one could leave the group half-updated.
fn catch_openmls_panic<T, F>(label: &'static str, f: F) -> Result<T, CryptoError>
where
    F: FnOnce() -> Result<T, CryptoError>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(result) => result,
        Err(_) => Err(CryptoError::OpenMls(format!(
            "openmls panicked during {label}; input rejected"
        ))),
    }
}

/// borsh-serialize `value` into one wiped buffer of exactly its length, then
/// AEAD-seal under `key`. Used for the identity and group-session snapshots:
/// both embed openmls `MemoryStorage` values (signature private keys
/// among them), and we don't want the serialized form lingering in
/// the allocator's free pool after the seal completes. `kind` names
/// the value in error messages.
fn seal_borsh<T: borsh::BorshSerialize>(
    key: &MasterKey,
    value: &T,
    kind: SealPurpose,
    provider: &Provider,
) -> Result<SealedState, CryptoError> {
    let bytes = vor_ids::wiped::to_borsh(value)
        .map_err(|e| CryptoError::Borsh(format!("serialize {kind}: {e}")))?;
    Ok(SealedState(key.seal(kind, &bytes, &mut provider.rng())?))
}

/// Inverse of `seal_borsh`. The unsealed plaintext is held in a
/// `Zeroizing` buffer for the same reason: it carries the signature
/// private key until `Identity::from_snapshot` rehydrates it into
/// openmls storage.
fn unseal_borsh<T: borsh::BorshDeserialize>(
    key: &MasterKey,
    sealed: &SealedState,
    kind: SealPurpose,
) -> Result<T, CryptoError> {
    let bytes = key.unseal(kind, &sealed.0)?;
    borsh::from_slice(&bytes).map_err(|e| CryptoError::Borsh(format!("deserialize {kind}: {e}")))
}

impl vor_ids::sign::SigningKey for Identity {
    fn sign_statement(
        &self,
        statement: &vor_ids::sign::Statement,
        _: vor_ids::sign::SignPermit,
    ) -> Result<vor_ids::Signature, vor_ids::sign::SigningError> {
        use openmls_traits::signatures::Signer;
        let bytes = self
            .signature_keys
            .sign(statement.as_bytes())
            .map_err(|_| vor_ids::sign::SigningError)?;
        vor_ids::Signature::try_from(bytes.as_slice()).map_err(|_| vor_ids::sign::SigningError)
    }
}

impl crate::Committer<&mut GroupSession> {
    /// Evict the current member `approval` names for removal. Returns the
    /// commit bytes to fan out to remaining members. After the commit, the
    /// evicted member's session can no longer decrypt new traffic.
    ///
    /// **Forward secrecy.** openmls's default config retains zero past-
    /// epoch decryption secrets (`max_past_epochs = 0`, the default).
    /// Once `merge_pending_commit` advances the local epoch, the
    /// previous epoch's `application_data` keys are dropped and cannot
    /// be reconstructed even from this device's later state. The
    /// evicted member's pre-removal blocks, stored in the local
    /// content store, remain decryptable by current members for that
    /// epoch's lifetime (i.e. only this commit advances forward; older
    /// content stays readable by anyone who *was* a member then).
    /// From this commit on, no version authored by the removed member is
    /// accepted anywhere.
    ///
    /// # Errors
    /// Returns `InvalidApproval` for a non-removal approval, `CannotRemoveSelf`
    /// for this device, or `MemberNotFound` for an absent target. Propagates
    /// session staging, epoch/generation, permission, MLS commit, and approval
    /// validation errors. Failure leaves the session unchanged.
    pub fn remove_member(
        &mut self,
        approval: &approvals::Approval,
    ) -> Result<Vec<u8>, CryptoError> {
        let approvals::Action::Remove { device, .. } = approval.action() else {
            return Err(CryptoError::InvalidApproval);
        };
        self.session.transaction(move |staged| {
            if device == staged.device_id()? {
                return Err(CryptoError::CannotRemoveSelf(device));
            }
            let before = staged.roster.clone();
            let leaf_index = staged
                .roster
                .leaf(device)
                .ok_or(CryptoError::MemberNotFound(device))?
                .get();
            let key = device;
            let entered = staged
                .epoch()
                .next()
                .ok_or(CryptoError::InvalidPermissions)?;
            let mut permissions = staged.permissions();
            permissions.remove(&key, entered, approval.next().map(|next| next.chain))?;
            let bundle = staged
                .group
                .commit_builder()
                .leaf_node_lifetime_policy(staged.identity.provider.lifetimes()?)
                .propose_removals([LeafNodeIndex::new(leaf_index)])
                .propose_group_context_extensions(permissions.extensions()?)
                .map_err(|e| CryptoError::OpenMls(format!("permission proposal: {e:?}")))?
                .load_psks(staged.identity.provider.storage())
                .map_err(|e| CryptoError::OpenMls(format!("load commit PSKs: {e:?}")))?
                .build(
                    staged.identity.provider.rand(),
                    staged.identity.provider.crypto(),
                    &staged.identity.signature_keys,
                    |_| true,
                )
                .map_err(|e| CryptoError::OpenMls(format!("build membership: {e:?}")))?
                .stage_commit(&staged.identity.provider)
                .map_err(|e| CryptoError::OpenMls(format!("stage membership: {e:?}")))?;
            let (commit, _, _) = bundle.into_contents();
            staged.finish_commit(&before, &commit, Vec::new(), std::slice::from_ref(approval))
        })
    }

    /// The commit making the settings change `approval` approves, changing
    /// nothing else.
    ///
    /// # Errors
    /// Returns `InvalidApproval` for a non-settings approval. Propagates
    /// session staging, epoch, permission, MLS commit, and approval validation
    /// errors. Failure leaves the session unchanged.
    pub fn change_settings(
        &mut self,
        approval: &approvals::Approval,
    ) -> Result<Vec<u8>, CryptoError> {
        let approvals::Action::Settings { change, .. } = approval.action() else {
            return Err(CryptoError::InvalidApproval);
        };
        self.commit_governance(approval, move |governance, entered| {
            governance.settings = governance.settings.with(change);
            governance.settings_since = entered;
        })
    }

    /// The commit naming this device the vault's committer, as `approval`
    /// names it, changing nothing else: the named device's first commit,
    /// made through [`GroupSession::as_named_committer_mut`].
    ///
    /// # Errors
    /// Returns `InvalidApproval` for a non-committer approval. Propagates
    /// session staging, epoch, permission, MLS commit, and approval validation
    /// errors. Failure leaves the session unchanged.
    pub fn name_committer(
        &mut self,
        approval: &approvals::Approval,
    ) -> Result<Vec<u8>, CryptoError> {
        let approvals::Action::Committer { device, .. } = approval.action() else {
            return Err(CryptoError::InvalidApproval);
        };
        self.commit_governance(approval, move |governance, entered| {
            governance.committer = device;
            governance.committer_since = entered;
        })
    }

    /// The commit changing the roster's governance as `change` does, with
    /// the epoch the commit enters, under `approval`.
    fn commit_governance(
        &mut self,
        approval: &approvals::Approval,
        change: impl FnOnce(&mut crate::permissions::Governance, EpochId),
    ) -> Result<Vec<u8>, CryptoError> {
        self.session.transaction(move |staged| {
            let before = staged.roster.clone();
            let entered = staged
                .epoch()
                .next()
                .ok_or(CryptoError::InvalidPermissions)?;
            let mut permissions = staged.permissions();
            change(&mut permissions.governance, entered);
            let bundle = staged
                .group
                .commit_builder()
                .leaf_node_lifetime_policy(staged.identity.provider.lifetimes()?)
                .propose_group_context_extensions(permissions.extensions()?)
                .map_err(|e| CryptoError::OpenMls(format!("settings proposal: {e:?}")))?
                .load_psks(staged.identity.provider.storage())
                .map_err(|e| CryptoError::OpenMls(format!("load commit PSKs: {e:?}")))?
                .build(
                    staged.identity.provider.rand(),
                    staged.identity.provider.crypto(),
                    &staged.identity.signature_keys,
                    |_| true,
                )
                .map_err(|e| CryptoError::OpenMls(format!("build settings: {e:?}")))?
                .stage_commit(&staged.identity.provider)
                .map_err(|e| CryptoError::OpenMls(format!("stage settings: {e:?}")))?;
            let (commit, _, _) = bundle.into_contents();
            staged.finish_commit(&before, &commit, Vec::new(), std::slice::from_ref(approval))
        })
    }
}

/// A roster change a modified client frames whatever the authority approved,
/// for tests of the approval policy.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Clone, Copy)]
pub enum Forgery<'a> {
    /// Remove this member.
    Remove(vor_ids::DeviceKey),
    /// Admit `request` at `access`, with the writer grant `grant` carries.
    Admit {
        request: &'a pairing::VerifiedAccessRequest,
        access: vor_core::vault::MemberAccess,
        grant: &'a approvals::Approval,
    },
    /// Make this settings change.
    Settings(approvals::SettingsChange),
    /// Name this member the committer.
    Committer(vor_ids::DeviceKey),
}

#[cfg(any(test, feature = "test-utils"))]
impl GroupSession {
    /// A commit this device frames as a modified client would: `change`
    /// made to the roster, carrying `approvals` whatever they approve. The
    /// session stays as it was.
    ///
    /// # Errors
    /// Propagates session staging, epoch, membership, writer-grant, permission,
    /// and MLS commit/framing errors. This test helper skips approval-policy
    /// enforcement, but still requires structurally valid MLS operations.
    pub fn forged_commit(
        &self,
        change: Forgery<'_>,
        approvals: &[approvals::Approval],
    ) -> Result<Vec<u8>, CryptoError> {
        let staged = &mut self.staged()?;
        let entered = staged
            .epoch()
            .next()
            .ok_or(CryptoError::InvalidPermissions)?;
        let authority = staged.authority();
        let mut permissions = staged.permissions();
        let mut adds = Vec::new();
        let mut removals = Vec::new();
        match change {
            Forgery::Remove(device) => {
                let leaf = staged
                    .roster
                    .leaf(device)
                    .ok_or(CryptoError::MemberNotFound(device))?;
                // The chain an approval among them names, as an honest
                // committer takes it; the current one else.
                let chain = approvals
                    .iter()
                    .find_map(approvals::Approval::next)
                    .map_or(permissions.governance.data.chain, |next| next.chain);
                permissions.remove(&device, entered, Some(chain))?;
                removals.push(LeafNodeIndex::new(leaf.get()));
            }
            Forgery::Admit {
                request,
                access,
                grant,
            } => {
                permissions.add(permissions::Permission::forged(
                    request.device(),
                    vor_core::vault::AccessLevel::Member(access),
                    grant
                        .writer_grant(authority)?
                        .ok_or(CryptoError::InvalidApproval)?,
                    entered,
                ))?;
                adds.push(request.package.clone());
            }
            Forgery::Settings(settings) => {
                let governance = &mut permissions.governance;
                governance.settings = governance.settings.with(settings);
                governance.settings_since = entered;
            }
            Forgery::Committer(device) => {
                permissions.governance.committer = device;
                permissions.governance.committer_since = entered;
            }
        }
        let bundle = staged
            .group
            .commit_builder()
            .leaf_node_lifetime_policy(staged.identity.provider.lifetimes()?)
            .propose_adds(adds)
            .propose_removals(removals)
            .propose_group_context_extensions(permissions.extensions()?)
            .map_err(|e| CryptoError::OpenMls(format!("forged proposal: {e:?}")))?
            .force_self_update(true)
            .load_psks(staged.identity.provider.storage())
            .map_err(|e| CryptoError::OpenMls(format!("load commit PSKs: {e:?}")))?
            .build(
                staged.identity.provider.rand(),
                staged.identity.provider.crypto(),
                &staged.identity.signature_keys,
                |_| true,
            )
            .map_err(|e| CryptoError::OpenMls(format!("build forged commit: {e:?}")))?
            .stage_commit(&staged.identity.provider)
            .map_err(|e| CryptoError::OpenMls(format!("stage forged commit: {e:?}")))?;
        let (commit, _, _) = bundle.into_contents();
        MembershipCommit::wire(
            &staged.identity,
            &commit,
            Vec::new(),
            approvals,
            &staged.pending_roster()?,
        )
    }
}

impl GroupSession {
    /// A commit of this member's own, as a forked client builds one: an MLS
    /// self-update under its own leaf, in the vault's commit framing, with
    /// `approvals`, left pending in this session. For tests of the commit
    /// rule.
    ///
    /// # Errors
    /// Propagates session staging, MLS commit construction, and commit framing
    /// errors. Failure leaves the session unchanged.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn member_commit(
        &mut self,
        approvals: &[approvals::Approval],
    ) -> Result<Vec<u8>, CryptoError> {
        self.transaction(|staged| {
            let bundle = staged
                .group
                .commit_builder()
                .leaf_node_lifetime_policy(staged.identity.provider.lifetimes()?)
                .force_self_update(true)
                .load_psks(staged.identity.provider.storage())
                .map_err(|e| CryptoError::OpenMls(format!("load commit PSKs: {e:?}")))?
                .build(
                    staged.identity.provider.rand(),
                    staged.identity.provider.crypto(),
                    &staged.identity.signature_keys,
                    |_| true,
                )
                .map_err(|e| CryptoError::OpenMls(format!("build member commit: {e:?}")))?
                .stage_commit(&staged.identity.provider)
                .map_err(|e| CryptoError::OpenMls(format!("stage member commit: {e:?}")))?;
            let (commit, _, _) = bundle.into_contents();
            MembershipCommit::wire(
                &staged.identity,
                &commit,
                Vec::new(),
                approvals,
                &staged.pending_roster()?,
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Snapshot storage values live in wiped memory and encode exactly as a
    /// borsh map of byte strings, long values included.
    #[test]
    fn storage_values_are_wiped_and_encode_as_a_byte_map() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let plain: BTreeMap<Vec<u8>, Vec<u8>> = [
            (b"short".to_vec(), vec![1; 3]),
            (b"long".to_vec(), vec![2; 3 * STORAGE_VALUE_CHUNK + 5]),
            (b"empty".to_vec(), Vec::new()),
        ]
        .into_iter()
        .collect();
        let values = StorageValues(
            plain
                .iter()
                .map(|(key, value)| (key.clone(), zeroize::Zeroizing::new(value.clone())))
                .collect(),
        );
        for value in values.0.values() {
            wiped_on_drop(value);
        }
        let encoded = borsh::to_vec(&values).unwrap();
        assert_eq!(encoded, borsh::to_vec(&plain).unwrap());
        let decoded: StorageValues = borsh::from_slice(&encoded).unwrap();
        assert!(decoded
            .0
            .iter()
            .map(|(key, value)| (key, value.as_slice()))
            .eq(plain.iter().map(|(key, value)| (key, value.as_slice()))));
    }

    /// A length past the end of the input fails after reading what is there,
    /// without reserving the claimed length.
    #[test]
    fn a_corrupt_storage_value_length_reserves_only_what_arrives() {
        let mut input: &[u8] = &[9; 10];
        assert!(read_wiped(&mut input, usize::MAX / 2).is_err());
        let mut input: &[u8] = &[9; 10];
        let read = read_wiped(&mut input, 10).unwrap();
        assert_eq!(read.as_slice(), &[9; 10]);
        assert_eq!(read.capacity(), 10);
    }

    /// The test vaults' authority key for `group`.
    fn authority(group: GroupId) -> approvals::AuthoritySigner {
        approvals::AuthoritySigner::derive(
            vor_test_fixtures::test_master_key().authority_root(),
            group,
        )
    }

    /// The authority's approval of `action` in `session`'s vault.
    fn approve(session: &GroupSession, action: approvals::Action) -> approvals::Approval {
        authority(session.group_id())
            .approve(
                &approvals::ApprovalRequest::new(session.group_id(), action),
                None,
            )
            .unwrap()
    }

    /// The authority's approval of removing `device` from `session`'s
    /// vault. A reader's removal names the next generation by the readers
    /// it leaves and a chain made up from the one before, as the shared
    /// fixture does: a session test holds no data keys.
    fn removal(session: &GroupSession, device: vor_ids::DeviceKey) -> approvals::Approval {
        let next = session
            .remaining_after(device)
            .unwrap()
            .map(|owed| approvals::NextGeneration {
                chain: vor_core::keys::KeyChain::from_bytes(
                    vor_ids::sign::HashDomain::DataKeyChain
                        .digest(&[owed.chain.as_bytes(), device.as_bytes()]),
                ),
                readers: approvals::ReaderSet::of(
                    owed.readers
                        .iter()
                        .map(|(device, keys)| (*device, keys))
                        .collect(),
                ),
            });
        authority(session.group_id())
            .approve(
                &approvals::ApprovalRequest::new(
                    session.group_id(),
                    session.removal_of(device).unwrap(),
                ),
                next,
            )
            .unwrap()
    }

    /// A new vault `group` whose creator draws from `seed`'s stream `label`.
    fn create(group: GroupId, seed: u64, label: &str) -> GroupSession {
        let master = vor_test_fixtures::test_master_key();
        GroupSession::create(
            Identity::for_vault(master, group, crate::provider::seeded(seed, label)).unwrap(),
            master.authority_root(),
        )
        .unwrap()
    }

    /// Admit a device drawing from `seed`'s stream `label` to `owner`'s
    /// group through its own invitation, the committer's verification, the
    /// authority's approval and the committer's add, and the joiner's
    /// acceptance of the signed grant. Returns the joined session and the
    /// commit the other members apply.
    fn admit(owner: &mut GroupSession, seed: u64, label: &str) -> (GroupSession, Vec<u8>) {
        let master = vor_test_fixtures::test_master_key();
        let invitation = owner
            .as_committer()
            .unwrap()
            .create_invitation(vor_test_fixtures::onion_address(1))
            .unwrap();
        let attempt = pairing::JoinAttempt::from_invitation(
            &invitation,
            pairing::DispatchWindow::IMMEDIATE,
            master,
            crate::provider::seeded(seed, label),
        )
        .unwrap();
        let verified = owner
            .verify_access_request(attempt.request(), &invitation)
            .unwrap();
        let approval = approve(
            owner,
            approvals::Action::Admit(approvals::Admission::of(
                &verified,
                vor_core::vault::MemberAccess::ReadWrite,
            )),
        );
        let mut staged = GroupSession::load(
            master,
            &owner.save_sealed(master).unwrap(),
            owner.provider().fresh_storage(),
        )
        .unwrap();
        let outcome = staged
            .as_committer_mut()
            .unwrap()
            .add_access_request(&verified, &approval)
            .unwrap();
        *owner = staged;
        let carry = owner
            .carry_generation(
                &owner.start_address_generation().unwrap(),
                verified.device(),
            )
            .unwrap();
        let transition = membership::MembershipTransition::added(
            MembershipCommit::decode(outcome.commit()).unwrap(),
            outcome.welcome().clone(),
            carry,
        )
        .unwrap();
        let grant = owner
            .as_committer()
            .unwrap()
            .sign_access_grant(attempt.request(), &transition)
            .unwrap();
        (attempt.accept(&grant).unwrap().0, outcome.commit().to_vec())
    }

    /// MLS lets a committer's own path leaf carry a new credential. A
    /// committer whose leaf names other transport keys is refused by every
    /// member, which keeps the keys its roster held.
    #[test]
    fn a_commit_changing_the_committers_transport_keys_is_refused() {
        let master = vor_test_fixtures::test_master_key();
        let group = GroupId::from_bytes([0xAB; 32]);
        let mut owner = create(group, 3107, "owner");
        let (mut member, _) = admit(&mut owner, 3107, "member");
        let committer = owner.device_id().unwrap();
        let keys = member.transport_keys(committer).unwrap().clone();
        let other = device::DeviceSecrets::derive(
            master,
            group,
            vor_test_fixtures::clock::fixture_device(9),
        )
        .public();
        assert_ne!(other, keys);
        let credential = CredentialWithKey {
            credential: BasicCredential::new(other.credential()).into(),
            signature_key: owner.identity.signature_keys.public().into(),
        };
        let bundle = owner
            .group
            .commit_builder()
            .leaf_node_lifetime_policy(owner.identity.provider.lifetimes().unwrap())
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_credential_with_key(credential)
                    .build(),
            )
            .force_self_update(true)
            .load_psks(owner.identity.provider.storage())
            .unwrap()
            .build(
                owner.identity.provider.rand(),
                owner.identity.provider.crypto(),
                &owner.identity.signature_keys,
                |_| true,
            )
            .unwrap()
            .stage_commit(&owner.identity.provider)
            .unwrap();
        let (commit, _, _) = bundle.into_contents();
        let wire =
            MembershipCommit::wire(&owner.identity, &commit, Vec::new(), &[], owner.roster())
                .unwrap();
        let epoch = member.epoch();
        assert!(matches!(
            MembershipCommit::decode(&wire).and_then(|commit| commit.apply(&mut member)),
            Err(CryptoError::InvalidTransportKeys)
        ));
        assert_eq!(member.epoch(), epoch);
        assert_eq!(member.transport_keys(committer), Some(&keys));
    }

    /// A committer cannot attach a different policy history to the MLS
    /// transition, even with a valid signature over both claims.
    #[test]
    fn attested_policy_must_match_the_mls_result() {
        let group = GroupId::from_bytes([0xAC; 32]);
        let mut owner = create(group, 3110, "owner");
        let (mut member, _) = admit(&mut owner, 3110, "member");
        let before = owner.roster().clone();
        let change = approvals::SettingsChange::VersionLimit(VersionLimit::AtMost(
            std::num::NonZeroU16::MIN,
        ));
        let approval = authority(group)
            .approve(
                &approvals::ApprovalRequest::new(
                    group,
                    approvals::Action::Settings {
                        change,
                        replaces: before.settings_since(),
                    },
                ),
                None,
            )
            .unwrap();
        let encoded = owner
            .as_committer_mut()
            .unwrap()
            .change_settings(&approval)
            .unwrap();
        // Preserve the original MLS bytes from the wire envelope.
        let mut input = encoded.as_slice();
        let commit: Vec<u8> = BorshDeserialize::deserialize_reader(&mut input).unwrap();
        let after = before.encode_policy();
        let attestation = split::CommitAttestation::sign(
            &owner.identity,
            group,
            before.epoch(),
            commit_digest(&commit, &[], &[approval], &after),
        )
        .unwrap();
        let forged = borsh::to_vec(&OutgoingCommit {
            commit: &commit,
            refreshes: &[],
            approvals: &[approval],
            after: &after,
            committer: owner.device_id().unwrap(),
            attestation,
        })
        .unwrap();
        let decoded = MembershipCommit::decode(&forged).unwrap();
        assert!(decoded.advance_roster(&before).is_err());
        assert!(matches!(
            decoded.apply(&mut member),
            Err(CryptoError::InvalidAttestation)
        ));
        assert!(member.roster() == &before);
        let mut damaged = forged;
        *damaged.last_mut().unwrap() ^= 1;
        assert!(MembershipCommit::decode(&damaged).is_err());
    }

    #[test]
    fn malformed_committer_commit_preserves_the_previous_session() {
        let group = GroupId::from_bytes([0xA8; 32]);
        let mut owner = create(group, 3104, "owner");
        let (mut member, _) = admit(&mut owner, 3104, "member");
        let epoch = member.epoch();
        let roster: Vec<_> = member.roster().members().collect();
        let malformed = permissions::Permissions::creator(&owner.identity, &authority(group))
            .unwrap()
            .extensions()
            .unwrap();
        let bundle = owner
            .group
            .commit_builder()
            .leaf_node_lifetime_policy(owner.identity.provider.lifetimes().unwrap())
            .propose_group_context_extensions(malformed)
            .unwrap()
            .load_psks(owner.identity.provider.storage())
            .unwrap()
            .build(
                owner.identity.provider.rand(),
                owner.identity.provider.crypto(),
                &owner.identity.signature_keys,
                |_| true,
            )
            .unwrap()
            .stage_commit(&owner.identity.provider)
            .unwrap();
        let (commit, _, _) = bundle.into_contents();
        let wire =
            MembershipCommit::wire(&owner.identity, &commit, Vec::new(), &[], owner.roster())
                .unwrap();
        assert!(matches!(
            MembershipCommit::decode(&wire).and_then(|commit| commit.apply(&mut member)),
            Err(CryptoError::InvalidPermissions)
        ));
        assert_eq!(member.epoch(), epoch);
        assert_eq!(member.roster().epoch(), epoch);
        assert_eq!(member.roster().members().collect::<Vec<_>>(), roster);
    }

    #[test]
    fn a_received_commit_from_another_member_is_rejected_before_merge() {
        let group = GroupId::from_bytes([0xA7; 32]);
        let mut owner = create(group, 3102, "owner");
        let (mut bob, _) = admit(&mut owner, 3102, "bob");
        let (carol, added_carol) = admit(&mut owner, 3102, "carol");
        MembershipCommit::decode(&added_carol)
            .unwrap()
            .apply(&mut bob)
            .unwrap();
        let epoch = owner.epoch();
        let removal = removal(&owner, carol.device_id().unwrap());
        let (commit, _, _) = bob
            .group
            .remove_members(
                &bob.identity.provider,
                &bob.identity.signature_keys,
                &[LeafNodeIndex::new(carol.author_index().get())],
            )
            .unwrap();
        let forged = MembershipCommit::wire(
            &bob.identity,
            &commit,
            Vec::new(),
            std::slice::from_ref(&removal),
            bob.roster(),
        )
        .unwrap();
        assert!(matches!(
            MembershipCommit::decode(&forged).and_then(|commit| commit.apply(&mut owner)),
            Err(CryptoError::NotCommitter)
        ));
        assert_eq!(owner.epoch(), epoch);
        assert_eq!(owner.roster().members().len(), 3);
    }

    #[test]
    fn loading_reconstructs_current_roster_from_mls() {
        let master = vor_test_fixtures::test_master_key();
        let session = create(GroupId::from_bytes([81; 32]), 4404, "owner");
        let expected: Vec<_> = session.roster().members().collect();
        let sealed = session.save_sealed(master).unwrap();
        let loaded =
            GroupSession::load(master, &sealed, session.provider().fresh_storage()).unwrap();
        assert_eq!(loaded.roster().members().collect::<Vec<_>>(), expected);
    }

    /// A sealed record of past stays that starts after the epoch the
    /// session holds is refused as it loads.
    #[test]
    fn loading_refuses_a_past_the_session_never_held() {
        let master = vor_test_fixtures::test_master_key();
        let session = create(GroupId::from_bytes([82; 32]), 4405, "owner");
        let mut snapshot: GroupSessionSnapshot = unseal_borsh(
            master,
            &session.save_sealed(master).unwrap(),
            vor_keys::SealPurpose::GroupSession,
        )
        .unwrap();
        snapshot.past = roster::PastMembership::from_epoch(session.epoch().next().unwrap());
        let sealed = seal_borsh(
            master,
            &snapshot,
            vor_keys::SealPurpose::GroupSession,
            session.provider(),
        )
        .unwrap();
        assert!(matches!(
            GroupSession::load(master, &sealed, session.provider().fresh_storage()),
            Err(CryptoError::InvalidPermissions)
        ));
    }

    /// A storage lock that a panicking thread left poisoned fails sealing
    /// and staging with a typed error instead of a panic.
    #[test]
    fn a_poisoned_storage_lock_is_a_typed_error() {
        let master = vor_test_fixtures::test_master_key();
        let mut owner = create(GroupId::from_bytes([0xAC; 32]), 3108, "owner");
        let storage = owner.provider().storage();
        std::thread::scope(|scope| {
            let poisoner = scope.spawn(|| {
                let _held = storage.values.write();
                panic!("poison the MLS storage lock");
            });
            assert!(poisoner.join().is_err());
        });
        assert!(matches!(
            owner.save_sealed(master),
            Err(CryptoError::StoragePoisoned)
        ));
        assert!(matches!(
            owner.identity.save_sealed(master),
            Err(CryptoError::StoragePoisoned)
        ));
        assert!(matches!(
            owner.as_committer_mut().unwrap().commit_refreshes(&[]),
            Err(CryptoError::StoragePoisoned)
        ));
    }

    /// A session's record of earlier membership grows by one stay per
    /// removal it sees and not at all with commits that remove nobody,
    /// however many; it still answers who was a member at each epoch.
    #[test]
    fn past_membership_grows_with_removals_only() {
        let group = GroupId::from_bytes([0xAA; 32]);
        let mut owner = create(group, 3106, "owner");
        let (member, _) = admit(&mut owner, 3106, "member");
        let device = member.device_id().unwrap();
        let past = |session: &GroupSession| {
            let snapshot = session.snapshot().unwrap();
            borsh::to_vec(&snapshot).unwrap().len()
                - borsh::to_vec(&snapshot.identity).unwrap().len()
        };
        let before = past(&owner);
        for _ in 0..10 {
            owner
                .as_committer_mut()
                .unwrap()
                .commit_refreshes(&[])
                .unwrap();
        }
        assert_eq!(past(&owner), before);
        let removal = removal(&owner, device);
        owner
            .as_committer_mut()
            .unwrap()
            .remove_member(&removal)
            .unwrap();
        assert!(past(&owner) > before);
        let left = owner.epoch();
        assert!(owner.was_member_at(device, EpochId::new(left.get() - 1)));
        assert!(!owner.was_member_at(device, left));
        assert!(!owner.was_member_at(device, EpochId::FIRST));
    }

    /// A Welcome is attacker-controlled input; its group id length is
    /// validated before any session state exists.
    #[test]
    fn join_rejects_welcome_with_non_32_byte_group_id() {
        let master = vor_test_fixtures::test_master_key();
        let inviter = Identity::for_vault(
            master,
            GroupId::from_bytes([0; 32]),
            crate::provider::seeded(4403, "inviter"),
        )
        .unwrap();
        let joiner = Identity::for_vault(
            master,
            GroupId::from_bytes([0; 32]),
            crate::provider::seeded(4403, "joiner"),
        )
        .unwrap();
        let joiner_kp = joiner.key_package().unwrap();
        let config = MlsGroupCreateConfig::builder()
            .capabilities(permissions::capabilities())
            .with_group_context_extensions(
                permissions::Permissions::creator(
                    &inviter,
                    &authority(GroupId::from_bytes([0; 32])),
                )
                .unwrap()
                .extensions()
                .unwrap(),
            )
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        let mut group = MlsGroup::new_with_group_id(
            &inviter.provider,
            &inviter.signature_keys,
            &config,
            openmls::group::GroupId::from_slice(&[7; 16]),
            inviter.credential_with_key.clone(),
        )
        .unwrap();
        let key_package = pairing::validate_key_package(&joiner_kp, &inviter.provider).unwrap();
        let welcome = group
            .commit_builder()
            .leaf_node_lifetime_policy(inviter.provider.lifetimes().unwrap())
            .propose_adds([key_package])
            .load_psks(inviter.provider.storage())
            .unwrap()
            .build(
                inviter.provider.rand(),
                inviter.provider.crypto(),
                &inviter.signature_keys,
                |_| true,
            )
            .unwrap()
            .stage_commit(&inviter.provider)
            .unwrap()
            .into_welcome_msg()
            .unwrap();
        let welcome = crate::Welcome::try_from(welcome.tls_serialize_detached().unwrap()).unwrap();
        assert!(matches!(
            GroupSession::join(&welcome, joiner),
            Err(CryptoError::InvalidGroupId)
        ));
    }
}
