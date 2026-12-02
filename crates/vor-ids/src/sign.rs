//! The shared registry for signing, key derivation, and hash/MAC purposes.
use crate::Signature;
use zeroize::Zeroizing;

/// The bytes of the length before each framed field.
const FIELD_LENGTH_BYTES: usize = 8;

macro_rules! domains {
    ($name:ident { $($variant:ident => $tag:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];
            #[must_use]
            pub const fn tag(self) -> &'static str {
                match self { $(Self::$variant => $tag),+ }
            }
        }
    };
}
domains! { SignDomain {
    WriterGrant => "vor.entry.writer_grant.v2",
    Counter => "vor.entry.counter.v5",
    Prune => "vor.entry.prune.v1",
    Extension => "vor.extension.signature.v2",
    AccessRequest => "vor.access_request.v2",
    AccessGrant => "vor.access_grant.v2",
    Invitation => "vor.invitation.v2",
    ConnectionAck => "vor.connection.ack.v3",
    CommitAttestation => "vor.commit.attestation.v1",
    Bundle => "vor.bundle.signature.v1",
    Approval => "vor.vault.approval.v1",
    ApprovalRequest => "vor.vault.approval_request.v1",
    KeyGrant => "vor.vault.key_grant.v2",
    LagNotice => "vor.vault.lag_notice.v1",
    PruneAsk => "vor.vault.prune_ask.v1",
    PruneRelay => "vor.vault.prune_relay.v1",
} }
domains! { DeriveDomain {
    Storage => "vor.store.storage.v2",
    EntrySeal => "vor.store.entry_seal.v1",
    EntryVersionSeal => "vor.store.entry_version_seal.v1",
    NoiseStatic => "vor.noise.static.v2",
    NoiseEntropy => "vor.noise.entropy.v1",
    KemStatic => "vor.kem.static.v1",
    InvitationPsk => "vor.invitation.psk.v1",
    OnionIdentity => "vor.onion.identity.v2",
    OnionDiscovery => "vor.onion.discovery.v2",
    OnionInvitation => "vor.onion.invitation.v2",
    ExtensionMemberMac => "vor.extension.member_mac.v1",
    LocalStorage => "vor.store.local.v1",
    EpochAddress => "vor.onion.epoch.v2",
    OnionCarry => "vor.onion.carry.v1",
    FileSession => "vor.files.session.v3",
    VaultFinder => "vor.vault.finder.v1",
    PasswordSecret => "vor.vault.password_secret.v1",
    SlotTable => "vor.vault.slot_table.v1",
    PasswordSlot => "vor.vault.password_slot.v1",
    FactorSlot => "vor.vault.factor_slot.v1",
    KeyShare => "vor.vault.key_share.v1",
    RecoveryShare => "vor.vault.recovery_share.v1",
    MasterShare => "vor.vault.master_share.v1",
    BundleSigning => "vor.bundle.signing.v1",
    BundleAgreement => "vor.bundle.agreement.v1",
    BundleKem => "vor.bundle.kem.v1",
    BundleSeal => "vor.bundle.seal.v1",
    BundleRecords => "vor.bundle.records.v1",
    BundleFiller => "vor.bundle.filler.v1",
    VaultAuthority => "vor.vault.authority.v1",
    DataKeys => "vor.vault.data_keys.v1",
    DataKey => "vor.vault.data_key.v2",
    ContentSeal => "vor.entry.content_seal.v1",
    EntryIdKey => "vor.entry.id_key.v1",
    KeyWrap => "vor.vault.key_wrap.v1",
} }
domains! { HashDomain {
    CommitChain => "vor.commit.chain.v2",
    CommitBody => "vor.commit.body.v1",
    Transfer => "vor.vault.transfer.v2",
    InvitationId => "vor.invitation.id.v2",
    InvitationRequest => "vor.invitation.request.v2",
    AccessGrantId => "vor.access_grant.id.v2",
    EntryAvailability => "vor.entry.availability.v3",
    InventorySummary => "vor.inventory.summary.v1",
    InventoryAgreement => "vor.inventory.agreement.v1",
    EntryRevision => "vor.entry.revision.v10",
    EntryVersion => "vor.entry.version.v10",
    PruneRecord => "vor.entry.prune_record.v2",
    EntryId => "vor.entry.id.v1",
    KeyGrantId => "vor.vault.key_grant_id.v1",
    DataKeyChain => "vor.vault.data_key_chain.v1",
    GenerationStart => "vor.vault.generation_start.v1",
    ReaderSet => "vor.vault.reader_set.v1",
    ApprovalPlan => "vor.vault.approval_plan.v1",
    PruneObservation => "vor.vault.prune_observation.v1",
    PruneHistoryRecord => "vor.vault.prune_history_record.v1",
    FileRecords => "vor.files.records.v4",
    FileRecordLeaf => "vor.files.record_leaf.v1",
    FileRecordNode => "vor.files.record_node.v1",
    FileSealed => "vor.files.sealed.v2",
    FileDownload => "vor.files.download.v2",
    ExtensionMemberMac => "vor.extension.member_mac_tag.v1",
    FileRecord => "vor.files.record.v2",
    NoisePrologue => "vor.noise.prologue.v3",
    AccessRequestDigest => "vor.access_request.digest.v1",
    MembershipRemoval => "vor.membership.removal.v1",
    MembershipRefresh => "vor.membership.refresh.v1",
    JoinCode => "vor.join.code.v1",
    OnionBlind => "vor.onion.blind.v2",
    OnionPrefix => "vor.onion.prefix.v2",
    SimStream => "vor.sim.stream.v2",
    BundleKeyId => "vor.bundle.key_id.v1",
    PairingCode => "vor.bundle.pairing_code.v1",
    QrSequence => "vor.bundle.qr_sequence.v1",
    BundleFile => "vor.bundle.file_name.v1",
} }
impl HashDomain {
    /// The framed preimage of a hash or MAC under this domain.
    #[must_use]
    pub fn frame(self, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
        frame(self.tag(), parts)
    }

    /// The SHA-256 digest of `parts` framed under this domain.
    #[must_use]
    pub fn digest(self, parts: &[&[u8]]) -> [u8; 32] {
        use sha2::Digest;
        sha2::Sha256::digest(&*self.frame(parts)).into()
    }

    /// The one keyed hash: HMAC-SHA256 under `key` of `parts` framed under
    /// this domain, in wiped memory.
    #[must_use]
    pub fn mac(self, key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
        use hmac::Mac;
        Zeroizing::new(self.hmac(key, parts).finalize().into_bytes().into())
    }

    /// Whether `tag` is [`Self::mac`] of `parts` under `key`, compared in
    /// constant time.
    #[must_use]
    pub fn verify_mac(self, key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
        use hmac::Mac;
        self.hmac(key, parts).verify_slice(tag).is_ok()
    }

    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> hmac::Hmac<sha2::Sha256> {
        use hmac::{KeyInit, Mac};
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key)
            .expect("HMAC accepts a key of any length");
        mac.update(&self.frame(parts));
        mac
    }
}

impl DeriveDomain {
    /// The framed info or label of a key derivation under this domain.
    #[must_use]
    pub fn frame(self, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
        frame(self.tag(), parts)
    }
}

/// An immutable signing statement. Its buffer is wiped on drop.
///
/// ```compile_fail
/// use vor_ids::sign::{DeriveDomain, Statement};
/// let invalid = Statement::new(DeriveDomain::Storage, &[b"body"]);
/// ```
/// ```compile_fail
/// use vor_ids::sign::{HashDomain, Statement};
/// let invalid = Statement::new(HashDomain::Transfer, &[b"body"]);
/// ```
/// A signing domain frames only statements:
/// ```compile_fail
/// use vor_ids::sign::SignDomain;
/// let invalid = SignDomain::Invitation.frame(&[b"body"]);
/// ```
#[derive(Clone)]
pub struct Statement(Zeroizing<Vec<u8>>);
impl Statement {
    #[must_use]
    pub fn new(domain: SignDomain, parts: &[&[u8]]) -> Self {
        Self(frame(domain.tag(), parts))
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Each field, including the domain, has an unsigned 64-bit big-endian length.
/// The buffer is allocated once at the frame's exact length, so no partial
/// copy of a secret part is freed unwiped.
fn frame(tag: &str, parts: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let fields = || std::iter::once(tag.as_bytes()).chain(parts.iter().copied());
    let length = fields().map(|part| FIELD_LENGTH_BYTES + part.len()).sum();
    let mut bytes = Zeroizing::new(Vec::with_capacity(length));
    for part in fields() {
        bytes.extend_from_slice(
            &u64::try_from(part.len())
                .expect("a slice length fits u64")
                .to_be_bytes(),
        );
        bytes.extend_from_slice(part);
    }
    bytes
}

/// The signing-key provider could not produce a signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the signing key could not sign")]
pub struct SigningError;

/// Permission to sign, which only [`sign`] holds, so [`sign`] is the one way
/// to sign a statement.
///
/// ```compile_fail
/// use vor_ids::sign::{SignDomain, SigningKey, Statement};
/// let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
/// let statement = Statement::new(SignDomain::Sync, &[b"body"]);
/// let _ = key.sign_statement(&statement, vor_ids::sign::SignPermit(()));
/// ```
pub struct SignPermit(());

/// Adapter for the identity's signing-key provider. Callers sign through
/// [`sign`].
pub trait SigningKey {
    /// # Errors
    /// Returns [`SigningError`] when the provider cannot sign the statement.
    fn sign_statement(
        &self,
        statement: &Statement,
        permit: SignPermit,
    ) -> Result<Signature, SigningError>;
}
impl SigningKey for ed25519_dalek::SigningKey {
    fn sign_statement(
        &self,
        statement: &Statement,
        _: SignPermit,
    ) -> Result<Signature, SigningError> {
        use ed25519_dalek::Signer;
        Ok(self.sign(statement.as_bytes()).into())
    }
}
/// The one signing of a statement.
///
/// # Errors
/// Returns [`SigningError`] when the key provider cannot produce a signature.
pub fn sign<K: SigningKey + ?Sized>(
    key: &K,
    statement: &Statement,
) -> Result<Signature, SigningError> {
    key.sign_statement(statement, SignPermit(()))
}
/// A decoded signed message awaiting authentication.
pub trait Message {
    fn statement(&self) -> Statement;
    fn signature(&self) -> &Signature;
}

impl<T: Message + ?Sized> Message for &T {
    fn statement(&self) -> Statement {
        T::statement(self)
    }
    fn signature(&self) -> &Signature {
        T::signature(self)
    }
}

/// A signed statement whose signature still needs authentication.
pub struct SignedStatement {
    statement: Statement,
    signature: Signature,
}
impl SignedStatement {
    #[must_use]
    pub fn new(statement: Statement, signature: Signature) -> Self {
        Self {
            statement,
            signature,
        }
    }
}
impl Message for SignedStatement {
    fn statement(&self) -> Statement {
        self.statement.clone()
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
}

/// Evidence that this immutable message passed signature verification by
/// the device key it records.
#[derive(Clone, Debug)]
pub struct Verified<T> {
    message: T,
    signer: crate::DeviceKey,
}
impl<T: Message> TryFrom<(T, &crate::DeviceKey)> for Verified<T> {
    type Error = crate::BadSignature;
    /// The one verification of a signed message, by a checked device key.
    fn try_from((message, key): (T, &crate::DeviceKey)) -> Result<Self, Self::Error> {
        key.verify(&message.statement(), message.signature())?;
        Ok(Self {
            message,
            signer: *key,
        })
    }
}
impl<T> Verified<T> {
    #[must_use]
    pub fn message(&self) -> &T {
        &self.message
    }
    #[must_use]
    pub fn into_message(self) -> T {
        self.message
    }
    /// The device key whose signature verified.
    #[must_use]
    pub fn signer(&self) -> crate::DeviceKey {
        self.signer
    }
    #[must_use]
    pub fn as_ref(&self) -> Verified<&T> {
        Verified {
            message: &self.message,
            signer: self.signer,
        }
    }
}
impl<T: Clone> Verified<&T> {
    #[must_use]
    pub fn into_owned(self) -> Verified<T> {
        Verified {
            message: self.message.clone(),
            signer: self.signer,
        }
    }
}
impl<T> std::ops::Deref for Verified<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.message
    }
}
impl<T: borsh::BorshSerialize> borsh::BorshSerialize for Verified<T> {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        self.message.serialize(writer)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_frame_fills_one_exact_allocation() {
        let secret = [7u8; 4000];
        let framed = super::frame("vor.test", &[&secret[..], b"", b"tail"]);
        assert_eq!(framed.len(), 4 * super::FIELD_LENGTH_BYTES + 8 + 4000 + 4);
        assert_eq!(framed.capacity(), framed.len());
    }
}
