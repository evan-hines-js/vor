//! Point-to-point channels: Noise IK with a pre-shared key and hybrid
//! forward secrecy (`Noise_IKpsk0+hfs_25519+MLKEM768_ChaChaPoly_BLAKE2s`).
//! The initiator always knows the responder's static keys, so the responder
//! authenticates the caller before sending anything. The pre-shared key is
//! the secret of the initiator's encapsulation to a member's static
//! ML-KEM-768 key, sent ahead of Noise's first message, or, at an
//! invitation's address, the key derived from that invitation's secret. The
//! `e1`/`ekem1` tokens add an ephemeral ML-KEM-768 exchange, so every key
//! after the first message depends on both X25519 and ML-KEM;
//! authentication is X25519's. All randomness comes from the caller's
//! controlled seed. Each phase is a type consumed on advance.
//!
//! Every message has one size wherever it falls, so an observer of the
//! connection learns its volume only to a bucket. The handshake payload is
//! padded inside Noise's encryption, so every first message is
//! [`FIRST_MESSAGE_BYTES`] and every reply [`REPLY_BYTES`]. After the
//! handshake, frames travel in two independent Noise cipher states (counter
//! nonces, one per direction) as cells of [`CELL_BYTES`], each sealed on its
//! own; a direction ends with filler cells and its closing frame, so its
//! whole count of cells is a bucket. The counter nonce orders every cell, so
//! none can be forged, dropped, or reordered.
use crate::kem::{self, KemCiphertext, KemPublic, KemSecret};
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce};
use snow::{
    params::{CipherChoice, DHChoice, HashChoice, KemChoice},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Kem, Random},
};
use std::{cell::RefCell, num::NonZeroU64};
use vor_keys::padding;
use zeroize::{Zeroize, Zeroizing};

mod handshake;
pub use handshake::accept;
use handshake::params;
#[cfg(test)]
use handshake::{accept_with, unpadded};

mod receive;
pub use receive::Receiver;

const PATTERN: &str = "Noise_IKpsk0+hfs_25519+MLKEM768_ChaChaPoly_BLAKE2s";
const NOISE_MESSAGE_BYTES: usize = 65535;
const TAG_BYTES: usize = 16;
/// The bound application frames are measured against: a frame and an
/// authentication tag fit in this many bytes.
pub const MAX_TRANSPORT_FRAME_BYTES: usize = 1024 * 1024;
/// Largest application frame the channel carries.
pub const MAX_FRAME_BYTES: usize = MAX_TRANSPORT_FRAME_BYTES - TAG_BYTES;
/// Largest handshake payload either side may send.
pub const MAX_HANDSHAKE_PAYLOAD: usize = 8 * 1024;
/// A handshake payload as Noise carries it: its length (two bytes), the
/// payload, and zeros to this size.
const PADDED_PAYLOAD_BYTES: usize = 2 + MAX_HANDSHAKE_PAYLOAD;
/// Every first message a caller sends: a member's encapsulation ahead of
/// Noise's first message, which carries the cleartext X25519 ephemeral key,
/// the sealed ephemeral ML-KEM key, the sealed static key and the sealed
/// padded payload. A joiner sends no encapsulation and pads its payload by
/// as much, so its first message has the same size. The transport reads
/// exactly this from a caller it has not admitted.
pub const FIRST_MESSAGE_BYTES: usize = kem::CIPHERTEXT_BYTES
    + X25519_BYTES
    + (kem::ENCAPSULATION_KEY_BYTES + TAG_BYTES)
    + (X25519_BYTES + TAG_BYTES)
    + (PADDED_PAYLOAD_BYTES + TAG_BYTES);
/// Every reply a responder sends: its cleartext X25519 ephemeral key, the
/// sealed encapsulation to the caller's ephemeral ML-KEM key, and the sealed
/// padded payload.
pub const REPLY_BYTES: usize =
    X25519_BYTES + (kem::CIPHERTEXT_BYTES + TAG_BYTES) + (PADDED_PAYLOAD_BYTES + TAG_BYTES);
/// Every transport message after the handshake is whole cells of this
/// size: four Tor relay-cell data payloads (498 bytes each in relay-cell
/// format v0), so a cell fills whole relay cells.
pub const CELL_BYTES: usize = 4 * 498;
/// What a cell carries inside its authentication tag.
pub const CELL_PLAINTEXT_BYTES: usize = CELL_BYTES - TAG_BYTES;
/// A cell's kind and its four-byte count: a frame's length or the filler
/// still to come.
const CELL_HEADER_BYTES: usize = 5;
/// The frame bytes the first cell of a frame carries.
const FRAME_CELL_CAPACITY: usize = CELL_PLAINTEXT_BYTES - CELL_HEADER_BYTES;
/// The frame bytes each later cell of a frame carries.
const MORE_CELL_CAPACITY: usize = CELL_PLAINTEXT_BYTES - 1;
const FRAME_CELL: u8 = 0;
const MORE_CELL: u8 = 1;
const FILLER_CELL: u8 = 2;
/// The fewest cells a direction totals once closed, so an idle Sync and
/// one moving a few versions look alike.
pub const FLOOR_CELLS: NonZeroU64 = NonZeroU64::new(32).expect("a nonzero floor");
/// The cells of the largest frame.
const MAX_FRAME_CELLS: u64 = cells_for(MAX_FRAME_BYTES) as u64;
/// Largest message the channel seals: the largest frame's cells. Filler
/// leaves in messages of at most [`FILLER_CELLS_PER_MESSAGE`] cells.
pub const MAX_SEALED_BYTES: usize = cells_for(MAX_FRAME_BYTES) * CELL_BYTES;
/// The filler cells one closing message carries at most.
const FILLER_CELLS_PER_MESSAGE: u32 = 64;
const _: () = assert!(FILLER_CELLS_PER_MESSAGE as u64 <= MAX_FRAME_CELLS);

/// The cells a frame of `length` bytes takes.
const fn cells_for(length: usize) -> usize {
    if length <= FRAME_CELL_CAPACITY {
        1
    } else {
        1 + (length - FRAME_CELL_CAPACITY).div_ceil(MORE_CELL_CAPACITY)
    }
}

/// The cells a frame of `length` bytes takes, if the channel carries it.
fn frame_cells(length: usize) -> Result<u64, NoiseError> {
    if length > MAX_FRAME_BYTES {
        return Err(NoiseError::TooLarge);
    }
    u64::try_from(cells_for(length)).map_err(|_| NoiseError::TooLarge)
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, thiserror::Error)]
pub enum NoiseError {
    #[error("invalid low-order Noise public key")]
    PublicKey,
    #[error("noise handshake failed")]
    Handshake,
    #[error("noise frame failed authentication")]
    Frame,
    #[error("noise frame is too large")]
    TooLarge,
    #[error("noise nonce space exhausted")]
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, borsh::BorshSerialize)]
pub struct NoisePublic([u8; 32]);

impl NoisePublic {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}
impl TryFrom<[u8; 32]> for NoisePublic {
    type Error = NoiseError;
    fn try_from(bytes: [u8; 32]) -> Result<Self, Self::Error> {
        // Multiplication by a clamped scalar rejects the low-order subgroup,
        // including encodings X25519 treats as equivalent after masking.
        let point = curve25519_dalek::montgomery::MontgomeryPoint(bytes);
        if point.mul_clamped([0; 32]).to_bytes() == [0; 32] {
            return Err(NoiseError::PublicKey);
        }
        Ok(Self(bytes))
    }
}
impl borsh::BorshDeserialize for NoisePublic {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        Self::try_from(<[u8; 32] as borsh::BorshDeserialize>::deserialize_reader(
            reader,
        )?)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    }
}

/// A long-lived X25519 static key, wiped on drop. The secret lives in one
/// heap allocation, so moving the key never copies it.
#[derive(Clone)]
pub struct NoiseKey {
    secret: Box<Zeroizing<[u8; 32]>>,
    public: NoisePublic,
}

impl NoiseKey {
    #[must_use]
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        let mut boxed = Box::new(Zeroizing::new([0; 32]));
        boxed.copy_from_slice(secret);
        Self {
            public: NoisePublic(x25519_public(&boxed)),
            secret: boxed,
        }
    }
    #[must_use]
    pub fn public(&self) -> NoisePublic {
        self.public
    }

    /// The X25519 secret this key agrees with `public`, which the type
    /// already checked is not of low order.
    pub(crate) fn agree(&self, public: &NoisePublic) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(
            curve25519_dalek::montgomery::MontgomeryPoint(public.0)
                .mul_clamped(**self.secret)
                .to_bytes(),
        )
    }
}

impl std::fmt::Debug for NoiseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

const X25519_BYTES: usize = 32;

fn x25519_public(secret: &[u8; X25519_BYTES]) -> [u8; X25519_BYTES] {
    curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

/// Snow's X25519, holding its private key in wiped memory.
struct X25519 {
    private: Zeroizing<[u8; X25519_BYTES]>,
    public: [u8; X25519_BYTES],
}

impl X25519 {
    fn new() -> Self {
        Self {
            private: Zeroizing::new([0; X25519_BYTES]),
            public: [0; X25519_BYTES],
        }
    }
}

impl Dh for X25519 {
    fn name(&self) -> &'static str {
        "25519"
    }
    fn pub_len(&self) -> usize {
        X25519_BYTES
    }
    fn priv_len(&self) -> usize {
        X25519_BYTES
    }
    fn set(&mut self, privkey: &[u8]) {
        self.private.copy_from_slice(privkey);
        self.public = x25519_public(&self.private);
    }
    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        rng.try_fill_bytes(self.private.as_mut_slice())?;
        self.public = x25519_public(&self.private);
        Ok(())
    }
    fn pubkey(&self) -> &[u8] {
        &self.public
    }
    fn privkey(&self) -> &[u8] {
        self.private.as_slice()
    }
    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        let public: [u8; X25519_BYTES] = pubkey
            .get(..X25519_BYTES)
            .and_then(|key| key.try_into().ok())
            .ok_or(snow::Error::Dh)?;
        let shared = Zeroizing::new(
            curve25519_dalek::montgomery::MontgomeryPoint(public)
                .mul_clamped(*self.private)
                .to_bytes(),
        );
        out.get_mut(..X25519_BYTES)
            .ok_or(snow::Error::Dh)?
            .copy_from_slice(shared.as_slice());
        Ok(())
    }
}

/// Snow's ChaCha20-Poly1305. The cipher wipes its key on drop, so each
/// rekey wipes the key it replaces.
struct ChaChaPoly(ChaCha20Poly1305);

impl ChaChaPoly {
    fn new() -> Self {
        Self(ChaCha20Poly1305::new(&chacha20poly1305::Key::default()))
    }
}

/// Noise's `ChaChaPoly` nonce: four zero bytes, then the counter little-endian.
fn noise_nonce(counter: u64) -> Nonce {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce.into()
}

impl Cipher for ChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }
    fn set(&mut self, key: &[u8; 32]) {
        self.0 = ChaCha20Poly1305::new(key.into());
    }
    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let (body, tag_out) = out.split_at_mut(plaintext.len());
        body.copy_from_slice(plaintext);
        let tag = self
            .0
            .encrypt_inout_detached(&noise_nonce(nonce), authtext, body.into())
            .expect("a Noise message is far below ChaCha20-Poly1305's length limit");
        tag_out[..TAG_BYTES].copy_from_slice(&tag);
        plaintext.len() + TAG_BYTES
    }
    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let length = ciphertext
            .len()
            .checked_sub(TAG_BYTES)
            .ok_or(snow::Error::Decrypt)?;
        let (body, tag) = ciphertext.split_at(length);
        let tag = chacha20poly1305::Tag::try_from(tag).map_err(|_| snow::Error::Decrypt)?;
        let out = out.get_mut(..length).ok_or(snow::Error::Decrypt)?;
        out.copy_from_slice(body);
        self.0
            .decrypt_inout_detached(&noise_nonce(nonce), authtext, out.into(), &tag)
            .map_err(|_| snow::Error::Decrypt)?;
        Ok(length)
    }
}

/// Snow's ML-KEM-768 for the `e1`/`ekem1` tokens: an ephemeral key pair the
/// initiator generates, and the responder's encapsulation to it, both drawn
/// from the handshake's entropy.
struct HybridKem {
    secret: Option<KemSecret>,
}

impl HybridKem {
    fn new() -> Self {
        Self { secret: None }
    }
}

fn draw<const N: usize>(rng: &mut dyn Random) -> Result<Zeroizing<[u8; N]>, snow::Error> {
    let mut bytes = Zeroizing::new([0; N]);
    rng.try_fill_bytes(bytes.as_mut_slice())?;
    Ok(bytes)
}

fn copy_into(out: &mut [u8], bytes: &[u8]) -> Result<(), snow::Error> {
    out.get_mut(..bytes.len())
        .ok_or(snow::Error::Kem)?
        .copy_from_slice(bytes);
    Ok(())
}

impl Kem for HybridKem {
    fn name(&self) -> &'static str {
        "MLKEM768"
    }
    fn pub_len(&self) -> usize {
        kem::ENCAPSULATION_KEY_BYTES
    }
    fn ciphertext_len(&self) -> usize {
        kem::CIPHERTEXT_BYTES
    }
    fn shared_secret_len(&self) -> usize {
        kem::SHARED_SECRET_BYTES
    }
    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        let seed = draw::<{ kem::KEY_SEED_BYTES }>(rng)?;
        self.secret = Some(KemSecret::from_seed(&seed));
        Ok(())
    }
    fn pubkey(&self) -> &[u8] {
        self.secret
            .as_ref()
            .map_or(&[], |secret| secret.public().as_bytes())
    }
    fn encapsulate(
        &self,
        pubkey: &[u8],
        rng: &mut dyn Random,
        shared_secret_out: &mut [u8],
        ciphertext_out: &mut [u8],
    ) -> Result<(usize, usize), snow::Error> {
        let public = KemPublic::try_from(pubkey).map_err(|_| snow::Error::Kem)?;
        let randomness = draw::<{ kem::ENCAPSULATION_SEED_BYTES }>(rng)?;
        let (ciphertext, shared) = kem::encapsulate(&public, &randomness);
        copy_into(shared_secret_out, shared.as_slice())?;
        copy_into(ciphertext_out, ciphertext.as_bytes())?;
        Ok((kem::SHARED_SECRET_BYTES, kem::CIPHERTEXT_BYTES))
    }
    fn decapsulate(
        &self,
        ciphertext: &[u8],
        shared_secret_out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let secret = self.secret.as_ref().ok_or(snow::Error::Kem)?;
        let ciphertext = KemCiphertext::try_from(ciphertext).map_err(|_| snow::Error::Kem)?;
        copy_into(
            shared_secret_out,
            secret.decapsulate(&ciphertext).as_slice(),
        )?;
        Ok(kem::SHARED_SECRET_BYTES)
    }
}

const SEED_BYTES: usize = 32;
/// Everything one handshake draws: the initiator's encapsulation to the
/// responder's static ML-KEM key (32), its X25519 ephemeral (32) and its
/// ephemeral ML-KEM key pair (64); the responder draws its X25519
/// ephemeral and one encapsulation, and leaves the rest unread.
const ENTROPY_BYTES: usize = kem::ENCAPSULATION_SEED_BYTES + X25519_BYTES + kem::KEY_SEED_BYTES;

/// The handshake's entropy: the caller's 32-byte seed expanded once under
/// its own domain, each byte wiped as it is served.
struct Seeded {
    entropy: Zeroizing<[u8; ENTROPY_BYTES]>,
    served: usize,
}

impl Seeded {
    fn expand(seed: &[u8; SEED_BYTES]) -> Self {
        Self {
            entropy: vor_keys::derive_secret(seed, vor_ids::sign::DeriveDomain::NoiseEntropy, &[]),
            served: 0,
        }
    }
}

impl Random for Seeded {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        let end = self
            .served
            .checked_add(dest.len())
            .filter(|end| *end <= ENTROPY_BYTES)
            .ok_or(snow::Error::Rng)?;
        let source = &mut self.entropy[self.served..end];
        dest.copy_from_slice(source);
        source.zeroize();
        self.served = end;
        Ok(())
    }
}

/// Snow's primitives: Vor's own X25519, ML-KEM-768, ChaCha20-Poly1305 and
/// entropy, which wipe their secrets, and snow's BLAKE2s. The entropy goes
/// to the one handshake this resolver builds.
struct SeededResolver {
    entropy: RefCell<Option<Box<Seeded>>>,
}

impl SeededResolver {
    fn new(entropy: Box<Seeded>) -> Self {
        Self {
            entropy: RefCell::new(Some(entropy)),
        }
    }
}

impl CryptoResolver for SeededResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        self.entropy
            .borrow_mut()
            .take()
            .map(|entropy| entropy as Box<dyn Random>)
    }
    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        (*choice == DHChoice::Curve25519).then(|| Box::new(X25519::new()) as Box<dyn Dh>)
    }
    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }
    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        (*choice == CipherChoice::ChaChaPoly)
            .then(|| Box::new(ChaChaPoly::new()) as Box<dyn Cipher>)
    }
    fn resolve_kem(&self, choice: &KemChoice) -> Option<Box<dyn Kem>> {
        (*choice == KemChoice::MlKem768).then(|| Box::new(HybridKem::new()) as Box<dyn Kem>)
    }
}

/// The prologue binds what travels ahead of the first Noise message (a
/// member caller's static encapsulation; nothing for a joiner) into the
/// handshake hash. Its domain versions the application frame protocol too:
/// older clients must fail authentication before interpreting new frame tags.
fn prologue(prefix: &[u8]) -> Zeroizing<Vec<u8>> {
    vor_ids::sign::HashDomain::NoisePrologue.frame(&[prefix])
}

/// The one check of a handshake payload's length: at most
/// [`MAX_HANDSHAKE_PAYLOAD`].
fn bounded(payload: &[u8]) -> Result<u16, NoiseError> {
    if payload.len() > MAX_HANDSHAKE_PAYLOAD {
        return Err(NoiseError::TooLarge);
    }
    u16::try_from(payload.len()).map_err(|_| NoiseError::TooLarge)
}

/// `payload` as Noise carries it: its length, the payload, then zeros to
/// `size` bytes. The padding sits inside Noise's encryption, so it is
/// authenticated like the payload.
fn padded(payload: &[u8], size: usize) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
    let length = bounded(payload)?;
    let mut padded = Zeroizing::new(vec![0; size]);
    padded[..2].copy_from_slice(&length.to_le_bytes());
    padded[2..][..payload.len()].copy_from_slice(payload);
    Ok(padded)
}

/// The pre-shared key of a join: derived from one invitation's secret, so
/// only the owner and the invitation's holders have it. Wiped on drop.
#[derive(Clone)]
pub struct InvitationPsk(Box<Zeroizing<[u8; 32]>>);

impl InvitationPsk {
    /// A key read back from the owner's store or a sealed join checkpoint.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut boxed = Box::new(Zeroizing::new([0; 32]));
        boxed.copy_from_slice(bytes);
        Self(boxed)
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for InvitationPsk {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(self.0.ct_eq(&other.0[..]))
    }
}
impl Eq for InvitationPsk {}

impl std::fmt::Debug for InvitationPsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InvitationPsk([REDACTED])")
    }
}

/// What a caller keys its first message to, besides the responder's static
/// X25519 key: a member's static ML-KEM key from the roster, or, at an
/// invitation's address, that invitation's pre-shared key.
#[derive(Clone, Copy, Debug)]
pub enum Responder<'a> {
    Member(&'a KemPublic),
    Invitation(&'a InvitationPsk),
}

/// What a responder reads a first message with, fixed by the service it
/// arrived on: its static ML-KEM key at a member address, the invitation's
/// pre-shared key at an invitation address.
#[derive(Clone, Copy, Debug)]
pub enum Answering<'a> {
    Member(&'a KemSecret),
    Invitation(&'a InvitationPsk),
}

/// The initiator after sending its first message. The handshake state,
/// several kilobytes with its KEM buffers, lives on the heap, so a task
/// awaiting the reply holds only a pointer.
pub struct Initiation(Box<snow::HandshakeState>);

/// Start a handshake to the responder whose static key is `remote`, keyed to
/// `keyed`, carrying `payload`. To a member, the first message is the
/// encapsulation to its ML-KEM key, whose secret is the pre-shared key, then
/// Noise's first message, so every key protecting `payload` and this
/// device's static key depends on both X25519 and ML-KEM. To an invitation,
/// it is Noise's first message under the invitation's pre-shared key.
///
/// # Errors
/// Returns `TooLarge` if the payload exceeds [`MAX_HANDSHAKE_PAYLOAD`],
/// or `Handshake` if constructing or writing the first message fails.
pub fn initiate(
    local: &NoiseKey,
    remote: NoisePublic,
    keyed: Responder<'_>,
    payload: &[u8],
    seed: [u8; 32],
) -> Result<(Vec<u8>, Initiation), NoiseError> {
    initiate_with(
        local,
        remote,
        keyed,
        payload,
        Box::new(Seeded::expand(&seed)),
    )
}

fn initiate_with(
    local: &NoiseKey,
    remote: NoisePublic,
    keyed: Responder<'_>,
    payload: &[u8],
    mut entropy: Box<Seeded>,
) -> Result<(Vec<u8>, Initiation), NoiseError> {
    // A joiner sends no encapsulation ahead of Noise's message, so it pads
    // its payload by as much: every first message has one size.
    let payload = match keyed {
        Responder::Member(_) => padded(payload, PADDED_PAYLOAD_BYTES)?,
        Responder::Invitation(_) => padded(payload, PADDED_PAYLOAD_BYTES + kem::CIPHERTEXT_BYTES)?,
    };
    let (prefix, psk) = match keyed {
        Responder::Member(kem) => {
            let randomness = draw::<{ kem::ENCAPSULATION_SEED_BYTES }>(entropy.as_mut())
                .map_err(|_| NoiseError::Handshake)?;
            let (ciphertext, psk) = kem::encapsulate(kem, &randomness);
            (ciphertext.as_bytes().to_vec(), psk)
        }
        Responder::Invitation(psk) => (Vec::new(), Zeroizing::new(*psk.as_bytes())),
    };
    let prologue = prologue(&prefix);
    let mut state = snow::Builder::with_resolver(params()?, Box::new(SeededResolver::new(entropy)))
        .prologue(&prologue)
        .and_then(|builder| builder.local_private_key(local.secret.as_slice()))
        .and_then(|builder| builder.remote_public_key(&remote.0))
        .and_then(|builder| builder.psk(0, &psk))
        .and_then(snow::Builder::build_initiator)
        .map(Box::new)
        .map_err(|_| NoiseError::Handshake)?;
    let mut message = vec![0; prefix.len() + NOISE_MESSAGE_BYTES];
    message[..prefix.len()].copy_from_slice(&prefix);
    let written = state
        .write_message(&payload, &mut message[prefix.len()..])
        .map_err(|_| NoiseError::Handshake)?;
    message.truncate(prefix.len() + written);
    if message.len() != FIRST_MESSAGE_BYTES {
        return Err(NoiseError::Handshake);
    }
    Ok((message, Initiation(state)))
}

/// The responder after authenticating the initiator's first message.
pub struct Accepted {
    /// On the heap, as in [`Initiation`].
    state: Box<snow::HandshakeState>,
    remote: NoisePublic,
    ephemeral: HandshakeEphemeral,
}

impl Accepted {
    /// The initiator's static key, authenticated by the first message.
    #[must_use]
    pub fn remote(&self) -> NoisePublic {
        self.remote
    }

    /// The initiator's ephemeral key. An honest initiator never reuses one, so
    /// it identifies a first message for replay detection.
    #[must_use]
    pub fn ephemeral(&self) -> HandshakeEphemeral {
        self.ephemeral
    }

    /// Reply and open the channel.
    ///
    /// # Errors
    /// Returns `TooLarge` if the payload exceeds [`MAX_HANDSHAKE_PAYLOAD`],
    /// or `Handshake` if writing the reply or entering transport mode fails.
    pub fn respond(mut self, payload: &[u8]) -> Result<(Vec<u8>, Channel), NoiseError> {
        let payload = padded(payload, PADDED_PAYLOAD_BYTES)?;
        let mut message = vec![0; NOISE_MESSAGE_BYTES];
        let written = self
            .state
            .write_message(&payload, &mut message)
            .map_err(|_| NoiseError::Handshake)?;
        message.truncate(written);
        if message.len() != REPLY_BYTES {
            return Err(NoiseError::Handshake);
        }
        Ok((message, Channel::split(self.state, Role::Responder)?))
    }
}

#[derive(Clone, Copy)]
enum Role {
    Initiator,
    Responder,
}

/// One direction of Noise transport: a key and its message counter.
struct CipherState {
    cipher: ChaCha20Poly1305,
    counter: u64,
}

impl CipherState {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            counter: 0,
        }
    }
    fn nonce(&mut self) -> Result<Nonce, NoiseError> {
        // Noise reserves the maximum counter value.
        if self.counter == u64::MAX {
            return Err(NoiseError::Exhausted);
        }
        let mut nonce = [0; 12];
        for (slot, byte) in nonce.iter_mut().skip(4).zip(self.counter.to_le_bytes()) {
            *slot = byte;
        }
        self.counter = self.counter.checked_add(1).ok_or(NoiseError::Exhausted)?;
        Ok(nonce.into())
    }
}

/// An established channel. `binding` is the Noise handshake hash: identical
/// on both sides and unique to this connection.
pub struct Channel {
    binding: [u8; 32],
    sender: Sender,
    receiver: Receiver,
}

impl Channel {
    fn split(mut state: Box<snow::HandshakeState>, role: Role) -> Result<Self, NoiseError> {
        if !state.is_handshake_finished() {
            return Err(NoiseError::Handshake);
        }
        let binding = state
            .get_handshake_hash()
            .try_into()
            .map_err(|_| NoiseError::Handshake)?;
        let (initiator, responder) = state.dangerously_get_raw_split();
        let (initiator, responder) = (Zeroizing::new(initiator), Zeroizing::new(responder));
        let (send, receive) = match role {
            Role::Initiator => (initiator, responder),
            Role::Responder => (responder, initiator),
        };
        Ok(Self {
            binding,
            sender: Sender::new(&send),
            receiver: Receiver::new(&receive),
        })
    }
    #[must_use]
    pub fn binding(&self) -> [u8; 32] {
        self.binding
    }
    pub fn sender(&mut self) -> &mut Sender {
        &mut self.sender
    }
    pub fn receiver(&mut self) -> &mut Receiver {
        &mut self.receiver
    }
    /// Separate halves for concurrent sending and receiving tasks.
    #[must_use]
    pub fn into_halves(self) -> ([u8; 32], Sender, Receiver) {
        (self.binding, self.sender, self.receiver)
    }
}

/// The sending direction of a channel. Every message it seals is a whole
/// number of cells.
pub struct Sender {
    cipher: CipherState,
    /// The cells this direction has sealed.
    cells: u64,
}

impl Sender {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: CipherState::new(key),
            cells: 0,
        }
    }

    /// Seal one application frame as the cells that carry it, in one buffer
    /// that leaves as one write.
    ///
    /// # Errors
    /// Returns `TooLarge` if the frame exceeds [`MAX_FRAME_BYTES`], `Exhausted`
    /// if the nonce space is exhausted, or `Frame` if encryption fails.
    pub fn seal(&mut self, frame: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let cells = usize::try_from(frame_cells(frame.len())?).map_err(|_| NoiseError::TooLarge)?;
        let mut sealed = Vec::with_capacity(cells * CELL_BYTES);
        self.seal_frame(frame, &mut sealed)?;
        Ok(sealed)
    }

    /// End this direction with `frame`: filler cells first, so that the
    /// direction's cell count, the closing frame's cells included, is its
    /// bucket, then the frame. Closing consumes the sender, so a direction
    /// ends padded or not at all.
    ///
    /// # Errors
    /// Returns `TooLarge` if the frame or required filler count is too large,
    /// or `Exhausted` if the total cell count overflows. Encryption errors
    /// are returned by the resulting iterator.
    pub fn close(self, frame: &[u8]) -> Result<Closing, NoiseError> {
        let cells = frame_cells(frame.len())?;
        let through = self.cells.checked_add(cells).ok_or(NoiseError::Exhausted)?;
        let total = padding::bucket(through, FLOOR_CELLS).get();
        let filler = u32::try_from(total - through).map_err(|_| NoiseError::TooLarge)?;
        Ok(Closing {
            sender: self,
            filler,
            frame: Some(Zeroizing::new(frame.to_vec())),
        })
    }

    fn seal_frame(&mut self, frame: &[u8], sealed: &mut Vec<u8>) -> Result<(), NoiseError> {
        let length = u32::try_from(frame.len()).map_err(|_| NoiseError::TooLarge)?;
        frame_cells(frame.len())?;
        let (first, mut rest) = frame.split_at(frame.len().min(FRAME_CELL_CAPACITY));
        let mut cell = Zeroizing::new([0; CELL_PLAINTEXT_BYTES]);
        cell[0] = FRAME_CELL;
        cell[1..CELL_HEADER_BYTES].copy_from_slice(&length.to_le_bytes());
        cell[CELL_HEADER_BYTES..][..first.len()].copy_from_slice(first);
        self.seal_cell(&mut cell, sealed)?;
        while !rest.is_empty() {
            let (part, after) = rest.split_at(rest.len().min(MORE_CELL_CAPACITY));
            cell.fill(0);
            cell[0] = MORE_CELL;
            cell[1..][..part.len()].copy_from_slice(part);
            self.seal_cell(&mut cell, sealed)?;
            rest = after;
        }
        Ok(())
    }

    fn seal_filler(&mut self, remaining: u32, sealed: &mut Vec<u8>) -> Result<(), NoiseError> {
        let mut cell = Zeroizing::new([0; CELL_PLAINTEXT_BYTES]);
        cell[0] = FILLER_CELL;
        cell[1..CELL_HEADER_BYTES].copy_from_slice(&remaining.to_le_bytes());
        self.seal_cell(&mut cell, sealed)
    }

    /// Encrypt one cell's plaintext in place and append it with its tag.
    fn seal_cell(
        &mut self,
        cell: &mut [u8; CELL_PLAINTEXT_BYTES],
        sealed: &mut Vec<u8>,
    ) -> Result<(), NoiseError> {
        let nonce = self.cipher.nonce()?;
        let tag = self
            .cipher
            .cipher
            .encrypt_inout_detached(&nonce, &[], cell.as_mut_slice().into())
            .map_err(|_| NoiseError::Frame)?;
        sealed.extend_from_slice(cell.as_slice());
        sealed.extend_from_slice(&tag);
        self.cells += 1;
        Ok(())
    }
}

/// A direction being closed: its filler, in messages of at most
/// [`FILLER_CELLS_PER_MESSAGE`] cells, then its closing frame. Each item is
/// one message to write in order.
pub struct Closing {
    sender: Sender,
    filler: u32,
    frame: Option<Zeroizing<Vec<u8>>>,
}

impl Iterator for Closing {
    type Item = Result<Vec<u8>, NoiseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.filler > 0 {
            let batch = self.filler.min(FILLER_CELLS_PER_MESSAGE);
            let mut sealed = Vec::with_capacity(usize::try_from(batch).unwrap_or(0) * CELL_BYTES);
            for _ in 0..batch {
                self.filler -= 1;
                if let Err(error) = self.sender.seal_filler(self.filler, &mut sealed) {
                    self.frame = None;
                    self.filler = 0;
                    return Some(Err(error));
                }
            }
            return Some(Ok(sealed));
        }
        let frame = self.frame.take()?;
        Some(self.sender.seal(&frame))
    }
}

/// The initiator key identifying an authenticated first handshake message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandshakeEphemeral([u8; 32]);
impl HandshakeEphemeral {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}

    #[test]
    fn noise_secrets_live_in_memory_wiped_on_drop() {
        wiped_on_drop(&ChaChaPoly::new().0);
        wiped_on_drop(&X25519::new().private);
        let key = NoiseKey::from_secret(&[1; 32]);
        wiped_on_drop(&*key.secret);
        let address = key.secret.as_ptr();
        let moved = [key];
        assert_eq!(
            moved[0].secret.as_ptr(),
            address,
            "moves never copy the key"
        );
        wiped_on_drop(&Seeded::expand(&[0; SEED_BYTES]).entropy);
    }

    /// The expanded seed is the handshake's only entropy: handed to one
    /// handshake, then wiped byte by byte as it is served.
    #[test]
    fn the_entropy_is_served_once_and_wiped_as_it_goes() {
        let resolver = SeededResolver::new(Box::new(Seeded::expand(&[5; SEED_BYTES])));
        assert!(resolver.resolve_rng().is_some());
        assert!(resolver.resolve_rng().is_none(), "one seed, one handshake");

        let mut seeded = Seeded::expand(&[5; SEED_BYTES]);
        let expanded = *seeded.entropy;
        assert_ne!(expanded[..SEED_BYTES], [5; SEED_BYTES]);
        let mut first = [0; 20];
        seeded.try_fill_bytes(&mut first).unwrap();
        assert_eq!(first, expanded[..20]);
        assert_eq!(seeded.entropy[..20], [0; 20]);
        assert_eq!(seeded.entropy[20..], expanded[20..]);
        let mut rest = [0; ENTROPY_BYTES - 20];
        seeded.try_fill_bytes(&mut rest).unwrap();
        assert_eq!(rest, expanded[20..]);
        assert_eq!(*seeded.entropy, [0; ENTROPY_BYTES]);
        assert!(
            seeded.try_fill_bytes(&mut [0; 1]).is_err(),
            "the seed is spent"
        );
    }

    fn entropy(bytes: [u8; ENTROPY_BYTES]) -> Box<Seeded> {
        Box::new(Seeded {
            entropy: Zeroizing::new(bytes),
            served: 0,
        })
    }

    /// The initiator's draws, in order: static encapsulation, X25519
    /// ephemeral, ephemeral ML-KEM key pair. The responder's: X25519
    /// ephemeral, then its encapsulation to the initiator's ML-KEM key.
    const STATIC_KEM: std::ops::Range<usize> = 0..32;
    const EPHEMERAL_KEM: std::ops::Range<usize> = 64..128;
    const RESPONDER_KEM: std::ops::Range<usize> = 32..64;

    struct Run {
        first: Vec<u8>,
        reply: Vec<u8>,
        binding: [u8; 32],
    }

    fn responder_keys() -> (NoiseKey, KemSecret) {
        (
            NoiseKey::from_secret(&[2; 32]),
            KemSecret::from_seed(&[3; kem::KEY_SEED_BYTES]),
        )
    }

    fn run(initiator: [u8; ENTROPY_BYTES], responder: [u8; ENTROPY_BYTES]) -> Run {
        let local = NoiseKey::from_secret(&[1; 32]);
        let (peer, peer_kem) = responder_keys();
        let (first, waiting) = initiate_with(
            &local,
            peer.public(),
            Responder::Member(peer_kem.public()),
            b"hello",
            entropy(initiator),
        )
        .unwrap();
        let (_, arrival) = accept_with(
            &peer,
            Answering::Member(&peer_kem),
            &first,
            entropy(responder),
        )
        .unwrap();
        let (reply, responder_channel) = arrival.respond(b"welcome").unwrap();
        let (_, initiator_channel) = waiting.complete(&reply).unwrap();
        assert_eq!(initiator_channel.binding(), responder_channel.binding());
        Run {
            first,
            reply,
            binding: initiator_channel.binding(),
        }
    }

    fn changed(range: std::ops::Range<usize>) -> [u8; ENTROPY_BYTES] {
        let mut bytes = [4; ENTROPY_BYTES];
        bytes[range].fill(5);
        bytes
    }

    /// The first message is hybrid: with every X25519 input the same, a
    /// different static encapsulation changes every key protecting the
    /// initiator's static key and hello, and a responder handed another
    /// encapsulation's secret cannot read the message.
    #[test]
    fn the_static_kem_secret_keys_the_first_message() {
        let base = run([4; ENTROPY_BYTES], [6; ENTROPY_BYTES]);
        let other = run(changed(STATIC_KEM), [6; ENTROPY_BYTES]);
        let (base_ct, base_noise) = base.first.split_at(kem::CIPHERTEXT_BYTES);
        let (other_ct, other_noise) = other.first.split_at(kem::CIPHERTEXT_BYTES);
        assert_ne!(base_ct, other_ct);
        assert_eq!(
            base_noise[..32],
            other_noise[..32],
            "the same X25519 ephemeral"
        );
        assert_ne!(base_noise[32..], other_noise[32..]);
        assert_ne!(base.binding, other.binding);

        let (peer, peer_kem) = responder_keys();
        let mut swapped = other_ct.to_vec();
        swapped.extend_from_slice(base_noise);
        assert_eq!(
            accept_with(
                &peer,
                Answering::Member(&peer_kem),
                &swapped,
                entropy([6; ENTROPY_BYTES])
            )
            .err(),
            Some(NoiseError::Handshake)
        );
    }

    /// The `e1`/`ekem1` exchange is mixed into the session: with every
    /// other input the same, another ephemeral ML-KEM key pair, or another
    /// encapsulation to it, gives another session.
    #[test]
    fn the_ephemeral_kem_secret_keys_the_session() {
        let base = run([4; ENTROPY_BYTES], [6; ENTROPY_BYTES]);
        let initiator_kem = run(changed(EPHEMERAL_KEM), [6; ENTROPY_BYTES]);
        assert_eq!(
            base.first[..kem::CIPHERTEXT_BYTES + 32],
            initiator_kem.first[..kem::CIPHERTEXT_BYTES + 32]
        );
        assert_ne!(base.binding, initiator_kem.binding);

        let mut responder = [6; ENTROPY_BYTES];
        responder[RESPONDER_KEM].fill(7);
        let responder_kem = run([4; ENTROPY_BYTES], responder);
        assert_eq!(base.first, responder_kem.first);
        assert_eq!(
            base.reply[..32],
            responder_kem.reply[..32],
            "the same X25519 ephemeral"
        );
        assert_ne!(base.reply[32..], responder_kem.reply[32..]);
        assert_ne!(base.binding, responder_kem.binding);
    }

    /// Snow's own default resolver, holding Vor's ML-KEM-768 only because
    /// snow ships none.
    struct StockWithKem;

    impl CryptoResolver for StockWithKem {
        fn resolve_rng(&self) -> Option<Box<dyn Random>> {
            DefaultResolver.resolve_rng()
        }
        fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
            DefaultResolver.resolve_dh(choice)
        }
        fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
            DefaultResolver.resolve_hash(choice)
        }
        fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
            DefaultResolver.resolve_cipher(choice)
        }
        fn resolve_kem(&self, choice: &KemChoice) -> Option<Box<dyn Kem>> {
            (*choice == KemChoice::MlKem768).then(|| Box::new(HybridKem::new()) as Box<dyn Kem>)
        }
    }

    /// Model a still-running pre-fragment client with its original transcript
    /// domain. It must fail before either side interprets application frames.
    #[test]
    fn legacy_frame_protocol_cannot_open_a_current_channel() {
        let local = NoiseKey::from_secret(&[1; 32]);
        let remote = NoiseKey::from_secret(&[2; 32]);
        let psk = InvitationPsk::from_bytes(&[3; 32]);
        let mut legacy = Vec::new();
        for part in [b"vor.noise.prologue.v2".as_slice(), b"".as_slice()] {
            legacy.extend_from_slice(&(part.len() as u64).to_be_bytes());
            legacy.extend_from_slice(part);
        }
        let mut state = snow::Builder::with_resolver(
            params().unwrap(),
            Box::new(SeededResolver::new(Box::new(Seeded::expand(
                &[4; SEED_BYTES],
            )))),
        )
        .prologue(&legacy)
        .unwrap()
        .local_private_key(local.secret.as_slice())
        .unwrap()
        .remote_public_key(remote.public().as_bytes())
        .unwrap()
        .psk(0, psk.as_bytes())
        .unwrap()
        .build_initiator()
        .unwrap();
        let mut first = vec![0; NOISE_MESSAGE_BYTES];
        let written = state.write_message(b"old client", &mut first).unwrap();
        assert!(matches!(
            accept(
                &remote,
                Answering::Invitation(&psk),
                &first[..written],
                [5; SEED_BYTES]
            ),
            Err(NoiseError::Handshake)
        ));
    }

    /// Vor's X25519, ChaCha20-Poly1305 and entropy speak the standard
    /// pattern: a snow responder on snow's own primitives reads the first
    /// message (the static encapsulation, then Noise's message, opening with
    /// the ephemeral drawn from the expanded seed), completes the handshake
    /// and exchanges frames with Vor's channel.
    #[test]
    fn vor_primitives_interoperate_with_stock_snow() {
        let initiator = NoiseKey::from_secret(&[1; 32]);
        let responder_secret = [2; 32];
        let responder = NoiseKey::from_secret(&responder_secret);
        let responder_kem = KemSecret::from_seed(&[3; kem::KEY_SEED_BYTES]);
        let seed = [11; SEED_BYTES];
        let (first, waiting) = initiate(
            &initiator,
            responder.public(),
            Responder::Member(responder_kem.public()),
            b"hello",
            seed,
        )
        .unwrap();
        let expanded = *Seeded::expand(&seed).entropy;
        let (ciphertext, noise) = first.split_at(kem::CIPHERTEXT_BYTES);
        let ephemeral: [u8; 32] = expanded[kem::ENCAPSULATION_SEED_BYTES..][..32]
            .try_into()
            .unwrap();
        assert_eq!(
            &noise[..32],
            NoiseKey::from_secret(&ephemeral).public().as_bytes()
        );

        let ciphertext = KemCiphertext::try_from(ciphertext).unwrap();
        let prologue = prologue(ciphertext.as_bytes());
        let mut stock = snow::Builder::with_resolver(params().unwrap(), Box::new(StockWithKem))
            .prologue(&prologue)
            .unwrap()
            .local_private_key(&responder_secret)
            .unwrap()
            .build_responder()
            .unwrap();
        stock
            .set_psk(0, responder_kem.decapsulate(&ciphertext).as_slice())
            .unwrap();
        let mut buffer = vec![0; NOISE_MESSAGE_BYTES];
        let read = stock.read_message(noise, &mut buffer).unwrap();
        assert_eq!(read, PADDED_PAYLOAD_BYTES);
        assert_eq!(unpadded(&buffer[..read]).unwrap(), b"hello");
        assert_eq!(
            stock.get_remote_static(),
            Some(&initiator.public().as_bytes()[..])
        );
        let welcome = padded(b"welcome", PADDED_PAYLOAD_BYTES).unwrap();
        let written = stock.write_message(&welcome, &mut buffer).unwrap();
        let (welcome, mut channel) = waiting.complete(&buffer[..written]).unwrap();
        assert_eq!(welcome, b"welcome");
        assert_eq!(&channel.binding()[..], stock.get_handshake_hash());

        // A cell is one standard transport message: its kind, the frame's
        // length and bytes, then zeros.
        let mut transport = stock.into_transport_mode().unwrap();
        let sealed = channel.sender().seal(b"frame").unwrap();
        assert_eq!(sealed.len(), CELL_BYTES);
        let read = transport.read_message(&sealed, &mut buffer).unwrap();
        assert_eq!(read, CELL_PLAINTEXT_BYTES);
        assert_eq!(&buffer[..10], b"\x00\x05\x00\x00\x00frame");
        assert!(all_zero(&buffer[10..read]));
        let mut back = vec![0; CELL_PLAINTEXT_BYTES];
        back[..9].copy_from_slice(b"\x00\x04\x00\x00\x00back");
        let written = transport.write_message(&back, &mut buffer).unwrap();
        assert_eq!(
            channel.receiver().open(&buffer[..written]).unwrap(),
            Some(b"back".to_vec())
        );
    }

    /// A sender and a receiver sharing one key, so a test can seal cells
    /// the honest [`Sender::close`] never produces.
    fn pair() -> (Sender, Receiver) {
        (Sender::new(&[9; 32]), Receiver::new(&[9; 32]))
    }

    fn filler(sender: &mut Sender, remaining: u32) -> Vec<u8> {
        let mut sealed = Vec::new();
        sender.seal_filler(remaining, &mut sealed).unwrap();
        sealed
    }

    /// The first filler cell announces how many follow; a count that would
    /// take the direction past the bucket its closing frame can reach is
    /// refused at once, so filler cannot hold a connection open.
    #[test]
    fn filler_past_the_bucket_is_refused() {
        let (mut sender, mut receiver) = pair();
        let bound = padding::bucket(MAX_FRAME_CELLS, FLOOR_CELLS).get();
        let most = u32::try_from(bound - 1).unwrap() - 1;
        assert_eq!(receiver.open(&filler(&mut sender, most)).unwrap(), None);

        let (mut sender, mut receiver) = pair();
        assert_eq!(
            receiver.open(&filler(&mut sender, most + 1)).err(),
            Some(NoiseError::Frame)
        );
    }

    /// Filler counts down by one each cell and is followed directly by the
    /// closing frame; the total at that frame must be its bucket.
    #[test]
    fn filler_not_followed_by_the_closing_frame_is_refused() {
        let (mut sender, mut receiver) = pair();
        receiver.open(&filler(&mut sender, 3)).unwrap();
        assert_eq!(
            receiver.open(&filler(&mut sender, 1)).err(),
            Some(NoiseError::Frame),
            "a count that skips"
        );

        let (mut sender, mut receiver) = pair();
        receiver.open(&filler(&mut sender, 1)).unwrap();
        let frame = sender.seal(b"early").unwrap();
        assert_eq!(
            receiver.open(&frame).err(),
            Some(NoiseError::Frame),
            "a frame before the filler ran out"
        );

        let (mut sender, mut receiver) = pair();
        receiver.open(&filler(&mut sender, 0)).unwrap();
        assert_eq!(
            receiver.open(&filler(&mut sender, 0)).err(),
            Some(NoiseError::Frame),
            "filler after the run ended"
        );

        // Thirty filler cells and a one-cell frame total 31, short of the
        // floor's 32.
        let (mut sender, mut receiver) = pair();
        for remaining in (0..30).rev() {
            receiver.open(&filler(&mut sender, remaining)).unwrap();
        }
        assert_eq!(
            receiver.open(&sender.seal(b"last").unwrap()).err(),
            Some(NoiseError::Frame),
            "a closing total off its bucket"
        );
    }

    /// The closing frame ends the direction: nothing after it opens, even a
    /// cell sealed in order under the same key.
    #[test]
    fn a_frame_after_the_closing_frame_is_refused() {
        let (mut sender, mut receiver) = pair();
        for remaining in (0..31).rev() {
            receiver.open(&filler(&mut sender, remaining)).unwrap();
        }
        assert_eq!(
            receiver.open(&sender.seal(b"last").unwrap()).unwrap(),
            Some(b"last".to_vec())
        );
        assert_eq!(
            receiver.open(&sender.seal(b"more").unwrap()).err(),
            Some(NoiseError::Frame)
        );
    }

    /// A frame cell whose bytes after the frame's end are not zeros is
    /// refused.
    #[test]
    fn a_cell_with_bytes_past_its_frame_is_refused() {
        let (mut sender, mut receiver) = pair();
        let mut cell = Zeroizing::new([0; CELL_PLAINTEXT_BYTES]);
        cell[0] = FRAME_CELL;
        cell[1..CELL_HEADER_BYTES].copy_from_slice(&2u32.to_le_bytes());
        cell[CELL_HEADER_BYTES..][..3].copy_from_slice(b"abc");
        let mut sealed = Vec::new();
        sender.seal_cell(&mut cell, &mut sealed).unwrap();
        assert_eq!(receiver.open(&sealed).err(), Some(NoiseError::Frame));
    }
}
