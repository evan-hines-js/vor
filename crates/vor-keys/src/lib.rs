//! Vault keys and AEAD primitives (AES-256-GCM) for sealing on-disk state.
//! Each vault has one random master key, generated when this device creates
//! or joins it; `SQLCipher` keys, sealed MLS state, and device keys all derive
//! from it through one private derivation, one typed key per purpose. On disk
//! the master key exists only inside a [`header::VaultHeader`]: the password
//! finds the vault, and the header's key slots unlock it, so changing the
//! password or the security keys rewraps the master key and nothing derived
//! from it changes. The application keeps the master key pinned in RAM until
//! lock.
#![forbid(unsafe_code)]

use aes_gcm::aead::{inout::InOutBuf, AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce, Tag};
use argon2::{Algorithm, Argon2, Params, Version};
use borsh::{BorshDeserialize, BorshSerialize};
use vor_ids::{sign::DeriveDomain, DeviceKey, GroupId};
use zeroize::{Zeroize, Zeroizing};

const M_COST_KIB: u32 = 65_536; // 64 MiB
const T_COST: u32 = 3;
const P_COST: u32 = 4;
const KEY_LEN: usize = 32;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

mod data;
pub mod header;
pub mod padding;
mod transport;
pub use data::{DataKey, DataKeys, EntryIdKey, CONTENT_TAG_BYTES, DATA_KEY_BYTES};
pub use transport::TransportSeeds;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("the key is wrong or the sealed bytes were changed")]
    WrongKeyOrTampered,
    #[error("this password opens a different vault")]
    WrongVault,
    #[error("That security key or recovery code does not unlock this vault.")]
    WrongFactor,
    #[error("That security key was never added to this vault.")]
    NoSuchKey,
    #[error("That security key is already added to this vault.")]
    KeyAlreadyAdded,
    #[error("This vault already has as many security keys as it can hold.")]
    TooManyKeys,
    #[error("This vault would be left with a single security key and no recovery code, so losing that key would lose the vault. Add another key or create a recovery code first.")]
    LastBackup,
    #[error("This vault has no recovery code.")]
    NoRecoveryCode,
    #[error("encryption failed")]
    Encrypt,
    #[error("entropy unavailable")]
    Entropy,
    #[error("ciphertext truncated")]
    Truncated,
    #[error("argon2: {0}")]
    Argon2(argon2::Error),
    #[error("mlock: {0} — the OS refused to pin the master key in RAM, which means the key could be paged to swap or land in a hibernation file. Raise RLIMIT_MEMLOCK or grant the process CAP_IPC_LOCK and retry.")]
    Mlock(#[source] region::Error),
}

/// A vault password: at least one byte, wiped on drop, each copy too.
#[derive(Clone)]
pub struct Password(Zeroizing<Vec<u8>>);

/// The empty password, which opens nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a password is required")]
pub struct EmptyPassword;

impl Password {
    ///
    /// # Errors
    /// Returns [`EmptyPassword`] if `text` is empty.
    pub fn new(text: String) -> Result<Self, EmptyPassword> {
        let bytes = Zeroizing::new(text.into_bytes());
        if bytes.is_empty() {
            return Err(EmptyPassword);
        }
        Ok(Self(bytes))
    }
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password([REDACTED])")
    }
}

/// The random Argon2id salt of one password or recovery code.
#[derive(Clone, Copy, BorshSerialize, BorshDeserialize)]
struct Salt([u8; SALT_LEN]);

impl Salt {
    fn generate(rng: &mut impl rand::TryCryptoRng) -> Result<Self, KeyError> {
        let mut salt = [0; SALT_LEN];
        rng.try_fill_bytes(&mut salt)
            .map_err(|_| KeyError::Entropy)?;
        Ok(Self(salt))
    }
}

/// Largest supported page size. Each key gets whole pages of its own, so
/// unlocking one key's memory never unpins another key sharing that page.
const KEY_PAGE_BYTES: usize = 64 * 1024;
/// The memory each key pins in RAM while it lives.
pub const PINNED_KEY_BYTES: usize = KEY_PAGE_BYTES;

#[repr(C, align(65536))]
struct KeyPage {
    bytes: [u8; KEY_LEN],
}
const _: () = assert!(std::mem::size_of::<KeyPage>() == KEY_PAGE_BYTES);

/// 32 key bytes, wiped on drop and pinned in RAM (`mlock`) so they are not
/// paged to swap, written to a hibernation file, or included in a core dump.
/// The bytes occupy a heap allocation of whole pages at a stable address, so
/// struct moves never detach the pin from the bytes.
///
/// Field order is load-bearing: `Drop` wipes the bytes while the page is still
/// pinned, then `_lock` unpins, then the allocation is freed.
struct PinnedKey {
    _lock: region::LockGuard,
    page: Box<KeyPage>,
}

impl Drop for PinnedKey {
    fn drop(&mut self) {
        // Wipe the bytes BEFORE `_lock` unlocks (the lock guard drops
        // after this `drop` body returns, in field-declaration order).
        // Wiping while the page is still pinned guarantees the wipe
        // targets RAM, not a swapped-out page.
        self.page.bytes.zeroize();
    }
}

impl PinnedKey {
    /// Pin a zeroed page, then let `fill` write the key into it, so key bytes
    /// never exist in an unpinned page. A failed fill wipes the page.
    fn fill(
        fill: impl FnOnce(&mut [u8; KEY_LEN]) -> Result<(), KeyError>,
    ) -> Result<Self, KeyError> {
        // Test binaries create keys without going through application startup.
        #[cfg(all(windows, feature = "test-utils"))]
        let _ = vor_fs::keep_memory_out_of_swap();
        let page = Box::new(KeyPage {
            bytes: [0u8; KEY_LEN],
        });
        let lock = region::lock(std::ptr::from_ref(&*page).cast::<u8>(), KEY_PAGE_BYTES)
            .map_err(KeyError::Mlock)?;
        let mut key = Self { _lock: lock, page };
        fill(&mut key.page.bytes)?;
        Ok(key)
    }

    /// The one stretching of a typed secret: Argon2id with the constant
    /// parameters, under `salt`. Its working memory holds password-derived
    /// blocks, so it is Vor's own buffer, wiped when the stretching ends.
    fn argon2(secret: &[u8], salt: &Salt) -> Result<Self, KeyError> {
        let params = argon2_params();
        let mut memory = argon2_memory(&params);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        #[cfg(any(test, feature = "test-utils"))]
        ARGON2_RUNS.with(|runs| runs.set(runs.get() + 1));
        Self::fill(|bytes| {
            argon2
                .hash_password_into_with_memory(secret, &salt.0, bytes, memory.as_mut_slice())
                .map_err(KeyError::Argon2)
        })
    }

    /// A key HKDF derives from `material` under `domain` and `parts`, pinned.
    fn derived(material: &[u8], domain: DeriveDomain, parts: &[&[u8]]) -> Result<Self, KeyError> {
        Self::fill(|bytes| {
            derive_key(material, domain, parts, bytes);
            Ok(())
        })
    }

    fn cipher(&self) -> Aes256Gcm {
        cipher(&self.page.bytes)
    }
}

#[cfg(any(test, feature = "test-utils"))]
thread_local! {
    static ARGON2_RUNS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many Argon2id stretchings this thread has run, for a test that
/// counts what a check costs. NEVER enable `test-utils` in production
/// builds.
#[cfg(any(test, feature = "test-utils"))]
#[must_use]
pub fn argon2_runs_for_test() -> u64 {
    ARGON2_RUNS.with(std::cell::Cell::get)
}

fn argon2_params() -> Params {
    Params::new(M_COST_KIB, T_COST, P_COST, Some(KEY_LEN))
        .expect("the constant Argon2id parameters are valid")
}

/// Argon2's block memory, allocated once at its exact size and wiped on drop.
fn argon2_memory(params: &Params) -> Zeroizing<Vec<argon2::Block>> {
    Zeroizing::new(vec![argon2::Block::new(); params.block_count()])
}

/// A vault's random 32-byte master key.
///
/// Not `Clone`; share it as `Arc<MasterKey>`.
pub struct MasterKey(PinnedKey);

// Custom Debug — must not expose the raw key bytes.
impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey").finish_non_exhaustive()
    }
}

impl MasterKey {
    /// A fresh master key for a vault this device is creating or joining.
    ///
    /// # Errors
    /// Returns [`KeyError::Mlock`] if the key cannot be pinned in RAM, or
    /// [`KeyError::Entropy`] if random generation fails.
    pub fn generate(rng: &mut impl rand::TryCryptoRng) -> Result<Self, KeyError> {
        PinnedKey::fill(|bytes| rng.try_fill_bytes(bytes).map_err(|_| KeyError::Entropy)).map(Self)
    }

    /// A deterministic master key for tests: the SHA-256 of `label` and
    /// `variant`. NEVER enable `test-utils` in production builds.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Returns [`KeyError::Mlock`] if the key cannot be pinned in RAM.
    pub fn for_test(label: &[u8], variant: &[u8]) -> Result<Self, KeyError> {
        use sha2::{Digest, Sha256};
        PinnedKey::fill(|bytes| {
            let digest = Sha256::new()
                .chain_update(label)
                .chain_update([0])
                .chain_update(variant)
                .finalize();
            bytes.copy_from_slice(&digest);
            Ok(())
        })
        .map(Self)
    }

    /// The key's bytes, for a test that searches memory for them. NEVER
    /// enable `test-utils` in production builds.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn bytes_for_test(&self) -> &[u8; KEY_LEN] {
        &self.0.page.bytes
    }

    /// Whether `other` is this same key, compared in constant time.
    #[must_use]
    pub fn same_key(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(self.0.page.bytes.ct_eq(&other.0.page.bytes))
    }

    fn cipher(&self) -> Aes256Gcm {
        self.0.cipher()
    }

    /// Seal `plaintext` for `purpose` under a random 12-byte nonce from
    /// `rng`. The purpose is authenticated, so sealed bytes open only for the
    /// purpose they were sealed for.
    ///
    /// # Errors
    /// Returns [`KeyError::Entropy`] if nonce generation fails, or
    /// [`KeyError::Encrypt`] if sealing fails.
    pub fn seal(
        &self,
        purpose: SealPurpose,
        plaintext: &[u8],
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<Sealed, KeyError> {
        seal_random(&self.cipher(), purpose.tag().as_bytes(), plaintext, rng).map(Sealed)
    }

    /// The plaintext of `sealed`, when this key sealed exactly those bytes
    /// for `purpose`.
    ///
    /// # Errors
    /// Returns [`KeyError::Truncated`] for a missing nonce or tag, or
    /// [`KeyError::WrongKeyOrTampered`] if the seal does not authenticate
    /// under this key and purpose.
    pub fn unseal(
        &self,
        purpose: SealPurpose,
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        open_random(&self.cipher(), purpose.tag().as_bytes(), &sealed.0)
    }

    /// The key sealing every entry version the vault's store keeps, pinned
    /// in its own locked page while the store is open.
    ///
    /// # Errors
    /// Returns [`KeyError::Mlock`] if the derived key cannot be pinned in RAM.
    pub fn entry_seal_key(&self, vault: GroupId) -> Result<EntrySealKey, KeyError> {
        PinnedKey::derived(
            self.0.page.bytes.as_slice(),
            DeriveDomain::EntrySeal,
            &[vault.as_bytes()],
        )
        .map(|key| EntrySealKey { key, vault })
    }

    /// The one derivation of a subkey: HKDF-SHA256 over the master key, with
    /// `info` the purpose's label, the vault, and the purpose's material, each
    /// prefixed with its 8-byte big-endian length so no two inputs share an
    /// encoding.
    fn derive(&self, domain: DeriveDomain, vault: GroupId, material: &[&[u8]]) -> SubKey {
        let mut parts: Vec<&[u8]> = vec![vault.as_bytes()];
        parts.extend_from_slice(material);
        let mut out = SubKey(Box::new([0u8; KEY_LEN]));
        derive_key(
            self.0.page.bytes.as_slice(),
            domain,
            &parts,
            out.0.as_mut_slice(),
        );
        out
    }

    /// Keep an independently generated shared key in this home's sealed record.
    /// A private-only backup excludes this envelope; the private root alone
    /// cannot derive the shared key. The home id is authenticated as context.
    ///
    /// # Errors
    /// Returns [`KeyError::Entropy`] if nonce generation fails, or
    /// [`KeyError::Encrypt`] if sealing fails.
    pub fn wrap_shared_key(
        &self,
        home: GroupId,
        shared: &Self,
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<Sealed, KeyError> {
        let mut context = b"vor.home.shared-key.v1".to_vec();
        context.extend_from_slice(home.as_bytes());
        seal_random(&self.cipher(), &context, &shared.0.page.bytes, rng).map(Sealed)
    }

    /// Open only the shared-key envelope belonging to this home and root.
    ///
    /// # Errors
    /// Returns [`KeyError::Truncated`] for a missing nonce or tag,
    /// [`KeyError::WrongKeyOrTampered`] for an invalid seal or key length,
    /// or [`KeyError::Mlock`] if the recovered key cannot be pinned in RAM.
    pub fn open_shared_key(&self, home: GroupId, sealed: &Sealed) -> Result<Self, KeyError> {
        let mut context = b"vor.home.shared-key.v1".to_vec();
        context.extend_from_slice(home.as_bytes());
        let plaintext = open_random(&self.cipher(), &context, sealed.as_bytes())?;
        let bytes: &[u8; KEY_LEN] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| KeyError::WrongKeyOrTampered)?;
        PinnedKey::fill(|destination| {
            destination.copy_from_slice(bytes);
            Ok(())
        })
        .map(Self)
    }

    /// The vault's `SQLCipher` database key.
    #[must_use]
    pub fn store_key(&self, vault: GroupId) -> StoreKey {
        StoreKey(self.derive(DeriveDomain::Storage, vault, &[]))
    }

    /// The key of the vault's device-local database: what an extension
    /// keeps on this device alone, apart from the vault's portable database
    /// and every other subkey.
    #[must_use]
    pub fn local_store_key(&self, vault: GroupId) -> StoreKey {
        StoreKey(self.derive(DeriveDomain::LocalStorage, vault, &[]))
    }

    /// The seed of `device`'s Noise static key.
    #[must_use]
    pub fn noise_seed(&self, vault: GroupId, device: DeviceKey) -> NoiseSeed {
        NoiseSeed(self.derive(DeriveDomain::NoiseStatic, vault, &[device.as_bytes()]))
    }

    /// The seed of `device`'s static ML-KEM-768 key pair: FIPS 203's `d ‖ z`.
    #[must_use]
    pub fn kem_seed(&self, vault: GroupId, device: DeviceKey) -> KemSeed {
        KemSeed(derive_secret(
            self.0.page.bytes.as_slice(),
            DeriveDomain::KemStatic,
            &[vault.as_bytes(), device.as_bytes()],
        ))
    }

    /// The seeds of the bundle keys of the home `home`, whose private root
    /// this key is: the keys a home signs and receives bundles with
    /// (`vor-bundle`), the same each time the home opens and on no other
    /// home.
    #[must_use]
    pub fn bundle_seeds(&self, home: GroupId) -> BundleSeeds {
        let root = self.0.page.bytes.as_slice();
        BundleSeeds {
            signing: derive_secret(root, DeriveDomain::BundleSigning, &[home.as_bytes()]),
            agreement: derive_secret(root, DeriveDomain::BundleAgreement, &[home.as_bytes()]),
            kem: derive_secret(root, DeriveDomain::BundleKem, &[home.as_bytes()]),
        }
    }

    /// The seed of `device`'s long-term onion identity.
    #[must_use]
    pub fn onion_identity_seed(&self, vault: GroupId, device: DeviceKey) -> OnionIdentitySeed {
        OnionIdentitySeed(self.derive(DeriveDomain::OnionIdentity, vault, &[device.as_bytes()]))
    }

    /// The seed of `device`'s onion discovery key.
    #[must_use]
    pub fn onion_discovery_seed(&self, vault: GroupId, device: DeviceKey) -> OnionDiscoverySeed {
        OnionDiscoverySeed(self.derive(DeriveDomain::OnionDiscovery, vault, &[device.as_bytes()]))
    }

    /// This key as a home's root, lent to derive the authority keys of the
    /// vaults the home starts.
    #[must_use]
    pub fn authority_root(&self) -> AuthorityRoot<'_> {
        AuthorityRoot(self)
    }

    /// The seed of the onion service key of the invitation `owner` made
    /// from `seed`.
    #[must_use]
    pub fn invitation_service_seed(
        &self,
        vault: GroupId,
        owner: DeviceKey,
        seed: &InvitationSeed,
    ) -> InvitationServiceSeed {
        InvitationServiceSeed(self.derive(
            DeriveDomain::OnionInvitation,
            vault,
            &[owner.as_bytes(), seed.as_bytes()],
        ))
    }

    /// Address of the actual key bytes. The `mlock` pin is on the page
    /// containing this address; if a struct move detaches the pinned
    /// page from where the bytes live, the swap-protection claim is
    /// silently broken. Used by the regression test below.
    #[cfg(test)]
    pub(crate) fn bytes_address(&self) -> usize {
        self.0.page.bytes.as_ptr() as usize
    }
}

/// The nonce of every entry seal. Each version is sealed under its own key,
/// derived from its revision, so no key and nonce pair ever seals two
/// plaintexts.
const ENTRY_NONCE: [u8; NONCE_LEN] = [0; NONCE_LEN];

/// The key sealing every entry version one vault's store keeps: a subkey of
/// the master key, pinned in RAM like it. Each version is sealed with
/// AES-256-GCM under the HKDF of this key and its revision, with the vault
/// and the revision as associated data. A revision is the hash of exactly
/// the encoding it names, so a version seals the same way each time, and a
/// seal opens only as the version of this vault it was made for.
pub struct EntrySealKey {
    key: PinnedKey,
    vault: GroupId,
}

impl std::fmt::Debug for EntrySealKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EntrySealKey([REDACTED])")
    }
}

impl EntrySealKey {
    /// How many bytes a seal adds to the encoding it seals: the tag.
    pub const OVERHEAD: usize = TAG_LEN;

    /// The cipher of the version `revision` names, under its own key.
    fn cipher(&self, revision: &[u8; 32]) -> Aes256Gcm {
        cipher(&derive_secret::<KEY_LEN>(
            self.key.page.bytes.as_slice(),
            DeriveDomain::EntryVersionSeal,
            &[revision],
        ))
    }

    fn associated(&self, revision: &[u8; 32]) -> [u8; 64] {
        let mut associated = [0; 64];
        associated[..32].copy_from_slice(self.vault.as_bytes());
        associated[32..].copy_from_slice(revision);
        associated
    }

    /// The encoding of the version `revision` names, sealed: its ciphertext,
    /// then the tag.
    ///
    /// # Errors
    /// Returns [`KeyError::Encrypt`] if AES-GCM cannot seal the encoding.
    pub fn seal(&self, revision: &[u8; 32], encoding: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut out = Vec::with_capacity(encoding.len() + TAG_LEN);
        encrypt_onto(
            &self.cipher(revision),
            &ENTRY_NONCE,
            &self.associated(revision),
            encoding,
            &mut out,
        )?;
        Ok(out)
    }

    /// The encoding `sealed` holds, when this key sealed exactly those bytes
    /// as the version `revision` names, in a wiped buffer of exactly its
    /// length.
    ///
    /// # Errors
    /// Returns [`KeyError::Truncated`] for a missing tag, or
    /// [`KeyError::WrongKeyOrTampered`] if the seal does not authenticate
    /// under this key, vault, and revision.
    pub fn open(&self, revision: &[u8; 32], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        decrypt(
            &self.cipher(revision),
            &ENTRY_NONCE,
            &self.associated(revision),
            sealed,
        )
    }

    /// The key's bytes, for a test that checks the derivation or searches
    /// memory for them. NEVER enable `test-utils` in production builds.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub fn bytes_for_test(&self) -> &[u8; KEY_LEN] {
        &self.key.page.bytes
    }
}

/// The one AES-256-GCM cipher, under `key`.
fn cipher(key: &[u8; KEY_LEN]) -> Aes256Gcm {
    Aes256Gcm::new(<&Key<Aes256Gcm>>::from(key))
}

/// `plaintext` sealed under a random nonce from `rng`: the nonce, the
/// ciphertext, then the tag.
fn seal_random(
    cipher: &Aes256Gcm,
    associated: &[u8],
    plaintext: &[u8],
    rng: &mut impl rand::TryCryptoRng,
) -> Result<Vec<u8>, KeyError> {
    let mut nonce = [0; NONCE_LEN];
    rng.try_fill_bytes(&mut nonce)
        .map_err(|_| KeyError::Entropy)?;
    let mut out = Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    out.extend_from_slice(&nonce);
    encrypt_onto(cipher, &nonce, associated, plaintext, &mut out)?;
    Ok(out)
}

/// The plaintext of what [`seal_random`] sealed: its nonce, its ciphertext,
/// then its tag.
fn open_random(
    cipher: &Aes256Gcm,
    associated: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let (nonce, ciphertext) = sealed
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(KeyError::Truncated)?;
    decrypt(cipher, nonce, associated, ciphertext)
}

/// The one AES-256-GCM sealing: `plaintext` encrypted straight into `out`
/// after what it holds, then the tag. Its caller sizes `out`, so the
/// ciphertext never reallocates.
fn encrypt_onto(
    cipher: &Aes256Gcm,
    nonce: &[u8; NONCE_LEN],
    associated: &[u8],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), KeyError> {
    let start = out.len();
    out.resize(start + plaintext.len(), 0);
    let buffer =
        InOutBuf::new(plaintext, &mut out[start..]).expect("the output is the plaintext's length");
    let tag = cipher
        .encrypt_inout_detached(&Nonce::from(*nonce), associated, buffer)
        .map_err(|_| KeyError::Encrypt)?;
    out.extend_from_slice(&tag);
    Ok(())
}

/// The one AES-256-GCM opening: the plaintext of `sealed`, its ciphertext
/// then its tag, decrypted only once the tag verifies, into a wiped buffer
/// of exactly its length.
fn decrypt(
    cipher: &Aes256Gcm,
    nonce: &[u8; NONCE_LEN],
    associated: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let (ciphertext, tag) = sealed
        .split_last_chunk::<TAG_LEN>()
        .ok_or(KeyError::Truncated)?;
    let mut plaintext = Zeroizing::new(vec![0; ciphertext.len()]);
    let buffer = InOutBuf::new(ciphertext, plaintext.as_mut_slice())
        .expect("the output is the ciphertext's length");
    cipher
        .decrypt_inout_detached(&Nonce::from(*nonce), associated, buffer, &Tag::from(*tag))
        .map_err(|_| KeyError::WrongKeyOrTampered)?;
    Ok(plaintext)
}

/// A derived 32-byte key at a stable heap address, wiped on drop.
struct SubKey(Box<[u8; KEY_LEN]>);
impl std::ops::Deref for SubKey {
    type Target = [u8; KEY_LEN];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl Drop for SubKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

macro_rules! subkeys {
    ($($(#[$doc:meta])* $name:ident;)+) => {$(
        $(#[$doc])*
        pub struct $name(SubKey);
        impl std::ops::Deref for $name {
            type Target = [u8; KEY_LEN];
            fn deref(&self) -> &Self::Target {
                &self.0 .0
            }
        }
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}
subkeys! {
    /// A vault's `SQLCipher` database key, or one extension's own key.
    StoreKey;
    /// The seed of a device's Noise static key.
    NoiseSeed;
    /// The seed of a device's long-term onion identity.
    OnionIdentitySeed;
    /// The seed of a device's onion discovery key.
    OnionDiscoverySeed;
    /// The seed of one invitation's onion service key.
    InvitationServiceSeed;
    /// The seed of one vault's Ed25519 authority key.
    AuthoritySeed;
}

/// A home's root key, lent only to derive vault authority keys. Each vault's
/// authority key is `HKDF(root, "vor.vault.authority.v1", vault)`, so it is
/// as recoverable as the root: the home's password, security keys and
/// recovery code protect it, and a private backup carries it.
#[derive(Clone, Copy)]
pub struct AuthorityRoot<'a>(&'a MasterKey);

impl AuthorityRoot<'_> {
    /// The seed of vault `vault`'s Ed25519 authority key.
    #[must_use]
    pub fn seed(self, vault: GroupId) -> AuthoritySeed {
        AuthoritySeed(self.0.derive(DeriveDomain::VaultAuthority, vault, &[]))
    }
}

impl std::fmt::Debug for AuthorityRoot<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthorityRoot([REDACTED])")
    }
}

/// How many bytes seed an ML-KEM key pair ([`MasterKey::kem_seed`]).
pub const KEM_SEED_LEN: usize = 64;

/// The seed of a device's static ML-KEM-768 key pair, wiped on drop.
pub struct KemSeed(Zeroizing<[u8; KEM_SEED_LEN]>);
impl std::ops::Deref for KemSeed {
    type Target = [u8; KEM_SEED_LEN];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::fmt::Debug for KemSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemSeed([REDACTED])")
    }
}

/// The seeds of one home's bundle keys ([`MasterKey::bundle_seeds`]): its
/// Ed25519 signing key, its X25519 agreement key and its ML-KEM-768 key
/// pair (FIPS 203's `d ‖ z`). Each is wiped on drop.
pub struct BundleSeeds {
    pub signing: Zeroizing<[u8; KEY_LEN]>,
    pub agreement: Zeroizing<[u8; KEY_LEN]>,
    pub kem: Zeroizing<[u8; KEM_SEED_LEN]>,
}

impl std::fmt::Debug for BundleSeeds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BundleSeeds([REDACTED])")
    }
}

/// How many bytes a [`MessageKey`] seal adds to what it seals.
pub const MESSAGE_TAG_BYTES: usize = TAG_LEN;

/// The key of exactly one sealed message, such as a bundle: agreed fresh
/// for that message alone, so its one AES-256-GCM seal runs under a zero
/// nonce. Sealing or opening consumes the key, so it seals nothing twice.
pub struct MessageKey(Zeroizing<[u8; KEY_LEN]>);

impl std::fmt::Debug for MessageKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MessageKey([REDACTED])")
    }
}

impl MessageKey {
    #[must_use]
    pub fn new(key: Zeroizing<[u8; KEY_LEN]>) -> Self {
        Self(key)
    }

    /// `plaintext` sealed with `associated` authenticated beside it: the
    /// ciphertext, then the tag.
    ///
    /// # Errors
    /// Returns [`KeyError::Encrypt`] if AES-GCM cannot seal the input.
    pub fn seal(self, associated: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        encrypt_onto(
            &cipher(&self.0),
            &[0; NONCE_LEN],
            associated,
            plaintext,
            &mut out,
        )?;
        Ok(out)
    }

    /// The plaintext of what [`Self::seal`] sealed under this key with
    /// `associated`, in a wiped buffer.
    ///
    /// # Errors
    /// Returns [`KeyError::Truncated`] for a missing tag, or
    /// [`KeyError::WrongKeyOrTampered`] if the seal does not authenticate
    /// under this key and associated data.
    pub fn open(self, associated: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        decrypt(&cipher(&self.0), &[0; NONCE_LEN], associated, sealed)
    }
}

/// A compile-time extension name such as `files.v1`: 1 to 64 lowercase
/// ASCII letters, digits, `.` and `-`. Name one with
/// [`extension_purpose!`], which checks the name while compiling.
#[derive(Clone, Copy, Debug)]
pub struct ExtensionPurpose(&'static str);
impl ExtensionPurpose {
    /// The purpose named `name`, when it follows the naming rule.
    #[must_use]
    pub const fn parse(name: &'static str) -> Option<Self> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 64 {
            return None;
        }
        let mut index = 0;
        while index < bytes.len() {
            let b = bytes[index];
            if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-') {
                return None;
            }
            index += 1;
        }
        Some(Self(name))
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }
}

/// The [`ExtensionPurpose`] named by a string literal, checked while
/// compiling: a name breaking the naming rule fails the build.
#[macro_export]
macro_rules! extension_purpose {
    ($name:literal) => {
        const {
            match $crate::ExtensionPurpose::parse($name) {
                Some(purpose) => purpose,
                None => panic!("extension purposes are 1 to 64 of a-z, 0-9, '.' and '-'"),
            }
        }
    };
}

/// Random bytes kept with an invitation for its whole life; its address is
/// derived from them.
#[derive(Clone)]
pub struct InvitationSeed(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for InvitationSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InvitationSeed([REDACTED])")
    }
}

impl InvitationSeed {
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// What a sealed state holds, authenticated with it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SealPurpose {
    /// A device's MLS identity.
    Identity,
    /// A member's MLS group session.
    GroupSession,
    /// A member's MLS checkpoint and matching transport recovery credentials.
    MemberCheckpoint,
    VaultRecovery,
    /// The inventory of a private backup, including its unlock header.
    PrivateBackup,
    /// A pending join attempt.
    JoinAttempt,
    /// A home's record: its kind, its shared vault, and its settings.
    HomeRecord,
}

impl SealPurpose {
    const fn tag(self) -> &'static str {
        match self {
            Self::Identity => "vor.seal.identity.v1",
            Self::GroupSession => "vor.seal.group_session.v1",
            Self::MemberCheckpoint => "vor.seal.member_checkpoint.v1",
            Self::VaultRecovery => "vor.seal.vault_recovery.v1",
            Self::PrivateBackup => "vor.seal.private_backup.v1",
            Self::JoinAttempt => "vor.seal.join_attempt.v1",
            Self::HomeRecord => "vor.seal.home_record.v1",
        }
    }
}

impl std::fmt::Display for SealPurpose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Identity => "identity",
            Self::GroupSession => "group session",
            Self::MemberCheckpoint => "member checkpoint",
            Self::VaultRecovery => "vault recovery",
            Self::PrivateBackup => "private backup",
            Self::JoinAttempt => "join attempt",
            Self::HomeRecord => "home record",
        })
    }
}

/// AEAD output from [`MasterKey::seal`]: a 12-byte nonce, the ciphertext, and
/// a 16-byte tag.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed(Vec<u8>);

impl Sealed {
    /// The length of a sealed empty plaintext.
    pub const MIN_BYTES: usize = NONCE_LEN + TAG_LEN;

    ///
    /// # Errors
    /// Returns [`KeyError::Truncated`] if the envelope cannot hold its
    /// nonce and tag. Authentication is checked when the envelope is opened.
    pub fn new(bytes: Vec<u8>) -> Result<Self, KeyError> {
        if bytes.len() < Self::MIN_BYTES {
            return Err(KeyError::Truncated);
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

impl std::fmt::Debug for Sealed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sealed({} bytes)", self.0.len())
    }
}

const PRAGMA_PREFIX: &str = "PRAGMA key = \"x'";
const PRAGMA_SUFFIX: &str = "'\";";

impl StoreKey {
    /// The `SQLCipher` statement that keys a connection with this key, in a
    /// buffer of exact capacity, wiped when it drops: growth would free an
    /// unwiped buffer holding the key.
    #[must_use]
    pub fn pragma(&self) -> Zeroizing<String> {
        format_pragma(self)
    }
}

fn format_pragma(bytes: &[u8; KEY_LEN]) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut s = Zeroizing::new(String::with_capacity(
        PRAGMA_PREFIX.len() + 2 * KEY_LEN + PRAGMA_SUFFIX.len(),
    ));
    s.push_str(PRAGMA_PREFIX);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s.push_str(PRAGMA_SUFFIX);
    s
}

/// The longest output HKDF-SHA256 gives.
const MAX_HKDF_BYTES: usize = 255 * 32;

/// The one HKDF of every derived secret: HKDF-SHA256 over `material`, with
/// `info` the domain's label and `parts`, each prefixed with its 8-byte
/// big-endian length so no two inputs share an encoding.
#[must_use]
pub fn derive_secret<const N: usize>(
    material: &[u8],
    domain: DeriveDomain,
    parts: &[&[u8]],
) -> Zeroizing<[u8; N]> {
    const { assert!(N > 0 && N <= MAX_HKDF_BYTES) };
    let mut output = Zeroizing::new([0; N]);
    derive_key(material, domain, parts, output.as_mut_slice());
    output
}

fn derive_key(material: &[u8], domain: DeriveDomain, parts: &[&[u8]], output: &mut [u8]) {
    let info = domain.frame(parts);
    hkdf::Hkdf::<sha2::Sha256>::new(None, material)
        .expand(&info, output)
        .expect("registered key lengths fit HKDF output");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Moving a `MasterKey` into an `Arc` must not move its pinned bytes.
    #[test]
    fn pragma_is_built_without_reallocating_a_copy_of_the_key() {
        let pragma = format_pragma(&[0xab; KEY_LEN]);
        assert_eq!(
            pragma.capacity(),
            pragma.len(),
            "growth frees an unwiped buffer holding the key"
        );
    }

    /// Argon2 runs in Vor's own wiped memory: every block in one allocation
    /// that the stretching never grows or moves.
    #[test]
    fn argon2_runs_in_one_wiped_allocation_of_every_block() {
        fn wiped_on_drop<T: Zeroize>(_: &Zeroizing<T>) {}
        let params = argon2_params();
        let mut memory = argon2_memory(&params);
        wiped_on_drop(&memory);
        assert_eq!(memory.len(), params.block_count());
        assert_eq!(memory.capacity(), memory.len());
        let before = memory.as_ptr();
        let mut out = [0; KEY_LEN];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(b"pw", &[7; SALT_LEN], &mut out, memory.as_mut_slice())
            .expect("argon2");
        assert_eq!(memory.as_ptr(), before, "the blocks never move");
        assert!(
            memory
                .iter()
                .any(|block| block.as_ref().iter().any(|word| *word != 0)),
            "the stretching ran in this memory"
        );
    }

    #[test]
    fn sealing_and_hashing_state_is_wiped_on_drop() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wiped_on_drop::<Aes256Gcm>();
        wiped_on_drop::<sha2::Sha256>();
    }

    #[test]
    fn master_keys_never_share_a_locked_page() {
        #[cfg(all(windows, feature = "test-utils"))]
        eprintln!(
            "Windows key budget {:?}, {:?}",
            vor_fs::keep_memory_out_of_swap(),
            vor_fs::locked_memory_limit()
        );
        let page = region::page::size();
        let keys: Vec<_> = (0..8)
            .map(|i| MasterKey::for_test(b"unit-test", &[i]).expect("key"))
            .collect();
        let mut pages = std::collections::BTreeSet::new();
        for key in &keys {
            let address = key.bytes_address();
            assert_eq!(address % page, 0, "key storage starts its own page");
            assert!(
                pages.insert(address / page),
                "two keys share one mlock page"
            );
        }
        drop(keys.into_iter().next());
    }

    #[test]
    fn master_key_bytes_address_is_stable_across_arc_move() {
        let master = MasterKey::for_test(b"unit-test", b"").expect("key");
        let addr_before = master.bytes_address();
        let arc = Arc::new(master);
        let addr_after = arc.bytes_address();
        assert_eq!(
            addr_before, addr_after,
            "MasterKey bytes must not move when the struct moves into Arc"
        );
    }
}
