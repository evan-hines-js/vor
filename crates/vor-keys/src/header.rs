//! A vault's header: the password finds the vault, and the header's key
//! slots unlock it.
//!
//! Argon2id stretches the password under the header's salt, and HKDF splits
//! the result in two: a finder, stored in the header, which identifies the
//! vault and opens nothing; and a password secret, which seals the slot
//! table. The table holds the slots and has one fixed size whatever it holds,
//! so a header without its password shows a salt, a finder and random-looking
//! bytes, the same for every vault.
//!
//! Before a vault has a second way in, its one slot is the password's: the
//! password alone unlocks. Each security key or recovery code added then
//! waits beside it until there are two keys, or a key and a recovery code;
//! from then on the password slot is gone, and every slot needs the password
//! and one factor. Each factor's slot keeps a random share, sealed under the
//! factor (a security key's hmac-secret output, or Argon2id of the recovery
//! code) and again under the master key; the master key is sealed under
//! HKDF of the password secret and the share. A copied header and the right
//! password therefore unlock nothing without a factor, and a password change
//! rewraps every slot from the open vault's master key without any key.
use super::{
    cipher, derive_key, derive_secret, open_random, seal_random, KeyError, MasterKey, Password,
    PinnedKey, Salt, SubKey, KEY_LEN, NONCE_LEN, SALT_LEN, TAG_LEN,
};
use borsh::{BorshDeserialize, BorshSerialize};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use vor_ids::{sign::DeriveDomain, GroupId};
use zeroize::Zeroizing;

/// The header format, authenticated with every slot.
const FORMAT: u8 = 1;
/// The bytes of the salt a vault's security keys derive their secret with.
pub const KEY_SALT_BYTES: usize = 32;
/// The most security keys one vault holds.
pub const MAX_KEYS: usize = 5;
/// The longest credential identifier a security key may return.
pub const MAX_CREDENTIAL_BYTES: usize = 255;
/// The longest name a security key may be given.
pub const MAX_LABEL_BYTES: usize = 32;

const FINDER_BYTES: usize = 32;
const SHARE_BYTES: usize = 32;
const LENGTH_PREFIX: usize = 4;
const SEALED_SHARE: usize = NONCE_LEN + SHARE_BYTES + TAG_LEN;
const SEALED_MASTER: usize = NONCE_LEN + 2 * KEY_LEN + TAG_LEN;
const ENROLLED_MAX: usize =
    LENGTH_PREFIX + MAX_LABEL_BYTES + LENGTH_PREFIX + MAX_CREDENTIAL_BYTES + 1;
const SEALED_FACTOR: usize = SEALED_MASTER + SEALED_SHARE;
const KEY_ENTRY_MAX: usize = ENROLLED_MAX + SEALED_SHARE + SEALED_FACTOR;
const RECOVERY_ENTRY: usize = SALT_LEN + SEALED_SHARE + SEALED_FACTOR;
const PASSWORD_MAX: usize = SEALED_MASTER + 1 + max(KEY_ENTRY_MAX, RECOVERY_ENTRY);
const FACTORS_MAX: usize = LENGTH_PREFIX + MAX_KEYS * KEY_ENTRY_MAX + 1 + RECOVERY_ENTRY;
// The most a table holds is a full set of factors.
const _: () = assert!(FACTORS_MAX > PASSWORD_MAX);
/// The plaintext table, padded to the most it can hold.
const TABLE_BYTES: usize = KEY_SALT_BYTES + 1 + max(PASSWORD_MAX, FACTORS_MAX);
const SEALED_TABLE: usize = NONCE_LEN + TABLE_BYTES + TAG_LEN;
/// A header's encoding: its salt, its finder, and its sealed table.
pub const VAULT_HEADER_BYTES: usize = SALT_LEN + FINDER_BYTES + SEALED_TABLE;

const fn max(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

/// The salt a vault's security keys derive their secret with: one per vault,
/// fixed for its life.
#[derive(Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct KeySalt([u8; KEY_SALT_BYTES]);

impl KeySalt {
    fn generate(rng: &mut impl rand::TryCryptoRng) -> Result<Self, KeyError> {
        let mut salt = [0; KEY_SALT_BYTES];
        rng.try_fill_bytes(&mut salt)
            .map_err(|_| KeyError::Entropy)?;
        Ok(Self(salt))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_SALT_BYTES] {
        &self.0
    }

    /// A salt for a test of an authenticator adapter.
    #[cfg(any(test, feature = "test-utils"))]
    #[must_use]
    pub const fn for_test(bytes: [u8; KEY_SALT_BYTES]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for KeySalt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeySalt(..)")
    }
}

/// The identifier a security key gave one of its credentials: 1 to
/// [`MAX_CREDENTIAL_BYTES`] bytes.
#[derive(Clone, PartialEq, Eq, Hash, BorshSerialize)]
pub struct CredentialId(Vec<u8>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a security key's credential is 1 to {MAX_CREDENTIAL_BYTES} bytes")]
pub struct InvalidCredential;

impl CredentialId {
    ///
    /// # Errors
    /// Returns [`InvalidCredential`] for an empty credential or one longer
    /// than [`MAX_CREDENTIAL_BYTES`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, InvalidCredential> {
        if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_BYTES {
            return Err(InvalidCredential);
        }
        Ok(Self(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for CredentialId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CredentialId({} bytes)", self.0.len())
    }
}

impl BorshDeserialize for CredentialId {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        Self::new(Vec::deserialize_reader(reader)?).map_err(invalid)
    }
}

/// The 32 bytes a security key derives from one credential and the vault's
/// [`KeySalt`] (FIDO2 hmac-secret).
pub struct KeySecret(Zeroizing<[u8; KEY_LEN]>);

impl KeySecret {
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

/// Compared in constant time.
impl PartialEq for KeySecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&*other.0))
    }
}

impl Eq for KeySecret {}

impl std::fmt::Debug for KeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeySecret([REDACTED])")
    }
}

/// What a security key checks each time it is used: that someone touched
/// it, or also its PIN. A key added with its PIN always needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Verification {
    Presence,
    Pin,
}

/// The name a person gave a security key: 1 to [`MAX_LABEL_BYTES`] bytes
/// of printable text, trimmed.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize)]
pub struct KeyLabel(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a security key's name is 1 to {MAX_LABEL_BYTES} bytes of printable text")]
pub struct InvalidLabel;

impl KeyLabel {
    ///
    /// # Errors
    /// Returns [`InvalidLabel`] if the trimmed name is empty, exceeds
    /// [`MAX_LABEL_BYTES`], or contains control characters.
    pub fn new(text: &str) -> Result<Self, InvalidLabel> {
        let trimmed = text.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_LABEL_BYTES
            || trimmed.chars().any(char::is_control)
        {
            return Err(InvalidLabel);
        }
        Ok(Self(trimmed.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl BorshDeserialize for KeyLabel {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        // A stored name is stored trimmed, so it decodes only as itself.
        let text = String::deserialize_reader(reader)?;
        let length = text.len();
        match Self::new(&text) {
            Ok(label) if label.0.len() == length => Ok(label),
            _ => Err(invalid(InvalidLabel)),
        }
    }
}

/// A security key added to a vault: its name, its credential, and what it
/// checks at each use.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct EnrolledKey {
    label: KeyLabel,
    credential: CredentialId,
    verification: Verification,
}

impl EnrolledKey {
    #[must_use]
    pub fn new(label: KeyLabel, credential: CredentialId, verification: Verification) -> Self {
        Self {
            label,
            credential,
            verification,
        }
    }

    #[must_use]
    pub fn label(&self) -> &KeyLabel {
        &self.label
    }

    #[must_use]
    pub fn credential(&self) -> &CredentialId {
        &self.credential
    }

    #[must_use]
    pub fn verification(&self) -> Verification {
        self.verification
    }
}

const RECOVERY_SYMBOLS: usize = 50;
const RECOVERY_GROUP: usize = 5;
/// Crockford's base32: no I, L, O or U, so a code reads back unambiguously.
const RECOVERY_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A generated recovery code: 50 base32 symbols (250 bits), shown as ten
/// groups of five. With the password it stands in for a lost security key.
/// Its symbols live at one heap address from the start, so moving a code
/// leaves no copy of them behind.
pub struct RecoveryCode(Box<Zeroizing<[u8; RECOVERY_SYMBOLS]>>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("A recovery code is ten groups of five letters and digits.")]
pub struct InvalidRecoveryCode;

impl RecoveryCode {
    ///
    /// # Errors
    /// Returns [`KeyError::Entropy`] if random generation fails.
    pub fn generate(rng: &mut impl rand::TryCryptoRng) -> Result<Self, KeyError> {
        let mut symbols = Box::new(Zeroizing::new([0u8; RECOVERY_SYMBOLS]));
        rng.try_fill_bytes(symbols.as_mut_slice())
            .map_err(|_| KeyError::Entropy)?;
        for symbol in symbols.iter_mut() {
            // 256 is a multiple of 32, so every symbol is uniform.
            *symbol = RECOVERY_ALPHABET[usize::from(*symbol & 31)];
        }
        Ok(Self(symbols))
    }

    /// The code `text` spells, ignoring case, spaces and dashes, and reading
    /// I and L as 1 and O as 0.
    ///
    /// # Errors
    /// Returns [`InvalidRecoveryCode`] for unrecognized symbols or an
    /// incorrect symbol count after normalization.
    pub fn parse(text: &str) -> Result<Self, InvalidRecoveryCode> {
        let mut symbols = Box::new(Zeroizing::new([0u8; RECOVERY_SYMBOLS]));
        let mut count = 0;
        for character in text.chars() {
            if character.is_whitespace() || character == '-' {
                continue;
            }
            let symbol = match character.to_ascii_uppercase() {
                'I' | 'L' => b'1',
                'O' => b'0',
                other => u8::try_from(other).map_err(|_| InvalidRecoveryCode)?,
            };
            if !RECOVERY_ALPHABET.contains(&symbol) {
                return Err(InvalidRecoveryCode);
            }
            *symbols.get_mut(count).ok_or(InvalidRecoveryCode)? = symbol;
            count += 1;
        }
        if count != RECOVERY_SYMBOLS {
            return Err(InvalidRecoveryCode);
        }
        Ok(Self(symbols))
    }

    /// The code as it is shown once: ten groups of five, joined by dashes.
    #[must_use]
    pub fn display(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(
            RECOVERY_SYMBOLS + RECOVERY_SYMBOLS / RECOVERY_GROUP,
        ));
        for (index, symbol) in self.0.iter().enumerate() {
            if index > 0 && index % RECOVERY_GROUP == 0 {
                text.push('-');
            }
            text.push(char::from(*symbol));
        }
        text
    }
}

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode([REDACTED])")
    }
}

/// How a vault is unlocked, as its open table says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Protection {
    /// The password alone unlocks. A key or recovery code added so far
    /// waits for a second way in.
    Password { pending: PendingFactor },
    /// The password and one of these keys, or the recovery code, unlock.
    PasswordAndFactor(FactorSet<EnrolledKey, ()>),
}

/// One or more of `T`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct OneOrMore<T> {
    first: T,
    rest: Vec<T>,
}

/// Two or more of `T`.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TwoOrMore<T> {
    first: T,
    second: T,
    rest: Vec<T>,
}

/// The ways in once the password alone no longer unlocks: two or more
/// keys, or one or more keys and the recovery code. One lost key never
/// loses the vault, and no other set is expressible.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum FactorSet<K, R> {
    Keys(TwoOrMore<K>),
    KeysAndRecovery(OneOrMore<K>, R),
}

impl<T> OneOrMore<T> {
    fn iter(&self) -> impl Iterator<Item = &T> {
        std::iter::once(&self.first).chain(&self.rest)
    }

    fn from_vec(items: Vec<T>) -> Option<Self> {
        let mut items = items.into_iter();
        Some(Self {
            first: items.next()?,
            rest: items.collect(),
        })
    }

    fn map<U, E>(self, mut f: impl FnMut(T) -> Result<U, E>) -> Result<OneOrMore<U>, E> {
        Ok(OneOrMore {
            first: f(self.first)?,
            rest: self.rest.into_iter().map(f).collect::<Result<_, _>>()?,
        })
    }
}

impl<T> TwoOrMore<T> {
    fn iter(&self) -> impl Iterator<Item = &T> {
        [&self.first, &self.second].into_iter().chain(&self.rest)
    }

    fn from_vec(items: Vec<T>) -> Option<Self> {
        let mut items = items.into_iter();
        Some(Self {
            first: items.next()?,
            second: items.next()?,
            rest: items.collect(),
        })
    }

    fn map<U, E>(self, mut f: impl FnMut(T) -> Result<U, E>) -> Result<TwoOrMore<U>, E> {
        Ok(TwoOrMore {
            first: f(self.first)?,
            second: f(self.second)?,
            rest: self.rest.into_iter().map(f).collect::<Result<_, _>>()?,
        })
    }

    fn push(mut self, item: T) -> Self {
        self.rest.push(item);
        self
    }

    fn into_vec(self) -> Vec<T> {
        [self.first, self.second]
            .into_iter()
            .chain(self.rest)
            .collect()
    }
}

impl<K, R> FactorSet<K, R> {
    /// The keys, in the order they were added.
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        let (two, one) = match self {
            Self::Keys(keys) => (Some(keys), None),
            Self::KeysAndRecovery(keys, _) => (None, Some(keys)),
        };
        two.into_iter()
            .flat_map(TwoOrMore::iter)
            .chain(one.into_iter().flat_map(OneOrMore::iter))
    }

    #[must_use]
    pub fn has_recovery_code(&self) -> bool {
        matches!(self, Self::KeysAndRecovery(..))
    }

    fn recovery(&self) -> Option<&R> {
        match self {
            Self::Keys(_) => None,
            Self::KeysAndRecovery(_, recovery) => Some(recovery),
        }
    }

    fn map<K2, R2, E>(
        self,
        key: impl FnMut(K) -> Result<K2, E>,
        recovery: impl FnOnce(R) -> Result<R2, E>,
    ) -> Result<FactorSet<K2, R2>, E> {
        Ok(match self {
            Self::Keys(keys) => FactorSet::Keys(keys.map(key)?),
            Self::KeysAndRecovery(keys, code) => {
                FactorSet::KeysAndRecovery(keys.map(key)?, recovery(code)?)
            }
        })
    }

    fn with_key(self, added: K) -> Self {
        match self {
            Self::Keys(keys) => Self::Keys(keys.push(added)),
            Self::KeysAndRecovery(keys, code) => {
                let mut all: Vec<K> = Vec::new();
                let OneOrMore { first, rest } = keys;
                all.push(first);
                all.extend(rest);
                all.push(added);
                Self::KeysAndRecovery(
                    OneOrMore::from_vec(all).expect("a set holding a key is never empty"),
                    code,
                )
            }
        }
    }

    fn with_recovery(self, code: R) -> Self {
        match self {
            Self::Keys(keys) => Self::KeysAndRecovery(
                OneOrMore::from_vec(keys.into_vec()).expect("two keys are never empty"),
                code,
            ),
            Self::KeysAndRecovery(keys, _) => Self::KeysAndRecovery(keys, code),
        }
    }
}

impl<S> Factors<S> {
    /// The set, when it holds each credential once and at most
    /// [`MAX_KEYS`] keys.
    fn checked(self) -> Result<Self, KeyError> {
        let credentials: Vec<&CredentialId> =
            self.keys().map(|entry| &entry.key.credential).collect();
        for (index, credential) in credentials.iter().enumerate() {
            if credentials[..index].contains(credential) {
                return Err(KeyError::KeyAlreadyAdded);
            }
        }
        if credentials.len() > MAX_KEYS {
            return Err(KeyError::TooManyKeys);
        }
        Ok(self)
    }

    /// The set without the key holding `credential`: refused when that is
    /// not one of its keys, or when what is left would not be a set.
    fn without_key(self, credential: &CredentialId) -> Result<Self, KeyError> {
        if !self.keys().any(|entry| entry.key.credential == *credential) {
            return Err(KeyError::NoSuchKey);
        }
        let keep = |keys: Vec<KeyEntry<S>>| -> Vec<KeyEntry<S>> {
            keys.into_iter()
                .filter(|entry| entry.key.credential != *credential)
                .collect()
        };
        match self {
            Self::Keys(keys) => TwoOrMore::from_vec(keep(keys.into_vec())).map(Self::Keys),
            Self::KeysAndRecovery(keys, code) => {
                let OneOrMore { first, rest } = keys;
                OneOrMore::from_vec(keep(std::iter::once(first).chain(rest).collect()))
                    .map(|keys| Self::KeysAndRecovery(keys, code))
            }
        }
        .ok_or(KeyError::LastBackup)
    }
}

/// The one key or recovery code waiting for a second way in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingFactor {
    Nothing,
    Key(EnrolledKey),
    RecoveryCode,
}

/// A vault's protection and the salt its security keys use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultProtection {
    key_salt: KeySalt,
    state: Protection,
}

impl VaultProtection {
    #[must_use]
    pub fn state(&self) -> &Protection {
        &self.state
    }

    #[must_use]
    pub fn key_salt(&self) -> &KeySalt {
        &self.key_salt
    }
}

/// An unlocked vault's master key, identifier and protection.
pub struct Unlocked {
    pub master: MasterKey,
    pub vault: GroupId,
    pub protection: VaultProtection,
}

/// What a password does to the header it finds.
pub enum Opening {
    Unlocked(Unlocked),
    /// The vault needs one of its security keys or its recovery code too.
    NeedsFactor(FactorChallenge),
}

/// A factor's share, sealed: the master key under the password secret and
/// the share, and the share under the master key.
#[derive(BorshSerialize, BorshDeserialize)]
struct SealedShare {
    unlocks: [u8; SEALED_MASTER],
    by_master: [u8; SEALED_SHARE],
}

/// A factor's share, open in an edit.
struct Share(Zeroizing<[u8; SHARE_BYTES]>);

#[derive(BorshSerialize, BorshDeserialize)]
struct KeyEntry<S> {
    key: EnrolledKey,
    /// The share, sealed under the key's secret.
    by_key: [u8; SEALED_SHARE],
    share: S,
}

#[derive(BorshSerialize, BorshDeserialize)]
struct RecoveryEntry<S> {
    salt: Salt,
    /// The share, sealed under Argon2id of the recovery code.
    by_code: [u8; SEALED_SHARE],
    share: S,
}

#[derive(BorshSerialize, BorshDeserialize)]
enum Pending<S> {
    Nothing,
    Key(KeyEntry<S>),
    Recovery(RecoveryEntry<S>),
}

/// Every slot once the password alone no longer unlocks.
type Factors<S> = FactorSet<KeyEntry<S>, RecoveryEntry<S>>;

/// A factor set as stored: decoded only when it holds each credential
/// once and at most [`MAX_KEYS`] keys.
struct StoredFactors<S>(Factors<S>);

#[derive(BorshSerialize, BorshDeserialize)]
enum State<S, M> {
    Password { master: M, pending: Pending<S> },
    Factors(StoredFactors<S>),
}

#[derive(BorshSerialize, BorshDeserialize)]
struct Table<S, M> {
    key_salt: KeySalt,
    state: State<S, M>,
}

type SealedTable = Table<SealedShare, [u8; SEALED_MASTER]>;

impl<S> Factors<S> {
    fn protection(&self) -> Protection {
        Protection::PasswordAndFactor(
            self.clone_keys()
                .map(
                    |entry| Ok::<_, std::convert::Infallible>(entry.key.clone()),
                    |_| Ok(()),
                )
                .unwrap_or_else(|never| match never {}),
        )
    }

    /// The set's shape with borrowed entries.
    fn clone_keys(&self) -> FactorSet<&KeyEntry<S>, &RecoveryEntry<S>> {
        match self {
            Self::Keys(keys) => FactorSet::Keys(TwoOrMore {
                first: &keys.first,
                second: &keys.second,
                rest: keys.rest.iter().collect(),
            }),
            Self::KeysAndRecovery(keys, code) => FactorSet::KeysAndRecovery(
                OneOrMore {
                    first: &keys.first,
                    rest: keys.rest.iter().collect(),
                },
                code,
            ),
        }
    }
}

impl<S: BorshSerialize> BorshSerialize for StoredFactors<S> {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        self.0.serialize(writer)
    }
}

impl<S: BorshDeserialize> BorshDeserialize for StoredFactors<S> {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        Factors::deserialize_reader(reader)?
            .checked()
            .map(Self)
            .map_err(invalid)
    }
}

impl<S> KeyEntry<S> {
    fn map<T>(self, f: impl FnOnce(S) -> Result<T, KeyError>) -> Result<KeyEntry<T>, KeyError> {
        Ok(KeyEntry {
            key: self.key,
            by_key: self.by_key,
            share: f(self.share)?,
        })
    }
}

impl<S> RecoveryEntry<S> {
    fn map<T>(
        self,
        f: impl FnOnce(S) -> Result<T, KeyError>,
    ) -> Result<RecoveryEntry<T>, KeyError> {
        Ok(RecoveryEntry {
            salt: self.salt,
            by_code: self.by_code,
            share: f(self.share)?,
        })
    }
}

impl<S> Pending<S> {
    fn map<T>(self, f: impl FnOnce(S) -> Result<T, KeyError>) -> Result<Pending<T>, KeyError> {
        Ok(match self {
            Self::Nothing => Pending::Nothing,
            Self::Key(entry) => Pending::Key(entry.map(f)?),
            Self::Recovery(entry) => Pending::Recovery(entry.map(f)?),
        })
    }
}

impl<S, M> State<S, M> {
    fn protection(&self) -> Protection {
        match self {
            Self::Password { pending, .. } => Protection::Password {
                pending: match pending {
                    Pending::Nothing => PendingFactor::Nothing,
                    Pending::Key(entry) => PendingFactor::Key(entry.key.clone()),
                    Pending::Recovery(_) => PendingFactor::RecoveryCode,
                },
            },
            Self::Factors(StoredFactors(factors)) => factors.protection(),
        }
    }
}

fn invalid(error: impl std::error::Error + Send + Sync + 'static) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, error)
}

/// A vault's header: its salt, its password's finder, and its sealed slot
/// table.
#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct VaultHeader {
    salt: Salt,
    finder: [u8; FINDER_BYTES],
    table: [u8; SEALED_TABLE],
}

impl std::fmt::Debug for VaultHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultHeader(..)")
    }
}

/// What a typed password derives under one header's salt, from one
/// Argon2id run: its finder and the password secret.
struct Stretched {
    finder: [u8; FINDER_BYTES],
    secret: PinnedKey,
}

impl Stretched {
    fn derive(password: &Password, salt: &Salt) -> Result<Self, KeyError> {
        let stretched = PinnedKey::argon2(&password.0, salt)?;
        let mut finder = [0; FINDER_BYTES];
        derive_key(
            &stretched.page.bytes,
            DeriveDomain::VaultFinder,
            &[],
            &mut finder,
        );
        let secret = PinnedKey::derived(&stretched.page.bytes, DeriveDomain::PasswordSecret, &[])?;
        Ok(Self { finder, secret })
    }
}

impl VaultHeader {
    /// A header for a new vault, which its password alone unlocks.
    ///
    /// # Errors
    /// Returns errors from entropy generation, password stretching, pinning
    /// key memory, or sealing the header.
    pub fn create(
        password: &Password,
        master: &MasterKey,
        vault: GroupId,
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<Self, KeyError> {
        let salt = Salt::generate(rng)?;
        let stretched = Stretched::derive(password, &salt)?;
        let table = Table {
            key_salt: KeySalt::generate(rng)?,
            state: State::Password {
                master: (),
                pending: Pending::Nothing,
            },
        };
        seal_header(salt, &stretched, &table, master, vault, rng)
    }

    /// What `password` derives here, when it finds this vault.
    fn find(&self, password: &Password) -> Result<(Stretched, SealedTable), KeyError> {
        let stretched = Stretched::derive(password, &self.salt)?;
        if !bool::from(stretched.finder.ct_eq(&self.finder)) {
            return Err(KeyError::WrongKeyOrTampered);
        }
        self.open_table(stretched)
    }

    /// The table `stretched`, whose finder is this header's, opens.
    fn open_table(&self, stretched: Stretched) -> Result<(Stretched, SealedTable), KeyError> {
        let key =
            derive_secret::<KEY_LEN>(&stretched.secret.page.bytes, DeriveDomain::SlotTable, &[]);
        let plaintext = open(&key, &self.table, &table_binding(&self.salt, &self.finder))?;
        let mut rest = plaintext.as_slice();
        let table =
            SealedTable::deserialize(&mut rest).map_err(|_| KeyError::WrongKeyOrTampered)?;
        if rest.iter().any(|byte| *byte != 0) {
            return Err(KeyError::WrongKeyOrTampered);
        }
        Ok((stretched, table))
    }

    /// Unlock with `password`: the vault itself, when the password alone
    /// unlocks it, or the factors it needs as well. A password that finds
    /// no vault here is [`KeyError::WrongKeyOrTampered`].
    ///
    /// # Errors
    /// Returns [`KeyError::WrongKeyOrTampered`] for a wrong password or an
    /// invalid authenticated table, and propagates password-stretching,
    /// key-memory pinning, and master-key envelope errors.
    pub fn open(&self, password: &Password) -> Result<Opening, KeyError> {
        let (stretched, table) = self.find(password)?;
        Ok(match table.state {
            State::Password { master, pending } => {
                let protection = VaultProtection {
                    key_salt: table.key_salt,
                    state: State::<(), ()>::Password {
                        master: (),
                        pending: pending.map(|_| Ok(()))?,
                    }
                    .protection(),
                };
                let key = derive_secret::<KEY_LEN>(
                    &stretched.secret.page.bytes,
                    DeriveDomain::PasswordSlot,
                    &[],
                );
                let (master, vault) = open_master(&key, &master)?;
                Opening::Unlocked(Unlocked {
                    master,
                    vault,
                    protection,
                })
            }
            State::Factors(StoredFactors(factors)) => Opening::NeedsFactor(FactorChallenge {
                secret: stretched.secret,
                key_salt: table.key_salt,
                factors: Box::new(factors),
            }),
        })
    }

    /// Start changing this header: `password` must find it and `master` be
    /// its vault's master key, for the vault `vault`.
    ///
    /// # Errors
    /// Returns errors opening the password-protected table or master-key
    /// envelope. Returns [`KeyError::WrongVault`] if the supplied master key
    /// or vault does not match the header.
    pub fn edit(
        &self,
        password: &Password,
        master: Arc<MasterKey>,
        vault: GroupId,
    ) -> Result<HeaderEdit, KeyError> {
        let (stretched, table) = self.find(password)?;
        let share_key = master_share_key(&master, vault);
        let open_share = |sealed: SealedShare| {
            open(&share_key, &sealed.by_master, &[FORMAT])
                .map_err(|_| KeyError::WrongVault)
                .map(|bytes| {
                    let mut share = Zeroizing::new([0; SHARE_BYTES]);
                    share.copy_from_slice(&bytes);
                    Share(share)
                })
        };
        let state = match table.state {
            State::Password {
                master: wrapped,
                pending,
            } => {
                let key = derive_secret::<KEY_LEN>(
                    &stretched.secret.page.bytes,
                    DeriveDomain::PasswordSlot,
                    &[],
                );
                let (opened, opened_vault) = open_master(&key, &wrapped)?;
                if opened_vault != vault
                    || !bool::from(opened.0.page.bytes.ct_eq(&master.0.page.bytes))
                {
                    return Err(KeyError::WrongVault);
                }
                State::Password {
                    master: (),
                    pending: pending.map(open_share)?,
                }
            }
            State::Factors(StoredFactors(factors)) => State::Factors(StoredFactors(
                factors.map(|entry| entry.map(open_share), |entry| entry.map(open_share))?,
            )),
        };
        Ok(HeaderEdit {
            salt: self.salt,
            stretched,
            master,
            vault,
            table: Table {
                key_salt: table.key_salt,
                state,
            },
        })
    }
}

/// The factors a found vault needs, with the password secret that found it.
pub struct FactorChallenge {
    secret: PinnedKey,
    key_salt: KeySalt,
    factors: Box<Factors<SealedShare>>,
}

impl FactorChallenge {
    /// The keys that unlock the vault with the password.
    #[must_use]
    pub fn keys(&self) -> Vec<EnrolledKey> {
        self.factors.keys().map(|entry| entry.key.clone()).collect()
    }

    #[must_use]
    pub fn has_recovery_code(&self) -> bool {
        self.factors.has_recovery_code()
    }

    /// The salt every key of this vault derives its secret with.
    #[must_use]
    pub fn key_salt(&self) -> &KeySalt {
        &self.key_salt
    }

    /// Unlock with the password and the secret the key holding `credential`
    /// derived from this vault's [`KeySalt`].
    ///
    /// # Errors
    /// Returns [`KeyError::NoSuchKey`] for an unknown credential, or
    /// [`KeyError::WrongFactor`] if its secret or the master-key slot cannot
    /// be opened, including failure to pin the recovered key.
    pub fn with_key(
        &self,
        credential: &CredentialId,
        secret: &KeySecret,
    ) -> Result<Unlocked, KeyError> {
        let entry = self
            .factors
            .keys()
            .find(|entry| entry.key.credential == *credential)
            .ok_or(KeyError::NoSuchKey)?;
        let share = open(&key_share_key(secret, credential), &entry.by_key, &[FORMAT])
            .map_err(|_| KeyError::WrongFactor)?;
        self.unlock(&share, &entry.share)
    }

    /// Unlock with the password and the recovery code.
    ///
    /// # Errors
    /// Returns [`KeyError::NoRecoveryCode`] when none is enrolled, errors
    /// from stretching or pinning the recovery secret, or
    /// [`KeyError::WrongFactor`] if the code or master-key slot cannot be
    /// opened, including failure to pin the recovered key.
    pub fn with_recovery_code(&self, code: &RecoveryCode) -> Result<Unlocked, KeyError> {
        let entry = self.factors.recovery().ok_or(KeyError::NoRecoveryCode)?;
        let share = open(
            &*recovery_share_key(code, &entry.salt)?,
            &entry.by_code,
            &[FORMAT],
        )
        .map_err(|_| KeyError::WrongFactor)?;
        self.unlock(&share, &entry.share)
    }

    fn unlock(&self, share: &[u8], sealed: &SealedShare) -> Result<Unlocked, KeyError> {
        let key = factor_slot_key(&self.secret, share);
        let (master, vault) =
            open_master(&key, &sealed.unlocks).map_err(|_| KeyError::WrongFactor)?;
        Ok(Unlocked {
            master,
            vault,
            protection: VaultProtection {
                key_salt: self.key_salt,
                state: self.factors.protection(),
            },
        })
    }
}

/// A header being changed, with every share open under the vault's master
/// key. Each change keeps the slot rules; [`Self::seal`] writes the result.
pub struct HeaderEdit {
    salt: Salt,
    stretched: Stretched,
    master: Arc<MasterKey>,
    vault: GroupId,
    table: Table<Share, ()>,
}

impl HeaderEdit {
    #[must_use]
    pub fn protection(&self) -> VaultProtection {
        VaultProtection {
            key_salt: self.table.key_salt,
            state: self.table.state.protection(),
        }
    }

    /// Add `key`, whose secret from this vault's [`KeySalt`] is `secret`.
    ///
    /// # Errors
    /// Returns [`KeyError::KeyAlreadyAdded`] for a duplicate credential or
    /// [`KeyError::TooManyKeys`] if the limit is exceeded. Also returns
    /// entropy-generation and sealing errors.
    pub fn add_key(
        mut self,
        key: EnrolledKey,
        secret: &KeySecret,
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<Self, KeyError> {
        let share = Share::generate(rng)?;
        let entry = KeyEntry {
            by_key: seal(
                &key_share_key(secret, &key.credential),
                share.0.as_slice(),
                &[FORMAT],
                rng,
            )?,
            key,
            share,
        };
        self.table.state = match self.table.state {
            State::Password {
                pending: Pending::Nothing,
                ..
            } => State::Password {
                master: (),
                pending: Pending::Key(entry),
            },
            State::Password {
                pending: Pending::Key(first),
                ..
            } => State::Factors(StoredFactors(
                FactorSet::Keys(TwoOrMore {
                    first,
                    second: entry,
                    rest: Vec::new(),
                })
                .checked()?,
            )),
            State::Password {
                pending: Pending::Recovery(recovery),
                ..
            } => State::Factors(StoredFactors(FactorSet::KeysAndRecovery(
                OneOrMore {
                    first: entry,
                    rest: Vec::new(),
                },
                recovery,
            ))),
            State::Factors(StoredFactors(factors)) => {
                State::Factors(StoredFactors(factors.with_key(entry).checked()?))
            }
        };
        Ok(self)
    }

    /// Replace any recovery code with a new one, returned to be shown once.
    ///
    /// # Errors
    /// Returns errors generating entropy, stretching or pinning the
    /// recovery secret, or sealing the recovery share.
    pub fn new_recovery_code(
        mut self,
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<(Self, RecoveryCode), KeyError> {
        let code = RecoveryCode::generate(rng)?;
        let salt = Salt::generate(rng)?;
        let share = Share::generate(rng)?;
        let entry = RecoveryEntry {
            by_code: seal(
                &*recovery_share_key(&code, &salt)?,
                share.0.as_slice(),
                &[FORMAT],
                rng,
            )?,
            salt,
            share,
        };
        self.table.state = match self.table.state {
            State::Password {
                pending: Pending::Nothing | Pending::Recovery(_),
                ..
            } => State::Password {
                master: (),
                pending: Pending::Recovery(entry),
            },
            State::Password {
                pending: Pending::Key(key),
                ..
            } => State::Factors(StoredFactors(FactorSet::KeysAndRecovery(
                OneOrMore {
                    first: key,
                    rest: Vec::new(),
                },
                entry,
            ))),
            State::Factors(StoredFactors(factors)) => {
                State::Factors(StoredFactors(factors.with_recovery(entry)))
            }
        };
        Ok((self, code))
    }

    /// Remove the key holding `credential`, unless that would leave a
    /// single key without a recovery code.
    ///
    /// # Errors
    /// Returns [`KeyError::NoSuchKey`] for an unknown credential, or
    /// [`KeyError::LastBackup`] if removal would violate the backup-factor
    /// requirement.
    pub fn remove_key(mut self, credential: &CredentialId) -> Result<Self, KeyError> {
        self.table.state = match self.table.state {
            State::Password {
                pending: Pending::Key(entry),
                ..
            } if entry.key.credential == *credential => State::Password {
                master: (),
                pending: Pending::Nothing,
            },
            State::Factors(StoredFactors(factors)) => {
                State::Factors(StoredFactors(factors.without_key(credential)?))
            }
            State::Password { .. } => return Err(KeyError::NoSuchKey),
        };
        Ok(self)
    }

    /// The changed header, under `new_password` with a fresh salt when one
    /// is given, and under the current password otherwise.
    ///
    /// # Errors
    /// Returns errors generating entropy, stretching or pinning a new
    /// password secret, or sealing the updated header.
    pub fn seal(
        self,
        new_password: Option<&Password>,
        rng: &mut impl rand::TryCryptoRng,
    ) -> Result<VaultHeader, KeyError> {
        let (salt, stretched) = match new_password {
            Some(password) => {
                let salt = Salt::generate(rng)?;
                (salt, Stretched::derive(password, &salt)?)
            }
            None => (self.salt, self.stretched),
        };
        seal_header(salt, &stretched, &self.table, &self.master, self.vault, rng)
    }
}

impl Share {
    fn generate(rng: &mut impl rand::TryCryptoRng) -> Result<Self, KeyError> {
        let mut share = Zeroizing::new([0; SHARE_BYTES]);
        rng.try_fill_bytes(share.as_mut())
            .map_err(|_| KeyError::Entropy)?;
        Ok(Self(share))
    }
}

/// Seal `table` into a header under `stretched`, wrapping `master` into
/// every slot.
fn seal_header(
    salt: Salt,
    stretched: &Stretched,
    table: &Table<Share, ()>,
    master: &MasterKey,
    vault: GroupId,
    rng: &mut impl rand::TryCryptoRng,
) -> Result<VaultHeader, KeyError> {
    let mut plaintext = Zeroizing::new([0u8; 2 * KEY_LEN]);
    plaintext[..KEY_LEN].copy_from_slice(&master.0.page.bytes);
    plaintext[KEY_LEN..].copy_from_slice(vault.as_bytes());
    let share_key = master_share_key(master, vault);
    let mut seal_share = |share: &Share| -> Result<SealedShare, KeyError> {
        Ok(SealedShare {
            unlocks: seal(
                &factor_slot_key(&stretched.secret, share.0.as_slice()),
                plaintext.as_slice(),
                &[FORMAT],
                rng,
            )?,
            by_master: seal(&share_key, share.0.as_slice(), &[FORMAT], rng)?,
        })
    };
    let state = match &table.state {
        State::Password { pending, .. } => {
            let pending = match pending {
                Pending::Nothing => Pending::Nothing,
                Pending::Key(entry) => Pending::Key(seal_key_entry(entry, &mut seal_share)?),
                Pending::Recovery(entry) => {
                    Pending::Recovery(seal_recovery_entry(entry, &mut seal_share)?)
                }
            };
            let key = derive_secret::<KEY_LEN>(
                &stretched.secret.page.bytes,
                DeriveDomain::PasswordSlot,
                &[],
            );
            State::Password {
                master: seal(&key, plaintext.as_slice(), &[FORMAT], rng)?,
                pending,
            }
        }
        State::Factors(StoredFactors(factors)) => {
            let seal_share = std::cell::RefCell::new(seal_share);
            State::Factors(StoredFactors(factors.clone_keys().map(
                |entry| seal_key_entry(entry, &mut *seal_share.borrow_mut()),
                |entry| seal_recovery_entry(entry, &mut *seal_share.borrow_mut()),
            )?))
        }
    };
    let sealed = SealedTable {
        key_salt: table.key_salt,
        state,
    };
    let encoded = Zeroizing::new(borsh::to_vec(&sealed).expect("a table encodes in memory"));
    let mut padded = Zeroizing::new([0u8; TABLE_BYTES]);
    padded
        .get_mut(..encoded.len())
        .expect("the most a table holds fits its fixed size")
        .copy_from_slice(&encoded);
    let key = derive_secret::<KEY_LEN>(&stretched.secret.page.bytes, DeriveDomain::SlotTable, &[]);
    Ok(VaultHeader {
        salt,
        finder: stretched.finder,
        table: seal(
            &key,
            padded.as_slice(),
            &table_binding(&salt, &stretched.finder),
            rng,
        )?,
    })
}

fn seal_key_entry(
    entry: &KeyEntry<Share>,
    seal_share: &mut impl FnMut(&Share) -> Result<SealedShare, KeyError>,
) -> Result<KeyEntry<SealedShare>, KeyError> {
    Ok(KeyEntry {
        key: entry.key.clone(),
        by_key: entry.by_key,
        share: seal_share(&entry.share)?,
    })
}

fn seal_recovery_entry(
    entry: &RecoveryEntry<Share>,
    seal_share: &mut impl FnMut(&Share) -> Result<SealedShare, KeyError>,
) -> Result<RecoveryEntry<SealedShare>, KeyError> {
    Ok(RecoveryEntry {
        salt: entry.salt,
        by_code: entry.by_code,
        share: seal_share(&entry.share)?,
    })
}

/// The table's authenticated context: the format, the salt and the
/// finder.
fn table_binding(salt: &Salt, finder: &[u8; FINDER_BYTES]) -> [u8; 1 + SALT_LEN + FINDER_BYTES] {
    let mut binding = [FORMAT; 1 + SALT_LEN + FINDER_BYTES];
    binding[1..=SALT_LEN].copy_from_slice(&salt.0);
    binding[1 + SALT_LEN..].copy_from_slice(finder);
    binding
}

type AeadKey = Zeroizing<[u8; KEY_LEN]>;

/// The key sealing the master key in a factor's slot: HKDF over the
/// password secret and the factor's share together.
fn factor_slot_key(secret: &PinnedKey, share: &[u8]) -> AeadKey {
    let mut material = Zeroizing::new([0u8; KEY_LEN + SHARE_BYTES]);
    material[..KEY_LEN].copy_from_slice(&secret.page.bytes);
    material[KEY_LEN..].copy_from_slice(share);
    derive_secret::<KEY_LEN>(material.as_slice(), DeriveDomain::FactorSlot, &[])
}

fn key_share_key(secret: &KeySecret, credential: &CredentialId) -> AeadKey {
    derive_secret::<KEY_LEN>(
        secret.0.as_slice(),
        DeriveDomain::KeyShare,
        &[credential.as_bytes()],
    )
}

fn recovery_share_key(code: &RecoveryCode, salt: &Salt) -> Result<AeadKey, KeyError> {
    let stretched = PinnedKey::argon2(code.0.as_slice(), salt)?;
    Ok(derive_secret::<KEY_LEN>(
        &stretched.page.bytes,
        DeriveDomain::RecoveryShare,
        &[],
    ))
}

fn master_share_key(master: &MasterKey, vault: GroupId) -> SubKey {
    master.derive(DeriveDomain::MasterShare, vault, &[])
}

/// `plaintext` sealed under `key` into a field of exactly its sealed size.
fn seal<const N: usize>(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut impl rand::TryCryptoRng,
) -> Result<[u8; N], KeyError> {
    let sealed = seal_random(&cipher(key), aad, plaintext, rng)?;
    Ok(<[u8; N]>::try_from(sealed.as_slice())
        .expect("each sealed field is sized for its plaintext"))
}

fn open(key: &[u8; KEY_LEN], sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    open_random(&cipher(key), aad, sealed)
}

fn open_master(
    key: &[u8; KEY_LEN],
    sealed: &[u8; SEALED_MASTER],
) -> Result<(MasterKey, GroupId), KeyError> {
    let plaintext = open(key, sealed, &[FORMAT])?;
    let (key, vault) = plaintext.split_at(KEY_LEN);
    let master = PinnedKey::fill(|bytes| {
        bytes.copy_from_slice(key);
        Ok(())
    })?;
    let mut group = [0; KEY_LEN];
    group.copy_from_slice(vault);
    Ok((MasterKey(master), GroupId::from_bytes(group)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(byte: u8) -> KeyEntry<()> {
        KeyEntry {
            key: EnrolledKey::new(
                KeyLabel::new("key").unwrap(),
                CredentialId::new(vec![byte]).unwrap(),
                Verification::Presence,
            ),
            by_key: [0; SEALED_SHARE],
            share: (),
        }
    }

    fn recovery() -> RecoveryEntry<()> {
        RecoveryEntry {
            salt: Salt([0; SALT_LEN]),
            by_code: [0; SEALED_SHARE],
            share: (),
        }
    }

    fn keys(bytes: &[u8]) -> Vec<KeyEntry<()>> {
        bytes.iter().copied().map(entry).collect()
    }

    /// A stored set decodes only with each credential once and at most
    /// the most keys; the rule of two ways in is the type itself.
    #[test]
    fn a_stored_factor_set_holds_each_key_once_and_at_most_five() {
        let decodes = |factors: Factors<()>| {
            borsh::from_slice::<StoredFactors<()>>(&borsh::to_vec(&factors).unwrap()).is_ok()
        };
        let two = |bytes: &[u8]| FactorSet::Keys(TwoOrMore::from_vec(keys(bytes)).unwrap());
        let with_code = |bytes: &[u8]| {
            FactorSet::KeysAndRecovery(OneOrMore::from_vec(keys(bytes)).unwrap(), recovery())
        };
        assert!(decodes(two(&[1, 2])));
        assert!(decodes(with_code(&[1])));
        assert!(decodes(with_code(&[0, 1, 2, 3, 4])));
        assert!(!decodes(two(&[1, 1])));
        assert!(!decodes(with_code(&[1, 2, 1])));
        assert!(!decodes(two(&[0, 1, 2, 3, 4, 5])));
    }

    /// Removing a key leaves a set or is refused: one key without a code
    /// is no set.
    #[test]
    fn removing_a_key_leaves_a_set_or_is_refused() {
        let credential = |byte| CredentialId::new(vec![byte]).unwrap();
        let two: Factors<()> = FactorSet::Keys(TwoOrMore::from_vec(keys(&[1, 2])).unwrap());
        assert!(matches!(
            two.without_key(&credential(1)),
            Err(KeyError::LastBackup)
        ));
        let three: Factors<()> = FactorSet::Keys(TwoOrMore::from_vec(keys(&[1, 2, 3])).unwrap());
        let left = three.without_key(&credential(2)).unwrap();
        assert_eq!(
            left.keys()
                .map(|key| key.key.credential.clone())
                .collect::<Vec<_>>(),
            vec![credential(1), credential(3)]
        );
        let one: Factors<()> =
            FactorSet::KeysAndRecovery(OneOrMore::from_vec(keys(&[1])).unwrap(), recovery());
        assert!(matches!(
            one.without_key(&credential(1)),
            Err(KeyError::LastBackup)
        ));
        let one: Factors<()> =
            FactorSet::KeysAndRecovery(OneOrMore::from_vec(keys(&[1])).unwrap(), recovery());
        assert!(matches!(
            one.without_key(&credential(9)),
            Err(KeyError::NoSuchKey)
        ));
        let grown = two_keys_then(&[1, 2])
            .with_recovery(recovery())
            .with_key(entry(3));
        assert!(grown.has_recovery_code());
        assert_eq!(grown.keys().count(), 3);
    }

    fn two_keys_then(bytes: &[u8]) -> Factors<()> {
        FactorSet::Keys(TwoOrMore::from_vec(keys(bytes)).unwrap())
    }

    #[test]
    fn a_stored_name_or_credential_is_checked_as_it_decodes() {
        assert!(borsh::from_slice::<KeyLabel>(&borsh::to_vec(" padded").unwrap()).is_err());
        assert!(borsh::from_slice::<KeyLabel>(&borsh::to_vec("").unwrap()).is_err());
        assert!(
            borsh::from_slice::<CredentialId>(&borsh::to_vec(&Vec::<u8>::new()).unwrap()).is_err()
        );
        assert!(borsh::from_slice::<KeyLabel>(&borsh::to_vec("blue").unwrap()).is_ok());
    }
}
