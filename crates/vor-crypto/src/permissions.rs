//! One role roster and the vault's governance, carried by the authenticated
//! MLS `GroupContext`: the authority key fixed when the vault starts, the
//! committer it names, and the vault's settings. They change in the same
//! commit as membership, each change under the authority's approval, and
//! travel in Welcome and sealed MLS state. The roster lists current members
//! only, so it stays bounded however many writers the vault grants over its
//! life.
use crate::approvals::{Approval, AuthoritySigner, SettingsChange};
use crate::{AuthorRefusal, CryptoError, GroupSession, Identity};
use borsh::{BorshDeserialize, BorshSerialize};
use openmls::prelude::*;
use std::collections::BTreeMap;
use vor_core::{
    keys::{Generation, KeyChain},
    vault::{AccessLevel, Arrival, MemberAccess, SealedVersion, MAX_AUTHOR_VERSIONS},
    version::{DeviceSigner, SignerContext, WriterGrant, MAX_PARENTS},
    EpochId,
};
use vor_ids::{AuthorityKey, DeviceKey, GroupId, Signature};

// RFC 9420 section 17.3 reserves 0xF000..=0xFFFF for private use.
pub(crate) const EXTENSION_ID: u16 = 0xFF01;
const DOMAIN: &[u8] = b"vor.roles.v9\0";
/// The most devices a vault holds, its owner included. Every member may be
/// a writer, so every current version of a key fits one entry's parents.
pub const MAX_MEMBERS: usize = 160;
const _: () = assert!(MAX_MEMBERS * MAX_AUTHOR_VERSIONS <= MAX_PARENTS);
const MEMBER_BYTES: usize = 32 + 1 + 64 + 8;
/// The governance encoding: the authority key, the committer, the two
/// epochs that named the committer and set the settings, the data-key
/// generation with the epoch it started at and the chain of its keys, and
/// the epoch the latest removal entered.
const GOVERNANCE_BYTES: usize = 32 + 32 + 8 + 8 + 4 + 8 + 32 + 8;
/// Maximum settings encoding: three tags, each with a two-byte limit.
const SETTINGS_BYTES: usize = 9;

/// How many versions of each entry the vault keeps: every one, or at most
/// a limit, past which the owner's device prunes the oldest versions that
/// are no longer current. Current versions are always kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum VersionLimit {
    Unlimited,
    AtMost(std::num::NonZeroU16),
}

impl VersionLimit {
    fn encode(self, bytes: &mut Vec<u8>) {
        match self {
            Self::Unlimited => bytes.push(0),
            Self::AtMost(limit) => {
                bytes.push(1);
                bytes.extend(limit.get().to_le_bytes());
            }
        }
    }
    fn decode(input: &mut &[u8]) -> Result<Self, CryptoError> {
        match u8::deserialize_reader(input).map_err(|_| CryptoError::InvalidPermissions)? {
            0 => Ok(Self::Unlimited),
            1 => std::num::NonZeroU16::new(
                u16::deserialize_reader(input).map_err(|_| CryptoError::InvalidPermissions)?,
            )
            .map(Self::AtMost)
            .ok_or(CryptoError::InvalidPermissions),
            _ => Err(CryptoError::InvalidPermissions),
        }
    }
}
/// How long a superseded onion route may remain hosted. This retires routes,
/// not membership. Only positive whole-day limits can be represented.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum OnionRetention {
    Indefinite,
    Days(std::num::NonZeroU16),
}
impl OnionRetention {
    fn encode(self, bytes: &mut Vec<u8>) {
        match self {
            Self::Indefinite => bytes.push(0),
            Self::Days(days) => {
                bytes.push(1);
                bytes.extend(days.get().to_le_bytes());
            }
        }
    }
    fn decode(input: &mut &[u8]) -> Result<Self, CryptoError> {
        match u8::deserialize_reader(input).map_err(|_| CryptoError::InvalidPermissions)? {
            0 => Ok(Self::Indefinite),
            1 => std::num::NonZeroU16::new(
                u16::deserialize_reader(input).map_err(|_| CryptoError::InvalidPermissions)?,
            )
            .map(Self::Days)
            .ok_or(CryptoError::InvalidPermissions),
            _ => Err(CryptoError::InvalidPermissions),
        }
    }
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidPermissions`] if the deadline exceeds
    /// the supported timestamp range.
    pub fn deadline(
        self,
        superseded: vor_core::UnixSeconds,
    ) -> Result<Option<vor_core::UnixSeconds>, CryptoError> {
        match self {
            Self::Indefinite => Ok(None),
            Self::Days(days) => superseded
                .checked_add(std::time::Duration::from_secs(
                    u64::from(days.get()) * 86400,
                ))
                .map(Some)
                .ok_or(CryptoError::InvalidPermissions),
        }
    }
}

/// The longest retention period a vault can set, in days: ten years.
pub const MAX_RETENTION_DAYS: u16 = 3650;
const SECONDS_PER_DAY: u64 = 86_400;

/// A retention period: whole days from 1 to [`MAX_RETENTION_DAYS`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, BorshSerialize)]
pub struct RetentionDays(std::num::NonZeroU16);

impl RetentionDays {
    /// `days`, when it is a period a vault can set.
    #[must_use]
    pub fn new(days: u16) -> Option<Self> {
        std::num::NonZeroU16::new(days)
            .filter(|days| days.get() <= MAX_RETENTION_DAYS)
            .map(Self)
    }
    #[must_use]
    pub fn get(self) -> u16 {
        self.0.get()
    }
    fn duration(self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.get()) * SECONDS_PER_DAY)
    }
}

impl BorshDeserialize for RetentionDays {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        Self::new(u16::deserialize_reader(reader)?)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))
    }
}

/// How long the vault keeps an earlier version after it is replaced, and a
/// deleted entry after it is deleted: forever, or a number of days counted
/// on each device's own clock from when that device saw the replacement.
/// Current values are always kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq, BorshSerialize, BorshDeserialize)]
pub enum Retention {
    Forever,
    Days(RetentionDays),
}

impl Retention {
    fn encode(self, bytes: &mut Vec<u8>) {
        match self {
            Self::Forever => bytes.push(0),
            Self::Days(days) => {
                bytes.push(1);
                bytes.extend(days.get().to_le_bytes());
            }
        }
    }
    fn decode(input: &mut &[u8]) -> Result<Self, CryptoError> {
        Self::deserialize_reader(input).map_err(|_| CryptoError::InvalidPermissions)
    }
    /// The latest time at which a replacement seen by a device whose clock
    /// reads `now` is due: none while the vault keeps everything, or while
    /// the period reaches back before the epoch.
    #[must_use]
    pub fn cutoff(self, now: vor_core::UnixSeconds) -> Option<vor_core::UnixSeconds> {
        match self {
            Self::Forever => None,
            Self::Days(days) => now.checked_sub(days.duration()),
        }
    }
    /// When a replacement seen at `since` becomes due: none while the vault
    /// keeps everything.
    #[must_use]
    pub fn due_at(self, since: vor_core::UnixSeconds) -> Option<vor_core::UnixSeconds> {
        match self {
            Self::Forever => None,
            Self::Days(days) => since.checked_add(days.duration()),
        }
    }
}

/// The vault's settings, which change only under the authority's approval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Settings {
    pub(crate) versions: VersionLimit,
    pub(crate) onions: OnionRetention,
    pub(crate) retention: Retention,
}

impl Settings {
    /// These settings with `change` made.
    pub(crate) fn with(mut self, change: SettingsChange) -> Self {
        match change {
            SettingsChange::VersionLimit(limit) => self.versions = limit,
            SettingsChange::OnionRetention(retention) => self.onions = retention,
            SettingsChange::Retention(retention) => self.retention = retention,
        }
        self
    }
}

/// Who governs the vault: its authority key, fixed when the vault starts;
/// the committer the authority names, since epoch `committer_since`; the
/// settings, set at epoch `settings_since`; the data-key generation every
/// version written from its epoch on is sealed under; and `removed_since`,
/// the epoch the vault's latest removal entered. Every admission approval
/// names `removed_since` as it stood, so a removal leaves each earlier
/// admission approval stale.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Governance {
    pub(crate) authority: AuthorityKey,
    pub(crate) committer: DeviceKey,
    pub(crate) committer_since: EpochId,
    pub(crate) settings: Settings,
    pub(crate) settings_since: EpochId,
    pub(crate) data: DataGeneration,
    pub(crate) removed_since: EpochId,
}

/// The data-key generation a vault's versions are sealed under, the epoch
/// it started at, and the chain of every key up to it
/// (`vor_core::keys::KeyChain`). A commit removing a member that reads
/// starts the next generation at the epoch it enters, under the chain the
/// authority's approval of that removal names, so a removed reader holds
/// no key to anything written after it left; every device checks the start
/// in the one approval policy (`ApprovalPolicy::accepts`), and a reader
/// reads only with keys whose chain governance names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DataGeneration {
    pub(crate) generation: Generation,
    pub(crate) since: EpochId,
    pub(crate) chain: KeyChain,
}

impl DataGeneration {
    /// The vault's first generation, from its first epoch, with the chain
    /// of its first key.
    pub(crate) fn first(chain: KeyChain) -> Self {
        Self {
            generation: Generation::FIRST,
            since: EpochId::FIRST,
            chain,
        }
    }

    /// The generation a commit entering epoch `entered` that removes a
    /// reader leaves: the next one, started at `entered`, under `chain`.
    pub(crate) fn after_removal(
        self,
        entered: EpochId,
        chain: KeyChain,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            generation: self
                .generation
                .next()
                .ok_or(CryptoError::InvalidPermissions)?,
            since: entered,
            chain,
        })
    }

    /// The one rule of which generation a version written at `epoch` is
    /// sealed under: the current generation from the epoch it started at,
    /// an earlier one before it.
    pub(crate) fn admits(self, epoch: EpochId, generation: Generation) -> bool {
        if epoch >= self.since {
            generation == self.generation
        } else {
            generation < self.generation
        }
    }
}

/// The one vault size rule: whether `occupied` devices leave a seat for
/// one more.
fn has_seat(occupied: usize) -> bool {
    occupied < MAX_MEMBERS
}
/// A current member whose level writes, as [`GroupSession::writer`]
/// decided it.
pub struct Writer {
    permission: Permission,
}

impl Writer {
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        self.permission.device
    }
}

/// One member's level, granted by the commit that created epoch `since`,
/// with the authority's grant naming the device as a signer of versions.
/// Its level alone decides what it may write.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Permission {
    device: DeviceKey,
    level: AccessLevel,
    grant: WriterGrant,
    since: EpochId,
}
impl Permission {
    /// A permission a modified client writes into its roster.
    #[cfg(any(test, feature = "test-utils"))]
    pub(crate) fn forged(
        device: DeviceKey,
        level: AccessLevel,
        grant: WriterGrant,
        since: EpochId,
    ) -> Self {
        Self {
            device,
            level,
            grant,
            since,
        }
    }
    pub(crate) fn device(&self) -> DeviceKey {
        self.device
    }
    pub(crate) fn level(&self) -> AccessLevel {
        self.level
    }
    pub(crate) fn since(&self) -> EpochId {
        self.since
    }
    pub(crate) fn grant(&self) -> &WriterGrant {
        &self.grant
    }
}
pub(crate) struct Permissions {
    pub(crate) members: BTreeMap<DeviceKey, Permission>,
    pub(crate) governance: Governance,
}
impl Permissions {
    /// A new vault's roster: its creator, at `Admin`, is its committer, and
    /// `authority` is its authority key, which grants the creator's writing.
    pub(crate) fn creator(
        identity: &Identity,
        authority: &AuthoritySigner,
    ) -> Result<Self, CryptoError> {
        let chain = authority.first_keyring().chain();
        let key = identity.device();
        Ok(Self {
            members: [(
                key,
                Permission {
                    device: key,
                    level: AccessLevel::Admin,
                    grant: authority.grant(key)?,
                    since: EpochId::FIRST,
                },
            )]
            .into(),
            governance: Governance {
                authority: authority.public(),
                committer: key,
                committer_since: EpochId::FIRST,
                settings: Settings {
                    versions: VersionLimit::Unlimited,
                    onions: OnionRetention::Indefinite,
                    retention: Retention::Forever,
                },
                settings_since: EpochId::FIRST,
                data: DataGeneration::first(chain),
                removed_since: EpochId::FIRST,
            },
        })
    }
    /// Whether these members include the vault's mailbox.
    fn has_mailbox(&self) -> bool {
        self.members
            .values()
            .any(|permission| permission.level == AccessLevel::Member(MemberAccess::Mailbox))
    }
    pub(crate) fn add(&mut self, permission: Permission) -> Result<(), CryptoError> {
        let key = permission.device;
        let second_mailbox =
            permission.level == AccessLevel::Member(MemberAccess::Mailbox) && self.has_mailbox();
        if !has_seat(self.members.len()) || self.members.contains_key(&key) || second_mailbox {
            return Err(CryptoError::InvalidPermissions);
        }
        self.members.insert(key, permission);
        Ok(())
    }
    /// Remove `key` in the commit entering `entered`, the vault's latest
    /// removal from then on; removing a member that reads starts the next
    /// data-key generation there, under `next`, the chain the removal's
    /// approval names.
    pub(crate) fn remove(
        &mut self,
        key: &DeviceKey,
        entered: EpochId,
        next: Option<KeyChain>,
    ) -> Result<(), CryptoError> {
        let removed = self
            .members
            .get(key)
            .ok_or(CryptoError::InvalidPermissions)?;
        let data = if removed.level.reads() {
            let chain = next.ok_or(CryptoError::InvalidApproval)?;
            self.governance.data.after_removal(entered, chain)?
        } else {
            self.governance.data
        };
        self.members.remove(key);
        self.governance.removed_since = entered;
        self.governance.data = data;
        Ok(())
    }
    pub(crate) fn encode(&self) -> Vec<u8> {
        let governance = &self.governance;
        let mut bytes = DOMAIN.to_vec();
        bytes.extend(governance.authority.as_bytes());
        bytes.extend(governance.committer.as_bytes());
        bytes.extend(governance.committer_since.get().to_le_bytes());
        bytes.extend(governance.settings_since.get().to_le_bytes());
        bytes.extend(governance.data.generation.get().to_le_bytes());
        bytes.extend(governance.data.since.get().to_le_bytes());
        bytes.extend(governance.data.chain.as_bytes());
        bytes.extend(governance.removed_since.get().to_le_bytes());
        bytes.extend(
            u32::try_from(self.members.len())
                .expect("a permissions roster is bounded by MAX_MEMBERS")
                .to_le_bytes(),
        );
        for (key, permission) in &self.members {
            bytes.extend(key.as_bytes());
            bytes.push(permission.level.to_byte());
            bytes.extend(permission.grant.signature().as_bytes());
            bytes.extend(permission.since.get().to_le_bytes());
        }
        governance.settings.versions.encode(&mut bytes);
        governance.settings.onions.encode(&mut bytes);
        governance.settings.retention.encode(&mut bytes);
        bytes
    }
    /// The one decoder of the roster's governance and levels. Every grant
    /// verifies under the vault's authority key, the committer is a member,
    /// at most one member, the vault's creator, is `Admin`, and at most one
    /// is the vault's mailbox.
    pub(crate) fn decode(bytes: &[u8], group: GroupId) -> Result<Self, CryptoError> {
        if bytes.len()
            > DOMAIN.len() + GOVERNANCE_BYTES + 4 + MAX_MEMBERS * MEMBER_BYTES + SETTINGS_BYTES
        {
            return Err(CryptoError::InvalidPermissions);
        }
        let mut input = bytes
            .strip_prefix(DOMAIN)
            .ok_or(CryptoError::InvalidPermissions)?;
        let authority = AuthorityKey::deserialize_reader(&mut input)
            .map_err(|_| CryptoError::InvalidPermissions)?;
        let committer = DeviceKey::deserialize_reader(&mut input)
            .map_err(|_| CryptoError::InvalidPermissions)?;
        let committer_since = EpochId::new(read_u64(&mut input)?);
        let settings_since = EpochId::new(read_u64(&mut input)?);
        let data = DataGeneration {
            generation: Generation::new(
                u32::deserialize_reader(&mut input).map_err(|_| CryptoError::InvalidPermissions)?,
            ),
            since: EpochId::new(read_u64(&mut input)?),
            chain: KeyChain::from_bytes(
                <[u8; 32]>::deserialize_reader(&mut input)
                    .map_err(|_| CryptoError::InvalidPermissions)?,
            ),
        };
        let removed_since = EpochId::new(read_u64(&mut input)?);
        let count = u32::deserialize_reader(&mut input)
            .map_err(|_| CryptoError::InvalidPermissions)? as usize;
        if count == 0 || count > MAX_MEMBERS {
            return Err(CryptoError::InvalidPermissions);
        }
        let mut entries = BTreeMap::new();
        let mut previous = None;
        let mut admins = 0_usize;
        let mut mailboxes = 0_usize;
        for _ in 0..count {
            let key = DeviceKey::deserialize_reader(&mut input)
                .map_err(|_| CryptoError::InvalidPermissions)?;
            if previous.is_some_and(|previous| previous >= key) {
                return Err(CryptoError::InvalidPermissions);
            }
            previous = Some(key);
            let level = AccessLevel::from_byte(
                u8::deserialize_reader(&mut input).map_err(|_| CryptoError::InvalidPermissions)?,
            )
            .map_err(|_| CryptoError::InvalidPermissions)?;
            if level == AccessLevel::Admin {
                admins += 1;
                if admins > 1 {
                    return Err(CryptoError::InvalidPermissions);
                }
            }
            if level == AccessLevel::Member(MemberAccess::Mailbox) {
                mailboxes += 1;
                if mailboxes > 1 {
                    return Err(CryptoError::InvalidPermissions);
                }
            }
            let grant = WriterGrant::from_signature(
                group,
                authority,
                key,
                Signature::deserialize_reader(&mut input)
                    .map_err(|_| CryptoError::InvalidPermissions)?,
            )
            .map_err(|_| CryptoError::InvalidPermissions)?;
            let since = EpochId::new(read_u64(&mut input)?);
            entries.insert(
                key,
                Permission {
                    device: key,
                    level,
                    grant,
                    since,
                },
            );
        }
        let versions = VersionLimit::decode(&mut input)?;
        let onions = OnionRetention::decode(&mut input)?;
        let retention = Retention::decode(&mut input)?;
        if !input.is_empty() || !entries.contains_key(&committer) {
            return Err(CryptoError::InvalidPermissions);
        }
        Ok(Self {
            members: entries,
            governance: Governance {
                authority,
                committer,
                committer_since,
                settings: Settings {
                    versions,
                    onions,
                    retention,
                },
                settings_since,
                data,
                removed_since,
            },
        })
    }
    pub(crate) fn extensions(
        &self,
    ) -> Result<Extensions<openmls::group::GroupContext>, CryptoError> {
        Extensions::from_vec(vec![
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[ExtensionType::Unknown(EXTENSION_ID)],
                &[],
                &[CredentialType::Basic],
            )),
            Extension::Unknown(
                EXTENSION_ID,
                openmls::extensions::UnknownExtension(self.encode()),
            ),
        ])
        .map_err(|_| CryptoError::InvalidPermissions)
    }
}
fn read_u64(input: &mut &[u8]) -> Result<u64, CryptoError> {
    u64::deserialize_reader(input).map_err(|_| CryptoError::InvalidPermissions)
}
pub(crate) fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[crate::CIPHERSUITE]),
        Some(&[ExtensionType::Unknown(EXTENSION_ID)]),
        None,
        Some(&[CredentialType::Basic]),
    )
}
impl GroupSession {
    pub(crate) fn permissions(&self) -> Permissions {
        self.roster.permissions()
    }

    /// `device`'s level in the current roster.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidPermissions`] if `device` is not a
    /// current member.
    pub fn member_level(&self, device: DeviceKey) -> Result<AccessLevel, CryptoError> {
        self.permissions()
            .members
            .get(&device)
            .map(Permission::level)
            .ok_or(CryptoError::InvalidPermissions)
    }

    /// How many versions of each entry this vault keeps.
    #[must_use]
    pub fn version_limit(&self) -> VersionLimit {
        self.roster.governance().settings.versions
    }

    /// How long this vault keeps earlier versions and deleted entries.
    #[must_use]
    pub fn retention(&self) -> Retention {
        self.roster.governance().settings.retention
    }

    /// The data-key generation every version written now is sealed under.
    #[must_use]
    pub fn data_generation(&self) -> Generation {
        self.roster.governance().data.generation
    }

    /// The chain of the vault's data keys up to the current generation: a
    /// reader reads only with a keyring whose chain this is.
    #[must_use]
    pub fn data_chain(&self) -> KeyChain {
        self.roster.governance().data.chain
    }

    /// The readers the vault holds now, as an approval of a removal names
    /// the readers it leaves.
    #[must_use]
    pub fn reader_set(&self) -> crate::approvals::ReaderSet {
        self.roster.reader_set()
    }

    /// Every current member that reads, with the transport keys its
    /// credential carries: the devices the authority wraps the vault's data
    /// keys to. The mailbox and no removed device is among them.
    #[must_use]
    pub fn readers(&self) -> Vec<(DeviceKey, crate::device::TransportKeys)> {
        self.roster
            .readers()
            .into_iter()
            .map(|(device, keys)| (device, keys.clone()))
            .collect()
    }

    /// Whether `device` is a current member that passes on the vault's
    /// sealed versions, prune records and key grants: every writer, and the
    /// mailbox. The one decision of who sends vault content, which every
    /// frame and export gate shares.
    #[must_use]
    pub fn relays(&self, device: DeviceKey) -> bool {
        self.permissions()
            .members
            .get(&device)
            .is_some_and(|permission| permission.level.allows(vor_core::vault::Capability::Relay))
    }

    /// The vault's mailbox, when it has one.
    #[must_use]
    pub fn mailbox(&self) -> Option<DeviceKey> {
        self.permissions()
            .members
            .into_values()
            .find(|permission| permission.level == AccessLevel::Member(MemberAccess::Mailbox))
            .map(|permission| permission.device)
    }

    /// The vault's policy for hosting superseded onion routes.
    #[must_use]
    pub fn onion_retention(&self) -> OnionRetention {
        self.roster.governance().settings.onions
    }

    /// The one check for who may author an entry version, on local writes
    /// and incoming peer writes alike, made from the version's signed
    /// metadata alone, so a device holding no data key makes it too. A
    /// version from its author's current stay is accepted when the
    /// author's level allows what the version replaced
    /// (`VersionClock::capability`). A version from an earlier stay, of a
    /// device since removed or of one the authority let back in, is one an
    /// honest member received during that stay: it is accepted from
    /// `relay`, the current member that sent it, when the relay's own level
    /// allows what the version replaced, and when its epoch falls in one of
    /// the author's stays for every epoch this device held
    /// (`PastMembership::may_have_held`). Every version is sealed under the
    /// data-key generation its epoch falls in (`DataGeneration::admits`).
    /// Every version stays under its author's signature, so this never
    /// grants a member more than its level. The one place a version's
    /// `Arrival` is decided: after its author's removal when it comes from
    /// a stay other than the author's current one.
    ///
    /// # Errors
    /// Returns [`AuthorRefusal::NotAWriter`] for an ineligible author or relay
    /// or a future epoch, [`AuthorRefusal::Generation`] for an incorrect
    /// data-key generation, or [`AuthorRefusal::OthersVersion`] when the
    /// writer lacks the required capability.
    pub fn authorize_author(
        &self,
        version: &SealedVersion,
        relay: DeviceKey,
    ) -> Result<Arrival, AuthorRefusal> {
        self.roster.authorize_author(&self.past, version, relay)
    }

    /// `device` as a writer: a current member whose level writes. The one
    /// decision of who writes, which every author check, every signer, and
    /// every frame and export gate shares.
    ///
    /// # Errors
    /// Returns [`AuthorRefusal::NotAWriter`] if the device is absent or its
    /// current access level does not allow writing.
    pub fn writer(&self, device: DeviceKey) -> Result<Writer, AuthorRefusal> {
        self.roster.writer(device)
    }

    /// Where this device stands as a writer: its grant and its epoch. A
    /// read-only member has none.
    fn signer_context(&self) -> Result<SignerContext, CryptoError> {
        let writer = self
            .writer(self.device_id()?)
            .map_err(|_| CryptoError::InvalidPermissions)?;
        Ok(SignerContext::new(
            writer.permission.grant,
            self.epoch(),
            self.data_generation(),
        ))
    }

    /// This device signing the versions it writes.
    ///
    /// # Errors
    /// Returns an error if this device cannot be identified or is not a
    /// current member with writing permission.
    pub fn entry_signer(&self) -> Result<DeviceSigner<'_>, CryptoError> {
        Ok(DeviceSigner::new(self.signer_context()?, &self.identity))
    }

    /// This device signing as though it stood at `epoch`, for tests that
    /// forge what a stale or removed device claims.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Returns an error if this device cannot be identified or is not a
    /// current member with writing permission.
    pub fn entry_signer_at(
        &self,
        epoch: vor_core::EpochId,
    ) -> Result<DeviceSigner<'_>, CryptoError> {
        let current = self.signer_context()?;
        Ok(DeviceSigner::new(
            SignerContext::new(current.grant().clone(), epoch, current.generation()),
            &self.identity,
        ))
    }

    /// This device signing at the current epoch under data-key
    /// `generation`, for tests that forge a version sealed under another
    /// generation than its epoch's.
    #[cfg(any(test, feature = "test-utils"))]
    ///
    /// # Errors
    /// Returns an error if this device cannot be identified or is not a
    /// current member with writing permission.
    pub fn entry_signer_under(
        &self,
        generation: Generation,
    ) -> Result<DeviceSigner<'_>, CryptoError> {
        let current = self.signer_context()?;
        Ok(DeviceSigner::new(
            SignerContext::new(current.grant().clone(), current.epoch(), generation),
            &self.identity,
        ))
    }
}

impl GroupSession {
    /// Whether the vault has a seat for one more device while `reserved`
    /// requests are on their way in.
    #[must_use]
    pub fn has_seat_for(&self, reserved: usize) -> bool {
        has_seat(self.roster.members().len().saturating_add(reserved))
    }
    /// The vault's committer: the one device that frames its commits.
    #[must_use]
    pub fn committer(&self) -> DeviceKey {
        self.roster.committer()
    }

    /// The vault's authority key, fixed when the vault started.
    #[must_use]
    pub fn authority(&self) -> AuthorityKey {
        self.roster.authority()
    }

    /// What this vault requires of each commit leaving the current epoch.
    #[must_use]
    pub fn approval_policy(&self) -> crate::approvals::ApprovalPolicy<'_> {
        crate::approvals::ApprovalPolicy::new(self.group_id(), &self.roster)
    }

    /// The permission an admission `approval` grants the device it names,
    /// from the epoch after this one.
    pub(crate) fn admitted(&self, approval: &Approval) -> Result<Permission, CryptoError> {
        approval.verify(self.group_id(), self.authority())?;
        let crate::approvals::Action::Admit(admission) = approval.action() else {
            return Err(CryptoError::InvalidApproval);
        };
        Ok(Permission {
            device: admission.device,
            level: AccessLevel::Member(admission.access),
            grant: approval
                .writer_grant(self.authority())?
                .ok_or(CryptoError::InvalidApproval)?,
            since: self.epoch().next().ok_or(CryptoError::InvalidPermissions)?,
        })
    }
}

impl crate::Roster {
    /// The single author decision for online sessions and offline checkpoints.
    pub(crate) fn authorize_author(
        &self,
        past: &crate::roster::PastMembership,
        version: &SealedVersion,
        relay: DeviceKey,
    ) -> Result<Arrival, AuthorRefusal> {
        let epoch = version.epoch();
        let author = version.author();
        let current_stay = self.admitted(author).is_some_and(|since| since <= epoch);
        let (writer, arrival) = if current_stay {
            (self.writer(author)?, Arrival::WhileMember)
        } else if past.may_have_held(self, author, epoch) {
            (self.writer(relay)?, Arrival::AfterRemoval)
        } else {
            return Err(AuthorRefusal::NotAWriter);
        };
        if epoch > self.epoch() {
            return Err(AuthorRefusal::NotAWriter);
        }
        if !self.governance().data.admits(epoch, version.generation()) {
            return Err(AuthorRefusal::Generation);
        }
        if writer.permission.level.allows(version.clock().capability()) {
            Ok(arrival)
        } else {
            Err(AuthorRefusal::OthersVersion)
        }
    }

    fn writer(&self, device: DeviceKey) -> Result<Writer, AuthorRefusal> {
        self.permission(device)
            .filter(|permission| permission.level.writes())
            .cloned()
            .map(|permission| Writer { permission })
            .ok_or(AuthorRefusal::NotAWriter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_refused_removal_preserves_permissions() {
        let group = GroupId::from_bytes([1; 32]);
        let identity = Identity::for_vault(
            vor_test_fixtures::test_master_key(),
            group,
            crate::provider::seeded(4403, "removal"),
        )
        .unwrap();
        let authority =
            AuthoritySigner::derive(vor_test_fixtures::test_master_key().authority_root(), group);
        let mut permissions = Permissions::creator(&identity, &authority).unwrap();
        let before = permissions.encode();
        assert!(permissions
            .remove(&identity.device(), EpochId::new(1), None)
            .is_err());
        assert_eq!(permissions.encode(), before);
        permissions.governance.data.generation = Generation::new(u32::MAX);
        let before = permissions.encode();
        assert!(permissions
            .remove(
                &identity.device(),
                EpochId::new(1),
                Some(permissions.governance.data.chain),
            )
            .is_err());
        assert_eq!(permissions.encode(), before);
    }

    #[test]
    fn roster_decoder_rejects_ambiguous_unbounded_or_unknown_permissions() {
        let group = GroupId::from_bytes([1; 32]);
        let identity = Identity::for_vault(
            vor_test_fixtures::test_master_key(),
            group,
            crate::provider::seeded(4402, "creator"),
        )
        .unwrap();
        let key = identity.device();
        let authority =
            AuthoritySigner::derive(vor_test_fixtures::test_master_key().authority_root(), group);
        let valid = Permissions::creator(&identity, &authority)
            .unwrap()
            .encode();
        let decode = |bytes: &[u8]| Permissions::decode(bytes, group);
        assert!(decode(&valid).is_ok());
        let members = DOMAIN.len() + GOVERNANCE_BYTES;
        for level in [5, 255] {
            let mut invalid = valid.clone();
            invalid[members + 4 + 32] = level;
            assert!(decode(&invalid).is_err(), "level {level}");
        }
        let mut invalid = valid.clone();
        invalid.truncate(valid.len() - 4);
        assert!(decode(&invalid).is_err());
        let mut invalid = valid.clone();
        invalid[members + 4 + 33] ^= 1;
        assert!(
            decode(&invalid).is_err(),
            "a grant the authority did not sign"
        );
        let mut invalid = valid.clone();
        invalid[DOMAIN.len()] ^= 1;
        assert!(decode(&invalid).is_err(), "another authority key");
        let mut invalid = valid.clone();
        invalid[DOMAIN.len() + 32..DOMAIN.len() + 64]
            .copy_from_slice(vor_test_fixtures::clock::fixture_device(3).as_bytes());
        assert!(decode(&invalid).is_err(), "a committer outside the roster");
        let mut invalid = valid.clone();
        invalid.push(0);
        assert!(decode(&invalid).is_err());
        for count in [0u32, 1025, u32::MAX] {
            let mut invalid = valid[..members].to_vec();
            invalid.extend_from_slice(&count.to_le_bytes());
            assert!(decode(&invalid).is_err());
        }
        let mut duplicate = valid[..members].to_vec();
        duplicate.extend_from_slice(&2u32.to_le_bytes());
        for _ in 0..2 {
            duplicate.extend_from_slice(key.as_bytes());
            duplicate.push(0);
        }
        duplicate.extend_from_slice(&0u32.to_le_bytes());
        assert!(decode(&duplicate).is_err());
        assert!(Permissions::decode(&valid, GroupId::from_bytes([2; 32])).is_err());
    }
}
