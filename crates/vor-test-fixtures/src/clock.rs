//! Deterministic real signatures for clock/store contract tests.
use ed25519_dalek::SigningKey;
use std::sync::OnceLock;
use vor_core::{
    keys::{Generation, Keyring},
    vault::{EntryContent, EntryId, EntryPath, EntryVersion, NewVersion, Objects, SealedVersion},
    version::{ClockDraft, ClockError, DeviceSigner, SignerContext, VersionClock, WriteSequence},
    version::{WriteSigner, WriterGrant},
    EpochId, UnixSeconds,
};
use vor_ids::{AuthorityKey, DeviceKey, GroupId};

const AUTHORITY_SEED: [u8; 32] = [255; 32];

fn device(key: &SigningKey) -> DeviceKey {
    DeviceKey::try_from(key.verifying_key()).expect("fixture keys are valid")
}

/// The device seeded `seed`.
#[must_use]
pub fn fixture_device(seed: u8) -> DeviceKey {
    device(&SigningKey::from_bytes(&[seed; 32]))
}

/// Fixture keys live for the whole test process, so signers can borrow them.
fn leaked(seed: [u8; 32]) -> &'static SigningKey {
    Box::leak(Box::new(SigningKey::from_bytes(&seed)))
}

/// The fixture vault's authority signing key (seed 255).
#[must_use]
pub fn authority_signing_key() -> &'static SigningKey {
    static KEY: OnceLock<&'static SigningKey> = OnceLock::new();
    KEY.get_or_init(|| leaked(AUTHORITY_SEED))
}

/// The fixture vault's authority key.
#[must_use]
///
/// # Panics
/// Panics if the fixed fixture signing key is rejected as an authority key.
pub fn authority_key() -> AuthorityKey {
    AuthorityKey::try_from(authority_signing_key().verifying_key()).expect("fixture keys are valid")
}

/// A fixture writer's key and its authority grant in one vault.
pub struct ClockWriter {
    key: &'static SigningKey,
    grant: WriterGrant,
}
impl ClockWriter {
    #[must_use]
    pub fn from_seed(group: GroupId, seed: [u8; 32]) -> Self {
        let key = leaked(seed);
        Self {
            key,
            grant: grant(group, device(key)),
        }
    }
    /// This writer signing at epoch 0, under the first data-key generation.
    #[must_use]
    pub fn signer(&self) -> DeviceSigner<'static> {
        DeviceSigner::new(
            SignerContext::new(self.grant.clone(), EpochId::FIRST, Generation::FIRST),
            self.key,
        )
    }
    /// This writer signing at `epoch`, under data-key `generation`.
    #[must_use]
    pub fn signer_at(&self, epoch: EpochId, generation: Generation) -> DeviceSigner<'static> {
        DeviceSigner::new(
            SignerContext::new(self.grant.clone(), epoch, generation),
            self.key,
        )
    }
    #[must_use]
    pub fn device(&self) -> DeviceKey {
        device(self.key)
    }
    #[must_use]
    pub fn grant(&self) -> &WriterGrant {
        &self.grant
    }
}

fn grant(group: GroupId, writer: DeviceKey) -> WriterGrant {
    let authority = authority_signing_key();
    let root = authority_key();
    let signature = vor_ids::sign::sign(authority, &WriterGrant::statement(group, root, writer))
        .expect("the fixture authority signs");
    WriterGrant::from_signature(group, root, writer, signature).expect("fixture grant verifies")
}

/// The fixture vault's writer seeded `writer`, signing at epoch 0.
#[must_use]
pub fn clock_signer(group: GroupId, writer: u8) -> DeviceSigner<'static> {
    ClockWriter::from_seed(group, [writer; 32]).signer()
}

/// The fixture vault's writer whose key is the authority's seed (255),
/// signing at epoch 0.
#[must_use]
pub fn authority_signer(group: GroupId) -> DeviceSigner<'static> {
    ClockWriter::from_seed(group, AUTHORITY_SEED).signer()
}

/// The key `name` names, which must be valid.
#[must_use]
///
/// # Panics
/// Panics if `name` is not a valid entry path.
pub fn path(name: &str) -> vor_core::vault::EntryPath {
    vor_core::vault::EntryPath::new(name.to_owned()).expect("a valid fixture key")
}

/// Vault `group`'s first `generations` data keys under the shared test
/// key's authority: the first as the authority derives it for a new vault,
/// each later one from a fixed start: the keyring every fixture reader
/// holds.
#[must_use]
///
/// # Panics
/// Panics if extending the fixture keyring violates the generation bound.
/// The requested `u32` count keeps every extension within that bound.
pub fn keyring_of(group: GroupId, generations: u32) -> Keyring {
    let keys = crate::test_master_key().authority_root().data_keys(group);
    let first = keys.key(vor_core::keys::GenerationStart::first(group).as_bytes());
    (1..generations.max(1)).fold(Keyring::first(group, first), |keyring, generation| {
        let mut start = [0; 32];
        start[..4].copy_from_slice(&generation.to_le_bytes());
        keyring
            .with_next(keys.key(&start))
            .expect("fixture generation is within u32")
    })
}

/// Vault `group`'s first data-key generation, as every fixture reader
/// holds it.
#[must_use]
pub fn keyring(group: GroupId) -> Keyring {
    keyring_of(group, 1)
}

/// The identifier the fixture keyring gives `name` in vault `group`.
#[must_use]
pub fn entry_id(group: GroupId, name: &EntryPath) -> EntryId {
    keyring(group).entry_id(name)
}

/// A drafted clock with the key it is drafted for.
#[derive(Clone)]
pub struct Draft<'s> {
    clock: ClockDraft<'s>,
    name: EntryPath,
    /// The vault, the writer's generation, its sequence and the reviewed
    /// revisions: what the seal's keyring and seed are drawn from.
    group: GroupId,
    generation: Generation,
    context: Vec<u8>,
}

/// An edit of `name` by `signer` replacing exactly `reviewed`, at the
/// sequence after `written`.
///
/// # Errors
/// Propagates version-clock validation errors for the signer, reviewed
/// parents, and next write sequence.
pub fn next<'a, 's>(
    signer: &'s dyn WriteSigner,
    name: &EntryPath,
    reviewed: impl IntoIterator<Item = &'a EntryVersion>,
    written: Option<WriteSequence>,
) -> Result<Draft<'s>, ClockError> {
    let group = signer.context().grant().group();
    let reviewed: Vec<&EntryVersion> = reviewed.into_iter().collect();
    let mut context = signer.device().as_bytes().to_vec();
    context.extend(written.map_or(0, WriteSequence::get).to_le_bytes());
    let revisions: std::collections::BTreeSet<_> =
        reviewed.iter().map(|version| version.revision()).collect();
    for revision in revisions {
        context.extend(revision.as_bytes());
    }
    Ok(Draft {
        clock: VersionClock::next(
            signer,
            entry_id(group, name),
            reviewed.into_iter().map(EntryVersion::sealed),
            written,
        )?,
        name: name.clone(),
        group,
        generation: signer.context().generation(),
        context,
    })
}

/// `draft`'s version holding `content`, saved at `saved`, sealed under the
/// fixture keyring with a seed drawn from everything it holds, so equal
/// versions seal equally and different ones never share a seal key.
///
/// # Errors
/// Propagates entry construction, signing, and sealing errors.
pub fn seal(
    draft: Draft<'_>,
    content: EntryContent,
    saved: UnixSeconds,
) -> Result<EntryVersion, vor_core::vault::VaultError> {
    let Draft {
        clock,
        name,
        group,
        generation,
        context,
    } = draft;
    let generations = generation.get() + 1;
    let value: &[u8] = content.value().map_or(&[], |value| value.as_bytes());
    let seed = vor_ids::sign::HashDomain::SimStream.digest(&[
        name.as_str().as_bytes(),
        &[u8::from(content.value().is_some())],
        value,
        &saved.as_secs().to_le_bytes(),
        &context,
    ]);
    EntryVersion::new(
        clock,
        NewVersion {
            name: &name,
            content,
            saved,
            objects: Objects::none(),
        },
        &keyring_of(group, generations),
        seed,
    )
}

/// `version` as another device receives it: encoded, decoded and verified
/// as a sealed version, then opened with the fixture keyring.
#[must_use]
///
/// # Panics
/// Panics if the encoded version cannot be decoded or opened with the
/// fixture keyring.
pub fn reopen(version: &EntryVersion) -> EntryVersion {
    open(SealedVersion::decode(&version.sealed().encode()).expect("a fixture version decodes"))
}

/// `sealed`, opened with the fixture keyring of its vault.
#[must_use]
///
/// # Panics
/// Panics if the version cannot be opened with the fixture keyring or its
/// generation cannot be converted to a `u32` key count.
pub fn open(sealed: SealedVersion) -> EntryVersion {
    let group = sealed.clock().group();
    let generations = sealed.generation().get() + 1;
    EntryVersion::open(sealed, &keyring_of(group, generations)).expect("a fixture version opens")
}

/// A value, or a tombstone for `None`.
#[must_use]
pub fn content(value: Option<vor_core::vault::EntryValue>) -> vor_core::vault::EntryContent {
    value.map_or(
        vor_core::vault::EntryContent::Tombstone,
        vor_core::vault::EntryContent::Value,
    )
}

/// Every rooted version among `held` and `pruned`, with its writer: the
/// fixed point of rooting each version whose every parent is rooted under
/// the writer it names.
#[must_use]
pub fn rooted<'a>(
    held: impl IntoIterator<Item = &'a vor_core::vault::EntryVersion>,
    pruned: &vor_core::vault::Pruned,
) -> std::collections::BTreeMap<vor_core::vault::RevisionId, vor_ids::DeviceKey> {
    type Parents = Vec<(vor_core::vault::RevisionId, vor_ids::DeviceKey)>;
    let nodes: Vec<(vor_core::vault::RevisionId, vor_ids::DeviceKey, Parents)> =
        held.into_iter()
            .map(|version| {
                (
                    version.revision(),
                    version.author(),
                    version.clock().parents().collect(),
                )
            })
            .chain(pruned.iter().map(|(revision, version)| {
                (*revision, version.writer(), version.parents().collect())
            }))
            .collect();
    let mut rooted = std::collections::BTreeMap::new();
    loop {
        let mut grew = false;
        for (revision, writer, parents) in &nodes {
            if !rooted.contains_key(revision)
                && parents
                    .iter()
                    .all(|(parent, named)| rooted.get(parent) == Some(named))
            {
                rooted.insert(*revision, *writer);
                grew = true;
            }
        }
        if !grew {
            return rooted;
        }
    }
}

/// The ingest bound on `incoming` joining its key's `held` versions, with
/// the author's current versions, rootedness, and `incoming`'s supersession
/// read from the full projection of `held` and `pruned`.
#[must_use]
pub fn displaced<'a>(
    held: impl IntoIterator<Item = &'a vor_core::vault::EntryVersion>,
    incoming: &vor_core::vault::EntryVersion,
    pruned: &vor_core::vault::Pruned,
) -> vor_core::vault::Displaced {
    let held: Vec<_> = held.into_iter().collect();
    let edge = (incoming.revision(), incoming.author());
    let superseded = held
        .iter()
        .any(|version| version.clock().parents().any(|parent| parent == edge))
        || pruned
            .values()
            .any(|version| version.parents().any(|parent| parent == edge));
    let roots = rooted(held.iter().copied(), pruned);
    let view = vor_core::vault::VaultView::project(held.iter().copied(), pruned);
    let current = view
        .versions(incoming.name())
        .iter()
        .filter(|version| version.version().author() == incoming.author())
        .map(|version| {
            (
                version.revision(),
                vor_core::vault::Rooting::from_rooted(roots.contains_key(&version.revision())),
            )
        });
    let standing = if superseded {
        vor_core::vault::Incoming::Superseded
    } else {
        vor_core::vault::Incoming::Current(vor_core::vault::Rooting::from_rooted(
            incoming
                .clock()
                .parents()
                .all(|(parent, writer)| roots.get(&parent) == Some(&writer)),
        ))
    };
    vor_core::vault::displaced(current, incoming.sealed(), standing)
}
