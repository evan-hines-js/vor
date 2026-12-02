//! Read models for browsing a vault without revealing its values, and the
//! one rule of a deletion notice. A directory snapshot carries no access
//! grant. Reveal always requires a fresh borrowed `VaultAccess`, and reads
//! any version the entry's history keeps.
use crate::store::vault::{CurrentRow, EntryStore, Held, Kept};
use crate::{VaultAccess, VaultError};
use std::collections::BTreeSet;
use vor_core::vault::{AgreedVersions, EntryPath, EntryVersion, RevisionId, Selection};
use vor_ids::DeviceKey;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryKind {
    Present,
    Deleted,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionSummary {
    revision: RevisionId,
    kind: EntryKind,
}
impl VersionSummary {
    #[must_use]
    pub fn revision(&self) -> RevisionId {
        self.revision
    }
    #[must_use]
    pub fn kind(&self) -> EntryKind {
        self.kind
    }
}

/// At least two versions, enforced by construction, with no fixed conflict limit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConflictVersions {
    first: VersionSummary,
    second: VersionSummary,
    remaining: Vec<VersionSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Versions {
    Single(VersionSummary),
    /// Concurrent versions holding identical content, shown as one.
    Agreed {
        shown: VersionSummary,
        agreeing: AgreedVersions,
    },
    Conflict(ConflictVersions),
}
impl Versions {
    /// The versions to show a person: one for agreeing versions.
    pub fn shown(&self) -> impl Iterator<Item = &VersionSummary> {
        let (first, second, remaining) = match self {
            Self::Single(first) | Self::Agreed { shown: first, .. } => (first, None, [].as_slice()),
            Self::Conflict(versions) => (
                &versions.first,
                Some(&versions.second),
                versions.remaining.as_slice(),
            ),
        };
        std::iter::once(first).chain(second).chain(remaining)
    }

    /// Every current revision, agreeing ones included.
    #[must_use]
    pub fn revisions(&self) -> BTreeSet<RevisionId> {
        match self {
            Self::Agreed { agreeing, .. } => agreeing.revisions().collect(),
            Self::Single(_) | Self::Conflict(_) => {
                self.shown().map(VersionSummary::revision).collect()
            }
        }
    }

    fn project(
        mut summaries: Vec<VersionSummary>,
        selection: Selection,
    ) -> Result<Self, VaultError> {
        match selection {
            Selection::Single(revision) => match summaries.pop() {
                Some(only) if summaries.is_empty() && only.revision == revision => {
                    Ok(Self::Single(only))
                }
                _ => Err(VaultError::Invalid),
            },
            Selection::Agreed(agreeing) => {
                let listed: BTreeSet<_> = summaries.iter().map(VersionSummary::revision).collect();
                if listed != agreeing.revisions().collect() {
                    return Err(VaultError::Invalid);
                }
                let shown = summaries
                    .into_iter()
                    .find(|summary| summary.revision == agreeing.shown())
                    .ok_or(VaultError::Invalid)?;
                Ok(Self::Agreed { shown, agreeing })
            }
            Selection::Conflict => {
                let first = summaries.pop().ok_or(VaultError::Invalid)?;
                let second = summaries.pop().ok_or(VaultError::Invalid)?;
                Ok(Self::Conflict(ConflictVersions {
                    first,
                    second,
                    remaining: summaries,
                }))
            }
        }
    }

    #[must_use]
    pub fn selection(&self) -> Selection {
        match self {
            Self::Single(version) => Selection::Single(version.revision),
            Self::Agreed { agreeing, .. } => Selection::Agreed(agreeing.clone()),
            Self::Conflict(_) => Selection::Conflict,
        }
    }
}

/// An entry someone else deleted, until this device's person decides what
/// to do with it: erase this device's copy, or keep its history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeleteNotice {
    by: DeviceKey,
}
impl DeleteNotice {
    /// The device whose deletion the entry shows.
    #[must_use]
    pub fn by(&self) -> DeviceKey {
        self.by
    }
}

/// The one rule of a deletion notice: every current version of the key is
/// a deletion, none of them this device's own, and the person has not kept
/// the history of every one of them yet. `current` is the key's current
/// versions in revision order; the notice names the shown one's author.
pub(crate) fn delete_notice(current: &[CurrentRow], device: DeviceKey) -> Option<DeleteNotice> {
    let mut undecided = false;
    for row in current {
        match row.held {
            Held::Value => return None,
            Held::Deletion(_) if row.author == device => return None,
            Held::Deletion(Kept::Undecided) => undecided = true,
            Held::Deletion(Kept::History) => {}
        }
    }
    let shown = current.first()?;
    undecided.then_some(DeleteNotice { by: shown.author })
}

/// Local handling of an entry whose current versions are deletions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeletionDisposition {
    Unmarked,
    Notice(DeleteNotice),
    Kept,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryEntry {
    name: EntryPath,
    versions: Versions,
    deletion: DeletionDisposition,
    can_change: bool,
}
impl DirectoryEntry {
    /// Whether this device may replace the current versions. Presentation
    /// metadata only; every write still authorizes its signed clock.
    #[must_use]
    pub fn can_change(&self) -> bool {
        self.can_change
    }
    /// The deletion this entry shows as a notice, if any.
    #[must_use]
    pub fn notice(&self) -> Option<DeleteNotice> {
        match self.deletion {
            DeletionDisposition::Notice(notice) => Some(notice),
            DeletionDisposition::Unmarked | DeletionDisposition::Kept => None,
        }
    }
    /// This device explicitly kept the deleted entry for browsing its history.
    #[must_use]
    pub fn history_kept(&self) -> bool {
        matches!(self.deletion, DeletionDisposition::Kept)
    }
    #[must_use]
    pub fn selection(&self) -> Selection {
        self.versions.selection()
    }
    #[must_use]
    pub fn name(&self) -> &EntryPath {
        &self.name
    }
    #[must_use]
    pub fn versions(&self) -> &Versions {
        &self.versions
    }
    /// Every current revision, agreeing ones included: the full set the
    /// next write or resolution names, unchanged.
    #[must_use]
    pub fn revisions(&self) -> BTreeSet<RevisionId> {
        self.versions.revisions()
    }
}

/// Every key's current versions as `device` lists them, from their rows'
/// metadata: whether each holds a value or a deletion decides its kind,
/// its selection wherever at most one holds a value, and the key's
/// deletion notice. Only a key with two or more current values opens
/// them, to tell agreeing values from a conflict.
pub(crate) fn list(
    store: &EntryStore,
    device: DeviceKey,
    level: vor_core::vault::AccessLevel,
) -> Result<Vec<DirectoryEntry>, VaultError> {
    let rows = store.current_rows()?;
    let mut listed = Vec::new();
    for current in rows.chunk_by(|a, b| a.name == b.name) {
        let Some(first) = current.first() else {
            continue;
        };
        let values = current.iter().filter(|row| row.held == Held::Value).count();
        let selection = if values > 1 {
            let opened = store.current_versions(&first.name)?;
            if !opened
                .iter()
                .map(EntryVersion::revision)
                .eq(current.iter().map(|row| row.revision))
            {
                return Err(VaultError::Invalid);
            }
            Selection::among(
                opened
                    .iter()
                    .map(|version| (version.revision(), version.content())),
            )
        } else {
            Selection::among(
                current
                    .iter()
                    .map(|row| (row.revision, row.held == Held::Value)),
            )
        };
        let summaries = current
            .iter()
            .map(|row| VersionSummary {
                revision: row.revision,
                kind: match row.held {
                    Held::Value => EntryKind::Present,
                    Held::Deletion(_) => EntryKind::Deleted,
                },
            })
            .collect();
        listed.push(DirectoryEntry {
            can_change: level.allows(vor_core::vault::Capability::for_replacement(
                device,
                current.iter().map(|row| row.author),
            )),
            name: first.name.clone(),
            versions: Versions::project(summaries, selection.ok_or(VaultError::Invalid)?)?,
            deletion: match delete_notice(current, device) {
                Some(notice) => DeletionDisposition::Notice(notice),
                None if current
                    .iter()
                    .all(|row| row.held == Held::Deletion(Kept::History)) =>
                {
                    DeletionDisposition::Kept
                }
                None => DeletionDisposition::Unmarked,
            },
        });
    }
    Ok(listed)
}

/// The vault's state generation. It moves in the same transaction as every
/// change to its entries, their histories or its membership, so a reader
/// that sees the same generation sees the same vault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateGeneration(u64);

impl StateGeneration {
    pub(crate) const fn new(generation: u64) -> Self {
        Self(generation)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl VaultAccess<'_> {
    /// The generation of everything this grant reads.
    ///
    /// # Errors
    /// Propagates storage and state-generation decoding errors.
    pub fn generation(&self) -> Result<StateGeneration, VaultError> {
        Ok(self.vault.store.state_generation()?)
    }

    /// Includes tombstones and every concurrent version; callers can filter
    /// resolved deletions while still presenting deletion/update conflicts.
    /// It reads each key's current versions only, never its history
    /// (`list`).
    ///
    /// # Errors
    /// Propagates storage, metadata decoding, and decryption errors. Returns
    /// `Invalid` when current-version metadata and opened revisions disagree.
    pub fn directory(&self) -> Result<Vec<DirectoryEntry>, VaultError> {
        list(&self.vault.store, self.device, self.vault.access_level()?)
    }

    /// Whether this device holds the data keys to read the vault now: a
    /// reader that joined holds them once the authority's key grant reaches
    /// it, and the mailbox never does.
    #[must_use]
    pub fn reads_now(&self) -> bool {
        self.vault.store.keyring().is_ok()
    }

    /// Explicitly reveal one kept version, current or not. Membership was
    /// checked when this grant was acquired and cannot mutate while it is
    /// borrowed.
    ///
    /// # Errors
    /// Returns `NotFound` for an absent revision. Propagates storage and
    /// entry authentication or decryption errors.
    pub fn reveal(&self, revision: RevisionId) -> Result<EntryVersion, VaultError> {
        self.vault
            .store
            .entry(revision)?
            .ok_or(VaultError::NotFound)
    }
}
