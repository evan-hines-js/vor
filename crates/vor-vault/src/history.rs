//! Each entry's kept history, and the vault authority's ways to shorten
//! it: removing chosen old versions, and the vault's two history rules, a
//! limit on how many versions each entry keeps and a retention period
//! after which earlier versions and deleted entries leave. Both leave prune
//! records the authority key signs, which every device applies, so every
//! device keeps the same history. Every other device applies the same
//! rules to itself alone, by its own clock, with the erasure markers a
//! person's own erasure leaves (`Vault::erase`), so the rules hold while
//! the owner's device is away. A person may also keep the history of an
//! entry someone else deleted (`Vault::keep_history`).
use crate::{
    store::vault::{HistoryChange, Holds, Standing, StandingRow},
    Vault, VaultAccess, VaultError,
};
use std::collections::{BTreeMap, BTreeSet};
use vor_core::vault::Arrival;
use vor_core::{
    time::UnixSeconds,
    vault::{Ending, EntryContent, EntryPath, EntryVersion, History, Pruned, RevisionId},
};
use vor_crypto::approvals::SettingsChange;
use vor_crypto::{Retention, VersionLimit};
use vor_ids::DeviceKey;

/// What a kept version replaced: a version still in the history, by its
/// number there, or one the owner removed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Replaced {
    Kept(usize),
    Removed,
}

/// What a kept version holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RowContent {
    Value,
    /// It deletes the entry.
    Tombstone,
}

/// Whether anything kept or removed replaced a version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RowState {
    Current,
    Superseded,
}

/// One kept version of an entry, as its history lists it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryRow {
    /// Its place in the history, from 1 for the oldest kept version.
    pub number: usize,
    pub revision: RevisionId,
    pub author: DeviceKey,
    /// When its author saved it, by the author's clock.
    pub saved: UnixSeconds,
    pub content: RowContent,
    pub state: RowState,
    pub replaced: Vec<Replaced>,
    /// Versions it replaced that this device has not received yet.
    pub missing: usize,
    /// For each writer, how many of this entry's versions it saved at or
    /// before this one: the version's clock.
    pub clock: BTreeMap<DeviceKey, usize>,
    /// How it first reached this device.
    pub arrival: Arrival,
}

/// One entry's history: every kept version, oldest first, how many the
/// owner removed, and how many more this device erased.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryHistory {
    pub versions: Vec<HistoryRow>,
    pub removed: usize,
    pub erased: usize,
}

/// What this device erases of one entry, from this device alone: it reuses
/// the owner's prune records' graph, so an erased version keeps
/// superseding what it named, this device never takes it back, and sync
/// counts it as held here. Nothing about it leaves this device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Erase {
    /// Every version the entry keeps here, once its current versions are
    /// exactly the `reviewed` set.
    Entry { reviewed: BTreeSet<RevisionId> },
    /// These earlier versions of the entry, each kept here and no longer
    /// current.
    Past(BTreeSet<RevisionId>),
}

/// An entry's name and the versions history rules call due in it, each
/// with how it ends.
pub(crate) type DueEntry = (EntryPath, Vec<(EntryVersion, Ending)>);

impl VaultAccess<'_> {
    /// Every kept version of `name`, oldest first. Listing it reveals no
    /// value; `reveal` reads any one of them.
    ///
    /// # Errors
    /// Propagates storage, history decryption, and stored metadata decoding errors.
    pub fn history(&self, name: &EntryPath) -> Result<EntryHistory, VaultError> {
        let (held, pruned) = self.vault.store.history(name)?;
        let after_removal = self.vault.store.after_removal(name)?;
        let history = History::of(name, &held, &pruned);
        let numbers: BTreeMap<RevisionId, usize> = history
            .versions()
            .iter()
            .zip(1..)
            .map(|(version, number)| (version.version().revision(), number))
            .collect();
        let versions = history
            .versions()
            .iter()
            .zip(1..)
            .map(|(row, number)| {
                let version = row.version().version();
                HistoryRow {
                    number,
                    revision: row.version().revision(),
                    author: version.author(),
                    saved: version.authorship().saved(),
                    content: match version.content() {
                        EntryContent::Tombstone => RowContent::Tombstone,
                        EntryContent::Value(_) => RowContent::Value,
                    },
                    state: if row.current() {
                        RowState::Current
                    } else {
                        RowState::Superseded
                    },
                    replaced: row
                        .replaced()
                        .iter()
                        .map(|parent| {
                            numbers
                                .get(parent)
                                .map_or(Replaced::Removed, |number| Replaced::Kept(*number))
                        })
                        .collect(),
                    missing: row.missing().len(),
                    clock: row.clock().clone(),
                    arrival: if after_removal.contains(&row.version().revision()) {
                        Arrival::AfterRemoval
                    } else {
                        Arrival::WhileMember
                    },
                }
            })
            .collect();
        let removals = self.vault.store.removals(name)?;
        Ok(EntryHistory {
            versions,
            removed: removals.by_owner,
            erased: removals.erased,
        })
    }

    /// How many old versions are due to leave the vault once the
    /// authority approves: those the committer asked it to prune that this
    /// device still keeps.
    ///
    /// # Errors
    /// Propagates prune-request and history storage or decoding errors.
    pub fn prunes_due(&self) -> Result<usize, VaultError> {
        self.vault.prunes_due()
    }

    /// How many versions of each entry this vault keeps.
    #[must_use]
    pub fn version_limit(&self) -> VersionLimit {
        self.vault.session.version_limit()
    }

    /// How long this vault keeps earlier versions and deleted entries.
    #[must_use]
    pub fn retention(&self) -> Retention {
        self.vault.session.retention()
    }

    /// What `rules` would remove from this vault now, as the owner's device
    /// decides it from the history this device holds: what the confirm of
    /// a new rule counts.
    ///
    /// # Errors
    /// Propagates clock, storage, and history decryption errors.
    pub fn removed_by(&self, rules: HistoryRules) -> Result<Removal, VaultError> {
        let vault = self.vault;
        let now = vault.session.provider().unix_seconds()?;
        let mut removal = Removal::default();
        for entry in vault
            .store
            .due_entries(rules.retention.cutoff(now), rules.limit())?
        {
            let rows = vault.store.rows_of(entry)?;
            let opened = opened_if_ordered(rules, &rows, || vault.store.history_of(entry))?;
            let due = due(
                rules,
                &oldest_first(rows, opened.as_ref()),
                now,
                Decider::Authority,
            );
            removal.versions += due.past.len();
            removal.entries += usize::from(!due.closing.is_empty());
        }
        Ok(removal)
    }
}

/// What a change of the history rules removes now: earlier versions, and
/// deleted entries that leave whole.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Removal {
    pub versions: usize,
    pub entries: usize,
}

/// The vault's two history rules, as its settings hold them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryRules {
    pub versions: VersionLimit,
    pub retention: Retention,
}

impl HistoryRules {
    /// The rules `session`'s settings hold.
    #[must_use]
    pub fn of(session: &vor_crypto::GroupSession) -> Self {
        Self {
            versions: session.version_limit(),
            retention: session.retention(),
        }
    }

    /// These rules with `change` made, when it changes one of them.
    #[must_use]
    pub fn with(mut self, change: SettingsChange) -> Self {
        match change {
            SettingsChange::VersionLimit(limit) => self.versions = limit,
            SettingsChange::Retention(retention) => self.retention = retention,
            SettingsChange::OnionRetention(_) => {}
        }
        self
    }

    /// Whether these rules keep every version forever.
    fn keep_everything(self) -> bool {
        self.versions == VersionLimit::Unlimited && self.retention == Retention::Forever
    }

    fn limit(self) -> Option<u16> {
        match self.versions {
            VersionLimit::Unlimited => None,
            VersionLimit::AtMost(most) => Some(most.get()),
        }
    }
}

/// Who applies the history rules: the device holding the vault's authority
/// key, for every device, or any other device, for itself alone. Another
/// device erases only what it saw replaced before it last completed an
/// exchange (`reached`), strictly before, since the clock counts whole
/// seconds: every version it erases has had a chance to reach another
/// device first, so no replacement it wrote offline is lost from the
/// graph other devices hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Decider {
    Authority,
    Device { reached: Option<UnixSeconds> },
}

/// What the history rules call due in one entry: `past`, earlier versions,
/// and `closing`, its whole set of current versions when every one is a
/// deletion past the retention period, so the deleted entry leaves.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Due {
    pub(crate) past: BTreeSet<RevisionId>,
    pub(crate) closing: BTreeSet<RevisionId>,
}

impl Due {
    fn is_empty(&self) -> bool {
        self.past.is_empty() && self.closing.is_empty()
    }
}

/// The one rule of what leaves an entry's history, for the owner's device
/// and every other device alike, over the entry's kept `rows`, oldest
/// first, at `now` on this device's clock. Past the version limit, its
/// oldest earlier versions; past the retention period, every earlier
/// version this device saw replaced at or before the cutoff, and the whole
/// entry when all its current versions are deletions it saw at or before
/// the cutoff. A current value always stays. Only `since`, this device's
/// own time, ages a version: no author's save time counts.
pub(crate) fn due(
    rules: HistoryRules,
    rows: &[StandingRow],
    now: UnixSeconds,
    decider: Decider,
) -> Due {
    let passed_on = |row: &StandingRow| match decider {
        Decider::Authority => true,
        Decider::Device { reached } => reached.is_some_and(|reached| row.since < reached),
    };
    let cutoff = rules.retention.cutoff(now);
    let expired = |row: &StandingRow| cutoff.is_some_and(|cutoff| row.since <= cutoff);
    let past_rows = || rows.iter().filter(|row| row.standing == Standing::Past);
    let mut past = BTreeSet::new();
    if let Some(most) = rules.limit() {
        let excess = rows.len().saturating_sub(usize::from(most));
        past.extend(
            past_rows()
                .take(excess)
                .filter(|row| passed_on(row))
                .map(|row| row.revision),
        );
    }
    past.extend(
        past_rows()
            .filter(|row| expired(row) && passed_on(row))
            .map(|row| row.revision),
    );
    let current: Vec<&StandingRow> = rows
        .iter()
        .filter(|row| row.standing == Standing::Current)
        .collect();
    let closes = !current.is_empty()
        && current
            .iter()
            .all(|row| row.holds == Some(Holds::Deletion) && expired(row) && passed_on(row));
    Due {
        past,
        closing: if closes {
            current.iter().map(|row| row.revision).collect()
        } else {
            BTreeSet::new()
        },
    }
}

/// `rows` oldest first: in the entry's history order when this device
/// opened it (`opened`), so every device that reads picks the same
/// versions past the limit; otherwise by when this device saw each one's
/// standing change.
fn oldest_first(
    mut rows: Vec<StandingRow>,
    opened: Option<&(Vec<EntryVersion>, Pruned)>,
) -> Vec<StandingRow> {
    let Some((held, pruned)) = opened else {
        return rows;
    };
    let Some(name) = held.first().map(EntryVersion::name) else {
        return rows;
    };
    let history = History::of(name, held, pruned);
    let place: BTreeMap<RevisionId, usize> = history
        .versions()
        .iter()
        .enumerate()
        .map(|(place, version)| (version.version().revision(), place))
        .collect();
    rows.sort_by_key(|row| place.get(&row.revision).copied().unwrap_or(usize::MAX));
    rows
}

/// The entry's opened history, when the version limit needs its order and
/// this device reads (`open` fails with a missing key on the mailbox).
fn opened_if_ordered(
    rules: HistoryRules,
    rows: &[StandingRow],
    open: impl FnOnce() -> Result<(Vec<EntryVersion>, Pruned), crate::store::StoreError>,
) -> Result<Option<(Vec<EntryVersion>, Pruned)>, VaultError> {
    let over = rules
        .limit()
        .is_some_and(|most| rows.len() > usize::from(most));
    let reads = rows.iter().all(|row| row.holds.is_some());
    if over && reads {
        Ok(Some(open()?))
    } else {
        Ok(None)
    }
}

/// The versions of `held` that `due` names, each with how it ends: an
/// earlier version replaced, or the last of a deleted entry closing it.
fn endings(due: &Due, held: &[EntryVersion]) -> Vec<(EntryVersion, Ending)> {
    held.iter()
        .filter_map(|version| {
            let revision = version.revision();
            if due.past.contains(&revision) {
                Some((version.clone(), Ending::Replaced))
            } else if due.closing.contains(&revision) {
                Some((version.clone(), Ending::Closed))
            } else {
                None
            }
        })
        .collect()
}

impl Vault {
    /// Erase what `erase` names of `name` from this device alone, in one
    /// transaction that checks it against the entry as stored. Any current
    /// member may erase any version on its own device, its own or anyone
    /// else's; every other device keeps what it holds.
    ///
    /// # Errors
    /// Rejects lost access, a changed reviewed set, current revisions requested
    /// as past versions, and missing or empty selections. Propagates clock and
    /// transaction errors; failed transactions do not erase any revisions.
    pub fn erase(&mut self, name: &EntryPath, erase: &Erase) -> Result<(), VaultError> {
        self.access()?;
        let now = self.session.provider().unix_seconds()?;
        let change = self.store.change_history(name, now)?;
        let standing = change.standing()?;
        let erased: BTreeSet<RevisionId> = match erase {
            Erase::Entry { reviewed } => {
                let current: BTreeSet<_> = standing
                    .iter()
                    .filter(|(_, standing)| **standing == Standing::Current)
                    .map(|(revision, _)| *revision)
                    .collect();
                if current != *reviewed {
                    return Err(vor_core::vault::VaultError::Conflict.into());
                }
                standing.into_keys().collect()
            }
            Erase::Past(revisions) => {
                for revision in revisions {
                    match standing.get(revision) {
                        Some(Standing::Past) => {}
                        Some(Standing::Current) => return Err(VaultError::CurrentVersion),
                        None => return Err(VaultError::NotFound),
                    }
                }
                revisions.clone()
            }
        };
        if erased.is_empty() {
            return Err(VaultError::NotFound);
        }
        change.erase(&erased)?;
        Ok(change.commit()?)
    }

    /// Keep the history of `name`, an entry someone else deleted, so it no
    /// longer shows as a deletion notice (`directory::delete_notice`), once
    /// its current versions are exactly the `reviewed` set.
    ///
    /// # Errors
    /// Rejects lost access, a changed reviewed set, or an entry without a deletion
    /// notice. Propagates clock and transaction errors.
    pub fn keep_history(
        &mut self,
        name: &EntryPath,
        reviewed: &BTreeSet<RevisionId>,
    ) -> Result<(), VaultError> {
        let device = self.access()?.device;
        let now = self.session.provider().unix_seconds()?;
        let change = self.store.change_history(name, now)?;
        let current = change.current_rows()?;
        if current
            .iter()
            .map(|row| row.revision)
            .collect::<BTreeSet<_>>()
            != *reviewed
        {
            return Err(vor_core::vault::VaultError::Conflict.into());
        }
        crate::directory::delete_notice(&current, device).ok_or(VaultError::NoDeleteNotice)?;
        change.keep_history()?;
        Ok(change.commit()?)
    }

    /// Apply the vault's history rules to every entry, at this device's
    /// clock, to this device alone: what they call due leaves here by its
    /// own erasure markers. The authority's prune records, which remove it
    /// from every device, are signed only as it approves them
    /// (`crate::approve`). It runs as the vault opens, after every
    /// completed exchange, and from the app's hourly local sweep, and
    /// touches no network.
    ///
    /// # Errors
    /// Rejects lost access. Propagates clock, pruning-request preparation, and
    /// history transaction errors. Earlier entries may already have been settled.
    pub fn settle_history(&mut self) -> Result<(), VaultError> {
        self.access()?;
        let rules = HistoryRules::of(&self.session);
        if rules.keep_everything() {
            return Ok(());
        }
        // The committer asks for what is due, and keeps it until the
        // authority's prune records remove it from every device.
        if crate::authority::holds_role(&self.session) {
            self.ask_due_prunes()?;
        }
        let now = self.session.provider().unix_seconds()?;
        for entry in self
            .store
            .due_entries(rules.retention.cutoff(now), rules.limit())?
        {
            let change = self.store.change_entry(entry, now)?;
            commit_history(&self.session, change)?;
        }
        Ok(())
    }

    /// Every version `rules` call due across the vault now, by entry, each
    /// with how it ends: what the authority's prune records of those rules
    /// delete from every device once it approves them.
    pub(crate) fn due_under(&self, rules: HistoryRules) -> Result<Vec<DueEntry>, VaultError> {
        let now = self.session.provider().unix_seconds()?;
        let mut due_by_entry = Vec::new();
        for entry in self
            .store
            .due_entries(rules.retention.cutoff(now), rules.limit())?
        {
            due_by_entry.extend(self.due_in(entry, rules, now)?);
        }
        Ok(due_by_entry)
    }

    /// What `rules` call due in `entry` at `now`, opened, with how each
    /// version ends; `None` when nothing is.
    pub(crate) fn due_in(
        &self,
        entry: vor_core::vault::EntryId,
        rules: HistoryRules,
        now: UnixSeconds,
    ) -> Result<Option<DueEntry>, VaultError> {
        let rows = self.store.rows_of(entry)?;
        let opened = self.store.history_of(entry)?;
        let due = due(
            rules,
            &oldest_first(rows, Some(&opened)),
            now,
            Decider::Authority,
        );
        let chosen = endings(&due, &opened.0);
        Ok(chosen
            .first()
            .map(|(version, _)| version.name().clone())
            .map(|name| (name, chosen)))
    }

    /// As the committer, ask the authority to prune what the vault's
    /// history rules call due now, one signed ask per entry, kept to travel
    /// as every authority record does: the one producer of prune asks. An
    /// ask the committer already carries for the same versions is kept as
    /// it is. A committer that reads nothing asks from the order its store
    /// keeps.
    pub(crate) fn ask_due_prunes(&mut self) -> Result<(), VaultError> {
        let rules = HistoryRules::of(&self.session);
        if rules.keep_everything() {
            return Ok(());
        }
        let now = self.session.provider().unix_seconds()?;
        let kept: BTreeMap<vor_core::vault::EntryId, Vec<(RevisionId, Ending)>> = self
            .store
            .prune_asks()?
            .into_iter()
            .map(|(_, signed)| {
                (
                    signed.unchecked().entry(),
                    signed.unchecked().due().collect(),
                )
            })
            .collect();
        let reads = self.store.keyring().is_ok();
        for entry in self
            .store
            .due_entries(rules.retention.cutoff(now), rules.limit())?
            .into_iter()
            .take(usize::try_from(crate::store::vault::MAX_PRUNE_ASKS).unwrap_or(usize::MAX))
        {
            let rows = self.store.rows_of(entry)?;
            let opened = if reads {
                Some(self.store.history_of(entry)?)
            } else {
                None
            };
            let due = due(
                rules,
                &oldest_first(rows, opened.as_ref()),
                now,
                Decider::Authority,
            );
            let asked: Vec<(RevisionId, Ending)> = due
                .past
                .iter()
                .map(|revision| (*revision, Ending::Replaced))
                .chain(
                    due.closing
                        .iter()
                        .map(|revision| (*revision, Ending::Closed)),
                )
                .collect::<BTreeMap<_, _>>()
                .into_iter()
                .take(vor_crypto::prune_ask::MAX_PRUNE_ASK_VERSIONS)
                .collect();
            if asked.is_empty() || kept.get(&entry) == Some(&asked) {
                continue;
            }
            let signed = self.session.as_committer()?.ask_prunes(entry, asked)?;
            self.store
                .replace_record(&crate::store::vault::AuthorityRecord::PruneAsk(signed), now)?;
        }
        Ok(())
    }

    /// How many versions the committer asked the authority to prune that
    /// no prune record of the authority removed yet, whether this device
    /// still keeps them or already erased them from itself: the old
    /// versions due to leave the vault once the authority approves.
    pub(crate) fn prunes_due(&self) -> Result<usize, VaultError> {
        let mut due = 0;
        for (_, signed) in self.store.prune_asks()? {
            let Ok(ask) = self.session.verify_prune_ask(&signed) else {
                continue;
            };
            let mut open: BTreeSet<RevisionId> = self
                .store
                .rows_of(ask.entry())?
                .into_iter()
                .map(|row| row.revision)
                .collect();
            open.extend(self.store.erased_only(ask.entry())?);
            due += ask
                .due()
                .filter(|(revision, _)| open.contains(revision))
                .count();
        }
        Ok(due)
    }
}

/// The one way a change to an entry's history becomes durable: what the
/// vault's history rules call due in the entry (`due`) leaves this device
/// alone, in the change's own transaction, by its own erasure markers,
/// which never leave it. The authority's prune records that remove it from
/// every device come only from an approved plan (`crate::approve`). The
/// committer keeps what is due until then: it asks the authority to prune
/// it (`Vault::ask_due_prunes`), and the authority signs only versions it
/// holds.
pub(crate) fn commit_history(
    session: &vor_crypto::GroupSession,
    change: HistoryChange<'_>,
) -> Result<(), VaultError> {
    let rules = HistoryRules::of(session);
    if !rules.keep_everything() && !crate::authority::holds_role(session) {
        let rows = change.rows()?;
        let opened = if change.reads() {
            opened_if_ordered(rules, &rows, || change.history())?
        } else {
            None
        };
        let due = due(
            rules,
            &oldest_first(rows, opened.as_ref()),
            change.now(),
            Decider::Device {
                reached: change.last_reached()?,
            },
        );
        if !due.is_empty() {
            change.erase(&due.past.union(&due.closing).copied().collect())?;
        }
    }
    Ok(change.commit()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    fn at(seconds: u64) -> UnixSeconds {
        UnixSeconds::new(seconds).unwrap()
    }

    fn row(byte: u8, standing: Standing, holds: Option<Holds>, since: u64) -> StandingRow {
        StandingRow {
            revision: RevisionId::from_bytes([byte; 32]),
            standing,
            holds,
            since: at(since),
        }
    }

    fn revisions(bytes: &[u8]) -> BTreeSet<RevisionId> {
        bytes
            .iter()
            .map(|byte| RevisionId::from_bytes([*byte; 32]))
            .collect()
    }

    fn days(days: u16) -> HistoryRules {
        HistoryRules {
            versions: VersionLimit::Unlimited,
            retention: Retention::Days(vor_crypto::RetentionDays::new(days).unwrap()),
        }
    }

    /// An earlier version is due exactly N days after this device saw it
    /// replaced, never earlier; a current value is never due.
    #[test]
    fn an_earlier_version_is_due_n_days_after_its_replacement() {
        let rows = [
            row(1, Standing::Past, Some(Holds::Value), 10 * DAY),
            row(2, Standing::Current, Some(Holds::Value), 0),
        ];
        let now = |seconds| due(days(2), &rows, at(seconds), Decider::Authority);
        assert_eq!(now(12 * DAY - 1), Due::default());
        assert_eq!(now(12 * DAY).past, revisions(&[1]));
        assert!(now(100 * DAY).closing.is_empty(), "a current value stays");
    }

    /// A deleted entry closes only when every current version is a
    /// deletion past the period; the mailbox, which cannot tell, never
    /// closes one itself.
    #[test]
    fn a_deleted_entry_closes_only_when_every_current_version_is_an_old_deletion() {
        let now = at(30 * DAY);
        let deleted = [
            row(1, Standing::Past, Some(Holds::Value), DAY),
            row(2, Standing::Current, Some(Holds::Deletion), DAY),
        ];
        let due_now = due(days(7), &deleted, now, Decider::Authority);
        assert_eq!(due_now.past, revisions(&[1]));
        assert_eq!(due_now.closing, revisions(&[2]));
        let beside_a_value = [
            row(2, Standing::Current, Some(Holds::Deletion), DAY),
            row(3, Standing::Current, Some(Holds::Value), DAY),
        ];
        assert!(due(days(7), &beside_a_value, now, Decider::Authority)
            .closing
            .is_empty());
        let recent = [
            row(2, Standing::Current, Some(Holds::Deletion), DAY),
            row(4, Standing::Current, Some(Holds::Deletion), 29 * DAY),
        ];
        assert!(due(days(7), &recent, now, Decider::Authority)
            .closing
            .is_empty());
        let blind = [row(2, Standing::Current, None, DAY)];
        assert!(due(days(7), &blind, now, Decider::Authority)
            .closing
            .is_empty());
    }

    /// Past the version limit the oldest earlier versions are due, in the
    /// order given, folded together with the period.
    #[test]
    fn the_version_limit_and_the_period_are_one_rule() {
        let rows = [
            row(1, Standing::Past, Some(Holds::Value), 5),
            row(2, Standing::Past, Some(Holds::Value), 3),
            row(3, Standing::Past, Some(Holds::Value), 4),
            row(4, Standing::Current, Some(Holds::Value), 6),
        ];
        let limited = HistoryRules {
            versions: VersionLimit::AtMost(std::num::NonZeroU16::new(2).unwrap()),
            retention: Retention::Forever,
        };
        assert_eq!(
            due(limited, &rows, at(10), Decider::Authority).past,
            revisions(&[1, 2])
        );
        let both = HistoryRules {
            retention: days(1).retention,
            ..limited
        };
        assert_eq!(
            due(both, &rows, at(DAY + 4), Decider::Authority).past,
            revisions(&[1, 2, 3])
        );
    }

    /// Any device but the owner's erases only what it saw replaced before
    /// it last completed an exchange, so a version replaced here since
    /// then, in the same second included, can still reach another device
    /// first.
    #[test]
    fn another_device_erases_only_what_it_could_pass_on() {
        let rows = [
            row(1, Standing::Past, Some(Holds::Value), DAY),
            row(2, Standing::Past, Some(Holds::Value), 3 * DAY),
            row(3, Standing::Current, Some(Holds::Value), 3 * DAY),
        ];
        let now = at(30 * DAY);
        let reached = |reached: Option<u64>| {
            due(
                days(1),
                &rows,
                now,
                Decider::Device {
                    reached: reached.map(at),
                },
            )
            .past
        };
        assert!(reached(None).is_empty());
        assert_eq!(reached(Some(2 * DAY)), revisions(&[1]));
        assert_eq!(reached(Some(3 * DAY)), revisions(&[1]));
        assert_eq!(reached(Some(3 * DAY + 1)), revisions(&[1, 2]));
    }

    /// Keeping everything calls nothing due, however old.
    #[test]
    fn keeping_everything_calls_nothing_due() {
        let rows = [
            row(1, Standing::Past, Some(Holds::Value), 0),
            row(2, Standing::Current, Some(Holds::Deletion), 0),
        ];
        let rules = HistoryRules {
            versions: VersionLimit::Unlimited,
            retention: Retention::Forever,
        };
        assert!(rules.keep_everything());
        assert_eq!(
            due(rules, &rows, at(1_000 * DAY), Decider::Authority),
            Due::default()
        );
    }
}
