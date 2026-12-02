//! This device's shortcuts into the open home's vaults: the entries the
//! person pinned, and the ones used last. They are this device's own,
//! kept sealed in the home's record and never shared with anyone.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use vor_core::vault::EntryPath;
use vor_ids::GroupId;
use vor_vault::{DeviceSetting, SettingName};

/// The most entries one vault keeps pinned; pinning another lets the
/// earliest pin go.
pub const MOST_PINNED: usize = 64;
/// How many of the last used entries one vault keeps.
pub const MOST_RECENT: usize = 8;

/// One vault's shortcuts: its pins in the order they were made, and its
/// last used entries, the latest first. No entry is listed twice in either.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Kept {
    pinned: Vec<EntryPath>,
    recent: Vec<EntryPath>,
}

impl Kept {
    #[must_use]
    pub fn pinned(&self) -> &[EntryPath] {
        &self.pinned
    }

    #[must_use]
    pub fn recent(&self) -> &[EntryPath] {
        &self.recent
    }
}

/// Every vault's shortcuts, by the vault's id.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Shortcuts(BTreeMap<GroupId, Kept>);

impl Shortcuts {
    /// Forget the entry names kept for one locally removed vault.
    #[cfg(feature = "networked")]
    pub(crate) fn forget(&mut self, vault: GroupId) {
        self.0.remove(&vault);
    }

    /// Vault `vault`'s shortcuts, empty until something is pinned or used.
    #[must_use]
    pub fn of(&self, vault: GroupId) -> Kept {
        self.0.get(&vault).cloned().unwrap_or_default()
    }

    /// Pin `key` in `vault`, or take its pin off.
    pub fn pin(&mut self, vault: GroupId, key: EntryPath, pinned: bool) {
        let kept = self.0.entry(vault).or_default();
        kept.pinned.retain(|other| *other != key);
        if pinned {
            kept.pinned.push(key);
            let over = kept.pinned.len().saturating_sub(MOST_PINNED);
            kept.pinned.drain(..over);
        }
    }

    /// `key` in `vault` was used just now.
    pub fn used(&mut self, vault: GroupId, key: EntryPath) {
        let kept = self.0.entry(vault).or_default();
        kept.recent.retain(|other| *other != key);
        kept.recent.insert(0, key);
        kept.recent.truncate(MOST_RECENT);
    }

    /// Let go of the shortcuts of every vault the home no longer holds.
    pub fn keep_only(&mut self, vaults: &BTreeSet<GroupId>) {
        self.0.retain(|vault, kept| {
            vaults.contains(vault) && !(kept.pinned.is_empty() && kept.recent.is_empty())
        });
    }
}

/// The stored form: each vault's id and its two lists of keys.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    vaults: Vec<StoredVault>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredVault {
    #[serde(with = "vor_ids::hex_id")]
    vault: GroupId,
    pinned: Vec<String>,
    recent: Vec<String>,
}

/// Stored shortcuts that are not a list of vaults, each named once, with
/// valid keys within their bounds, each listed once.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("this device's shortcuts are damaged")]
pub struct InvalidShortcuts;

fn keys(listed: Vec<String>, most: usize) -> Result<Vec<EntryPath>, InvalidShortcuts> {
    if listed.len() > most {
        return Err(InvalidShortcuts);
    }
    let keys = listed
        .into_iter()
        .map(|key| EntryPath::new(key).map_err(|_| InvalidShortcuts))
        .collect::<Result<Vec<_>, _>>()?;
    let distinct: BTreeSet<&EntryPath> = keys.iter().collect();
    if distinct.len() != keys.len() {
        return Err(InvalidShortcuts);
    }
    Ok(keys)
}

impl DeviceSetting for Shortcuts {
    const NAME: SettingName = SettingName::Shortcuts;
    type Error = InvalidShortcuts;
    fn encode(&self) -> Vec<u8> {
        let stored = Stored {
            vaults: self
                .0
                .iter()
                .map(|(vault, kept)| StoredVault {
                    vault: *vault,
                    pinned: kept
                        .pinned
                        .iter()
                        .map(|key| key.as_str().to_owned())
                        .collect(),
                    recent: kept
                        .recent
                        .iter()
                        .map(|key| key.as_str().to_owned())
                        .collect(),
                })
                .collect(),
        };
        serde_json::to_vec(&stored).expect("shortcuts are plain JSON")
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let stored: Stored = serde_json::from_slice(bytes).map_err(|_| InvalidShortcuts)?;
        let mut vaults = BTreeMap::new();
        for vault in stored.vaults {
            let kept = Kept {
                pinned: keys(vault.pinned, MOST_PINNED)?,
                recent: keys(vault.recent, MOST_RECENT)?,
            };
            if vaults.insert(vault.vault, kept).is_some() {
                return Err(InvalidShortcuts);
            }
        }
        Ok(Self(vaults))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(text: &str) -> EntryPath {
        EntryPath::new(text.to_owned()).unwrap()
    }

    #[test]
    fn shortcuts_round_trip_and_refuse_damaged_records() {
        let vault = vor_test_fixtures::group(3);
        let mut shortcuts = Shortcuts::default();
        shortcuts.pin(vault, key("Mail"), true);
        shortcuts.used(vault, key("Bank"));
        let decoded = Shortcuts::decode(&shortcuts.encode()).unwrap();
        assert_eq!(decoded, shortcuts);
        let hex = vor_ids::hex_id::encode(&vault);
        for damaged in [
            format!(r#"{{"vaults":[{{"vault":"{hex}","pinned":["Mail","Mail"],"recent":[]}}]}}"#),
            format!(r#"{{"vaults":[{{"vault":"{hex}","pinned":[""],"recent":[]}}]}}"#),
            format!(
                r#"{{"vaults":[{{"vault":"{hex}","pinned":[],"recent":[]}},{{"vault":"{hex}","pinned":[],"recent":[]}}]}}"#
            ),
            format!(
                r#"{{"vaults":[{{"vault":"{hex}","pinned":[],"recent":["1","2","3","4","5","6","7","8","9"]}}]}}"#
            ),
            r#"{"vaults":[],"more":1}"#.to_owned(),
        ] {
            assert_eq!(
                Shortcuts::decode(damaged.as_bytes()),
                Err(InvalidShortcuts),
                "{damaged}"
            );
        }
    }

    #[test]
    fn pins_keep_their_order_and_let_the_earliest_go_past_the_most() {
        let vault = vor_test_fixtures::group(4);
        let mut shortcuts = Shortcuts::default();
        for index in 0..=MOST_PINNED {
            shortcuts.pin(vault, key(&format!("Entry {index}")), true);
        }
        let pinned = shortcuts.of(vault).pinned().to_vec();
        assert_eq!(pinned.len(), MOST_PINNED);
        assert_eq!(pinned[0], key("Entry 1"));
        shortcuts.keep_only(&BTreeSet::new());
        assert_eq!(shortcuts, Shortcuts::default());
    }
}
