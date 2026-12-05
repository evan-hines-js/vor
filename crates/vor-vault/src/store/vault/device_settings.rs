//! This device's own settings for this vault, each kept under the layer
//! that owns it: how it reaches the network, when it locks itself, whether
//! opening it goes online, whether it syncs on its own, whether it downloads
//! shared files on its own, whether it helps share the files it downloaded.
//! Every setting, a
//! toggle included, goes through the one path here. Device-local: never
//! replicated as an entry or membership payload.
use super::EntryStore;
use crate::store::StoreError;
use rusqlite::{params, OptionalExtension};
use zeroize::Zeroizing;

pub(super) const SCHEMA: &str = "CREATE TABLE device_settings (
    layer TEXT NOT NULL CHECK(typeof(layer)='text' AND layer IN ('vault', 'files', 'network')),
    name TEXT NOT NULL CHECK(typeof(name)='text' AND length(name) BETWEEN 1 AND 64),
    encoded BLOB NOT NULL CHECK(typeof(encoded)='blob' AND length(encoded)<=131072),
    PRIMARY KEY(layer, name)) WITHOUT ROWID;";

/// The layer that owns a device setting, which decodes it at its own
/// boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Layer {
    /// The vault itself: its local lock lifecycle.
    Vault,
    /// The file layer.
    Files,
    /// How this device reaches the network, and when it syncs.
    Network,
}

impl Layer {
    const fn key(self) -> &'static str {
        match self {
            Self::Vault => "vault",
            Self::Files => "files",
            Self::Network => "network",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingName {
    AutoLock,
    /// How the open home looks on this device, kept in the home's record.
    Appearance,
    /// The computers a home is paired with, kept in the home's record.
    Pairings,
    /// The vaults a home keeps approvals for on this computer after its
    /// member device left them, kept in the home's record.
    KeptApprovals,
    /// Every device whose removal from a vault the home's authority
    /// approved, per vault, kept in the home's record.
    ApprovedRemovals,
    /// Every data-key generation the home's authority started for a vault
    /// it keeps approvals for (`crate::custody::Custody`), kept in the
    /// home's record.
    AuthorityCustody,
    /// Receiver-local retention observations, kept in the encrypted home record.
    PruneObservations,
    /// The paired computer that keeps this shared vault's authority key,
    /// kept in the vault on the computer that runs it.
    ApprovalsOn,
    /// The entries pinned and used last in each vault of a home on this
    /// device, kept in the home's record.
    Shortcuts,
    /// The program that cleans each file before this device shares it,
    /// kept in the home's record.
    Cleaner,
    Bridges,
    TorRelays,
    Toggle(Toggle),
}

impl SettingName {
    /// The layer that owns this setting: the one place a setting's owner is
    /// decided.
    #[must_use]
    pub const fn layer(self) -> Layer {
        match self {
            Self::AutoLock
            | Self::Appearance
            | Self::Pairings
            | Self::KeptApprovals
            | Self::ApprovedRemovals
            | Self::AuthorityCustody
            | Self::PruneObservations
            | Self::ApprovalsOn
            | Self::Shortcuts => Layer::Vault,
            Self::Cleaner => Layer::Files,
            Self::Bridges | Self::TorRelays => Layer::Network,
            Self::Toggle(toggle) => toggle.layer(),
        }
    }

    /// The name this setting is kept under, within its layer.
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::AutoLock => "auto_lock",
            Self::Appearance => "appearance",
            Self::Pairings => "pairings",
            Self::KeptApprovals => "kept_approvals",
            Self::ApprovedRemovals => "approved_removals",
            Self::AuthorityCustody => "authority_custody",
            Self::PruneObservations => "prune_observations",
            Self::ApprovalsOn => "approvals_on",
            Self::Shortcuts => "shortcuts",
            Self::Cleaner => "cleaner",
            Self::Bridges => "bridges",
            Self::TorRelays => "tor_relays",
            Self::Toggle(toggle) => toggle.name(),
        }
    }
}

/// A device setting that is on or off, off until the person turns it on.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Toggle {
    /// Download every file shared with this device after each pull.
    AutoDownload,
    /// Serve the files this device downloaded to the other members, as
    /// their sharer does, and say so in its holdings entry.
    HelpShare,
    /// Start a Sync on its own while the vault is unlocked and online.
    AutoSync,
    /// Go online when the vault opens on this device.
    OnlineOnOpen,
}

impl Toggle {
    pub const ALL: [Self; 4] = [
        Self::AutoDownload,
        Self::HelpShare,
        Self::AutoSync,
        Self::OnlineOnOpen,
    ];

    /// The one name this toggle is kept and asked for under.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AutoDownload => "auto_download",
            Self::HelpShare => "help_share",
            Self::AutoSync => "auto_sync",
            Self::OnlineOnOpen => "online_on_open",
        }
    }

    /// The layer that owns this toggle.
    #[must_use]
    pub const fn layer(self) -> Layer {
        match self {
            Self::AutoDownload | Self::HelpShare => Layer::Files,
            Self::AutoSync | Self::OnlineOnOpen => Layer::Network,
        }
    }
}

/// Whether a toggle is on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Switch {
    Off,
    On,
}

impl From<bool> for Switch {
    fn from(on: bool) -> Self {
        if on {
            Self::On
        } else {
            Self::Off
        }
    }
}

impl From<Switch> for bool {
    fn from(switch: Switch) -> Self {
        matches!(switch, Switch::On)
    }
}

pub const MAX_DEVICE_SETTING_BYTES: usize = 128 * 1024;
/// Storage keeps each setting's bytes under its layer and `NAME`; the
/// owning layer's typed boundary decodes them and must reject malformed
/// settings. Both directions pass through buffers wiped after use, so a
/// setting may hold credentials.
pub trait DeviceSetting: Sized {
    const NAME: SettingName;
    type Error;
    fn encode(&self) -> Vec<u8>;
    /// # Errors
    /// Rejects bytes that are malformed or violate this setting's constraints.
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error>;
}
impl EntryStore {
    pub(crate) fn device_setting<C: DeviceSetting>(&self) -> Result<Option<C>, StoreError> {
        self.setting_bytes(C::NAME)?
            .map(|bytes| C::decode(&bytes).map_err(|_| StoreError::Setting { name: C::NAME }))
            .transpose()
    }
    pub(crate) fn save_device_setting<C: DeviceSetting>(
        &mut self,
        setting: &C,
    ) -> Result<(), StoreError> {
        self.save_setting_bytes(C::NAME, &Zeroizing::new(setting.encode()))
    }

    /// Whether `toggle` is on for this vault on this device; off until it
    /// is turned on.
    pub(crate) fn toggle(&self, toggle: Toggle) -> Result<Switch, StoreError> {
        let name = SettingName::Toggle(toggle);
        match self.setting_bytes(name)?.as_deref().map(Vec::as_slice) {
            None | Some([0]) => Ok(Switch::Off),
            Some([1]) => Ok(Switch::On),
            Some(_) => Err(StoreError::Setting { name }),
        }
    }

    pub(crate) fn set_toggle(&mut self, toggle: Toggle, switch: Switch) -> Result<(), StoreError> {
        self.save_setting_bytes(SettingName::Toggle(toggle), &[u8::from(bool::from(switch))])
    }

    /// The bytes kept under `name`, in a buffer wiped after use.
    fn setting_bytes(&self, name: SettingName) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let bytes: Option<Option<Vec<u8>>> = self
            .conn
            .query_row(
                "SELECT CASE WHEN typeof(encoded)='blob' AND length(encoded)<=131072 THEN encoded ELSE NULL END FROM device_settings WHERE layer=? AND name=?",
                params![name.layer().key(), name.key()],
                |row| crate::store::column(row, 0, crate::store::Table::DeviceSettings, crate::store::Column::Encoded),
            )
            .optional()?;
        bytes
            .map(|bytes| {
                bytes.map(Zeroizing::new).ok_or(StoreError::Corrupt {
                    table: crate::store::Table::DeviceSettings,
                    column: crate::store::Column::Encoded,
                })
            })
            .transpose()
    }

    fn save_setting_bytes(&mut self, name: SettingName, encoded: &[u8]) -> Result<(), StoreError> {
        if encoded.len() > MAX_DEVICE_SETTING_BYTES {
            return Err(StoreError::Setting { name });
        }
        self.conn.execute(
            "INSERT INTO device_settings(layer,name,encoded) VALUES (?,?,?) ON CONFLICT(layer,name) DO UPDATE SET encoded=excluded.encoded",
            params![name.layer().key(), name.key(), encoded],
        )?;
        Ok(())
    }
    pub(crate) fn clear_device_setting<C: DeviceSetting>(&mut self) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM device_settings WHERE layer=? AND name=?",
            params![C::NAME.layer().key(), C::NAME.key()],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Setting;
    impl DeviceSetting for Setting {
        const NAME: SettingName = SettingName::AutoLock;
        type Error = std::convert::Infallible;
        fn encode(&self) -> Vec<u8> {
            vec![1]
        }
        fn decode(_: &[u8]) -> Result<Self, Self::Error> {
            Ok(Self)
        }
    }
    #[test]
    fn malformed_storage_is_a_corruption_error() {
        let directory = vor_test_fixtures::vault_directory();
        let store = EntryStore::create(
            &directory.path().join("vault.db"),
            vor_test_fixtures::group(1),
            vor_test_fixtures::test_master_key(),
        )
        .unwrap();
        assert!(store.device_setting::<Setting>().unwrap().is_none());
        store.conn.execute_batch("PRAGMA ignore_check_constraints=ON; INSERT INTO device_settings VALUES ('vault', 'auto_lock', 'text');").unwrap();
        let result = store.device_setting::<Setting>();
        assert!(matches!(
            result,
            Err(StoreError::Corrupt {
                table: crate::store::Table::DeviceSettings,
                column: crate::store::Column::Encoded
            })
        ));
    }

    /// A toggle is off until it is turned on, keeps only its own state, and
    /// a byte that is neither off nor on is refused under its own name.
    #[test]
    fn a_toggle_is_off_until_set_and_refuses_a_malformed_state() {
        let directory = vor_test_fixtures::vault_directory();
        let mut store = EntryStore::create(
            &directory.path().join("vault.db"),
            vor_test_fixtures::group(1),
            vor_test_fixtures::test_master_key(),
        )
        .unwrap();
        for toggle in Toggle::ALL {
            assert_eq!(store.toggle(toggle).unwrap(), Switch::Off);
        }
        store.set_toggle(Toggle::AutoSync, Switch::On).unwrap();
        assert_eq!(store.toggle(Toggle::AutoSync).unwrap(), Switch::On);
        assert_eq!(store.toggle(Toggle::AutoDownload).unwrap(), Switch::Off);
        store
            .conn
            .execute(
                "UPDATE device_settings SET encoded = x'02' WHERE name = 'auto_sync'",
                [],
            )
            .unwrap();
        assert!(matches!(
            store.toggle(Toggle::AutoSync),
            Err(StoreError::Setting {
                name: SettingName::Toggle(Toggle::AutoSync)
            })
        ));
    }

    /// Each setting is kept under the layer that owns it, toggles too, and
    /// a row under another layer is not that setting.
    #[test]
    fn every_setting_is_kept_under_its_owning_layer() {
        let directory = vor_test_fixtures::vault_directory();
        let mut store = EntryStore::create(
            &directory.path().join("vault.db"),
            vor_test_fixtures::group(1),
            vor_test_fixtures::test_master_key(),
        )
        .unwrap();
        store.save_device_setting(&Setting).unwrap();
        for toggle in Toggle::ALL {
            store.set_toggle(toggle, Switch::On).unwrap();
        }
        let rows: Vec<(String, String)> = store
            .conn
            .prepare("SELECT layer, name FROM device_settings ORDER BY layer, name")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let expected: Vec<(String, String)> = [
            ("files", "auto_download"),
            ("files", "help_share"),
            ("network", "auto_sync"),
            ("network", "online_on_open"),
            ("vault", "auto_lock"),
        ]
        .map(|(layer, name)| (layer.to_owned(), name.to_owned()))
        .into();
        assert_eq!(rows, expected);
        store
            .conn
            .execute(
                "UPDATE device_settings SET layer = 'network' WHERE name = 'auto_lock'",
                [],
            )
            .unwrap();
        assert!(store.device_setting::<Setting>().unwrap().is_none());
        assert_eq!(SettingName::Bridges.layer(), Layer::Network);
        assert_eq!(SettingName::TorRelays.layer(), Layer::Network);
    }
}
