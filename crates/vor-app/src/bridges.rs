//! The person's bridge settings for one vault on this device. They are kept
//! encrypted in the vault, never shared with its members, and read once per
//! network start; the Tor adapter is the only thing that interprets them.
use crate::AppError;
use serde::{Deserialize, Serialize};
use vor_onion::bridges::TorEntry;
use vor_vault::local::{LocalVault, LocalVaultError};
use vor_vault::{DeviceSetting, SettingName};

/// How this vault enters Tor: saved with the vault when it is made, so every
/// network start has one the person chose.
struct Stored(TorEntry);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Text {
    bridges: String,
    programs: String,
}

impl DeviceSetting for Stored {
    const NAME: SettingName = SettingName::Bridges;
    type Error = InvalidSetting;
    fn encode(&self) -> Vec<u8> {
        let text = Text {
            bridges: self.0.bridges_text(),
            programs: self.0.programs_text(),
        };
        serde_json::to_vec(&text).expect("two strings always encode")
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let text: Text = serde_json::from_slice(bytes).map_err(|_| InvalidSetting)?;
        TorEntry::parse(&text.bridges, &text.programs)
            .map(Self)
            .map_err(|_| InvalidSetting)
    }
}

/// How the vault's next network start enters Tor.
pub(crate) fn load(local: &LocalVault) -> Result<TorEntry, AppError> {
    local
        .device_setting::<Stored>()
        .map_err(AppError::from)?
        .map(|stored| stored.0)
        .ok_or_else(|| AppError::MissingBridges)
}

/// Keep `entry` as how the vault's network starts enter Tor.
pub(crate) fn save(local: &mut LocalVault, entry: &TorEntry) -> Result<(), LocalVaultError> {
    local.save_device_setting(&Stored(entry.clone()))
}

#[derive(Debug, thiserror::Error)]
#[error("invalid bridges setting")]
pub struct InvalidSetting;
