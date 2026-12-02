//! The Tor client's guard and vanguard choices for one vault on this device.
//! They are sealed in the vault, never shared with its members, read once
//! per network start, and written back whenever the client changes them and
//! the vault is unlocked; no file holds them.
use crate::AppError;
use vor_onion::RelayChoices;
use vor_vault::local::{LocalVault, LocalVaultError};
use vor_vault::{DeviceSetting, SettingName};

struct Sealed(RelayChoices);

impl DeviceSetting for Sealed {
    const NAME: SettingName = SettingName::TorRelays;
    type Error = vor_onion::UnreadableRelayChoices;
    fn encode(&self) -> Vec<u8> {
        self.0.encode()
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        RelayChoices::decode(bytes).map(Self)
    }
}

/// The choices the vault's next new Tor client starts from: none until the
/// first client made some.
pub(crate) fn load(local: &LocalVault) -> Result<RelayChoices, AppError> {
    Ok(local
        .device_setting::<Sealed>()
        .map_err(AppError::from)?
        .map(|sealed| sealed.0)
        .unwrap_or_default())
}

/// Seal `choices` as the vault's latest.
pub(crate) fn seal(local: &mut LocalVault, choices: &RelayChoices) -> Result<(), LocalVaultError> {
    local.save_device_setting(&Sealed(choices.clone()))
}
