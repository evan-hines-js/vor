//! How long this device waits without activity before locking the open
//! home, both its vaults at once. It is this device's own setting for one
//! home, kept sealed in the home's record and never shared with anyone.
use crate::refusal::Refusal;
use crate::AppError;
use serde::{Deserialize, Serialize};
use vor_vault::home::Home;
use vor_vault::{DeviceSetting, SettingName};

/// Whole minutes, from one minute to one day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(into = "u16")]
pub struct AutoLock(u16);

impl AutoLock {
    pub const DEFAULT: Self = Self(10);
    const LONGEST: u16 = 24 * 60;

    #[must_use]
    pub fn minutes(self) -> u16 {
        self.0
    }

    #[must_use]
    pub fn duration(self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.0) * 60)
    }
}

impl TryFrom<u16> for AutoLock {
    type Error = Refusal;
    fn try_from(minutes: u16) -> Result<Self, Self::Error> {
        if (1..=Self::LONGEST).contains(&minutes) {
            Ok(Self(minutes))
        } else {
            Err(Refusal::AutoLock)
        }
    }
}

impl<'de> Deserialize<'de> for AutoLock {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        Self::try_from(u16::deserialize(decoder)?).map_err(crate::refusal::refuse)
    }
}

impl From<AutoLock> for u16 {
    fn from(auto_lock: AutoLock) -> Self {
        auto_lock.0
    }
}

impl DeviceSetting for AutoLock {
    const NAME: SettingName = SettingName::AutoLock;
    type Error = InvalidSetting;
    fn encode(&self) -> Vec<u8> {
        self.0.to_le_bytes().to_vec()
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let bytes: [u8; 2] = bytes.try_into().map_err(|_| InvalidSetting)?;
        Self::try_from(u16::from_le_bytes(bytes)).map_err(|_| InvalidSetting)
    }
}

/// The open home's auto-lock, or the default when this device never set one.
pub(crate) fn load(home: &Home) -> Result<AutoLock, AppError> {
    Ok(home
        .setting::<AutoLock>()
        .map_err(AppError::from)?
        .unwrap_or(AutoLock::DEFAULT))
}

pub(crate) fn save(
    home: &mut Home,
    auto_lock: AutoLock,
    provider: &vor_crypto::Provider,
) -> Result<(), AppError> {
    home.save_setting(&auto_lock, provider)
        .map_err(AppError::from)
}

#[derive(Debug, thiserror::Error)]
#[error("invalid auto-lock setting")]
pub struct InvalidSetting;
