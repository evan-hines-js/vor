//! How the open home looks on this device: following the computer's light
//! or dark setting, or holding one of them. It is this device's own setting
//! for one home, kept sealed in the home's record and never shared with
//! anyone.
use crate::AppError;
use serde::{Deserialize, Serialize};
use vor_vault::home::Home;
use vor_vault::{DeviceSetting, SettingName};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    /// Follow the computer's light or dark setting.
    #[default]
    System,
    Light,
    Dark,
}

impl DeviceSetting for Appearance {
    const NAME: SettingName = SettingName::Appearance;
    type Error = InvalidSetting;
    fn encode(&self) -> Vec<u8> {
        vec![match self {
            Self::System => 0,
            Self::Light => 1,
            Self::Dark => 2,
        }]
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        match bytes {
            [0] => Ok(Self::System),
            [1] => Ok(Self::Light),
            [2] => Ok(Self::Dark),
            _ => Err(InvalidSetting),
        }
    }
}

/// The open home's appearance, or System when this device never set one.
pub(crate) fn load(home: &Home) -> Result<Appearance, AppError> {
    Ok(home
        .setting::<Appearance>()
        .map_err(AppError::from)?
        .unwrap_or_default())
}

pub(crate) fn save(
    home: &mut Home,
    appearance: Appearance,
    provider: &vor_crypto::Provider,
) -> Result<(), AppError> {
    home.save_setting(&appearance, provider)
        .map_err(AppError::from)
}

#[derive(Debug, thiserror::Error)]
#[error("invalid appearance setting")]
pub struct InvalidSetting;
