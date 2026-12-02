//! The requests decoded whole, refused with the plain reason before
//! anything runs: those that carry the person's bridge settings, whose
//! `bridges` and `programs` text becomes the `TorEntry` this device can use,
//! and the names used to create entries.
use crate::decode_password;
use crate::refusal::Refusal;
#[cfg(feature = "networked")]
use crate::{decode_dispatch_window, decode_invitation, immediate_dispatch};
use serde::Deserialize;
use vor_core::vault::EntryPath;
#[cfg(feature = "networked")]
use vor_crypto::pairing::{DispatchWindow, Invitation};
use vor_keys::Password;
#[cfg(feature = "networked")]
use vor_onion::bridges::TorEntry;
use vor_vault::location::Place;

/// The one check of pasted bridge settings: every line usable, every
/// program present on this device.
#[cfg(feature = "networked")]
fn entry<E: serde::de::Error>(bridges: &str, programs: &str) -> Result<TorEntry, E> {
    TorEntry::check(bridges, programs).map_err(crate::refusal::refuse)
}

/// Where a new home is kept: this computer unless the request names a
/// mounted drive's root.
#[derive(Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum PlaceRequest {
    #[default]
    ThisComputer,
    Drive {
        root: std::path::PathBuf,
    },
}

impl From<PlaceRequest> for Place {
    fn from(place: PlaceRequest) -> Self {
        match place {
            PlaceRequest::ThisComputer => Self::ThisComputer,
            PlaceRequest::Drive { root } => Self::Drive(root),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    #[serde(deserialize_with = "decode_password")]
    password: Password,
    #[serde(default)]
    place: PlaceRequest,
}

pub(crate) fn create<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<(Password, Place), D::Error> {
    let request = Create::deserialize(decoder)?;
    Ok((request.password, request.place.into()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "networked")]
struct CreateShared {
    #[serde(default)]
    bridges: String,
    #[serde(default)]
    programs: String,
}

#[cfg(feature = "networked")]
pub(crate) fn create_shared<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<TorEntry, D::Error> {
    let request = CreateShared::deserialize(decoder)?;
    entry(&request.bridges, &request.programs)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "networked")]
struct Join {
    #[serde(deserialize_with = "decode_invitation")]
    invitation: Invitation,
    #[serde(default)]
    bridges: String,
    #[serde(default)]
    programs: String,
    #[serde(
        default = "immediate_dispatch",
        deserialize_with = "decode_dispatch_window"
    )]
    dispatch_within_seconds: DispatchWindow,
}

#[cfg(feature = "networked")]
pub(crate) fn join<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<(Box<Invitation>, TorEntry, DispatchWindow), D::Error> {
    let request = Join::deserialize(decoder)?;
    let tor = entry(&request.bridges, &request.programs)?;
    Ok((
        Box::new(request.invitation),
        tor,
        request.dispatch_within_seconds,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryKey {
    #[serde(default)]
    folder: String,
    title: String,
}

/// A new entry's key: the folder the person chose and the title they
/// typed, trimmed, which names one entry and holds no `/`.
pub(crate) fn entry_key<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<EntryPath, D::Error> {
    let EntryKey { folder, title } = EntryKey::deserialize(decoder)?;
    let title = title.trim();
    if title.is_empty() {
        return Err(crate::refusal::refuse(Refusal::NameEmpty));
    }
    if title.contains('/') {
        return Err(crate::refusal::refuse(Refusal::NameSlash));
    }
    let key = if folder.is_empty() {
        title.to_owned()
    } else {
        format!("{folder}/{title}")
    };
    let key = EntryPath::new(key).map_err(|error| match error {
        vor_core::vault::VaultError::InvalidName(vor_core::vault::NameProblem::TooLong) => {
            crate::refusal::refuse(Refusal::NameTooLong)
        }
        vor_core::vault::VaultError::InvalidName(problem) => {
            crate::refusal::refuse(Refusal::Key(problem))
        }
        _ => crate::refusal::refuse(Refusal::Command),
    })?;
    Ok(key)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(feature = "networked")]
struct SetBridges {
    shared: crate::SharedRef,
    bridges: String,
    programs: String,
}

#[cfg(feature = "networked")]
pub(crate) fn set_bridges<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<(crate::SharedRef, TorEntry), D::Error> {
    let request = SetBridges::deserialize(decoder)?;
    Ok((request.shared, entry(&request.bridges, &request.programs)?))
}
