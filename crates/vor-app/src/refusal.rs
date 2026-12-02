//! Why a request was refused while it was decoded, before anything ran. The
//! decoders record the typed reason here; the integration API reports it by
//! what was wrong (a field, a bridge line number), with none of the request's
//! own text, and the desktop page shows the person the full message.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use std::cell::RefCell;
#[cfg(feature = "networked")]
use vor_onion::bridges::BridgeError;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// Serde refused the request's shape: an unknown kind or field, a missing
    /// field, or a value of the wrong type.
    #[error("Invalid command")]
    Command,
    #[error(transparent)]
    Password(#[from] vor_keys::EmptyPassword),
    #[error(transparent)]
    #[cfg(feature = "networked")]
    Bridges(#[from] BridgeError),
    #[error("This value is not valid JSON")]
    Json,
    #[error("Each field of an entry holds text.")]
    DraftFields,
    #[error("Give each field its own name, and keep at most one 2FA code in an entry.")]
    FieldNames,
    #[error("A JSON field holds text that isn’t valid JSON. Check its brackets, commas and quotes, then save again.")]
    JsonField,
    #[error("Invalid file")]
    File,
    #[error("This value is too large. Store it as a file instead.")]
    ValueTooLarge,
    #[error("{}", key_text(*.0))]
    Key(vor_core::vault::NameProblem),
    #[error("Invalid revision")]
    Revision,
    /// A shared vault's number past the most a home holds.
    #[cfg(feature = "networked")]
    #[error("This home holds no shared vault by that number.")]
    SharedVault,
    #[error("Duplicate reviewed revision")]
    DuplicateRevision,
    #[error("Invalid invitation")]
    Invitation,
    #[error(
        "Choose what this invitation lets its device do: read and write, contributor, or read only."
    )]
    AccessChoice,
    #[error("Dispatch window must be between 0 and 86400 seconds")]
    DispatchWindow,
    #[error("Invalid membership identifier")]
    MembershipId,
    #[error("Invalid device")]
    Device,
    #[error("Keep history for a whole number of days, from 1 to 3650.")]
    Retention,
    #[error("Auto-lock must be between 1 minute and 1 day.")]
    AutoLock,
    #[error(transparent)]
    KeyName(#[from] vor_keys::header::InvalidLabel),
    #[error(transparent)]
    Pin(#[from] vor_authenticator::InvalidPin),
    #[error(transparent)]
    RecoveryCode(#[from] vor_keys::header::InvalidRecoveryCode),
    #[error("Invalid security key")]
    SecurityKey,
    #[error("Type a name first.")]
    NameEmpty,
    #[error("A name can’t contain “/”. Type its folder in the Folder field.")]
    NameSlash,
    #[error("Keep the folder and title together to 256 bytes or fewer.")]
    NameTooLong,
    #[error("Choose a password length from 8 to 128 characters.")]
    PasswordLength,
    #[error("Choose at least one kind of character: letters, digits or symbols.")]
    PasswordCharacters,
    #[error("Type something to search for, up to 256 bytes.")]
    SearchQuery,
    #[error("Enter the KeePass password, choose its key file, or both.")]
    KeepassCredentials,
    #[error("Unchanged fields come from a saved version of the entry you are saving.")]
    KeptElsewhere,
    #[error("A field to keep is not in the saved version, or is in your draft too. Review the saved versions and save again.")]
    KeptField,
    #[error("Give the cleaner program’s full path, such as /usr/bin/exiftool.")]
    CleanerProgram,
    #[error("Give the cleaner at most 32 arguments, each up to 1024 bytes.")]
    CleanerArguments,
}

/// What the person is told about a key path they typed.
fn key_text(problem: vor_core::vault::NameProblem) -> String {
    use vor_core::vault::{NameProblem, MAX_SECRET_NAME_BYTES};
    match problem {
        NameProblem::Empty => "Enter a key path, like Work/Email/GitHub.".to_owned(),
        NameProblem::TooLong => {
            format!("Keep the key path to {MAX_SECRET_NAME_BYTES} bytes or fewer.")
        }
        NameProblem::EmptySegment => "Every part between “/” needs a name.".to_owned(),
        NameProblem::DotSegment => "“.” and “..” cannot be used as names.".to_owned(),
        NameProblem::Hidden => "Remove characters that do not show, such as tabs, line breaks or direction marks, and type each accented letter as one character.".to_owned(),
    }
}

impl Refusal {
    /// The reason without any text the request carried. Only three bridge
    /// refusals name pasted text (a transport or a program path); they are
    /// told by what is wrong instead.
    #[must_use]
    pub fn without_input(&self) -> String {
        match self {
            #[cfg(feature = "networked")]
            Self::Bridges(BridgeError::MissingProgram { line, .. }) => {
                format!("Bridge line {line} needs the program that runs its transport. Add that program.")
            }
            #[cfg(feature = "networked")]
            Self::Bridges(BridgeError::DuplicateTransport(_)) => {
                "A transport has more than one program. Keep one line for it.".to_owned()
            }
            #[cfg(feature = "networked")]
            Self::Bridges(BridgeError::ProgramNotFound(_)) => {
                "A bridge program was not found on this device. Check each program’s full path."
                    .to_owned()
            }
            refusal => refusal.to_string(),
        }
    }
}

thread_local! {
    /// The reason the decode running on this thread refused its request.
    static REFUSED: RefCell<Option<Refusal>> = const { RefCell::new(None) };
}

/// Refuse the request being decoded for `refusal`. The decoder's error
/// carries the full message; `decode` reads the typed reason back.
pub(crate) fn refuse<E: serde::de::Error>(refusal: impl Into<Refusal>) -> E {
    let refusal = refusal.into();
    let error = E::custom(&refusal);
    REFUSED.with(|refused| *refused.borrow_mut() = Some(refusal));
    error
}

/// The 32 bytes a request names in their one text form, or `refusal`.
pub(crate) fn decode_hex32<'de, D: serde::Deserializer<'de>>(
    decoder: D,
    refusal: Refusal,
) -> Result<[u8; 32], D::Error> {
    vor_ids::hex_id::decode_array(&<String as serde::Deserialize>::deserialize(decoder)?)
        .map_err(|_| refuse(refusal))
}

/// Decode one JSON request, or the reason it was refused. Every client's
/// request is decoded here, from the bytes it sent.
///
/// # Errors
/// Returns a typed refusal if the request shape or any validated field is invalid.
pub fn decode(json: &[u8]) -> Result<crate::Request, Refusal> {
    REFUSED.with(|refused| refused.borrow_mut().take());
    let decoded = serde_json::from_slice(json);
    let refused = REFUSED.with(|refused| refused.borrow_mut().take());
    decoded.map_err(|_| refused.unwrap_or(Refusal::Command))
}

/// Decode a request built as JSON, through [`decode`].
///
/// # Errors
/// Returns the same typed refusals as [`decode`] for invalid requests.
pub fn decode_value(json: &serde_json::Value) -> Result<crate::Request, Refusal> {
    decode(json.to_string().as_bytes())
}
