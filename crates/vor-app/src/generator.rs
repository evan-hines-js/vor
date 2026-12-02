//! New passwords, drawn from the provider's entropy: in Vor that is a
//! `ChaCha20` stream seeded from the operating system, and in tests a seeded
//! stream that replays.
use serde::Deserialize;
use std::collections::BTreeSet;
use vor_crypto::Provider;
use zeroize::Zeroizing;

use crate::refusal::Refusal;

/// How long a generated password is: 8 to 128 characters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Length(usize);
impl Length {
    pub const SHORTEST: usize = 8;
    pub const LONGEST: usize = 128;
    /// # Errors
    /// Returns [`Refusal::PasswordLength`] outside the supported length range.
    pub fn new(characters: usize) -> Result<Self, Refusal> {
        (Self::SHORTEST..=Self::LONGEST)
            .contains(&characters)
            .then_some(Self(characters))
            .ok_or(Refusal::PasswordLength)
    }
}

/// One kind of character a password may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Characters {
    Letters,
    Digits,
    Symbols,
}
impl Characters {
    /// Printable ASCII only. Symbols leave out quotes, backslash, backtick,
    /// `|` and space, which sites and shells often treat specially.
    fn alphabet(self) -> &'static [u8] {
        match self {
            Self::Letters => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            Self::Digits => b"0123456789",
            Self::Symbols => b"!#$%&()*+,-./:;<=>?@[]^_{}~",
        }
    }
}

/// The kinds of character a password holds: at least one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharacterSets(BTreeSet<Characters>);
impl CharacterSets {
    /// # Errors
    /// Returns [`Refusal::PasswordCharacters`] if no character kind is selected.
    pub fn new(sets: BTreeSet<Characters>) -> Result<Self, Refusal> {
        if sets.is_empty() {
            Err(Refusal::PasswordCharacters)
        } else {
            Ok(Self(sets))
        }
    }
}

pub(crate) fn decode_length<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Length, D::Error> {
    // Any number the person typed is a length to judge, not a malformed
    // command.
    let typed = serde_json::Number::deserialize(decoder)?;
    typed
        .as_u64()
        .and_then(|length| usize::try_from(length).ok())
        .ok_or(crate::refusal::Refusal::PasswordLength)
        .and_then(Length::new)
        .map_err(crate::refusal::refuse)
}

pub(crate) fn decode_characters<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<CharacterSets, D::Error> {
    CharacterSets::new(BTreeSet::deserialize(decoder)?).map_err(crate::refusal::refuse)
}

/// A uniform index below `bound`, by rejection so no index is favoured.
fn index_below(bound: usize, provider: &Provider) -> Result<usize, vor_crypto::CryptoError> {
    let bound = u32::try_from(bound).map_err(|_| vor_crypto::CryptoError::EntropyUnavailable)?;
    let zone = u32::MAX - u32::MAX % bound;
    loop {
        let draw = u32::from_le_bytes(provider.random_array()?);
        if draw < zone {
            return usize::try_from(draw % bound)
                .map_err(|_| vor_crypto::CryptoError::EntropyUnavailable);
        }
    }
}

/// A password of `length` characters holding at least one of each kind in
/// `sets`: one of each kind first, the rest from every kind together, then
/// the whole shuffled.
///
/// # Errors
/// Returns an entropy error if the provider cannot supply random bytes.
pub fn generate(
    length: Length,
    sets: &CharacterSets,
    provider: &Provider,
) -> Result<Zeroizing<String>, vor_crypto::CryptoError> {
    let every: Vec<u8> = sets
        .0
        .iter()
        .flat_map(|set| set.alphabet().iter().copied())
        .collect();
    let mut drawn = Zeroizing::new(Vec::with_capacity(length.0));
    for set in &sets.0 {
        let alphabet = set.alphabet();
        drawn.push(alphabet[index_below(alphabet.len(), provider)?]);
    }
    while drawn.len() < length.0 {
        drawn.push(every[index_below(every.len(), provider)?]);
    }
    for last in (1..drawn.len()).rev() {
        drawn.swap(last, index_below(last + 1, provider)?);
    }
    Ok(Zeroizing::new(
        drawn.iter().map(|&byte| char::from(byte)).collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(label: &str) -> Provider {
        vor_test_fixtures::provider(4101, label, &vor_test_fixtures::clock())
    }
    fn sets(kinds: &[Characters]) -> CharacterSets {
        CharacterSets::new(kinds.iter().copied().collect()).unwrap()
    }
    fn kind_of(character: char) -> Characters {
        [Characters::Letters, Characters::Digits, Characters::Symbols]
            .into_iter()
            .find(|kind| kind.alphabet().contains(&(character as u8)))
            .unwrap_or_else(|| panic!("{character:?} is in no alphabet"))
    }

    #[test]
    fn a_password_has_the_length_asked_for_and_holds_every_kind_chosen() {
        let provider = provider("kinds");
        for kinds in [
            &[Characters::Letters][..],
            &[Characters::Digits],
            &[Characters::Symbols],
            &[Characters::Letters, Characters::Digits],
            &[Characters::Letters, Characters::Digits, Characters::Symbols],
        ] {
            for length in [Length::SHORTEST, 20, Length::LONGEST] {
                for _ in 0..50 {
                    let password =
                        generate(Length::new(length).unwrap(), &sets(kinds), &provider).unwrap();
                    assert_eq!(password.chars().count(), length);
                    let found: BTreeSet<_> = password.chars().map(kind_of).collect();
                    assert_eq!(found, kinds.iter().copied().collect(), "{}", *password);
                }
            }
        }
    }

    #[test]
    fn every_character_of_a_kind_turns_up() {
        let provider = provider("spread");
        let mut seen = BTreeSet::new();
        for _ in 0..40 {
            seen.extend(
                generate(
                    Length::new(Length::LONGEST).unwrap(),
                    &sets(&[Characters::Letters, Characters::Digits, Characters::Symbols]),
                    &provider,
                )
                .unwrap()
                .bytes(),
            );
        }
        let every: BTreeSet<u8> = [Characters::Letters, Characters::Digits, Characters::Symbols]
            .iter()
            .flat_map(|kind| kind.alphabet().iter().copied())
            .collect();
        assert_eq!(seen, every);
    }

    #[test]
    fn each_password_is_new() {
        let provider = provider("fresh");
        let recipe = sets(&[Characters::Letters, Characters::Digits, Characters::Symbols]);
        let drawn: BTreeSet<String> = (0..200)
            .map(|_| {
                generate(Length::new(20).unwrap(), &recipe, &provider)
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(drawn.len(), 200);
    }

    #[test]
    fn lengths_and_kinds_outside_the_range_are_refused() {
        assert_eq!(Length::new(7), Err(Refusal::PasswordLength));
        assert_eq!(Length::new(129), Err(Refusal::PasswordLength));
        assert!(Length::new(8).is_ok() && Length::new(128).is_ok());
        assert_eq!(
            CharacterSets::new(BTreeSet::new()),
            Err(Refusal::PasswordCharacters)
        );
    }
}
