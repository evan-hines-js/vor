//! A bounded, structurally decoded MLS Welcome.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use borsh::{BorshDeserialize, BorshSerialize};
use openmls::prelude::{MlsMessageBodyIn, MlsMessageIn};
use std::io::{self, Read, Write};
use tls_codec::Deserialize;

#[derive(Debug, thiserror::Error)]
pub enum WelcomeError {
    #[error("Welcome length is outside the protocol bound")]
    Length,
    #[error("invalid TLS Welcome encoding")]
    Codec(#[from] tls_codec::Error),
    #[error("expected one MLS Welcome")]
    Message,
}

#[derive(Clone, Debug)]
pub struct Welcome {
    encoded: Vec<u8>,
    message: Box<openmls::prelude::Welcome>,
}
impl PartialEq for Welcome {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}
impl Eq for Welcome {}
impl Welcome {
    fn check_length(length: usize) -> Result<(), WelcomeError> {
        if (1..=crate::pairing::MAX_WELCOME_BYTES).contains(&length) {
            Ok(())
        } else {
            Err(WelcomeError::Length)
        }
    }
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }
    pub(crate) fn message(&self) -> openmls::prelude::Welcome {
        (*self.message).clone()
    }
}
impl TryFrom<Vec<u8>> for Welcome {
    type Error = WelcomeError;
    fn try_from(encoded: Vec<u8>) -> Result<Self, Self::Error> {
        Self::check_length(encoded.len())?;
        let mut input = encoded.as_slice();
        let message = MlsMessageIn::tls_deserialize(&mut input)?;
        if !input.is_empty() {
            return Err(WelcomeError::Message);
        }
        let MlsMessageBodyIn::Welcome(message) = message.extract() else {
            return Err(WelcomeError::Message);
        };
        Ok(Self {
            encoded,
            message: Box::new(message),
        })
    }
}
impl BorshSerialize for Welcome {
    fn serialize<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        self.encoded.serialize(writer)
    }
}
impl BorshDeserialize for Welcome {
    fn deserialize_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        let length = usize::try_from(u32::deserialize_reader(reader)?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, WelcomeError::Length))?;
        Self::check_length(length)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes)?;
        Self::try_from(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }
}
