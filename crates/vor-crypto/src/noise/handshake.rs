//! Decode both sides of the Noise handshake through checked boundaries.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use super::{
    all_zero, prologue, Accepted, Answering, Channel, HandshakeEphemeral, Initiation, NoiseError,
    NoiseKey, NoisePublic, Role, Seeded, SeededResolver, FIRST_MESSAGE_BYTES,
    MAX_HANDSHAKE_PAYLOAD, NOISE_MESSAGE_BYTES, PATTERN, REPLY_BYTES, X25519_BYTES,
};
use crate::kem::{self, KemCiphertext};
use snow::params::NoiseParams;
use zeroize::Zeroizing;

pub(super) fn params() -> Result<NoiseParams, NoiseError> {
    PATTERN.parse().map_err(|_| NoiseError::Handshake)
}

/// The payload a padded handshake payload carries; its padding must be
/// zeros.
pub(super) fn unpadded(padded: &[u8]) -> Result<Vec<u8>, NoiseError> {
    let (length, rest) = padded
        .split_first_chunk::<2>()
        .ok_or(NoiseError::Handshake)?;
    let length = usize::from(u16::from_le_bytes(*length));
    if length > MAX_HANDSHAKE_PAYLOAD {
        return Err(NoiseError::Handshake);
    }
    let (payload, padding) = rest.split_at_checked(length).ok_or(NoiseError::Handshake)?;
    if !all_zero(padding) {
        return Err(NoiseError::Handshake);
    }
    Ok(payload.to_vec())
}

impl Initiation {
    /// Read the responder's reply and open the channel.
    ///
    /// # Errors
    /// Returns `Handshake` for the wrong reply length, failed authentication,
    /// malformed padding, or failure to enter transport mode.
    pub fn complete(mut self, message: &[u8]) -> Result<(Vec<u8>, Channel), NoiseError> {
        if message.len() != REPLY_BYTES {
            return Err(NoiseError::Handshake);
        }
        let payload = read_payload(&mut self.0, message)?;
        Ok((payload, Channel::split(self.0, Role::Initiator)?))
    }
}

/// Read a first message addressed to `local` and keyed to `answering`.
/// Fails for any other key, exactly as for any message it cannot decrypt.
///
/// # Errors
/// Returns `Handshake` for the wrong message length or keys, failed
/// authentication, malformed padding, or an invalid handshake state.
pub fn accept(
    local: &NoiseKey,
    answering: Answering<'_>,
    message: &[u8],
    seed: [u8; 32],
) -> Result<(Vec<u8>, Accepted), NoiseError> {
    accept_with(local, answering, message, Box::new(Seeded::expand(&seed)))
}

pub(super) fn accept_with(
    local: &NoiseKey,
    answering: Answering<'_>,
    message: &[u8],
    entropy: Box<Seeded>,
) -> Result<(Vec<u8>, Accepted), NoiseError> {
    if message.len() != FIRST_MESSAGE_BYTES {
        return Err(NoiseError::Handshake);
    }
    let (prefix, noise, psk) = match answering {
        Answering::Member(secret) => {
            let (prefix, noise) = message
                .split_at_checked(kem::CIPHERTEXT_BYTES)
                .ok_or(NoiseError::Handshake)?;
            let ciphertext = KemCiphertext::try_from(prefix).map_err(|_| NoiseError::Handshake)?;
            (prefix, noise, secret.decapsulate(&ciphertext))
        }
        Answering::Invitation(psk) => ([].as_slice(), message, Zeroizing::new(*psk.as_bytes())),
    };
    let prologue = prologue(prefix);
    let mut state = snow::Builder::with_resolver(params()?, Box::new(SeededResolver::new(entropy)))
        .prologue(&prologue)
        .and_then(|builder| builder.local_private_key(local.secret.as_slice()))
        .and_then(snow::Builder::build_responder)
        .map(Box::new)
        .map_err(|_| NoiseError::Handshake)?;
    state
        .set_psk(0, psk.as_slice())
        .map_err(|_| NoiseError::Handshake)?;
    let payload = read_payload(&mut state, noise)?;
    let remote = state
        .get_remote_static()
        .and_then(|key| key.try_into().ok())
        .map(NoisePublic)
        .ok_or(NoiseError::Handshake)?;
    // Noise's first message opens with the initiator's cleartext ephemeral key.
    let ephemeral = noise
        .get(..X25519_BYTES)
        .and_then(|key| key.try_into().ok())
        .map(HandshakeEphemeral)
        .ok_or(NoiseError::Handshake)?;
    Ok((
        payload,
        Accepted {
            state,
            remote,
            ephemeral,
        },
    ))
}

/// Both handshake directions use the same checked plaintext boundary.
fn read_payload(state: &mut snow::HandshakeState, message: &[u8]) -> Result<Vec<u8>, NoiseError> {
    let mut payload = Zeroizing::new(vec![0; NOISE_MESSAGE_BYTES]);
    let read = state
        .read_message(message, &mut payload)
        .map_err(|_| NoiseError::Handshake)?;
    unpadded(payload.get(..read).ok_or(NoiseError::Handshake)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_refuses_truncation_excess_length_and_nonzero_tail() {
        for bytes in [
            &[][..],
            &[0][..],
            &[2, 0, 42][..],
            &[0, 0, 1][..],
            &[255, 255][..],
        ] {
            assert_eq!(unpadded(bytes), Err(NoiseError::Handshake));
        }
        assert_eq!(unpadded(&[0, 0, 0]), Ok(Vec::new()));
        assert_eq!(unpadded(&[1, 0, 42, 0]), Ok(vec![42]));
        let maximum = super::super::padded(
            &vec![42; MAX_HANDSHAKE_PAYLOAD],
            super::super::PADDED_PAYLOAD_BYTES,
        )
        .unwrap();
        assert_eq!(unpadded(&maximum), Ok(vec![42; MAX_HANDSHAKE_PAYLOAD]));
    }
}
