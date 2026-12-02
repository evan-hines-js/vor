//! A small bundle as an animated sequence of QR codes, for two computers
//! with no drive between them: one screen shows the codes in turn, the
//! other reads them. Each frame is `VORQ1:<tag>:<n>/<count>:<text>`, where
//! the text is a slice of the bundle in unpadded URL-safe base64 and the
//! tag is the start of a digest of the whole bundle, so frames of two
//! bundles never mix into one.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::{
    courier::Courier,
    stream::{BundleStream, Sealed},
    wire::{read_bounded, BundleError},
};
use base64::Engine as _;
use std::collections::BTreeMap;
use vor_ids::sign::HashDomain;

/// The largest bundle shown as QR codes: pairing bundles and an entry
/// without attachments fit; larger ones go by drive.
pub const MAX_QR_BUNDLE_BYTES: usize = 24 * 1024;
/// The base64 characters in one frame, which a QR code holds at medium
/// error correction.
const FRAME_CHARS: usize = 700;
/// The most frames one sequence has.
pub const MAX_QR_FRAMES: usize = (MAX_QR_BUNDLE_BYTES * 4 / 3).div_ceil(FRAME_CHARS);
const PREFIX: &str = "VORQ1";
const TAG_BYTES: usize = 4;

/// The QR sequence carrier: a bundle packs into frame texts, which the
/// person's other computer reads with its camera or from pictures.
pub struct QrSequence;

impl QrSequence {
    /// Whether a bundle of `bytes` is small enough to show as QR codes.
    #[must_use]
    pub fn fits(bytes: u64) -> bool {
        u64::try_from(MAX_QR_BUNDLE_BYTES).is_ok_and(|most| bytes <= most)
    }
}

fn tag(bytes: &[u8]) -> String {
    vor_ids::hex_id::encode_bytes(&HashDomain::QrSequence.digest(&[bytes])[..TAG_BYTES])
}

impl Courier for QrSequence {
    type Parcel = Vec<String>;
    type Error = BundleError;

    /// The frames of `bundle`, read whole as it is sealed: a bundle past
    /// [`MAX_QR_BUNDLE_BYTES`] stops being read there and is refused.
    fn pack(&self, mut bundle: Sealed) -> Result<Vec<String>, BundleError> {
        let bytes =
            read_bounded(&mut bundle, MAX_QR_BUNDLE_BYTES).map_err(|error| match error {
                BundleError::TooLarge => BundleError::TooLargeForQr,
                error => error,
            })?;
        let text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
        let tag = tag(&bytes);
        let chunks: Vec<&[u8]> = text.as_bytes().chunks(FRAME_CHARS).collect();
        let count = chunks.len();
        chunks
            .into_iter()
            .enumerate()
            .map(|(index, chunk)| {
                let chunk = std::str::from_utf8(chunk).map_err(|_| BundleError::QrSequence)?;
                Ok(format!(
                    "{PREFIX}:{tag}:{}/{count}:{chunk}",
                    index.saturating_add(1)
                ))
            })
            .collect()
    }

    /// The bundle `frames` make, in any order, a frame read twice counting
    /// once.
    fn unpack(&self, frames: Vec<String>) -> Result<BundleStream, BundleError> {
        if frames.is_empty() || frames.len() > 4 * MAX_QR_FRAMES {
            return Err(BundleError::QrSequence);
        }
        let mut sequence: Option<(String, usize)> = None;
        let mut parts = BTreeMap::new();
        for frame in &frames {
            let mut fields = frame.splitn(4, ':');
            let (Some(PREFIX), Some(tag), Some(position), Some(text)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(BundleError::QrSequence);
            };
            let (index, count) = position.split_once('/').ok_or(BundleError::QrSequence)?;
            let index: usize = index.parse().map_err(|_| BundleError::QrSequence)?;
            let count: usize = count.parse().map_err(|_| BundleError::QrSequence)?;
            if count == 0 || count > MAX_QR_FRAMES || index == 0 || index > count {
                return Err(BundleError::QrSequence);
            }
            match &sequence {
                None => sequence = Some((tag.to_owned(), count)),
                Some((known, total)) if known == tag && *total == count => {}
                Some(_) => return Err(BundleError::QrSequence),
            }
            if text.len() > FRAME_CHARS {
                return Err(BundleError::QrSequence);
            }
            match parts.insert(index, text) {
                Some(earlier) if earlier != text => return Err(BundleError::QrSequence),
                _ => {}
            }
        }
        let Some((tag_read, count)) = sequence else {
            return Err(BundleError::QrSequence);
        };
        if parts.len() != count {
            return Err(BundleError::QrSequence);
        }
        let text: String = parts.into_values().collect();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .map_err(|_| BundleError::QrSequence)?;
        if bytes.len() > MAX_QR_BUNDLE_BYTES || tag(&bytes) != tag_read {
            return Err(BundleError::QrSequence);
        }
        Ok(BundleStream::new(Box::new(std::io::Cursor::new(bytes))))
    }
}
