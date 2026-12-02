//! Checked record and Merkle-path decoding shared by file and channel keys.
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
    nonce, ChannelKey, RecordError, RecordIndex, RecordKey, Slot, StoredRecords, CHANNEL_AAD,
    CHUNK_BYTES, MAX_DEPTH, PATH_BYTES, RECORD_BYTES, TAG_BYTES,
};
use aes_gcm::{aead::AeadInOut, Nonce, Tag};
use zeroize::Zeroizing;

/// One record's path up the tree over its file's record digests: a
/// digest per level, then zeros to the largest file's depth.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordPath(pub(super) Box<[[u8; 32]; MAX_DEPTH]>);

impl RecordPath {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_flattened()
    }

    /// The path `bytes` hold for a record of `stored`: one digest per
    /// level of its tree, and zeros past them.
    ///
    /// # Errors
    ///
    /// Returns [`RecordError::Length`] for a wrong path length or nonzero
    /// padding beyond the stored records' tree depth.
    pub fn from_bytes(stored: StoredRecords, bytes: &[u8]) -> Result<Self, RecordError> {
        let (digests, rest) = bytes.as_chunks::<32>();
        if !rest.is_empty()
            || digests.len() != MAX_DEPTH
            || digests
                .get(stored.depth()..)
                .ok_or(RecordError::Length)?
                .iter()
                .any(|digest| *digest != [0; 32])
        {
            return Err(RecordError::Length);
        }
        let mut path = Box::new([[0; 32]; MAX_DEPTH]);
        path.copy_from_slice(digests);
        Ok(Self(path))
    }
}

impl RecordKey {
    /// Validate the layout and authentication tag before returning any plaintext.
    fn decrypt(
        &self,
        index: RecordIndex,
        aad: &[u8],
        record: &[u8],
        length: usize,
    ) -> Result<Zeroizing<Vec<u8>>, RecordError> {
        let expected = length.checked_add(TAG_BYTES).ok_or(RecordError::Length)?;
        if record.len() != expected {
            return Err(RecordError::Length);
        }
        let (sealed, tag) = record.split_at_checked(length).ok_or(RecordError::Length)?;
        let tag = <&Tag>::try_from(tag).map_err(|_| RecordError::Length)?;
        let mut plain = Zeroizing::new(sealed.to_vec());
        self.cipher()
            .decrypt_inout_detached(
                &Nonce::from(nonce(index.get())),
                aad,
                plain.as_mut_slice().into(),
                tag,
            )
            .map_err(|_| RecordError::Authentication)?;
        Ok(plain)
    }

    pub(super) fn open(&self, slot: Slot, record: &[u8]) -> Result<Vec<u8>, RecordError> {
        let mut plain = self.decrypt(slot.index, &slot.layout.aad(), record, CHUNK_BYTES)?;
        let length = slot.length();
        if plain
            .get(length..)
            .ok_or(RecordError::Length)?
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(RecordError::Fill);
        }
        plain.truncate(length);
        Ok(std::mem::take(&mut *plain))
    }
}

impl ChannelKey {
    /// The stored record a holder wrapped in slot `index` of this
    /// connection for a file of `stored` records, with its path: still
    /// encrypted under its file's key, for the receiver to check against
    /// the records' commitment and to authenticate or, on the mailbox, to
    /// keep as it is.
    ///
    /// # Errors
    ///
    /// Returns an error for a wrong message length, failed channel
    /// authentication, malformed record path, or an index outside the file.
    ///
    pub fn open(
        &self,
        stored: StoredRecords,
        index: RecordIndex,
        wrapped: &[u8],
    ) -> Result<(Vec<u8>, RecordPath), RecordError> {
        stored.index(index)?;
        let mut opened = self
            .0
            .decrypt(index, CHANNEL_AAD, wrapped, RECORD_BYTES + PATH_BYTES)?;
        let path = RecordPath::from_bytes(
            stored,
            opened.get(RECORD_BYTES..).ok_or(RecordError::Length)?,
        )?;
        opened.truncate(RECORD_BYTES);
        Ok((std::mem::take(&mut *opened), path))
    }
}
