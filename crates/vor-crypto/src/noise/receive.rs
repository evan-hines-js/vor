//! Authenticated cell decoding and bounded frame assembly.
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
    all_zero, CipherState, NoiseError, CELL_BYTES, CELL_HEADER_BYTES, CELL_PLAINTEXT_BYTES,
    FILLER_CELL, FLOOR_CELLS, FRAME_CELL, FRAME_CELL_CAPACITY, MAX_FRAME_BYTES, MAX_FRAME_CELLS,
    MORE_CELL, MORE_CELL_CAPACITY,
};
use chacha20poly1305::AeadInOut;
use vor_keys::padding;
use zeroize::Zeroizing;

/// How far the peer's direction has come toward its end.
#[derive(Clone, Copy)]
enum Ending {
    /// Frames arrive; no filler yet.
    Open,
    /// A run of filler, `remaining` cells still to come, started after
    /// `before` cells.
    Filling { remaining: u32, before: u64 },
    /// The filler is through: the frame now arriving closes the direction.
    Closing { before: u64 },
    /// The closing frame arrived, or a cell failed: nothing more is read.
    Closed,
}

/// A frame whose cells are still arriving.
struct Assembling {
    bytes: Zeroizing<Vec<u8>>,
    length: usize,
    cells: u64,
}

/// The receiving direction of a channel.
pub struct Receiver {
    cipher: CipherState,
    /// The cells this direction has opened.
    cells: u64,
    assembling: Option<Assembling>,
    ending: Ending,
}

impl Receiver {
    pub(super) fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: CipherState::new(key),
            cells: 0,
            assembling: None,
            ending: Ending::Open,
        }
    }

    /// Open the next cell: the frame it completes, or nothing while a frame
    /// or the filler before the closing frame is still arriving. Filler
    /// comes only before a direction's closing frame, counts down by one
    /// each cell, and is bounded so that the direction totals its bucket at
    /// that frame; nothing is read after it. Any failure is terminal for the
    /// channel.
    ///
    /// # Errors
    /// Returns `Frame` for a closed direction, invalid cell framing, failed
    /// authentication, or invalid padding or cell ordering. Propagates frame
    /// size and counter-exhaustion errors. Every error closes the receiver.
    pub fn open(&mut self, cell: &[u8]) -> Result<Option<Vec<u8>>, NoiseError> {
        let opened = self.open_cell(cell);
        if opened.is_err() {
            self.ending = Ending::Closed;
            self.assembling = None;
        }
        opened
    }

    fn open_cell(&mut self, cell: &[u8]) -> Result<Option<Vec<u8>>, NoiseError> {
        if matches!(self.ending, Ending::Closed) || cell.len() != CELL_BYTES {
            return Err(NoiseError::Frame);
        }
        let (body, tag) = cell
            .split_at_checked(CELL_PLAINTEXT_BYTES)
            .ok_or(NoiseError::Frame)?;
        let tag = chacha20poly1305::Tag::try_from(tag).map_err(|_| NoiseError::Frame)?;
        let nonce = self.cipher.nonce()?;
        let mut plain = Zeroizing::new([0; CELL_PLAINTEXT_BYTES]);
        plain.copy_from_slice(body);
        self.cipher
            .cipher
            .decrypt_inout_detached(&nonce, &[], plain.as_mut_slice().into(), &tag)
            .map_err(|_| NoiseError::Frame)?;
        self.cells = self.cells.checked_add(1).ok_or(NoiseError::Exhausted)?;
        let (kind, content) = plain.split_first().ok_or(NoiseError::Frame)?;
        match *kind {
            FILLER_CELL => self.filler(content),
            FRAME_CELL => self.first(content),
            MORE_CELL => self.more(content),
            _ => Err(NoiseError::Frame),
        }
    }

    fn filler(&mut self, body: &[u8]) -> Result<Option<Vec<u8>>, NoiseError> {
        let (count, zeros) = body
            .split_at_checked(CELL_HEADER_BYTES - 1)
            .ok_or(NoiseError::Frame)?;
        let remaining = u32::from_le_bytes(count.try_into().map_err(|_| NoiseError::Frame)?);
        if self.assembling.is_some() || !all_zero(zeros) {
            return Err(NoiseError::Frame);
        }
        self.ending = match self.ending {
            Ending::Open => {
                let before = self.cells.checked_sub(1).ok_or(NoiseError::Frame)?;
                // The closing frame is at most MAX_FRAME_CELLS long, so the
                // filler cannot take the direction past this bucket.
                let bound =
                    padding::bucket(before.saturating_add(MAX_FRAME_CELLS), FLOOR_CELLS).get();
                let through = self
                    .cells
                    .checked_add(u64::from(remaining))
                    .and_then(|cells| cells.checked_add(1))
                    .ok_or(NoiseError::Exhausted)?;
                if through > bound {
                    return Err(NoiseError::Frame);
                }
                Ending::Filling { remaining, before }
            }
            Ending::Filling {
                remaining: previous,
                before,
            } if previous.checked_sub(1) == Some(remaining) => {
                Ending::Filling { remaining, before }
            }
            _ => return Err(NoiseError::Frame),
        };
        Ok(None)
    }

    fn first(&mut self, body: &[u8]) -> Result<Option<Vec<u8>>, NoiseError> {
        if self.assembling.is_some() {
            return Err(NoiseError::Frame);
        }
        self.ending = match self.ending {
            Ending::Open => Ending::Open,
            Ending::Filling {
                remaining: 0,
                before,
            } => Ending::Closing { before },
            _ => return Err(NoiseError::Frame),
        };
        let (length, content) = body
            .split_at_checked(CELL_HEADER_BYTES - 1)
            .ok_or(NoiseError::Frame)?;
        let length = u32::from_le_bytes(length.try_into().map_err(|_| NoiseError::Frame)?);
        let length = usize::try_from(length).map_err(|_| NoiseError::TooLarge)?;
        if length > MAX_FRAME_BYTES {
            return Err(NoiseError::TooLarge);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(length));
        let (part, tail) = content
            .split_at_checked(length.min(FRAME_CELL_CAPACITY))
            .ok_or(NoiseError::Frame)?;
        bytes.extend_from_slice(part);
        self.assembling = Some(Assembling {
            bytes,
            length,
            cells: 1,
        });
        self.completed(tail)
    }

    fn more(&mut self, content: &[u8]) -> Result<Option<Vec<u8>>, NoiseError> {
        let assembling = self.assembling.as_mut().ok_or(NoiseError::Frame)?;
        let missing = assembling
            .length
            .checked_sub(assembling.bytes.len())
            .ok_or(NoiseError::Frame)?;
        let (part, tail) = content
            .split_at_checked(missing.min(MORE_CELL_CAPACITY))
            .ok_or(NoiseError::Frame)?;
        assembling.bytes.extend_from_slice(part);
        assembling.cells = assembling
            .cells
            .checked_add(1)
            .ok_or(NoiseError::Exhausted)?;
        self.completed(tail)
    }

    /// The frame being assembled, once its last cell arrived; `tail` is the
    /// rest of the cell just opened, which must be zeros after a frame's end.
    fn completed(&mut self, tail: &[u8]) -> Result<Option<Vec<u8>>, NoiseError> {
        let Some(assembling) = self
            .assembling
            .take_if(|frame| frame.bytes.len() == frame.length)
        else {
            return Ok(None);
        };
        if !all_zero(tail) {
            return Err(NoiseError::Frame);
        }
        if let Ending::Closing { before } = self.ending {
            let unpadded = before
                .checked_add(assembling.cells)
                .ok_or(NoiseError::Exhausted)?;
            if padding::bucket(unpadded, FLOOR_CELLS).get() != self.cells {
                return Err(NoiseError::Frame);
            }
            self.ending = Ending::Closed;
        }
        // The frame was allocated at its full length, so moving it out
        // leaves no copy behind.
        let mut bytes = assembling.bytes;
        Ok(Some(std::mem::take(&mut *bytes)))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Sender;
    use super::*;

    #[test]
    fn invalid_cell_discards_partial_frame_and_permanently_closes() {
        let mut sender = Sender::new(&[7; 32]);
        let mut receiver = Receiver::new(&[7; 32]);
        let sealed = sender.seal(&vec![42; FRAME_CELL_CAPACITY + 1]).unwrap();
        let (first, rest) = sealed.split_at(CELL_BYTES);
        assert_eq!(receiver.open(first), Ok(None));
        assert!(receiver.assembling.is_some());
        assert_eq!(receiver.open(&[]), Err(NoiseError::Frame));
        assert!(receiver.assembling.is_none());
        assert!(matches!(receiver.ending, Ending::Closed));
        assert_eq!(receiver.open(rest), Err(NoiseError::Frame));
    }

    #[test]
    fn exhausted_cell_counter_refuses_authenticated_cell_and_closes() {
        let mut sender = Sender::new(&[7; 32]);
        let mut receiver = Receiver::new(&[7; 32]);
        // Exercise the accounting bound independently of nonce exhaustion.
        receiver.cells = u64::MAX;
        let sealed = sender.seal(b"last").unwrap();
        assert_eq!(receiver.open(&sealed), Err(NoiseError::Exhausted));
        assert_eq!(receiver.open(&sealed), Err(NoiseError::Frame));
    }

    #[test]
    fn overflowing_filler_is_refused_and_closes_the_receiver() {
        for (before, remaining) in [(u64::MAX - 2, 1), (u64::MAX - 1, u32::MAX)] {
            let mut sender = Sender::new(&[7; 32]);
            let mut receiver = Receiver::new(&[7; 32]);
            // Reach the counter boundary without sending 2^64 cells. The
            // cell still goes through real encryption and authentication.
            sender.cells = before;
            sender.cipher.counter = before;
            receiver.cells = before;
            receiver.cipher.counter = before;
            let mut sealed = Vec::new();
            sender.seal_filler(remaining, &mut sealed).unwrap();
            assert_eq!(receiver.open(&sealed), Err(NoiseError::Exhausted));
            assert_eq!(receiver.open(&sealed), Err(NoiseError::Frame));
        }
    }
}
