//! Bounded pieces of a large authenticated Data frame. Partial receipts prove
//! transport progress only; the final receipt follows durable payload ingestion.
use super::{FrameError, Payload, PeerFrame};
use borsh::{BorshDeserialize, BorshSerialize};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

const CHUNK: usize = 4096;

#[derive(BorshSerialize, BorshDeserialize)]
pub enum Fragment {
    More(Full),
    Last(Tail),
}

pub struct Full(Zeroizing<Vec<u8>>);
pub struct Tail(Zeroizing<Vec<u8>>);

fn read_chunk(reader: &mut impl Read, full: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let length = usize::try_from(u32::deserialize_reader(reader)?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid fragment length"))?;
    if length == 0 || length > CHUNK || (full && length != CHUNK) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid fragment length",
        ));
    }
    let mut bytes = Zeroizing::new(vec![0; length]);
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}
impl BorshSerialize for Full {
    fn serialize<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        self.0.as_slice().serialize(writer)
    }
}
impl BorshSerialize for Tail {
    fn serialize<W: Write>(&self, writer: &mut W) -> io::Result<()> {
        self.0.as_slice().serialize(writer)
    }
}
impl BorshDeserialize for Full {
    fn deserialize_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        read_chunk(reader, true).map(Self)
    }
}
impl BorshDeserialize for Tail {
    fn deserialize_reader<R: Read>(reader: &mut R) -> io::Result<Self> {
        read_chunk(reader, false).map(Self)
    }
}
impl Fragment {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::More(Full(bytes)) | Self::Last(Tail(bytes)) => bytes,
        }
    }
}

/// Always holds at least one unsent byte. Only `next` advances its position.
pub(crate) struct Fragments {
    bytes: Zeroizing<Vec<u8>>,
    offset: usize,
}
impl Fragments {
    pub(crate) fn large(bytes: Zeroizing<Vec<u8>>) -> Option<Self> {
        (bytes.len() > CHUNK).then_some(Self { bytes, offset: 0 })
    }
    pub(crate) fn next(mut self) -> (Fragment, Option<Self>) {
        // Exactly one chunk's capacity, so the copy never reallocates and
        // leaves no unwiped piece behind.
        let mut bytes = Zeroizing::new(Vec::with_capacity(CHUNK));
        bytes.extend(self.bytes.iter().skip(self.offset).take(CHUNK));
        self.offset = self.offset.saturating_add(bytes.len());
        if self.offset >= self.bytes.len() {
            (Fragment::Last(Tail(bytes)), None)
        } else {
            (Fragment::More(Full(bytes)), Some(self))
        }
    }
}

#[derive(Default)]
pub(crate) enum Assembly {
    #[default]
    Idle,
    Receiving(Zeroizing<Vec<u8>>),
}
impl Assembly {
    pub(crate) fn idle(&self) -> Result<(), FrameError> {
        match self {
            Self::Idle => Ok(()),
            Self::Receiving(_) => Err(FrameError),
        }
    }
    /// Add `piece`. Only a full piece starts an assembly, and the last
    /// piece ends it with the payload; a refused piece leaves the assembly
    /// idle, and the channel ends.
    pub(crate) fn push(&mut self, piece: &Fragment) -> Result<Option<Payload>, FrameError> {
        let mut bytes = match (std::mem::take(self), piece) {
            (Self::Idle, Fragment::Last(_)) => return Err(FrameError),
            (Self::Idle, Fragment::More(_)) => Zeroizing::new(Vec::new()),
            (Self::Receiving(bytes), _) => bytes,
        };
        let length = bytes
            .len()
            .checked_add(piece.bytes().len())
            .ok_or(FrameError)?;
        if length > vor_crypto::noise::MAX_FRAME_BYTES {
            return Err(FrameError);
        }
        bytes.extend_from_slice(piece.bytes());
        match piece {
            Fragment::More(_) => {
                *self = Self::Receiving(bytes);
                Ok(None)
            }
            Fragment::Last(_) => {
                let PeerFrame::Data(payload) = PeerFrame::decode(&bytes)? else {
                    return Err(FrameError);
                };
                Ok(Some(payload))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fragment_lengths_are_checked_before_allocation() {
        for length in [0u32, 4097, u32::MAX] {
            assert!(Tail::deserialize_reader(&mut &length.to_le_bytes()[..]).is_err());
        }
        assert!(Full::deserialize_reader(&mut &1u32.to_le_bytes()[..]).is_err());
    }
    #[test]
    fn a_tail_cannot_start_an_assembly() {
        assert!(Assembly::default()
            .push(&Fragment::Last(Tail(Zeroizing::new(vec![1]))))
            .is_err());
    }
    #[test]
    fn partial_assembly_is_bounded_and_cannot_accept_another_frame() {
        let mut assembly = Assembly::default();
        let piece = Fragment::More(Full(Zeroizing::new(vec![0; CHUNK])));
        for _ in 0..vor_crypto::noise::MAX_FRAME_BYTES / CHUNK {
            assert!(assembly.push(&piece).unwrap().is_none());
            assert!(assembly.idle().is_err());
        }
        assert!(assembly.push(&piece).is_err());
    }
}
