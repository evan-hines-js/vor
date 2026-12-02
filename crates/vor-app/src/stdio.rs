//! Local integration transport. The caller owns the process and its private pipes.
//! Vault passwords travel over stdin, never command-line arguments. No listener is opened.
//!
//! Frames carry secrets both ways, so each one lives in a single buffer that
//! is wiped once it is decoded: requests are read into one buffer allocated
//! once and never grown, and each reply is encoded into a buffer of exactly
//! its size, written whole, and wiped before the newline that ends it.
//! Neither side goes through the standard streams' own buffers, which keep
//! what passed through them.
use crate::{refusal, Request};
use serde::Serialize;
use std::io::{self, Read, Write};
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Response<R> {
    Success { value: R },
    Error { error: String },
}

/// Includes the terminating newline. Oversized/incomplete frames terminate the session.
const MAX_FRAME: usize = 1024 * 1024;

fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid API frame")
}

/// Requests read into one buffer of `MAX_FRAME + 1` bytes: a frame is
/// handed out in place, and wiped once it is decoded.
struct Frames<R> {
    input: R,
    buffer: Zeroizing<Vec<u8>>,
    /// How many bytes of `buffer` hold input not yet answered.
    filled: usize,
    /// The length of the frame handed out last, newline included.
    handed: usize,
}

impl<R: Read> Frames<R> {
    fn new(input: R) -> Self {
        Self {
            input,
            buffer: Zeroizing::new(vec![0; MAX_FRAME + 1]),
            filled: 0,
            handed: 0,
        }
    }

    /// The next whole frame, newline included, or `None` at the end of
    /// input between frames.
    fn next(&mut self) -> io::Result<Option<&[u8]>> {
        self.forget_handed();
        let end = loop {
            if let Some(at) = self.buffer[..self.filled].iter().position(|b| *b == b'\n') {
                break at + 1;
            }
            if self.filled == self.buffer.len() {
                return Err(invalid_frame());
            }
            match self.input.read(&mut self.buffer[self.filled..]) {
                Ok(0) if self.filled == 0 => return Ok(None),
                Ok(0) => return Err(invalid_frame()),
                Ok(read) => self.filled += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        };
        if end > MAX_FRAME {
            return Err(invalid_frame());
        }
        self.handed = end;
        Ok(Some(&self.buffer[..end]))
    }

    /// Move what followed the last frame to the front, and wipe the rest.
    fn forget_handed(&mut self) {
        self.buffer.copy_within(self.handed..self.filled, 0);
        let rest = self.filled - self.handed;
        self.buffer[rest..self.filled].zeroize();
        self.filled = rest;
        self.handed = 0;
    }
}

/// One frame of the integration API: a request, refused by what was wrong
/// with it, without its text.
///
/// # Errors
/// Returns a refusal message without request text when decoding fails.
pub fn request(frame: &[u8]) -> Result<Request, String> {
    refusal::decode(frame).map_err(|refusal| refusal.without_input())
}

/// Serve ordered JSON-lines frames with one response per complete frame.
/// `decode` reads each frame, which is wiped before `answer` runs what it
/// decoded to: for the integration API a [`request`] to the same host the
/// desktop uses, whose read-only clients' host refuses every change.
///
/// # Errors
/// Returns an error for oversized or incomplete frames, input/output failure,
/// or response serialization failure. Decode and handler refusals are sent
/// as error responses and do not themselves end the session.
pub fn serve<C, R: Serialize>(
    mut decode: impl FnMut(&[u8]) -> Result<C, String>,
    mut answer: impl FnMut(C) -> Result<R, String>,
    input: impl Read,
    mut output: impl Write,
) -> io::Result<()> {
    let mut frames = Frames::new(input);
    while let Some(frame) = frames.next()? {
        let decoded = decode(frame);
        // The frame lives on only in what it decoded to.
        frames.forget_handed();
        let reply = match decoded.and_then(&mut answer) {
            Ok(value) => Response::Success { value },
            Err(error) => Response::Error { error },
        };
        let line = crate::values::exact_json(&reply, 0).map_err(io::Error::other)?;
        drop(reply);
        output.write_all(&line)?;
        output.flush()?;
        // The reply is done when its newline arrives: everything that held
        // it is wiped first, so a client that has the whole reply finds no
        // copy of it here.
        drop(line);
        vor_fs::memory::scrub_stack();
        output.write_all(b"\n")?;
        output.flush()?;
    }
    Ok(())
}

/// This process's standard input and output, read and written directly
/// rather than through the standard streams' buffers.
///
/// # Errors
/// Returns an error if either standard-stream handle cannot be duplicated.
pub fn unbuffered() -> io::Result<(std::fs::File, std::fs::File)> {
    #[cfg(unix)]
    use std::os::fd::AsFd as AsRaw;
    #[cfg(windows)]
    use std::os::windows::io::AsHandle as AsRaw;
    #[cfg(unix)]
    let own = |stream: &dyn AsRaw| stream.as_fd().try_clone_to_owned();
    #[cfg(windows)]
    let own = |stream: &dyn AsRaw| stream.as_handle().try_clone_to_owned();
    Ok((
        std::fs::File::from(own(&io::stdin())?),
        std::fs::File::from(own(&io::stdout())?),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Input that hands out at most `step` bytes per read.
    struct Trickle<'a> {
        bytes: &'a [u8],
        step: usize,
    }
    impl Read for Trickle<'_> {
        fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
            let count = self.step.min(into.len()).min(self.bytes.len());
            into[..count].copy_from_slice(&self.bytes[..count]);
            self.bytes = &self.bytes[count..];
            Ok(count)
        }
    }

    fn frames(bytes: &[u8], step: usize) -> io::Result<Vec<Vec<u8>>> {
        let mut frames = Frames::new(Trickle { bytes, step });
        let mut all = Vec::new();
        while let Some(frame) = frames.next()? {
            all.push(frame.to_vec());
        }
        Ok(all)
    }

    #[test]
    fn frames_split_at_newlines_however_the_input_arrives() {
        for step in [1, 3, 64, MAX_FRAME + 1] {
            assert_eq!(
                frames(b"{\"a\":1}\n{}\n\n", step).unwrap(),
                [b"{\"a\":1}\n".to_vec(), b"{}\n".to_vec(), b"\n".to_vec()],
                "{step}"
            );
        }
    }

    #[test]
    fn an_answered_frame_is_wiped_from_the_buffer() {
        let mut frames = Frames::new(Trickle {
            bytes: b"secret-one\nnext\n",
            step: MAX_FRAME,
        });
        assert_eq!(frames.next().unwrap(), Some(&b"secret-one\n"[..]));
        assert_eq!(frames.next().unwrap(), Some(&b"next\n"[..]));
        assert!(frames.next().unwrap().is_none());
        assert!(frames.buffer.iter().all(|byte| *byte == 0));
        assert_eq!(frames.buffer.capacity(), MAX_FRAME + 1);
    }

    #[test]
    fn an_oversized_or_unfinished_frame_ends_the_session() {
        let mut longest = vec![b'x'; MAX_FRAME - 1];
        longest.push(b'\n');
        assert_eq!(frames(&longest, 4096).unwrap().len(), 1);
        let mut over = vec![b'x'; MAX_FRAME];
        over.push(b'\n');
        assert!(frames(&over, 4096).is_err());
        assert!(frames(&vec![b'x'; MAX_FRAME + 8], 4096).is_err());
        assert!(frames(b"{}\n{", 4096).is_err());
    }
}
