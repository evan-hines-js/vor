use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

use crate::{Progress, StallRule, Stalled, TransportError};

/// A stream from a caller that has proven nothing yet. Its connection reads
/// one first message of exactly
/// [`FIRST_MESSAGE_BYTES`](vor_crypto::noise::FIRST_MESSAGE_BYTES)
/// and nothing more, and its first message must arrive within one window
/// from the moment the stream arrived, time spent queued included.
#[derive(Debug)]
pub struct Arrival {
    stream: TransportStream,
    admit: oneshot::Sender<()>,
    arrived: Instant,
}

impl Arrival {
    /// A stream arriving now, whose connection reads further frames only
    /// once `admit` fires.
    pub(crate) fn new(stream: TransportStream, admit: oneshot::Sender<()>) -> Self {
        Self {
            stream,
            admit,
            arrived: Instant::now(),
        }
    }

    /// The caller's first message, within one window of `rule` from the
    /// stream's arrival. A stream that waited out its window is dropped
    /// unread, and its connection closes.
    ///
    /// # Errors
    /// Returns outer `Stalled` if the arrival window expires, or inner
    /// `TransportError::Closed` if the connection ends before delivering a frame.
    pub async fn first_message(
        self,
        rule: StallRule,
    ) -> Result<Result<(Vec<u8>, Unadmitted), TransportError>, Stalled> {
        let Self {
            mut stream,
            admit,
            arrived,
        } = self;
        let first = rule.within_one_window_from(arrived, stream.recv()).await?;
        Ok(first.map(|first| (first, Unadmitted { stream, admit })))
    }
}

/// A caller's stream after its first message, before the application admits
/// the caller. It carries nothing until then.
#[derive(Debug)]
pub struct Unadmitted {
    stream: TransportStream,
    admit: oneshot::Sender<()>,
}

impl Unadmitted {
    /// When bytes last moved over this connection, in either direction.
    #[must_use]
    pub fn progress(&self) -> Progress {
        self.stream.progress()
    }

    /// Admit the caller: from now on its stream carries cells both ways. Dropping it instead closes the connection.
    #[must_use]
    pub fn admit(self) -> TransportStream {
        let _ = self.admit.send(());
        self.stream
    }
}

/// Bidirectional frame stream over a byte connection. Device authentication
/// is performed by the application protocol; transport acceptance carries no
/// claimed peer identity.
#[derive(Debug)]
pub struct TransportStream {
    pub(crate) sender: TransportSender,
    pub(crate) receiver: TransportReceiver,
}

impl TransportStream {
    /// Submit a complete frame and wait until it is written and flushed.
    /// This is not an acknowledgement by the peer. Concurrent-safe via `&self`.
    /// Wait until the adapter accepts and flushes the complete frame.
    ///
    /// # Errors
    /// Returns `Closed` if the adapter stops before accepting or flushing the frame.
    pub async fn send(&self, frame: Vec<u8>) -> Result<(), TransportError> {
        self.sender.send(frame).await
    }

    /// Receive the next frame from the remote peer. Requires `&mut self`.
    ///
    /// # Errors
    /// Returns `Closed` when the adapter has ended and no queued frame remains.
    pub async fn recv(&mut self) -> Result<Vec<u8>, TransportError> {
        self.receiver.recv().await
    }

    /// When bytes last moved over this connection, in either direction. The
    /// stall rule reads this to tell a slow connection from a dead one.
    #[must_use]
    pub fn progress(&self) -> Progress {
        self.receiver.progress.clone()
    }

    /// Split into independent send/receive halves so a task can hold
    /// the receiver while another holds the sender.
    #[must_use]
    pub fn split(self) -> (TransportSender, TransportReceiver) {
        (self.sender, self.receiver)
    }
}

#[derive(Clone, Debug)]
pub struct TransportSender {
    inner: mpsc::Sender<PendingFrame>,
}

pub(crate) struct PendingFrame {
    pub bytes: Vec<u8>,
    pub flushed: tokio::sync::oneshot::Sender<()>,
}

impl TransportSender {
    /// The byte adapter records its own partial writes as progress.
    pub(crate) fn from_framed(inner: mpsc::Sender<PendingFrame>) -> Self {
        Self { inner }
    }

    /// Wait until the adapter accepts and flushes the complete frame.
    ///
    /// # Errors
    /// Returns `Closed` if the adapter stops before accepting or flushing the frame.
    pub async fn send(&self, frame: Vec<u8>) -> Result<(), TransportError> {
        let (flushed, receipt) = tokio::sync::oneshot::channel();
        self.inner
            .send(PendingFrame {
                bytes: frame,
                flushed,
            })
            .await
            .map_err(|_| TransportError::Closed)?;
        receipt.await.map_err(|_| TransportError::Closed)
    }
}

#[derive(Debug)]
pub struct TransportReceiver {
    inner: mpsc::Receiver<Vec<u8>>,
    progress: Progress,
}

impl TransportReceiver {
    pub(crate) fn from_inner(inner: mpsc::Receiver<Vec<u8>>, progress: Progress) -> Self {
        Self { inner, progress }
    }

    /// Taking a frame is progress too: a stream that waited for a handler
    /// starts its stall window when the handler reads it.
    ///
    /// # Errors
    /// Returns `Closed` when the adapter has ended and no queued frame remains.
    pub async fn recv(&mut self) -> Result<Vec<u8>, TransportError> {
        let frame = self.inner.recv().await.ok_or(TransportError::Closed)?;
        self.progress.moved();
        Ok(frame)
    }
}
