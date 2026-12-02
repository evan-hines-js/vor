//! Shared message framing for byte-oriented Tor and TCP streams. Every
//! message on a sync connection has a size fixed by where it falls, so no
//! length crosses the wire: a caller's first message is
//! [`FIRST_MESSAGE_BYTES`], the responder's reply [`REPLY_BYTES`], and every
//! message after them one channel cell of [`CELL_BYTES`]. Wraps a
//! half-split byte stream into a `TransportStream` with one task owning both
//! halves. A terminal error or channel closure cancels both directions and
//! releases the underlying connection.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::stream::{Arrival, PendingFrame, TransportReceiver, TransportSender, TransportStream};
use crate::STREAM_CHANNEL_DEPTH;
use vor_crypto::noise::{CELL_BYTES, FIRST_MESSAGE_BYTES, MAX_SEALED_BYTES, REPLY_BYTES};

/// Frame a byte stream this device dialed, as vault sync runs over one.
#[must_use]
pub fn framed(stream: crate::egress::OutboundStream) -> TransportStream {
    let (read, write) = tokio::io::split(stream);
    wrap_dialed(read, write)
}

/// Frame a byte stream a caller opened to a hosted service. Every adapter
/// hands its arriving sync streams over through this one function.
#[must_use]
pub fn arriving(stream: crate::egress::OutboundStream) -> Arrival {
    let (read, write) = tokio::io::split(stream);
    wrap_arriving(read, write)
}

/// Wrap byte IO this device dialed: the connection reads the responder's
/// reply of [`REPLY_BYTES`], then cells. One task owns both IO halves. Each
/// half lives on after the other is dropped, so a side can finish sending
/// and still read the reply, or finish reading and still reply. Dropping
/// both, the peer ending, a message arriving for a dropped receiver, or any
/// read or write error retires the entire connection, including a direction
/// that is idle or blocked by backpressure.
pub fn wrap_dialed<R, W>(read_half: R, write_half: W) -> TransportStream
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    wrap(read_half, write_half, Reading::Dialed)
}

/// Wrap byte IO from a caller not yet admitted: the connection reads one
/// first message of exactly [`FIRST_MESSAGE_BYTES`], then nothing until the
/// caller is admitted, when it reads cells. The arrival dropped before
/// admission retires the connection.
pub(crate) fn wrap_arriving<R, W>(read_half: R, write_half: W) -> Arrival
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    let (admit, admitted) = oneshot::channel();
    Arrival::new(
        wrap(read_half, write_half, Reading::Unproven(admitted)),
        admit,
    )
}

/// Where a connection's reading starts.
enum Reading {
    /// The responder's reply, then cells.
    Dialed,
    /// One first message, then cells once this fires.
    Unproven(oneshot::Receiver<()>),
}

/// Whether `length` is a message this side may write: a first message, a
/// reply, or a whole number of cells no longer than the largest sealed
/// frame.
fn writable(length: usize) -> bool {
    length == FIRST_MESSAGE_BYTES
        || length == REPLY_BYTES
        || (length > 0 && length.is_multiple_of(CELL_BYTES) && length <= MAX_SEALED_BYTES)
}

/// The next message of exactly `length` bytes, or `None` once the
/// connection ends.
async fn read_message<R: AsyncRead + Unpin>(read_half: &mut R, length: usize) -> Option<Vec<u8>> {
    let mut message = vec![0u8; length];
    read_half.read_exact(&mut message).await.ok()?;
    Some(message)
}

fn wrap<R, W>(read_half: R, write_half: W, reading: Reading) -> TransportStream
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    // Every partial read and write is progress for the stall rule, so a
    // message still crossing a slow link keeps its connection alive.
    let progress = crate::Progress::new();
    let mut read_half = crate::Watched::new(read_half, progress.clone());
    let mut write_half = crate::Watched::new(write_half, progress.clone());
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<PendingFrame>(STREAM_CHANNEL_DEPTH);
    let (inbound_tx, inbound_rx) = mpsc::channel::<Vec<u8>>(STREAM_CHANNEL_DEPTH);
    let receiver_alive = inbound_tx.clone();

    tokio::spawn(async move {
        let write = async {
            while let Some(PendingFrame {
                bytes: message,
                flushed,
            }) = outbound_rx.recv().await
            {
                if !writable(message.len()) {
                    return;
                }
                // One message leaves as one write; write_all still handles
                // partial writes.
                if write_half.write_all(&message).await.is_err()
                    || write_half.flush().await.is_err()
                {
                    return;
                }
                drop(message);
                // A short-lived handler may drop its stream as soon as send
                // returns. Only acknowledge after the whole message is flushed.
                let _ = flushed.send(());
            }
            // Every sender is gone: the connection lasts while the receiver does.
            receiver_alive.closed().await;
        };
        let read = async {
            match reading {
                Reading::Dialed => {
                    let Some(reply) = read_message(&mut read_half, REPLY_BYTES).await else {
                        return;
                    };
                    if inbound_tx.send(reply).await.is_err() {
                        return;
                    }
                }
                Reading::Unproven(admitted) => {
                    let Some(first) = read_message(&mut read_half, FIRST_MESSAGE_BYTES).await
                    else {
                        return;
                    };
                    if inbound_tx.send(first).await.is_err() || admitted.await.is_err() {
                        return;
                    }
                }
            }
            while let Some(cell) = read_message(&mut read_half, CELL_BYTES).await {
                if inbound_tx.send(cell).await.is_err() {
                    return;
                }
            }
        };
        // These futures live for the whole connection: a partial read/write is
        // only cancelled when the connection is permanently retired.
        tokio::select! {
            biased;
            () = write => {},
            () = read => {},
        }
    });

    TransportStream {
        sender: TransportSender::from_framed(outbound_tx),
        receiver: TransportReceiver::from_inner(inbound_rx, progress),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use std::{
        collections::VecDeque,
        io::Cursor,
        pin::Pin,
        task::{Context, Poll},
    };

    enum ReadStep {
        Bytes(Cursor<Vec<u8>>),
        DataLoss,
    }

    struct MessageWriter(mpsc::UnboundedSender<Vec<u8>>);

    impl AsyncWrite for MessageWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            // Every successful write is a separate unit on the wire.
            self.0.send(bytes.to_vec()).unwrap();
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn cells(count: usize, byte: u8) -> Vec<u8> {
        vec![byte; count * CELL_BYTES]
    }

    /// A message crosses as exactly its bytes, in one write: no length or
    /// other header is added.
    #[tokio::test(start_paused = true)]
    async fn a_message_leaves_as_one_write_of_exactly_its_bytes() {
        let (messages, mut received) = mpsc::unbounded_channel();
        let (_remote, reader) = tokio::io::duplex(16);
        let stream = wrap_dialed(reader, MessageWriter(messages));
        stream.send(cells(3, 4)).await.unwrap();
        let mut submissions = Vec::new();
        while let Ok(message) = received.try_recv() {
            submissions.push(message);
        }
        assert_eq!(submissions, vec![cells(3, 4)]);
    }

    /// One message crossing a slow link byte run by byte run is a moving
    /// connection, however long the whole message takes.
    #[tokio::test(start_paused = true)]
    async fn a_frame_slower_than_the_stall_window_arrives_while_its_bytes_move() {
        let (local, mut remote) = tokio::io::duplex(64);
        let (read, write) = tokio::io::split(local);
        let mut stream = wrap_dialed(read, write);
        let rule = crate::StallRule::new(Duration::from_secs(10));
        let wire = vec![7u8; REPLY_BYTES];
        let trickle = async {
            for run in wire.chunks(64) {
                remote.write_all(run).await.unwrap();
                tokio::time::sleep(Duration::from_secs(9)).await;
            }
        };
        let started = tokio::time::Instant::now();
        let progress = stream.progress();
        let (frame, ()) = tokio::join!(rule.guard(&progress, stream.recv()), trickle);
        assert!(
            frame == Ok(Ok(vec![7; REPLY_BYTES])),
            "the slow reply did not arrive whole"
        );
        assert!(started.elapsed() > Duration::from_secs(500));
    }

    /// Outbound bytes accepted by a slow peer are progress too; only a whole
    /// window with nothing moving either way is a stall.
    #[tokio::test(start_paused = true)]
    async fn a_send_slower_than_the_stall_window_finishes_while_its_bytes_move() {
        let (local, mut remote) = tokio::io::duplex(64);
        let (read, write) = tokio::io::split(local);
        let stream = wrap_dialed(read, write);
        let rule = crate::StallRule::new(Duration::from_secs(10));
        let drain = async {
            let mut run = [0u8; 64];
            let mut total = 0;
            while total < 2 * CELL_BYTES {
                tokio::time::sleep(Duration::from_secs(9)).await;
                total += remote.read(&mut run).await.unwrap();
            }
        };
        let progress = stream.progress();
        let (sent, ()) = tokio::join!(rule.guard(&progress, stream.send(cells(2, 7))), drain);
        assert_eq!(sent, Ok(Ok(())));
        let mut stream = stream;
        assert_eq!(
            rule.guard(&progress, stream.recv()).await,
            Err(crate::Stalled)
        );
        assert_eq!(progress.last().elapsed(), Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn successful_send_survives_immediate_stream_drop() {
        let (local, mut remote) = tokio::io::duplex(1);
        let (read, write) = tokio::io::split(local);
        let stream = wrap_dialed(read, write);
        let send = async move {
            stream.send(cells(1, 5)).await.unwrap();
            drop(stream);
        };
        let receive = async {
            let mut cell = vec![0; CELL_BYTES];
            remote.read_exact(&mut cell).await.unwrap();
            assert_eq!(cell, cells(1, 5));
        };
        tokio::join!(send, receive);
    }

    struct ScriptedRead(VecDeque<ReadStep>);
    impl AsyncRead for ScriptedRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            loop {
                match self.0.front_mut() {
                    Some(ReadStep::Bytes(bytes))
                        if bytes.position() < bytes.get_ref().len() as u64 =>
                    {
                        return Pin::new(bytes).poll_read(cx, buf);
                    }
                    Some(ReadStep::Bytes(_)) => {
                        self.0.pop_front();
                    }
                    Some(ReadStep::DataLoss) => {
                        self.0.pop_front();
                        return Poll::Ready(Err(std::io::Error::other(
                            "simulated transport data loss",
                        )));
                    }
                    None => return Poll::Ready(Ok(())),
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn data_loss_at_every_frame_boundary_never_delivers_partial_or_later_data() {
        let encoded = vec![9u8; REPLY_BYTES];
        for cut in (0..encoded.len()).step_by(97).chain([encoded.len() - 1]) {
            let reader = ScriptedRead(VecDeque::from([
                ReadStep::Bytes(Cursor::new(encoded[..cut].to_vec())),
                ReadStep::DataLoss,
                // Even an adapter that offers more bytes after an error cannot
                // splice them into the incomplete message or resume this stream.
                ReadStep::Bytes(Cursor::new(encoded.clone())),
            ]));
            let mut stream = wrap_dialed(reader, tokio::io::sink());
            assert_eq!(
                stream.recv().await,
                Err(crate::TransportError::Closed),
                "cut {cut}"
            );
            assert_eq!(
                stream.send(cells(1, 1)).await,
                Err(crate::TransportError::Closed)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_connection_closes_idle_reader_and_writer() {
        let (local, mut remote) = tokio::io::duplex(32);
        let (read, write) = tokio::io::split(local);
        let stream = wrap_dialed(read, write);
        drop(stream);
        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_secs(1), remote.read(&mut byte))
            .await
            .expect("dropping the connection must release both IO halves");
        assert_eq!(read.unwrap(), 0);
    }

    /// A side that has sent its last message drops its sender and still
    /// reads the peer's reply on the same connection.
    #[tokio::test(start_paused = true)]
    async fn a_finished_sending_half_still_receives_the_reply() {
        let (local, mut remote) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(local);
        let (sender, mut receiver) = wrap_dialed(read, write).split();
        sender.send(cells(1, 1)).await.unwrap();
        drop(sender);
        let mut request = vec![0; CELL_BYTES];
        remote.read_exact(&mut request).await.unwrap();
        assert_eq!(request, cells(1, 1));
        remote.write_all(&vec![2; REPLY_BYTES]).await.unwrap();
        assert_eq!(receiver.recv().await, Ok(vec![2; REPLY_BYTES]));
        drop(receiver);
        let mut byte = [0];
        let end = tokio::time::timeout(Duration::from_secs(1), remote.read(&mut byte))
            .await
            .expect("dropping the receiver too must release the connection");
        assert_eq!(end.unwrap(), 0);
    }

    /// A side that has read the peer's last message drops its receiver and
    /// still sends its reply on the same connection.
    #[tokio::test(start_paused = true)]
    async fn a_finished_receiving_half_still_sends_the_reply() {
        let (local, mut remote) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(local);
        let (sender, mut receiver) = wrap_dialed(read, write).split();
        remote.write_all(&vec![2; REPLY_BYTES]).await.unwrap();
        assert_eq!(receiver.recv().await, Ok(vec![2; REPLY_BYTES]));
        drop(receiver);
        assert_eq!(sender.send(cells(1, 3)).await, Ok(()));
        drop(sender);
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), remote.read_to_end(&mut reply))
            .await
            .expect("dropping the sender too must release the connection")
            .unwrap();
        assert_eq!(reply, cells(1, 3));
    }

    /// The reply, then cells, are read exactly: after the reply each cell
    /// arrives on its own.
    #[tokio::test(start_paused = true)]
    async fn a_dialed_stream_reads_the_reply_then_one_cell_at_a_time() {
        let (local, mut remote) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(local);
        let mut stream = wrap_dialed(read, write);
        let mut wire = vec![1; REPLY_BYTES];
        wire.extend(cells(1, 2));
        wire.extend(cells(1, 3));
        remote.write_all(&wire).await.unwrap();
        assert_eq!(stream.recv().await, Ok(vec![1; REPLY_BYTES]));
        assert_eq!(stream.recv().await, Ok(cells(1, 2)));
        assert_eq!(stream.recv().await, Ok(cells(1, 3)));
    }

    /// A connection that ends inside a message delivers nothing of it and
    /// retires the idle writer too.
    #[tokio::test(start_paused = true)]
    async fn a_cut_inbound_message_closes_outbound_without_another_write() {
        let (local, mut remote) = tokio::io::duplex(32 * 1024);
        let (read, write) = tokio::io::split(local);
        let stream = wrap_dialed(read, write);
        let (sender, mut receiver) = stream.split();
        remote.write_all(&vec![1; REPLY_BYTES - 1]).await.unwrap();
        drop(remote);
        assert_eq!(receiver.recv().await, Err(crate::TransportError::Closed));
        assert_eq!(
            sender.send(cells(1, 1)).await,
            Err(crate::TransportError::Closed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_both_halves_cancels_a_backpressured_write() {
        let (local, mut remote) = tokio::io::duplex(1);
        let (read, write) = tokio::io::split(local);
        let (sender, receiver) = wrap_dialed(read, write).split();
        let pending = tokio::spawn(async move { sender.send(cells(1, 7)).await });
        // Reading one byte proves the writer started and cannot finish in
        // this one-byte buffer before we drop the receive half.
        let mut byte = [0];
        remote.read_exact(&mut byte).await.unwrap();
        drop(receiver);
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        let mut remainder = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), remote.read_to_end(&mut remainder))
            .await
            .expect("dropping both halves must cancel the pending write")
            .unwrap();
    }

    /// A peer that keeps sending cells while the handler never reads them
    /// stalls once the channel's depth of cells and the byte link are full.
    #[tokio::test(start_paused = true)]
    async fn unread_inbound_cells_apply_backpressure_within_the_channel_depth() {
        const LINK: usize = 64 * 1024;
        let (local, remote) = tokio::io::duplex(LINK);
        let (read, write) = tokio::io::split(local);
        let _unread = wrap_dialed(read, write);
        let (_, mut remote_write) = tokio::io::split(remote);
        remote_write.write_all(&vec![0; REPLY_BYTES]).await.unwrap();
        let cell = cells(1, 0);
        let mut written = REPLY_BYTES;
        while tokio::time::timeout(Duration::from_secs(1), remote_write.write_all(&cell))
            .await
            .is_ok()
        {
            written += CELL_BYTES;
            assert!(
                written <= LINK + REPLY_BYTES + (STREAM_CHANNEL_DEPTH + 2) * CELL_BYTES,
                "accepted {written} unread bytes without backpressure"
            );
        }
    }

    /// Only a first message, a reply, or whole cells up to the largest
    /// sealed frame are written; anything else retires the connection
    /// unwritten.
    #[tokio::test(start_paused = true)]
    async fn a_message_of_no_wire_size_is_never_written() {
        for length in [1, CELL_BYTES + 1, MAX_SEALED_BYTES + CELL_BYTES] {
            let (local, mut remote) = tokio::io::duplex(32);
            let (read, write) = tokio::io::split(local);
            let mut stream = wrap_dialed(read, write);
            assert_eq!(
                stream.send(vec![0; length]).await,
                Err(crate::TransportError::Closed),
                "{length} bytes"
            );
            assert_eq!(stream.recv().await, Err(crate::TransportError::Closed));
            let mut byte = [0];
            assert_eq!(remote.read(&mut byte).await.unwrap(), 0);
        }
    }

    /// A caller not yet admitted is read exactly one first message: the
    /// bytes after it wait unread until admission.
    #[tokio::test(start_paused = true)]
    async fn an_unproven_caller_is_read_exactly_one_first_message() {
        let (local, mut remote) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(local);
        let arrival = wrap_arriving(read, write);
        let mut wire = vec![7; FIRST_MESSAGE_BYTES];
        wire.extend(cells(1, 8));
        remote.write_all(&wire).await.unwrap();
        let rule = crate::StallRule::new(Duration::from_secs(10));
        let (first, unadmitted) = arrival.first_message(rule).await.unwrap().unwrap();
        assert_eq!(first, vec![7; FIRST_MESSAGE_BYTES]);
        let mut stream = unadmitted.admit();
        assert_eq!(stream.recv().await, Ok(cells(1, 8)));
    }

    /// Before admission the connection holds at most one first message: a
    /// caller that keeps sending after it meets backpressure from the byte
    /// link alone.
    #[tokio::test(start_paused = true)]
    async fn an_unproven_caller_buffers_nothing_past_its_first_message() {
        const LINK: usize = 64 * 1024;
        let (local, remote) = tokio::io::duplex(LINK);
        let (read, write) = tokio::io::split(local);
        let _unread = wrap_arriving(read, write);
        let (_, mut remote_write) = tokio::io::split(remote);
        let frame = vec![7; FIRST_MESSAGE_BYTES];
        let mut accepted = 0usize;
        while tokio::time::timeout(Duration::from_secs(1), remote_write.write_all(&frame))
            .await
            .is_ok()
        {
            accepted += frame.len();
            assert!(
                accepted <= LINK + frame.len(),
                "an unproven caller got {accepted} bytes buffered"
            );
        }
    }

    /// The first message arrives whole, and once admitted the stream
    /// carries cells both ways, up to the largest sealed frame in one send.
    #[tokio::test(start_paused = true)]
    async fn an_admitted_caller_sends_and_receives_cells() {
        let (local, remote) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(local);
        let arrival = wrap_arriving(read, write);
        let (mut remote_read, mut remote_write) = tokio::io::split(remote);
        let rule = crate::StallRule::new(Duration::from_secs(10));
        let caller = async {
            remote_write
                .write_all(&vec![7; FIRST_MESSAGE_BYTES])
                .await
                .unwrap();
            remote_write.write_all(&cells(1, 6)).await.unwrap();
            let mut reply = vec![0; MAX_SEALED_BYTES];
            remote_read.read_exact(&mut reply).await.unwrap();
            reply
        };
        let answer = async {
            let (first, unadmitted) = arrival.first_message(rule).await.unwrap().unwrap();
            assert_eq!(first, vec![7; FIRST_MESSAGE_BYTES]);
            let mut stream = unadmitted.admit();
            assert_eq!(stream.recv().await.unwrap(), cells(1, 6));
            stream.send(vec![5; MAX_SEALED_BYTES]).await.unwrap();
            stream
        };
        let (reply, _stream) = tokio::join!(caller, answer);
        assert_eq!(reply, vec![5; MAX_SEALED_BYTES]);
    }

    /// A caller dropped before admission loses its connection.
    #[tokio::test(start_paused = true)]
    async fn an_unadmitted_caller_dropped_after_its_first_message_is_closed() {
        let (local, mut remote) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(local);
        let arrival = wrap_arriving(read, write);
        remote
            .write_all(&vec![1; FIRST_MESSAGE_BYTES])
            .await
            .unwrap();
        let rule = crate::StallRule::new(Duration::from_secs(10));
        let (first, unadmitted) = arrival.first_message(rule).await.unwrap().unwrap();
        assert_eq!(first, vec![1; FIRST_MESSAGE_BYTES]);
        drop(unadmitted);
        let mut byte = [0];
        let end = tokio::time::timeout(Duration::from_secs(1), remote.read(&mut byte))
            .await
            .expect("dropping an unadmitted caller must release the connection");
        assert_eq!(end.unwrap(), 0);
    }
}
