//! A start's revocable authority over the shared Tor client. Key mutation and
//! hosting hold a short permit; teardown holds the same gate while revoking.
//! Network polling never holds this mutex across adapter callbacks or await.
#[cfg(all(test, vor_loom))]
use loom::sync::{Mutex, MutexGuard};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
#[cfg(not(all(test, vor_loom)))]
use std::sync::{Mutex, MutexGuard};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::egress::EgressUnavailable;

#[derive(Default)]
pub(super) struct StartLease {
    gate: Mutex<()>,
    ended: CancellationToken,
}

/// Only a live start can acquire this authority; holding it serializes a
/// synchronous client mutation against rest/reclaim.
pub(super) struct LivePermit<'a> {
    _guard: MutexGuard<'a, ()>,
}
/// Teardown keeps the gate until client cleanup/reset is complete.
pub(super) struct EndedPermit<'a> {
    _guard: MutexGuard<'a, ()>,
}

impl StartLease {
    pub(super) fn permit(&self) -> Result<LivePermit<'_>, EgressUnavailable> {
        let guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        if self.ended.is_cancelled() {
            Err(EgressUnavailable)
        } else {
            Ok(LivePermit { _guard: guard })
        }
    }
    pub(super) fn end(&self) -> EndedPermit<'_> {
        let guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        self.ended.cancel();
        EndedPermit { _guard: guard }
    }
    pub(super) async fn closed(&self) {
        self.ended.cancelled().await;
    }
    pub(super) async fn until<T>(
        &self,
        work: impl Future<Output = T>,
    ) -> Result<T, EgressUnavailable> {
        drop(self.permit()?);
        let result = tokio::select! {
            biased;
            () = self.closed() => return Err(EgressUnavailable),
            result = work => result,
        };
        drop(self.permit()?);
        Ok(result)
    }
    pub(super) fn stream<S>(
        self: &Arc<Self>,
        stream: S,
    ) -> Result<LeasedStream<S>, EgressUnavailable> {
        let _live = self.permit()?;
        let token = self.ended.clone();
        Ok(LeasedStream {
            stream: Some(stream),
            ended: Box::pin(async move { token.cancelled().await }),
        })
    }
}

type Ended = Pin<Box<dyn Future<Output = ()> + Send>>;
pub(super) struct LeasedStream<S> {
    stream: Option<S>,
    ended: Ended,
}
impl<S: Unpin> LeasedStream<S> {
    fn live(&mut self, cx: &mut Context<'_>) -> io::Result<&mut S> {
        if self.stream.is_some() && self.ended.as_mut().poll(cx).is_ready() {
            self.stream.take();
        }
        self.stream
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "Tor session ended"))
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for LeasedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.live(cx)?).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for LeasedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.live(cx)?).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.live(cx)?).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.live(cx)?).poll_shutdown(cx)
    }
}

#[cfg(all(test, not(vor_loom)))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn revocation_wakes_a_pending_read_and_prevents_new_writes() {
        let lease = Arc::new(StartLease::default());
        let (stream, mut peer) = tokio::io::duplex(16);
        let mut stream = lease.stream(stream).unwrap();
        let read = tokio::spawn(async move {
            let error = stream.read_u8().await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotConnected);
            assert_eq!(
                stream.write_all(b"secret").await.unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        });
        tokio::task::yield_now().await;
        drop(lease.end());
        tokio::time::timeout(std::time::Duration::from_secs(1), read)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            peer.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert!(lease.permit().is_err());
    }

    #[tokio::test]
    async fn an_ended_start_does_not_poll_a_new_connection_attempt() {
        let lease = StartLease::default();
        drop(lease.end());
        assert!(lease
            .until(async { panic!("ended lease polled connection") })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn revocation_cancels_an_in_flight_connection_attempt() {
        let lease = Arc::new(StartLease::default());
        let task = tokio::spawn({
            let lease = lease.clone();
            async move { lease.until(std::future::pending::<()>()).await }
        });
        tokio::task::yield_now().await;
        drop(lease.end());
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
    }

    struct RevokeOnWrite(Arc<StartLease>);
    impl AsyncWrite for RevokeOnWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            // A stream callback may re-enter teardown. No gate may be held
            // while it runs. This write started before revocation; the next
            // poll must fail without reaching the callback again.
            drop(self.0.end());
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    #[tokio::test]
    async fn stream_polling_does_not_hold_the_teardown_gate() {
        let lease = Arc::new(StartLease::default());
        let mut stream = lease.stream(RevokeOnWrite(lease.clone())).unwrap();
        stream.write_all(b"already starting").await.unwrap();
        assert_eq!(
            stream.write_all(b"later").await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    }
}

#[cfg(all(test, vor_loom))]
mod loom_models {
    use super::StartLease;
    use loom::sync::{Arc, Mutex};

    #[test]
    fn revocation_serializes_key_mutation_and_clear() {
        loom::model(|| {
            let lease = Arc::new(StartLease::default());
            let keys = Arc::new(Mutex::new(Vec::new()));
            let writer = loom::thread::spawn({
                let lease = lease.clone();
                let keys = keys.clone();
                move || {
                    if let Ok(_live) = lease.permit() {
                        keys.lock().unwrap().push(1);
                    }
                }
            });
            {
                let _ended = lease.end();
                keys.lock().unwrap().clear();
            }
            writer.join().unwrap();
            assert!(keys.lock().unwrap().is_empty());
            assert!(lease.permit().is_err());
        });
    }
}
