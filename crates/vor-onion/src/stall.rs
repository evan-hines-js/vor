//! The stall rule. A connection is dead when no byte has moved over it, in
//! either direction, for one whole window. Every byte counts, including bytes
//! of a frame that has not finished arriving, so a slow but moving connection
//! is never cut. Our own blocked sends alone are not a stall while the peer
//! still makes progress, and a silent peer is not a stall while our sends
//! still move. A stall ends only the connection; whoever owns the work
//! reconnects and resumes from what was already saved.
use std::{
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Instant,
};

/// When bytes last moved over one connection, shared by both directions.
#[derive(Clone, Debug)]
pub struct Progress(Arc<Moved>);

#[derive(Debug)]
struct Moved {
    origin: Instant,
    /// Nanoseconds after `origin` at which bytes last moved.
    last: AtomicU64,
}

impl Default for Progress {
    fn default() -> Self {
        Self::new()
    }
}

impl Progress {
    /// A connection that counts as having moved just now.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(Moved {
            origin: Instant::now(),
            last: AtomicU64::new(0),
        }))
    }

    /// Record that bytes moved now.
    pub fn moved(&self) {
        let since = Instant::now().saturating_duration_since(self.0.origin);
        let nanos = u64::try_from(since.as_nanos()).unwrap_or(u64::MAX);
        self.0.last.fetch_max(nanos, Ordering::Relaxed);
    }

    /// When bytes last moved.
    #[must_use]
    pub fn last(&self) -> Instant {
        self.0.origin + Duration::from_nanos(self.0.last.load(Ordering::Relaxed))
    }
}

/// The connection made no progress for one whole stall window.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the connection stopped moving")]
pub struct Stalled;

/// How long a connection may move no bytes at all before it counts as dead.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StallRule {
    window: Duration,
}

impl StallRule {
    /// The window a fresh goal starts with.
    pub const FIRST_WINDOW: Duration = Duration::from_secs(60);
    /// The widest window repeated stalls grow to.
    pub const WIDEST_WINDOW: Duration = Duration::from_mins(16);

    #[must_use]
    pub const fn new(window: Duration) -> Self {
        Self { window }
    }

    #[must_use]
    pub const fn window(self) -> Duration {
        self.window
    }

    /// Twice the window, up to [`Self::WIDEST_WINDOW`]. A connection that
    /// stalled once gets more patience next time, so a slow path such as a
    /// congested Tor circuit eventually fits inside one window.
    #[must_use]
    pub fn widened(self) -> Self {
        Self {
            window: self
                .window
                .saturating_mul(2)
                .min(Self::WIDEST_WINDOW.max(self.window)),
        }
    }

    /// Resolve once `progress` has not moved for one whole window.
    pub async fn stalled(self, progress: &Progress) {
        loop {
            let due = progress.last() + self.window;
            if Instant::now() >= due {
                return;
            }
            tokio::time::sleep_until(due).await;
        }
    }

    /// Run `work` that must finish within one window from now. A caller that
    /// has proven nothing yet earns no extension from trickled bytes, so it
    /// cannot hold a listener slot by dripping its first message.
    ///
    /// # Errors
    /// Returns `Stalled` if work does not finish within this window.
    pub async fn within_one_window<T>(
        self,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, Stalled> {
        self.within_one_window_from(Instant::now(), work).await
    }

    /// Run `work` that must finish within one window from `start`. Work
    /// whose window has already passed is never started.
    ///
    /// # Errors
    /// Returns `Stalled` if the window has already elapsed or work does not
    /// finish before its deadline.
    pub async fn within_one_window_from<T>(
        self,
        start: Instant,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, Stalled> {
        let due = start + self.window;
        if Instant::now() >= due {
            return Err(Stalled);
        }
        tokio::time::timeout_at(due, work)
            .await
            .map_err(|_| Stalled)
    }

    /// Run `work` until it finishes or its connection stalls.
    ///
    /// # Errors
    /// Returns `Stalled` if the connection stops progressing for a full window
    /// before work finishes.
    pub async fn guard<T>(
        self,
        progress: &Progress,
        work: impl std::future::Future<Output = T>,
    ) -> Result<T, Stalled> {
        tokio::select! {
            biased;
            result = work => Ok(result),
            () = self.stalled(progress) => Err(Stalled),
        }
    }
}

impl Default for StallRule {
    fn default() -> Self {
        Self::new(Self::FIRST_WINDOW)
    }
}

/// How one goal paces its reconnects: a pause between attempts that doubles
/// up to [`Reconnect::LONGEST_PAUSE`], and a stall window that widens with
/// each stalled attempt. Retries are unbounded in count while their goal
/// lives and bounded in rate; the goal ends them by finishing or being dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reconnect {
    first: StallRule,
    stall: StallRule,
    pause: Duration,
}

impl Reconnect {
    pub const FIRST_PAUSE: Duration = Duration::from_secs(1);
    pub const LONGEST_PAUSE: Duration = Duration::from_secs(120);

    #[must_use]
    pub const fn new(stall: StallRule) -> Self {
        Self {
            first: stall,
            stall,
            pause: Self::FIRST_PAUSE,
        }
    }

    /// The stall rule for the next attempt.
    #[must_use]
    pub const fn stall(&self) -> StallRule {
        self.stall
    }

    /// The last attempt moved the goal forward: start pacing afresh.
    pub fn progressed(&mut self) {
        *self = Self::new(self.first);
    }

    /// Wait before the next attempt. A stalled attempt also widens the
    /// window the next attempt gets.
    pub async fn pause(&mut self, end: AttemptEnd) {
        tokio::time::sleep(self.pause).await;
        self.pause = self.pause.saturating_mul(2).min(Self::LONGEST_PAUSE);
        if end == AttemptEnd::Stalled {
            self.stall = self.stall.widened();
        }
    }
}

/// How the attempt before a reconnect pause ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptEnd {
    /// No byte moved for its whole stall window.
    Stalled,
    /// It ended any other way: refused, closed, or answered with a wait.
    Ended,
}

impl Default for Reconnect {
    fn default() -> Self {
        Self::new(StallRule::default())
    }
}

/// A byte stream that records every byte read or written as progress.
pub struct Watched<S> {
    inner: S,
    progress: Progress,
}

impl<S> Watched<S> {
    pub fn new(inner: S, progress: Progress) -> Self {
        Self { inner, progress }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.progress.moved();
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, bytes);
        if matches!(polled, Poll::Ready(Ok(written)) if written > 0) {
            self.progress.moved();
        }
        polled
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(start_paused = true)]
    async fn a_connection_stalls_only_after_a_whole_window_without_bytes() {
        let rule = StallRule::new(Duration::from_secs(10));
        let progress = Progress::new();
        let started = Instant::now();
        let mover = {
            let progress = progress.clone();
            async move {
                for _ in 0..5 {
                    tokio::time::sleep(Duration::from_secs(9)).await;
                    progress.moved();
                }
            }
        };
        let (stalled, ()) = tokio::join!(rule.stalled(&progress), mover);
        let () = stalled;
        assert_eq!(started.elapsed(), Duration::from_secs(45 + 10));
    }

    #[tokio::test(start_paused = true)]
    async fn guard_finishes_moving_work_and_cuts_still_work() {
        let rule = StallRule::new(Duration::from_secs(10));
        let progress = Progress::new();
        let moving = async {
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                progress.moved();
            }
            "done"
        };
        assert_eq!(rule.guard(&progress, moving).await, Ok("done"));
        let still = std::future::pending::<()>();
        assert_eq!(rule.guard(&Progress::new(), still).await, Err(Stalled));
    }

    /// A window that started earlier ends earlier, and work whose window
    /// already passed never runs, even work that would finish at once.
    #[tokio::test(start_paused = true)]
    async fn a_window_from_an_earlier_start_ends_one_window_after_it() {
        let rule = StallRule::new(Duration::from_secs(10));
        let start = Instant::now();
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(
            rule.within_one_window_from(start, std::future::pending::<()>())
                .await,
            Err(Stalled)
        );
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        assert_eq!(
            rule.within_one_window_from(start, std::future::ready(()))
                .await,
            Err(Stalled)
        );
        assert_eq!(
            rule.within_one_window_from(Instant::now(), std::future::ready(()))
                .await,
            Ok(())
        );
    }

    #[test]
    fn widening_doubles_up_to_the_widest_window() {
        let mut rule = StallRule::default();
        let mut windows = vec![rule.window().as_secs()];
        for _ in 0..6 {
            rule = rule.widened();
            windows.push(rule.window().as_secs());
        }
        assert_eq!(windows, [60, 120, 240, 480, 960, 960, 960]);
    }

    #[tokio::test(start_paused = true)]
    async fn reconnect_pauses_grow_to_a_bounded_rate_and_progress_starts_afresh() {
        let mut reconnect = Reconnect::new(StallRule::new(Duration::from_secs(10)));
        let mut pauses = Vec::new();
        let (stalled, ended) = (AttemptEnd::Stalled, AttemptEnd::Ended);
        for end in [
            stalled, ended, stalled, ended, ended, ended, ended, ended, ended,
        ] {
            let started = Instant::now();
            reconnect.pause(end).await;
            pauses.push(started.elapsed().as_secs());
        }
        assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 64, 120, 120]);
        assert_eq!(reconnect.stall().window(), Duration::from_secs(40));
        reconnect.progressed();
        assert_eq!(
            reconnect,
            Reconnect::new(StallRule::new(Duration::from_secs(10)))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn every_partial_read_and_write_is_progress() {
        let (near, mut far) = tokio::io::duplex(1);
        let progress = Progress::new();
        let mut watched = Watched::new(near, progress.clone());
        let start = progress.last();
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (written, ()) = tokio::join!(watched.write_all(&[1, 2, 3]), async {
            let mut byte = [0];
            far.read_exact(&mut byte).await.unwrap();
            tokio::time::sleep(Duration::from_secs(4)).await;
            far.read_exact(&mut byte).await.unwrap();
            far.read_exact(&mut byte).await.unwrap();
        });
        written.unwrap();
        assert_eq!(progress.last() - start, Duration::from_secs(7));
        far.write_all(&[9]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut byte = [0];
        watched.read_exact(&mut byte).await.unwrap();
        assert_eq!(progress.last() - start, Duration::from_secs(9));
    }
}
