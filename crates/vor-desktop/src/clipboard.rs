//! Secrets the person copies leave the clipboard after 30 seconds, and when
//! the vault locks or Vor quits, but only while the clipboard still holds
//! exactly what Vor put there.
//!
//! Where the platform counts clipboard changes (macOS `NSPasteboard`
//! `changeCount`), Vor clears only while the count is still the one its own
//! copy left, and never reads the clipboard. Elsewhere it keeps a salted
//! digest of its copy, never the text, and clears only while the clipboard
//! still matches it. Either check and the clear are two calls, so a copy the
//! person makes in the moment between them can still be cleared.
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use vor_app::native_secrets::PendingCopy;
use zeroize::Zeroizing;

pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// The system clipboard.
pub trait Board: Send + Sync + 'static {
    /// Write `text`, marked to stay out of clipboard history.
    fn write_secret(&self, text: &str) -> Result<(), String>;
    fn read(&self) -> Option<Zeroizing<String>>;
    fn clear(&self) -> Result<(), String>;
    /// The platform's count of clipboard changes, where it keeps one.
    fn change_count(&self) -> Option<isize>;
}

/// How Vor recognises its own copy on the clipboard.
enum Mark {
    /// The platform change count right after Vor wrote.
    Change(isize),
    /// A salted digest of the text Vor wrote.
    Digest([u8; 32]),
}

/// One copy, known by its random salt.
struct Copied {
    salt: [u8; 16],
    mark: Mark,
}

pub struct Clipboard<B> {
    board: B,
    copied: Mutex<Option<Copied>>,
}

fn digest(salt: &[u8; 16], text: &str) -> [u8; 32] {
    Sha256::new()
        .chain_update(salt)
        .chain_update(text.as_bytes())
        .finalize()
        .into()
}

impl<B: Board> Clipboard<B> {
    pub fn new(board: B) -> Self {
        Self {
            board,
            copied: Mutex::new(None),
        }
    }

    /// Copy `text` and clear it again after [`CLEAR_AFTER`].
    pub fn copy(self: &Arc<Self>, text: Zeroizing<String>) -> Result<(), String> {
        self.copy_with(|| Ok(text))
    }

    /// Check a secret's lifetime under the lock shared with clipboard clearing.
    pub fn copy_secret(self: &Arc<Self>, pending: PendingCopy) -> Result<(), String> {
        self.copy_with(|| pending.take().map_err(|error| error.to_string()))
    }

    fn copy_with(
        self: &Arc<Self>,
        text: impl FnOnce() -> Result<Zeroizing<String>, String>,
    ) -> Result<(), String> {
        let salt: [u8; 16] = rand::random();
        let mut copied = self.copied.lock().unwrap_or_else(PoisonError::into_inner);
        let text = text()?;
        self.board.write_secret(&text)?;
        let mark = match self.board.change_count() {
            Some(count) => Mark::Change(count),
            None => Mark::Digest(digest(&salt, &text)),
        };
        *copied = Some(Copied { salt, mark });
        drop(copied);
        drop(text);
        let clipboard = Arc::clone(self);
        let due = tokio::time::Instant::now() + CLEAR_AFTER;
        tokio::spawn(async move {
            tokio::time::sleep_until(due).await;
            clipboard.clear_when(|copied| copied.salt == salt);
        });
        Ok(())
    }

    /// Clear Vor's last copy if the clipboard still holds it.
    pub fn clear_if_ours(&self) {
        self.clear_when(|_| true);
    }

    fn clear_when(&self, current: impl FnOnce(&Copied) -> bool) {
        let mut copied = self.copied.lock().unwrap_or_else(PoisonError::into_inner);
        if !copied.as_ref().is_some_and(current) {
            return;
        }
        let Some(ours) = copied.take() else {
            return;
        };
        let still_ours = match ours.mark {
            Mark::Change(count) => self.board.change_count() == Some(count),
            Mark::Digest(expected) => self
                .board
                .read()
                .is_some_and(|text| digest(&ours.salt, &text) == expected),
        };
        if still_ours {
            // A failed clear leaves nothing more to try; the copy stays
            // marked out of clipboard history.
            let _ = self.board.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A clipboard holding text and, when `counts`, a platform change count
    /// that every write and clear advances.
    #[derive(Default)]
    struct Fake {
        text: Mutex<Option<String>>,
        changes: Mutex<isize>,
        counts: bool,
        reads: Mutex<usize>,
    }
    impl Board for Arc<Fake> {
        fn write_secret(&self, text: &str) -> Result<(), String> {
            self.set(Some(text));
            Ok(())
        }
        fn read(&self) -> Option<Zeroizing<String>> {
            *self.reads.lock().unwrap() += 1;
            self.text.lock().unwrap().clone().map(Zeroizing::new)
        }
        fn clear(&self) -> Result<(), String> {
            self.set(None);
            Ok(())
        }
        fn change_count(&self) -> Option<isize> {
            self.counts.then(|| *self.changes.lock().unwrap())
        }
    }
    impl Fake {
        fn counting() -> Self {
            Self {
                counts: true,
                ..Self::default()
            }
        }
        fn set(&self, text: Option<&str>) {
            *self.text.lock().unwrap() = text.map(str::to_owned);
            *self.changes.lock().unwrap() += 1;
        }
        fn holds(&self) -> Option<String> {
            self.text.lock().unwrap().clone()
        }
        fn person_copies(&self, text: &str) {
            self.set(Some(text));
        }
    }

    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    fn secret(text: &str) -> Zeroizing<String> {
        Zeroizing::new(text.to_owned())
    }

    #[tokio::test(start_paused = true)]
    async fn a_copied_secret_is_cleared_after_thirty_seconds() {
        let board = Arc::new(Fake::default());
        let clipboard = Arc::new(Clipboard::new(board.clone()));
        clipboard.copy(secret("hunter2")).unwrap();
        assert_eq!(board.holds().as_deref(), Some("hunter2"));
        tokio::time::advance(Duration::from_secs(29)).await;
        settle().await;
        assert_eq!(board.holds().as_deref(), Some("hunter2"));
        tokio::time::advance(Duration::from_secs(1)).await;
        settle().await;
        assert_eq!(board.holds(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn something_the_person_copied_since_is_left_alone() {
        let board = Arc::new(Fake::default());
        let clipboard = Arc::new(Clipboard::new(board.clone()));
        clipboard.copy(secret("hunter2")).unwrap();
        board.person_copies("a shopping list");
        tokio::time::advance(CLEAR_AFTER).await;
        settle().await;
        assert_eq!(board.holds().as_deref(), Some("a shopping list"));
        clipboard.clear_if_ours();
        assert_eq!(board.holds().as_deref(), Some("a shopping list"));
    }

    #[tokio::test(start_paused = true)]
    async fn locking_clears_a_copied_secret_right_away_and_only_once() {
        let board = Arc::new(Fake::default());
        let clipboard = Arc::new(Clipboard::new(board.clone()));
        clipboard.copy(secret("hunter2")).unwrap();
        clipboard.clear_if_ours();
        assert_eq!(board.holds(), None);
        board.person_copies("hunter2");
        tokio::time::advance(CLEAR_AFTER).await;
        settle().await;
        assert_eq!(
            board.holds().as_deref(),
            Some("hunter2"),
            "a copy the person made themselves is theirs"
        );
    }

    /// With a change count, the same text copied again by the person is a
    /// new copy and stays, and Vor never reads what the clipboard holds.
    #[tokio::test(start_paused = true)]
    async fn a_change_count_tells_the_persons_identical_copy_from_vors() {
        let board = Arc::new(Fake::counting());
        let clipboard = Arc::new(Clipboard::new(board.clone()));
        clipboard.copy(secret("hunter2")).unwrap();
        board.person_copies("hunter2");
        tokio::time::advance(CLEAR_AFTER).await;
        settle().await;
        assert_eq!(board.holds().as_deref(), Some("hunter2"));
        clipboard.copy(secret("hunter3")).unwrap();
        clipboard.clear_if_ours();
        assert_eq!(board.holds(), None);
        assert_eq!(*board.reads.lock().unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_newer_copy_gets_its_own_thirty_seconds() {
        let board = Arc::new(Fake::default());
        let clipboard = Arc::new(Clipboard::new(board.clone()));
        clipboard.copy(secret("first")).unwrap();
        tokio::time::advance(Duration::from_secs(20)).await;
        clipboard.copy(secret("second")).unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;
        settle().await;
        assert_eq!(board.holds().as_deref(), Some("second"));
        tokio::time::advance(Duration::from_secs(20)).await;
        settle().await;
        assert_eq!(board.holds(), None);
    }
}
