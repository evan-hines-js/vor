//! This platform's native secret controls: a secure field to type into and
//! a view to read a value in, each a small sheet or window owned by Vor's
//! window, made and closed on the window's thread. Typed text goes from the
//! control into wiped memory in this process; the web view never sees it.
use std::sync::mpsc;
use vor_app::native_secrets::{
    Answer, Decision, Hidden, NativeFault, NativeSecrets, Prompt, Shown, ViewLifetime,
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(windows, test))]
mod utf16;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
use windows as platform;

/// The window a control opens in front of: the Vor window there is now.
pub type CurrentWindow = Box<dyn Fn() -> Result<tauri::WebviewWindow, String> + Send + Sync>;

/// The native controls, in front of Vor's current window.
pub struct Native {
    app: tauri::AppHandle,
    window: CurrentWindow,
}

impl Native {
    pub fn new(app: tauri::AppHandle, window: CurrentWindow) -> Self {
        Self { app, window }
    }

    /// Run `task` on the window's thread and wait for it: at once when
    /// called there.
    fn on_window_thread(
        &self,
        task: impl FnOnce() -> Result<(), NativeFault> + Send + 'static,
    ) -> Result<(), NativeFault> {
        let (done, finished) = mpsc::sync_channel(1);
        self.app
            .run_on_main_thread(move || {
                let _ = done.send(task());
            })
            .map_err(|_| NativeFault::Unavailable)?;
        finished.recv().map_err(|_| NativeFault::Unavailable)?
    }
}

impl NativeSecrets for Native {
    fn confirm(
        &self,
        review: Shown,
        decision: Decision,
        lifetime: ViewLifetime,
    ) -> Result<(), NativeFault> {
        let window = (self.window)().map_err(|_| NativeFault::Unavailable)?;
        self.on_window_thread(move || {
            lifetime.check()?;
            platform::confirm(&window, review, decision)
        })
    }
    fn ask(
        &self,
        prompt: Prompt,
        answer: Answer,
        lifetime: ViewLifetime,
    ) -> Result<(), NativeFault> {
        let window = (self.window)().map_err(|_| NativeFault::Unavailable)?;
        self.on_window_thread(move || {
            lifetime.check()?;
            platform::ask(&window, prompt, answer)
        })
    }

    fn show(
        &self,
        shown: Shown,
        hidden: Hidden,
        lifetime: ViewLifetime,
    ) -> Result<(), NativeFault> {
        let window = (self.window)().map_err(|_| NativeFault::Unavailable)?;
        self.on_window_thread(move || {
            lifetime.check()?;
            platform::show(&window, shown, hidden)
        })
    }

    fn close(&self) {
        let _ = self.on_window_thread(|| {
            platform::close();
            Ok(())
        });
    }
}

/// The words every platform's controls use.
mod words {
    pub const APPROVE: &str = "Approve";
    pub const DONE: &str = "Done";
    pub const CANCEL: &str = "Cancel";
    pub const HIDE: &str = "Hide";
    pub const AGAIN: &str = "Again, to be sure";
}
