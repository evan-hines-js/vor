// Release builds on Windows open no console window; the stdio host still
// works through the pipes its caller hands it.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod clipboard;
mod dialogs;
mod footprint;
mod idle;
mod screen;
mod secrets;
mod system;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc, Mutex, PoisonError,
};
use tauri::Manager;
use tauri_plugin_clipboard_manager::ClipboardExt;
use vor_app::{
    native_secrets::{Desk, Enter, Entered, Label, Slot},
    Reply, Request,
};
use zeroize::Zeroizing;

/// This process zeroes the memory it frees (`vor_fs::memory`).
#[global_allocator]
static ALLOCATOR: vor_fs::memory::WipeOnFree = vor_fs::memory::WipeOnFree(std::alloc::System);

/// The system clipboard through the clipboard plugin. The page itself holds
/// no clipboard permission.
struct SystemBoard(tauri::AppHandle);
impl clipboard::Board for SystemBoard {
    fn write_secret(&self, text: &str) -> Result<(), String> {
        self.0
            .clipboard()
            .write_secret(text)
            .map_err(|_| "Could not copy. Select the text and copy it yourself.".to_owned())
    }
    fn read(&self) -> Option<Zeroizing<String>> {
        self.0.clipboard().read_text().ok().map(Zeroizing::new)
    }
    fn clear(&self) -> Result<(), String> {
        self.0
            .clipboard()
            .clear()
            .map_err(|error| error.to_string())
    }
    #[cfg(target_os = "macos")]
    fn change_count(&self) -> Option<isize> {
        Some(system::clipboard_change_count())
    }
    /// This platform's clipboard keeps no change count Vor can read.
    #[cfg(not(target_os = "macos"))]
    fn change_count(&self) -> Option<isize> {
        None
    }
}

/// Where the window was before it went off screen, which the window that
/// replaces it takes.
#[derive(Clone, Copy)]
struct Placement {
    position: tauri::PhysicalPosition<i32>,
    size: tauri::PhysicalSize<u32>,
    maximized: bool,
}

/// Whether a new window shows at once, or starts off screen as the window
/// it replaces was.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Showing {
    OnScreen,
    OffScreen,
}

/// The Vor window, taken off screen while the vault locks in a way the
/// person can undo: macOS hides it, so its Dock icon brings it back; other
/// systems minimize it, so its taskbar button brings it back. Every lock
/// replaces it with a fresh window, so the web view processes of the one
/// that held secrets end.
#[derive(Clone)]
struct DesktopWindow(Arc<Windows>);

struct Windows {
    app: tauri::AppHandle,
    /// The label of the window there is now.
    current: Mutex<String>,
    /// How many windows Vor has made, which names the next one.
    made: AtomicU64,
    placement: Mutex<Option<Placement>>,
    /// Set as Vor exits, when no window replaces the last.
    closing: AtomicBool,
    /// Where every window's web view keeps its data, when the footprint
    /// names a folder (the portable build on Windows); the web view's own
    /// default otherwise.
    data_directory: Option<std::path::PathBuf>,
}

fn held<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl DesktopWindow {
    /// Make the first window, on screen.
    fn open(
        app: tauri::AppHandle,
        data_directory: Option<std::path::PathBuf>,
    ) -> Result<Self, String> {
        let windows = Windows {
            app,
            current: Mutex::new(String::new()),
            made: AtomicU64::new(0),
            placement: Mutex::new(None),
            closing: AtomicBool::new(false),
            data_directory,
        };
        let window = windows.make(Showing::OnScreen)?;
        window.label().clone_into(&mut held(&windows.current));
        Ok(Self(Arc::new(windows)))
    }

    fn window(&self) -> Result<tauri::WebviewWindow, String> {
        self.0.current()
    }

    /// Vor is exiting: its last lock replaces no window.
    fn closing(&self) {
        self.0.closing.store(true, Ordering::SeqCst);
    }

    /// Note where the window is while it is on screen, for its replacement.
    fn remember_placement(&self, window: &tauri::WebviewWindow) {
        let on_screen =
            window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(true);
        if !on_screen {
            return;
        }
        if let (Ok(position), Ok(size), Ok(maximized)) = (
            window.outer_position(),
            window.inner_size(),
            window.is_maximized(),
        ) {
            *held(&self.0.placement) = Some(Placement {
                position,
                size,
                maximized,
            });
        }
    }
}

impl Windows {
    fn current(&self) -> Result<tauri::WebviewWindow, String> {
        let label = held(&self.current).clone();
        self.app
            .get_webview_window(&label)
            .ok_or_else(|| "The Vor window is missing".to_owned())
    }

    /// The one way Vor makes a window: from its settings, under a label of
    /// its own, prepared before it shows anything. An off-screen window
    /// takes the place of the one before it and stays out of the way:
    /// hidden on macOS, minimized elsewhere, and never focused.
    fn make(&self, showing: Showing) -> Result<tauri::WebviewWindow, String> {
        let mut config = self
            .app
            .config()
            .app
            .windows
            .first()
            .cloned()
            .ok_or("The Vor window has no settings")?;
        config.label = format!("main-{}", self.made.fetch_add(1, Ordering::Relaxed) + 1);
        let mut builder = tauri::WebviewWindowBuilder::from_config(&self.app, &config)
            .map_err(|error| error.to_string())?;
        if let Some(folder) = &self.data_directory {
            builder = builder.data_directory(folder.clone());
        }
        if showing == Showing::OffScreen {
            builder = builder.focused(false);
            #[cfg(target_os = "macos")]
            {
                builder = builder.visible(false);
            }
        }
        let window = builder.build().map_err(|error| error.to_string())?;
        if let Err(error) = self.prepare(&window, showing) {
            let _ = window.destroy();
            return Err(error);
        }
        Ok(window)
    }

    fn prepare(&self, window: &tauri::WebviewWindow, showing: Showing) -> Result<(), String> {
        #[cfg(any(target_os = "macos", windows))]
        system::prepare_window(window)?;
        if showing == Showing::OffScreen {
            let placement = *held(&self.placement);
            if let Some(placement) = placement {
                window
                    .set_position(placement.position)
                    .and_then(|()| window.set_size(placement.size))
                    .map_err(|error| error.to_string())?;
                if placement.maximized {
                    window.maximize().map_err(|error| error.to_string())?;
                }
            }
            #[cfg(not(target_os = "macos"))]
            window.minimize().map_err(|error| error.to_string())?;
        }
        Ok(())
    }

    /// Make the fresh window first, so there is always one, then destroy
    /// the one it replaces, and clear everything the web view keeps for the
    /// windows' shared profile: caches, storage and cookies, in memory and
    /// in its data folder (on Windows, the `WebView2` user-data folder). The
    /// clear runs through the fresh window, which outlives it. Runs on the
    /// window's thread.
    fn replace(&self) -> Result<(), String> {
        if self.closing.load(Ordering::SeqCst) {
            return Err("Vor is closing".to_owned());
        }
        let old = self.current()?;
        let fresh = self.make(Showing::OffScreen)?;
        fresh.label().clone_into(&mut held(&self.current));
        old.destroy().map_err(|error| error.to_string())?;
        fresh
            .clear_all_browsing_data()
            .map_err(|error| error.to_string())
    }
}

impl screen::Window for DesktopWindow {
    // A query waits for the window's thread to handle every change sent
    // before it, so the window is off screen once this returns.
    #[cfg(target_os = "macos")]
    fn conceal(&self) -> Result<(), String> {
        let window = self.window()?;
        self.remember_placement(&window);
        window.hide().map_err(|error| error.to_string())?;
        if window.is_visible().map_err(|error| error.to_string())? {
            Err("The Vor window is still showing".to_owned())
        } else {
            Ok(())
        }
    }
    #[cfg(not(target_os = "macos"))]
    fn conceal(&self) -> Result<(), String> {
        let window = self.window()?;
        self.remember_placement(&window);
        window.minimize().map_err(|error| error.to_string())?;
        if window.is_minimized().map_err(|error| error.to_string())? {
            Ok(())
        } else {
            Err("The Vor window is still showing".to_owned())
        }
    }
    fn on_window_thread(&self, task: Box<dyn FnOnce() + Send>) {
        let _ = self.0.app.run_on_main_thread(task);
    }
    #[cfg(target_os = "macos")]
    fn reveal(&self) -> Result<(), String> {
        self.window()?.show().map_err(|error| error.to_string())
    }
    #[cfg(not(target_os = "macos"))]
    fn reveal(&self) -> Result<(), String> {
        self.window()?
            .unminimize()
            .map_err(|error| error.to_string())
    }
    /// Windows are made on the window's thread: this waits for it there,
    /// and runs at once when called on it.
    fn renew(&self) -> Result<(), String> {
        let (done, finished) = std::sync::mpsc::channel();
        let windows = self.0.clone();
        self.0
            .app
            .run_on_main_thread(move || {
                let _ = done.send(windows.replace());
            })
            .map_err(|error| error.to_string())?;
        finished
            .recv()
            .map_err(|_| "The Vor window could not be replaced".to_owned())?
    }
}
/// The page hears each lock as its generation and why it ran.
impl screen::Page for tauri::ipc::Channel<serde_json::Value> {
    fn locked(
        &self,
        generation: u64,
        reason: vor_app::native_host::LockReason,
    ) -> Result<(), String> {
        self.send(serde_json::json!({"generation": generation, "reason": reason}))
            .map_err(|error| error.to_string())
    }
}

/// The one way the desktop runs a command. Every lock, whoever asks for it,
/// takes the window off screen first, then closes the native secret
/// controls and drops every entered secret, clears Vor's copy from the
/// clipboard, replaces the window with a fresh one and tells its page;
/// every directory tells the inactivity clock whether a vault is unlocked.
/// The page's own commands go through the desk, which takes every secret
/// from the native controls.
#[derive(Clone)]
struct Desktop {
    host: Arc<vor_app::native_host::NativeHost>,
    idle: Arc<idle::Idle>,
    clipboard: Arc<clipboard::Clipboard<SystemBoard>>,
    desk: Arc<Desk<secrets::Native>>,
    screen: Arc<screen::Screen<DesktopWindow, tauri::ipc::Channel<serde_json::Value>>>,
}
impl Desktop {
    /// Every command goes through the host's one way for a front, so a lock
    /// a command makes inside the app runs this desktop's lock path too.
    fn run(&self, request: Request) -> Result<Reply, String> {
        let reply = self
            .host
            .run_for(self, request)
            .map_err(|error| error.to_string());
        self.observe(&reply);
        reply
    }
    /// A lock the system asks for, concealed already.
    fn lock(&self, concealed: screen::Concealed) -> Result<Reply, String> {
        let reply = self
            .locking(concealed, &mut || {
                self.host
                    .execute(Request::Session(vor_app::SessionRequest::Lock {}))
            })
            .map_err(|error| error.to_string());
        self.observe(&reply);
        reply
    }
    /// The one lock path: with the window off screen, close the native
    /// secret controls, lock through `lock`, clear Vor's copy from the
    /// clipboard, then replace the window and tell its page.
    fn locking(
        &self,
        concealed: screen::Concealed,
        lock: &mut dyn FnMut() -> Result<Reply, vor_app::AppError>,
    ) -> Result<Reply, vor_app::AppError> {
        concealed.lock(&self.screen, || {
            self.desk.clear();
            let reply = lock();
            self.clipboard.clear_if_ours();
            reply
        })
    }
    fn observe(&self, reply: &Result<Reply, String>) {
        if let Ok(Reply::Directory { vault, .. }) = reply {
            self.idle.observe(
                vault
                    .auto_lock()
                    .map(vor_app::auto_lock::AutoLock::duration),
            );
        }
    }
    /// The screen lock, the screens sleeping, switching users or
    /// inactivity: take the window off screen on the calling thread, then
    /// lock from the blocking pool, as application calls run.
    fn lock_soon(&self) {
        let concealed = self.screen.conceal(screen::Presence::Away);
        let desktop = self.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let _ = desktop.lock(concealed);
        });
    }
    /// Sleep: lock on the calling thread, which the system holds sleep
    /// for, returning once the vault is locked and its page replaced.
    fn lock_now(&self) {
        let _ = self.lock(self.screen.conceal(screen::Presence::Away));
        vor_fs::memory::scrub_stack();
    }
    /// The system events' locks, all through [`Self::lock`].
    fn system_locks(&self) -> system::Locks {
        let (soon, now, late) = (self.clone(), self.clone(), self.clone());
        system::Locks {
            soon: Arc::new(move || soon.lock_soon()),
            now: Arc::new(move || now.lock_now()),
            late: Arc::new(move || late.host.slept_before_locking()),
        }
    }
}

impl vor_app::native_host::Front for Desktop {
    fn clear_secrets(&self) {
        self.desk.clear();
        self.clipboard.clear_if_ours();
    }

    /// The person pressed Lock, or a command locked the home: they are at
    /// the window, and the page hears `reason`.
    fn lock_path(
        &self,
        reason: vor_app::native_host::LockReason,
        lock: &mut dyn FnMut() -> Result<Reply, vor_app::AppError>,
    ) -> Result<Reply, vor_app::AppError> {
        self.locking(
            self.screen.conceal(screen::Presence::Here).because(reason),
            lock,
        )
    }
}

/// The bytes of the page's command: it sends each one as raw bytes, which
/// the desk decodes once, straight into the command, so a refusal at
/// decoding, such as a bridge line this device cannot use, reaches the page
/// as its plain reason.
fn bytes(body: &tauri::ipc::InvokeBody) -> Result<Zeroizing<Vec<u8>>, String> {
    match body {
        tauri::ipc::InvokeBody::Raw(bytes) => Ok(Zeroizing::new(bytes.clone())),
        tauri::ipc::InvokeBody::Json(_) => Err(vor_app::refusal::Refusal::Command.to_string()),
    }
}

/// Run one command on a blocking thread, which zeroes the stack the
/// command used once it is done.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let done = work();
        vor_fs::memory::scrub_stack();
        done
    })
    .await
    .map_err(|_| "Vault operation interrupted".to_owned())?
}

#[tauri::command]
async fn execute(
    desktop: tauri::State<'_, Desktop>,
    request: tauri::ipc::Request<'_>,
) -> Result<Reply, String> {
    let page = bytes(request.body())?;
    let desktop = desktop.inner().clone();
    blocking(move || {
        desktop
            .desk
            .execute(&page, |request| desktop.run(request))
            .map_err(|error| error.to_string())
    })
    .await
}

/// Approve the shown plan `plan`: the secure window shows it as the app
/// words it and takes the proof; the page hears the reply, or nothing when
/// the person cancelled.
#[tauri::command]
async fn approve(
    desktop: tauri::State<'_, Desktop>,
    plan: String,
) -> Result<Option<Reply>, String> {
    let desktop = desktop.inner().clone();
    blocking(move || {
        desktop
            .desk
            .approve(&plan, |request| desktop.run(request))
            .map_err(|error| error.to_string())
    })
    .await
}

/// Ask the person for one secret in a native field: the page hears only
/// whether something was entered.
#[tauri::command]
async fn enter_secret(desktop: tauri::State<'_, Desktop>, enter: Enter) -> Result<Entered, String> {
    let desktop = desktop.inner().clone();
    blocking(move || {
        desktop
            .desk
            .enter(enter, |request| desktop.run(request))
            .map_err(|error| error.to_string())
    })
    .await
}

/// Show one field, a 2FA code or a new recovery code in the native view:
/// the page sends the command that reads it, and hears back once the
/// person hides it.
#[tauri::command]
async fn show_secret(
    desktop: tauri::State<'_, Desktop>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    let page = bytes(request.body())?;
    let desktop = desktop.inner().clone();
    blocking(move || {
        desktop
            .desk
            .show(&page, |request| desktop.run(request))
            .map_err(|error| error.to_string())
    })
    .await
}

/// Show what one entered slot holds in the native view.
#[tauri::command]
async fn show_entered(
    desktop: tauri::State<'_, Desktop>,
    slot: Slot,
    label: Label,
) -> Result<(), String> {
    let desktop = desktop.inner().clone();
    blocking(move || {
        desktop
            .desk
            .show_entered(&slot, label)
            .map_err(|error| error.to_string())
    })
    .await
}

/// The page left what it was showing: drop every entered secret and close
/// the native controls.
#[tauri::command]
async fn close_secrets(desktop: tauri::State<'_, Desktop>) -> Result<(), String> {
    let desktop = desktop.inner().clone();
    blocking(move || {
        desktop.desk.clear();
        Ok(())
    })
    .await
}

/// Copy one field of a version, or its 2FA code: the page sends the
/// `reveal` or `totp` command that reads it, and the text goes from the
/// vault to the clipboard without passing through the page. It leaves the
/// clipboard again after 30 seconds.
#[tauri::command]
async fn copy(
    desktop: tauri::State<'_, Desktop>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    let page = bytes(request.body())?;
    let desktop = desktop.inner().clone();
    blocking(move || {
        desktop
            .desk
            .copy(
                &page,
                |request| desktop.run(request),
                |pending| desktop.clipboard.copy_secret(pending),
            )
            .map_err(|error| error.to_string())
    })
    .await
}

/// Copy text the page shows openly, such as an invitation;
/// it leaves the clipboard again after 30 seconds.
#[tauri::command]
async fn copy_shown(desktop: tauri::State<'_, Desktop>, text: String) -> Result<(), String> {
    desktop.clipboard.copy(Zeroizing::new(text))
}

/// The page's channel for hearing about locks.
#[tauri::command]
async fn watch_locks(
    desktop: tauri::State<'_, Desktop>,
    channel: tauri::ipc::Channel<serde_json::Value>,
) -> Result<(), String> {
    desktop.screen.watch(channel);
    Ok(())
}

/// The page dropped everything secret after lock `generation`.
#[tauri::command]
async fn lock_cleared(desktop: tauri::State<'_, Desktop>, generation: u64) -> Result<(), String> {
    desktop.screen.cleared(generation);
    Ok(())
}

/// Someone used the window.
#[tauri::command]
async fn activity(desktop: tauri::State<'_, Desktop>) -> Result<(), String> {
    desktop.idle.touch();
    Ok(())
}

/// Register before the clipboard manager. Tauri delivers Exit to plugins
/// in registration order, then calls the application's event handler.
fn clipboard_exit() -> tauri::plugin::TauriPlugin<tauri::Wry> {
    tauri::plugin::Builder::new("vor-clipboard-exit")
        .on_event(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                if let Some(desktop) = app.try_state::<Desktop>() {
                    desktop.clipboard.shutdown();
                }
            }
        })
        .build()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let footprint = footprint::detect().inspect_err(|refusal| eprintln!("{refusal}"))?;
    let home = vor_app::diagnostics::home()?;
    let hardened = vor_app::diagnostics::harden(&footprint.writable(), &home)?;
    #[cfg(target_os = "linux")]
    system::quiet_closed_paths(hardened.confinement);
    #[cfg(not(target_os = "linux"))]
    let _ = hardened;
    vor_app::diagnostics::init()?;
    let runtime = tokio::runtime::Runtime::new()?;
    #[cfg(feature = "networked")]
    let launcher = Arc::new(vor_app::network::TorLauncher::default());
    #[cfg(windows)]
    system::require_webview()?;
    let host = match &footprint {
        #[cfg(not(feature = "portable"))]
        footprint::Footprint::Installed { home } => vor_app::native_host::NativeHost::new(
            home.clone(),
            runtime.handle().clone(),
            #[cfg(feature = "networked")]
            launcher,
            vor_crypto::Provider::default(),
        ),
        #[cfg(feature = "portable")]
        footprint::Footprint::Portable { stick, .. } => vor_app::native_host::NativeHost::on_stick(
            stick.drive().clone(),
            runtime.handle().clone(),
            #[cfg(feature = "networked")]
            launcher,
            vor_crypto::Provider::default(),
        ),
    };
    let data_directory = footprint.webview_data();
    // Security keys plug into this computer's USB ports.
    #[cfg(feature = "security-keys")]
    let host = host.with_authenticator(Arc::new(vor_authenticator::usb::UsbKeys))?;
    let host = Arc::new(host);
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(clipboard_exit())
        .plugin(tauri_plugin_clipboard_manager::init())
        .setup(move |app| {
            let window = DesktopWindow::open(app.handle().clone(), data_directory.clone())?;
            let current = window.clone();
            let desktop = Desktop {
                host,
                idle: Arc::new(idle::Idle::new()),
                clipboard: Arc::new(clipboard::Clipboard::new(SystemBoard(app.handle().clone()))),
                desk: Arc::new(Desk::new(secrets::Native::new(
                    app.handle().clone(),
                    Box::new(move || current.window()),
                ))),
                screen: Arc::new(screen::Screen::new(window)),
            };
            let idle = desktop.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    idle.idle.expired().await;
                    idle.lock_soon();
                }
            });
            system::lock_on_system_events(&desktop.system_locks())?;
            app.manage(desktop);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            execute,
            approve,
            enter_secret,
            show_secret,
            show_entered,
            close_secrets,
            copy,
            copy_shown,
            activity,
            watch_locks,
            lock_cleared,
            dialogs::choose_file,
            dialogs::choose_folder
        ])
        .build(tauri::generate_context!())?;
    app.run(move |app, event| {
        let Some(desktop) = app.try_state::<Desktop>() else {
            return;
        };
        match event {
            tauri::RunEvent::Exit => {
                desktop.screen.window().closing();
                let _ = desktop.run(Request::Session(vor_app::SessionRequest::Lock {}));
                footprint.leave();
            }
            // The person came back to Vor: its Dock icon, or the window
            // brought back from the taskbar.
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => desktop.screen.activated(),
            tauri::RunEvent::WindowEvent {
                event: tauri::WindowEvent::Focused(true),
                ..
            } => desktop.screen.activated(),
            _ => {}
        }
    });
    drop(runtime);
    Ok(())
}

#[cfg(test)]
mod tests {
    /// The page sends a command as the bytes of its JSON; a command parsed
    /// into JSON on the way is refused.
    #[test]
    fn a_command_arrives_as_bytes() {
        let request = serde_json::json!({"kind": "list"});
        let sent = tauri::ipc::InvokeBody::Raw(request.to_string().into_bytes());
        assert_eq!(
            super::bytes(&sent).map(|bytes| bytes.to_vec()),
            Ok(br#"{"kind":"list"}"#.to_vec())
        );
        assert_eq!(
            super::bytes(&tauri::ipc::InvokeBody::Json(request)).err(),
            Some("Invalid command".to_owned())
        );
    }
}
