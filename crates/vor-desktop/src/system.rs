//! The system events that lock the open vault: sleep, the screens going to
//! sleep, the screen locking, and switching to another user. Sleep waits
//! for its lock: the system holds it until the vault is locked, its
//! secrets wiped and its page replaced ([`hold_sleep_until_locked`]).
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// One way the desktop locks; any event thread may call it.
pub type Lock = Arc<dyn Fn() + Send + Sync>;

/// The desktop's lock, as system events use it.
#[derive(Clone)]
pub struct Locks {
    /// Hands the lock to the blocking pool and returns at once: the
    /// screens sleeping, the screen locking, switching users.
    pub soon: Lock,
    /// Locks, returning once the vault is locked and its page replaced:
    /// sleep.
    pub now: Lock,
    /// Sleep went ahead before `now` returned.
    pub late: Lock,
}

/// A sleep the system holds for Vor until it is released.
pub trait HeldSleep {
    /// How long the system holds sleep before it sleeps anyway, or `None`
    /// when it is not holding it at all.
    fn window(&self) -> Option<Duration>;
    /// Let the system sleep.
    fn release(self);
}

/// No hold: the system sleeps without waiting.
impl<S: HeldSleep> HeldSleep for Option<S> {
    fn window(&self) -> Option<Duration> {
        self.as_ref().and_then(HeldSleep::window)
    }
    fn release(self) {
        if let Some(sleep) = self {
            sleep.release();
        }
    }
}

/// The one way sleep locks the vault: lock, then let the system sleep. A
/// lock that outlasted the system's hold is told to `locks.late`, so the
/// next unlock says the computer slept first.
pub fn hold_sleep_until_locked(sleep: impl HeldSleep, locks: &Locks) {
    let started = Instant::now();
    (locks.now)();
    let took = started.elapsed();
    let window = sleep.window();
    sleep.release();
    if window.is_none_or(|window| took >= window) {
        (locks.late)();
    }
}

/// `IOKit` holds sleep for the vault's lock; `AppKit` announces the screens
/// sleeping and switching users on the workspace center, and the screen
/// locking on the distributed center.
#[cfg(target_os = "macos")]
pub fn lock_on_system_events(locks: &Locks) -> Result<(), String> {
    use objc2_app_kit::NSWorkspace;
    use objc2_foundation::NSDistributedNotificationCenter;
    macos::hold_sleep(locks)?;
    let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
    for name in [
        "NSWorkspaceScreensDidSleepNotification",
        "NSWorkspaceSessionDidResignActiveNotification",
    ] {
        macos::observe(&workspace, name, locks.soon.clone());
    }
    macos::observe(
        &NSDistributedNotificationCenter::defaultCenter(),
        "com.apple.screenIsLocked",
        locks.soon.clone(),
    );
    Ok(())
}

/// Windows tells Vor's own hidden event window about suspend (including
/// modern standby), the display turning off, and the session locking or
/// disconnecting. The window lives as long as the process, whichever web
/// view is showing.
#[cfg(windows)]
pub fn lock_on_system_events(locks: &Locks) -> Result<(), String> {
    windows::observe(locks.clone())
}

/// logind, on the system bus, holds sleep for the vault's lock and says
/// when the session locks, by its `Lock` signal or its `LockedHint`.
#[cfg(target_os = "linux")]
pub fn lock_on_system_events(locks: &Locks) -> Result<(), String> {
    linux::observe(locks)
}

/// Before GTK starts: where the walls close the session bus (Landlock ABI
/// 9 and later), GTK's accessibility bridge, which needs that bus, stays
/// off (owner decision D5: it costs screen readers on Linux, for a real
/// escape closed). Mesa's shader cache, which the walls make unwritable,
/// stays off so it does not warn on every start.
#[cfg(target_os = "linux")]
pub fn quiet_closed_paths(confinement: vor_fs::sandbox::Confined) {
    if confinement.walls() == vor_fs::sandbox::Walls::Full {
        std::env::set_var("NO_AT_BRIDGE", "1");
    }
    std::env::set_var("MESA_SHADER_CACHE_DISABLE", "true");
}

/// Whether this Linux computer can sleep, from `/sys/power/state`: not when
/// the kernel lists no sleep state, or has no power management at all (the
/// file is absent while `/sys` is mounted). A state that cannot be read
/// counts as able to sleep.
#[cfg(any(test, target_os = "linux"))]
fn can_sleep(states: std::io::Result<String>, sysfs_mounted: bool) -> bool {
    match states {
        Ok(states) => !states.trim().is_empty(),
        Err(error) => !(error.kind() == std::io::ErrorKind::NotFound && sysfs_mounted),
    }
}

/// What every Vor window needs before it shows anything: on macOS, no
/// saved picture of it for window restoration; on Windows, its exclusion
/// from screen capture and Recall, checked. Linux needs nothing more.
#[cfg(target_os = "macos")]
pub fn prepare_window(window: &tauri::WebviewWindow) -> Result<(), String> {
    let window = window.ns_window().map_err(|error| error.to_string())?;
    macos::not_restorable(window);
    Ok(())
}

#[cfg(windows)]
pub fn prepare_window(window: &tauri::WebviewWindow) -> Result<(), String> {
    let handle = window.hwnd().map_err(|error| error.to_string())?;
    if windows::excluded_from_capture(handle.0) {
        Ok(())
    } else {
        Err("The Vor window could not be kept out of screen capture".to_owned())
    }
}

#[cfg(target_os = "macos")]
mod macos {
    //! The `AppKit` and `IOKit` calls that need `unsafe`.
    #![allow(unsafe_code)]
    use super::{HeldSleep, Lock, Locks};
    use objc2_foundation::{NSNotification, NSNotificationCenter, NSString};
    use std::{ffi::c_void, sync::OnceLock, time::Duration};

    pub(super) fn observe(center: &NSNotificationCenter, name: &str, lock: Lock) {
        let name = NSString::from_str(name);
        let block = block2::RcBlock::new(move |_: std::ptr::NonNull<NSNotification>| lock());
        // SAFETY: there is no sender object filter; with no queue the block
        // runs on the posting thread, and it only calls a `Send + Sync`
        // closure that hands the lock to the blocking pool.
        let observer = unsafe {
            center.addObserverForName_object_queue_usingBlock(Some(&name), None, None, &block)
        };
        // Vor observes these for the whole life of the process.
        std::mem::forget(observer);
    }

    /// `io_connect_t`, `io_service_t`: Mach port names.
    type Port = u32;
    type Callback = unsafe extern "C" fn(
        refcon: *mut c_void,
        service: Port,
        message: u32,
        argument: *mut c_void,
    );

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IORegisterForSystemPower(
            refcon: *mut c_void,
            notify: *mut *mut c_void,
            callback: Callback,
            notifier: *mut Port,
        ) -> Port;
        fn IOAllowPowerChange(kernel_port: Port, notification: isize) -> i32;
        fn IONotificationPortGetRunLoopSource(notify: *mut c_void) -> *mut c_void;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFRunLoopCommonModes: *const c_void;
        fn CFRunLoopGetMain() -> *mut c_void;
        fn CFRunLoopAddSource(run_loop: *mut c_void, source: *mut c_void, mode: *const c_void);
    }

    /// `kIOMessageCanSystemSleep`: idle sleep may begin unless an app
    /// objects. Vor never objects.
    const CAN_SYSTEM_SLEEP: u32 = 0xE000_0270;
    /// `kIOMessageSystemWillSleep`: sleep begins once every app allows it,
    /// or after 30 seconds.
    const SYSTEM_WILL_SLEEP: u32 = 0xE000_0280;
    const SLEEP_WAIT: Duration = Duration::from_secs(30);

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum PowerEvent {
        MaySleep,
        WillSleep,
        Other,
    }

    pub(super) fn power_event(message: u32) -> PowerEvent {
        match message {
            CAN_SYSTEM_SLEEP => PowerEvent::MaySleep,
            SYSTEM_WILL_SLEEP => PowerEvent::WillSleep,
            _ => PowerEvent::Other,
        }
    }

    /// What the power callback reaches: the root power port, set once
    /// registration returns it, and the locks.
    struct Power {
        port: OnceLock<Port>,
        locks: Locks,
    }

    /// One sleep, held until `IOAllowPowerChange` answers it.
    struct WillSleep {
        port: Port,
        notification: isize,
    }

    impl HeldSleep for WillSleep {
        fn window(&self) -> Option<Duration> {
            Some(SLEEP_WAIT)
        }
        fn release(self) {
            // SAFETY: the port is the live root power port and the
            // notification the one this sleep announced, answered once.
            unsafe { IOAllowPowerChange(self.port, self.notification) };
        }
    }

    /// Register for system power messages on the main run loop, for the
    /// life of the process.
    pub(super) fn hold_sleep(locks: &Locks) -> Result<(), String> {
        let power = Box::into_raw(Box::new(Power {
            port: OnceLock::new(),
            locks: locks.clone(),
        }));
        let mut notify: *mut c_void = std::ptr::null_mut();
        let mut notifier: Port = 0;
        // SAFETY: `power` stays valid for the life of the process; both
        // outputs are writable.
        let port = unsafe {
            IORegisterForSystemPower(power.cast(), &raw mut notify, answer, &raw mut notifier)
        };
        if port == 0 || notify.is_null() {
            // SAFETY: registration failed, so nothing else holds `power`.
            drop(unsafe { Box::from_raw(power) });
            return Err("Could not hold sleep until the vault locks".to_owned());
        }
        // SAFETY: `power` is live and leaked; the callback reads the port
        // only from the main run loop, after this returns.
        let _ = unsafe { &*power }.port.set(port);
        // SAFETY: `notify` is the live notification port registration
        // returned; its source joins the main run loop in every common mode.
        unsafe {
            CFRunLoopAddSource(
                CFRunLoopGetMain(),
                IONotificationPortGetRunLoopSource(notify),
                kCFRunLoopCommonModes,
            );
        }
        Ok(())
    }

    /// Runs on the main run loop for each power message.
    unsafe extern "C" fn answer(refcon: *mut c_void, _: Port, message: u32, argument: *mut c_void) {
        // SAFETY: `refcon` is the `Power` leaked in `hold_sleep`.
        let power = unsafe { &*refcon.cast::<Power>() };
        let Some(&port) = power.port.get() else {
            return;
        };
        // The message argument of a sleep message is its notification id.
        let notification = argument as isize;
        match power_event(message) {
            PowerEvent::WillSleep => {
                super::hold_sleep_until_locked(WillSleep { port, notification }, &power.locks);
            }
            PowerEvent::MaySleep => {
                // SAFETY: the live root power port and this message's id.
                unsafe { IOAllowPowerChange(port, notification) };
            }
            PowerEvent::Other => {}
        }
    }

    /// Keep macOS from saving the window for restoration at next launch.
    pub(super) fn not_restorable(window: *mut c_void) {
        // SAFETY: `window` is the live `NSWindow` of a Tauri window, and
        // every Vor window is prepared on the main thread.
        let window = unsafe { &*window.cast::<objc2_app_kit::NSWindow>() };
        window.setRestorable(false);
    }

    #[cfg(test)]
    mod tests {
        use super::{power_event, PowerEvent};

        #[test]
        fn macos_holds_only_announced_sleep_and_allows_idle_sleep() {
            assert_eq!(power_event(0xE000_0280), PowerEvent::WillSleep);
            assert_eq!(power_event(0xE000_0270), PowerEvent::MaySleep);
            // kIOMessageSystemHasPoweredOn
            assert_eq!(power_event(0xE000_0300), PowerEvent::Other);
        }
    }
}

/// The general pasteboard's change count, which every copy advances.
#[cfg(target_os = "macos")]
pub fn clipboard_change_count() -> isize {
    objc2_app_kit::NSPasteboard::generalPasteboard().changeCount()
}

/// What Vor says when Windows lacks the Edge web view runtime it draws its
/// window with. Vor's installer does not download it.
#[cfg(windows)]
const MISSING_WEBVIEW: &str = "Vor needs the Microsoft Edge WebView2 Runtime, and this computer does not have it. Install the Evergreen WebView2 Runtime from Microsoft, then open Vor again.";

/// Show a plain message instead of failing silently when Windows lacks the
/// Edge web view runtime. macOS and Linux always have their system web view.
#[cfg(windows)]
pub fn require_webview() -> Result<(), String> {
    if tauri::webview_version().is_ok() {
        return Ok(());
    }
    windows::alert(MISSING_WEBVIEW);
    Err(MISSING_WEBVIEW.into())
}

#[cfg(windows)]
mod windows {
    //! Vor's hidden event window, its notification registrations, and the
    //! screen-capture check.
    #![allow(unsafe_code)]
    use super::{HeldSleep, Locks};
    use std::time::Duration;
    use windows_sys::{
        core::GUID,
        Win32::{
            Foundation::{HWND, LPARAM, LRESULT, WPARAM},
            System::{
                LibraryLoader::GetModuleHandleW,
                Power::{
                    RegisterPowerSettingNotification, RegisterSuspendResumeNotification,
                    POWERBROADCAST_SETTING,
                },
                RemoteDesktop::{WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION},
                SystemServices::GUID_CONSOLE_DISPLAY_STATE,
            },
            UI::{
                Shell::{DefSubclassProc, SetWindowSubclass},
                WindowsAndMessaging::{
                    CreateWindowExW, DefWindowProcW, GetWindowDisplayAffinity, MessageBoxW,
                    RegisterClassW, DEVICE_NOTIFY_WINDOW_HANDLE, MB_ICONERROR, MB_OK,
                    PBT_APMSUSPEND, PBT_POWERSETTINGCHANGE, WDA_EXCLUDEFROMCAPTURE,
                    WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW, WS_EX_TOOLWINDOW,
                    WS_OVERLAPPED, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
                },
            },
        },
    };

    const SUBCLASS: usize = 0x0076_6f72;
    /// `GUID_CONSOLE_DISPLAY_STATE` data: 0 off, 1 on, 2 dimmed.
    const DISPLAY_OFF: u8 = 0;
    /// Windows waits about two seconds for `PBT_APMSUSPEND` to return.
    const SUSPEND_WAIT: Duration = Duration::from_secs(2);

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    /// A blocking error message with no owner window.
    pub(super) fn alert(text: &str) {
        let (text, caption) = (wide(text), wide("Vor"));
        // SAFETY: both strings are NUL-terminated and outlive the call.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                MB_OK | MB_ICONERROR,
            )
        };
    }

    /// A hidden top-level window of a new class `class`, on this thread,
    /// whose event loop delivers its messages. Top-level windows receive
    /// power broadcasts; it never shows.
    pub(super) fn hidden_window(class: &str) -> Result<HWND, String> {
        let class = wide(class);
        // SAFETY: a null name asks for this executable's own module.
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let description = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(DefWindowProcW),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
        };
        // SAFETY: `description` is complete and its class name outlives
        // the call.
        if unsafe { RegisterClassW(&raw const description) } == 0 {
            return Err("Could not watch for sleep and screen lock".into());
        }
        // SAFETY: the class was registered above; every handle argument
        // may be null for a parentless window with no menu.
        let window = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW,
                class.as_ptr(),
                class.as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                instance,
                std::ptr::null(),
            )
        };
        if window.is_null() {
            Err("Could not watch for sleep and screen lock".into())
        } else {
            Ok(window)
        }
    }

    pub(super) fn observe(locks: Locks) -> Result<(), String> {
        let window = hidden_window("VorSystemEvents")?;
        // Vor observes these for the whole life of the process, so the
        // locks are never freed.
        let data = Box::into_raw(Box::new(locks)) as usize;
        // SAFETY: `window` is the live event window, owned by this thread's
        // event loop; `data` stays valid for the life of the process.
        let subclassed = unsafe { SetWindowSubclass(window, Some(subclass), SUBCLASS, data) };
        if subclassed == 0 {
            return Err("Could not watch for sleep and screen lock".into());
        }
        // SAFETY: each call registers the live event window for one kind
        // of notification; the registrations last as long as the window.
        let registered = unsafe {
            WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) != 0
                && RegisterSuspendResumeNotification(window, DEVICE_NOTIFY_WINDOW_HANDLE) != 0
                && RegisterPowerSettingNotification(
                    window,
                    &GUID_CONSOLE_DISPLAY_STATE,
                    DEVICE_NOTIFY_WINDOW_HANDLE,
                ) != 0
        };
        if registered {
            Ok(())
        } else {
            Err("Could not watch for sleep and screen lock".into())
        }
    }

    /// Suspend waits as long as the window procedure has not returned.
    struct Suspend;

    impl HeldSleep for Suspend {
        fn window(&self) -> Option<Duration> {
            Some(SUSPEND_WAIT)
        }
        fn release(self) {}
    }

    unsafe extern "system" fn subclass(
        window: HWND,
        message: u32,
        wparam: WPARAM,
        lparam: LPARAM,
        _: usize,
        data: usize,
    ) -> LRESULT {
        // SAFETY: `data` is the `Locks` leaked in `observe`.
        let locks = unsafe { &*(data as *const Locks) };
        // SAFETY: Windows passes `lparam` as documented for `message`.
        match unsafe { event(message, wparam, lparam) } {
            Event::Sleep => super::hold_sleep_until_locked(Suspend, locks),
            Event::Lock => (locks.soon)(),
            Event::Other => {}
        }
        // SAFETY: forwards the message unchanged to the next handler.
        unsafe { DefSubclassProc(window, message, wparam, lparam) }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Event {
        /// Suspend: lock before returning.
        Sleep,
        /// The display off, or the session locked or disconnected.
        Lock,
        Other,
    }

    /// What a window message means for the vault.
    ///
    /// # Safety
    /// For a power-setting change, `lparam` points at a
    /// `POWERBROADCAST_SETTING`, as Windows sends it.
    pub(super) unsafe fn event(message: u32, wparam: WPARAM, lparam: LPARAM) -> Event {
        match (message, u32::try_from(wparam)) {
            (WM_POWERBROADCAST, Ok(PBT_APMSUSPEND)) => Event::Sleep,
            (WM_POWERBROADCAST, Ok(PBT_POWERSETTINGCHANGE)) => {
                // SAFETY: the caller's contract.
                let setting = unsafe { &*(lparam as *const POWERBROADCAST_SETTING) };
                if same(&setting.PowerSetting, &GUID_CONSOLE_DISPLAY_STATE)
                    && setting.DataLength >= 1
                    && setting.Data[0] == DISPLAY_OFF
                {
                    Event::Lock
                } else {
                    Event::Other
                }
            }
            (
                WM_WTSSESSION_CHANGE,
                Ok(WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT),
            ) => Event::Lock,
            _ => Event::Other,
        }
    }

    fn same(a: &GUID, b: &GUID) -> bool {
        (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
    }

    /// Whether `window` is excluded from screen capture, which also keeps
    /// it out of Windows Recall's snapshots.
    pub(super) fn excluded_from_capture(window: HWND) -> bool {
        let mut affinity = 0u32;
        // SAFETY: `window` is a live window handle and `affinity` writable.
        let read = unsafe { GetWindowDisplayAffinity(window, &raw mut affinity) } != 0;
        read && affinity == WDA_EXCLUDEFROMCAPTURE
    }

    #[cfg(test)]
    mod tests {
        use super::{event, excluded_from_capture, hidden_window, Event};
        use windows_sys::Win32::{
            System::{Power::POWERBROADCAST_SETTING, SystemServices::GUID_CONSOLE_DISPLAY_STATE},
            UI::WindowsAndMessaging::{
                DestroyWindow, SetWindowDisplayAffinity, PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND,
                PBT_POWERSETTINGCHANGE, WDA_EXCLUDEFROMCAPTURE, WM_ACTIVATE, WM_POWERBROADCAST,
                WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_UNLOCK,
            },
        };

        #[test]
        fn windows_holds_suspend_and_locks_on_display_off_and_session_lock_only() {
            let display = |state: u8| POWERBROADCAST_SETTING {
                PowerSetting: GUID_CONSOLE_DISPLAY_STATE,
                DataLength: 4,
                Data: [state],
            };
            let power = |setting: &POWERBROADCAST_SETTING| {
                // SAFETY: `setting` is a valid POWERBROADCAST_SETTING.
                unsafe {
                    event(
                        WM_POWERBROADCAST,
                        PBT_POWERSETTINGCHANGE as usize,
                        std::ptr::from_ref(setting) as isize,
                    )
                }
            };
            assert_eq!(power(&display(0)), Event::Lock, "display off");
            assert_eq!(power(&display(1)), Event::Other, "display on");
            assert_eq!(power(&display(2)), Event::Other, "display dimmed");
            // SAFETY: none of these messages reads `lparam`.
            unsafe {
                assert_eq!(
                    event(WM_POWERBROADCAST, PBT_APMSUSPEND as usize, 0),
                    Event::Sleep
                );
                assert_eq!(
                    event(WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC as usize, 0),
                    Event::Other
                );
                assert_eq!(
                    event(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as usize, 0),
                    Event::Lock
                );
                assert_eq!(
                    event(WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT as usize, 0),
                    Event::Lock
                );
                assert_eq!(
                    event(WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK as usize, 0),
                    Event::Other
                );
                assert_eq!(
                    event(WM_ACTIVATE, WTS_SESSION_LOCK as usize, 0),
                    Event::Other
                );
            }
        }

        /// The check Vor runs on every window it makes: a window excluded
        /// from capture, as `contentProtected` makes it, passes; an
        /// ordinary one does not. Recall honours the same exclusion.
        #[test]
        fn a_window_passes_only_while_excluded_from_capture_and_recall() {
            let window = hidden_window("VorCaptureCheck").unwrap();
            assert!(!excluded_from_capture(window), "an ordinary window");
            // SAFETY: the window is live and owned by this thread.
            assert_ne!(
                unsafe { SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE) },
                0
            );
            assert!(excluded_from_capture(window), "a protected window");
            // SAFETY: the window is live, owned by this thread, and
            // destroyed once.
            unsafe { DestroyWindow(window) };
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{HeldSleep, Lock, Locks};
    use dbus::{
        arg::{OwnedFd, PropMap, RefArg},
        blocking::{
            stdintf::org_freedesktop_dbus::{Properties, PropertiesPropertiesChanged},
            Connection,
        },
        message::{MatchRule, SignalArgs},
        Message,
    };
    use std::time::Duration;

    const LOGIND: &str = "org.freedesktop.login1";
    const LOGIND_PATH: &str = "/org/freedesktop/login1";
    const LOGIND_MANAGER: &str = "org.freedesktop.login1.Manager";
    const LOGIND_SESSION: &str = "org.freedesktop.login1.Session";
    const CALL_TIMEOUT: Duration = Duration::from_secs(5);

    /// Follow sleep and the screen lock through logind on the system bus
    /// only. Vor keeps no session-bus connection: any process that reaches
    /// the session bus can have the user's service manager start an
    /// unconfined program, so Vor's walls close it off.
    pub(super) fn observe(locks: &Locks) -> Result<(), String> {
        // A computer that cannot sleep has no sleep to hold and needs no
        // system bus; any other must reach it.
        match Connection::new_system() {
            Ok(system) => observe_system(system, locks),
            Err(_) if !can_sleep() => Ok(()),
            Err(_) => Err("Could not reach the system bus".to_owned()),
        }
    }

    /// Whether logind's changed session properties say the screen locked:
    /// GNOME, KDE and other lockers set `LockedHint`.
    pub(super) fn locked_hint(changed: &PropMap) -> bool {
        changed
            .get("LockedHint")
            .and_then(|value| value.0.as_u64())
            .is_some_and(|locked| locked != 0)
    }

    fn can_sleep() -> bool {
        super::can_sleep(
            std::fs::read_to_string("/sys/power/state"),
            std::path::Path::new("/sys/kernel").exists(),
        )
    }

    /// Hold sleep through logind, and lock on the session's own lock.
    fn observe_system(system: Connection, locks: &Locks) -> Result<(), String> {
        hold_sleep(&system, locks.clone())?;
        let session = system
            .with_proxy(LOGIND, LOGIND_PATH, CALL_TIMEOUT)
            .method_call::<(dbus::Path<'static>,), _, _, _>(
                LOGIND_MANAGER,
                "GetSessionByPID",
                (std::process::id(),),
            );
        // Outside a logind session there is no session lock to follow.
        if let Ok((path,)) = session {
            watch(
                &system,
                MatchRule::new_signal(LOGIND_SESSION, "Lock").with_path(path.clone()),
                locks.soon.clone(),
            )?;
            let lock = locks.soon.clone();
            system
                .add_match(
                    PropertiesPropertiesChanged::match_rule(Some(&LOGIND.into()), Some(&path))
                        .static_clone(),
                    move |changed: PropertiesPropertiesChanged, _: &Connection, _: &Message| {
                        if changed.interface_name == LOGIND_SESSION
                            && locked_hint(&changed.changed_properties)
                        {
                            lock();
                        }
                        true
                    },
                )
                .map_err(|_| "Could not watch for the screen lock".to_owned())?;
        }
        listen(system);
        Ok(())
    }

    /// logind's `delay` inhibitor: while Vor holds its descriptor, sleep
    /// waits for Vor, up to logind's `InhibitDelayMaxUSec`.
    pub(super) struct Inhibitor<F> {
        pub(super) descriptor: F,
        pub(super) window: Option<Duration>,
    }

    impl<F> HeldSleep for Inhibitor<F> {
        fn window(&self) -> Option<Duration> {
            self.window
        }
        /// Closing the descriptor lets logind go ahead.
        fn release(self) {
            drop(self.descriptor);
        }
    }

    /// Take a new inhibitor; `None` when logind refuses one.
    fn inhibit(system: &Connection) -> Option<Inhibitor<OwnedFd>> {
        let logind = system.with_proxy(LOGIND, LOGIND_PATH, CALL_TIMEOUT);
        let (descriptor,): (OwnedFd,) = logind
            .method_call(
                LOGIND_MANAGER,
                "Inhibit",
                ("sleep", "Vor", "Vor locks the open vault first", "delay"),
            )
            .ok()?;
        let window = logind
            .get::<u64>(LOGIND_MANAGER, "InhibitDelayMaxUSec")
            .ok()
            .map(Duration::from_micros);
        Some(Inhibitor { descriptor, window })
    }

    /// Hold an inhibitor from startup. `PrepareForSleep(true)` locks and
    /// then closes it; `PrepareForSleep(false)`, on resume, takes the next.
    fn hold_sleep(system: &Connection, locks: Locks) -> Result<(), String> {
        let mut held = inhibit(system);
        system
            .add_match(
                MatchRule::new_signal(LOGIND_MANAGER, "PrepareForSleep"),
                move |(): (), system: &Connection, message: &Message| {
                    match message.get1::<bool>() {
                        Some(true) => super::hold_sleep_until_locked(held.take(), &locks),
                        Some(false) if held.is_none() => {
                            held = inhibit(system);
                        }
                        Some(false) | None => {}
                    }
                    true
                },
            )
            .map(drop)
            .map_err(|_| "Could not watch for sleep".into())
    }

    fn watch(connection: &Connection, rule: MatchRule<'static>, lock: Lock) -> Result<(), String> {
        connection
            .add_match(rule, move |(): (), _, message: &Message| {
                if locks(message.get1::<bool>()) {
                    lock();
                }
                true
            })
            .map(drop)
            .map_err(|_| "Could not watch for the screen lock".into())
    }

    /// `Lock` carries no arguments and always locks.
    pub(super) fn locks(argument: Option<bool>) -> bool {
        argument.unwrap_or(true)
    }

    /// Each connection waits on its own socket for the life of the process.
    fn listen(connection: Connection) {
        std::thread::spawn(
            move || {
                while connection.process(Duration::from_secs(3600)).is_ok() {}
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{can_sleep, hold_sleep_until_locked, HeldSleep, Locks};
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    type Log = Arc<Mutex<Vec<&'static str>>>;

    fn locks(log: &Log) -> Locks {
        let (now, late, soon) = (log.clone(), log.clone(), log.clone());
        Locks {
            soon: Arc::new(move || soon.lock().unwrap().push("lock soon")),
            now: Arc::new(move || now.lock().unwrap().push("lock")),
            late: Arc::new(move || late.lock().unwrap().push("late")),
        }
    }

    /// A power source holding sleep for `window`.
    struct FakeSleep {
        log: Log,
        window: Duration,
    }
    impl HeldSleep for FakeSleep {
        fn window(&self) -> Option<Duration> {
            Some(self.window)
        }
        fn release(self) {
            self.log.lock().unwrap().push("release");
        }
    }

    #[test]
    fn only_a_kernel_with_no_sleep_state_cannot_sleep() {
        let absent = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        let denied = || Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert!(!can_sleep(absent(), true), "no power management at all");
        assert!(!can_sleep(Ok("\n".to_owned()), true), "no sleep state");
        assert!(can_sleep(Ok("freeze mem disk\n".to_owned()), true));
        assert!(can_sleep(absent(), false), "/sys is not mounted");
        assert!(can_sleep(denied(), true), "unread means it may sleep");
    }

    #[test]
    fn sleep_is_released_only_after_the_lock() {
        let log = Log::default();
        let sleep = FakeSleep {
            log: log.clone(),
            window: Duration::from_secs(3600),
        };
        hold_sleep_until_locked(sleep, &locks(&log));
        assert_eq!(*log.lock().unwrap(), ["lock", "release"]);
    }

    #[test]
    fn a_lock_that_outlasts_the_hold_is_told_to_the_next_unlock() {
        let log = Log::default();
        let sleep = FakeSleep {
            log: log.clone(),
            window: Duration::ZERO,
        };
        hold_sleep_until_locked(sleep, &locks(&log));
        assert_eq!(*log.lock().unwrap(), ["lock", "release", "late"]);
    }

    #[test]
    fn sleep_without_a_hold_still_locks_and_is_told_to_the_next_unlock() {
        let log = Log::default();
        hold_sleep_until_locked(None::<FakeSleep>, &locks(&log));
        assert_eq!(*log.lock().unwrap(), ["lock", "late"]);
    }

    /// The Linux hold is logind's descriptor: it closes only once the vault
    /// has locked.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_closes_its_inhibitor_only_after_the_lock() {
        struct Descriptor(Log);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                self.0.lock().unwrap().push("release");
            }
        }
        let log = Log::default();
        let inhibitor = super::linux::Inhibitor {
            descriptor: Descriptor(log.clone()),
            window: Some(Duration::from_secs(5)),
        };
        hold_sleep_until_locked(inhibitor, &locks(&log));
        assert_eq!(*log.lock().unwrap(), ["lock", "release"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_locks_on_logind_s_lock() {
        assert!(super::linux::locks(None), "Lock");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_logind_locked_hint_locks_the_vault() {
        use dbus::arg::{PropMap, RefArg, Variant};
        let changed = |locked: bool| -> PropMap {
            PropMap::from([(
                "LockedHint".to_owned(),
                Variant(Box::new(locked) as Box<dyn RefArg>),
            )])
        };
        assert!(super::linux::locked_hint(&changed(true)));
        assert!(!super::linux::locked_hint(&changed(false)), "unlocked");
        assert!(
            !super::linux::locked_hint(&PropMap::new()),
            "another property"
        );
    }
}
