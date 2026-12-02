//! The desktop world: the real `vor-desktop`, its real secure windows and
//! its real web view, driven as a person would, while this test reads the
//! process's whole live memory after every step.
//!
//! On Linux (`scripts/memory-world.sh --desktop`) the app runs as `nobody`
//! under a virtual display with a window manager: `WebKitWebDriver` starts it
//! and sends the page's own commands (`enter_secret`, `execute`,
//! `show_secret`, `copy`), and `xdotool` types into the GTK secure window
//! that opens. The web view's processes are read too, and must never hold
//! any canary. On macOS (`scripts/memory-world.sh --macos`) a debug build
//! signed with `get-task-allow` is read through its Mach task, and the page
//! and the `AppKit` sheets are driven through the Accessibility API.
//!
//! Every canary moves through a [`Phase`] as the steps go by, as in the
//! memory world: typed into the secure window, held in a slot until the
//! command that uses it, on the clipboard until it is cleared, and then
//! gone. A canary found outside the phases that allow it fails the world,
//! and so does a proof canary that is not found where it was planted.
#![cfg(any(target_os = "linux", target_os = "macos"))]
#[cfg(target_os = "linux")]
use serde_json::{json, Value};
use std::{
    hash::{BuildHasher, RandomState},
    path::{Path, PathBuf},
    time::Duration,
};
use vor_forensics::{canary::Secret, checked::Checked, scan::Scanner};

/// The canary the app carries in its environment, which proves the scan
/// reads its memory.
const PLANTED: &str = "Planted-7Hq2Lw9Xz4Rt6Mv8Np3Ks5";
const CANARY_CHARS: usize = 28;
/// How long the world waits for a window, a page or a reply before it
/// says what it was waiting for.
const PATIENCE: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);

/// What a canary stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    VaultPassword,
    WrongPassword,
    /// A masked field of an entry.
    #[cfg(target_os = "linux")]
    EntryPassword,
    /// A note, typed on several lines.
    #[cfg(target_os = "linux")]
    EntryNote,
    /// Planted in the app's environment: must be found in the app.
    Planted,
    /// Planted in the page's own heap: must be found in the web view.
    #[cfg(target_os = "linux")]
    PagePlanted,
}

impl Kind {
    /// A canary planted to prove the scan reads where it was planted.
    fn proof(self) -> bool {
        #[cfg(target_os = "linux")]
        if self == Self::PagePlanted {
            return true;
        }
        self == Self::Planted
    }
}

/// Where a canary is in its life, which says whether it may be in the
/// app's memory. The web view may hold none of them, ever.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    /// In the open secure window, typed or shown.
    InWindow,
    /// In the slot the secure window filled, until a command uses it.
    InSlot,
    /// On the clipboard, which this app serves until it is cleared.
    #[cfg(target_os = "linux")]
    OnClipboard,
    /// Used by the command that took it from its slot.
    Entered,
    /// Saved in an entry, and not shown since.
    #[cfg(target_os = "linux")]
    Saved,
    /// Shown in the secure window, which was hidden since.
    #[cfg(target_os = "linux")]
    Revealed,
    /// The vault locked since.
    Locked,
}

impl Phase {
    fn allowed_in_app(self) -> bool {
        #[cfg(target_os = "linux")]
        if self == Self::OnClipboard {
            return true;
        }
        matches!(self, Self::InWindow | Self::InSlot)
    }
}

struct Canary {
    kind: Kind,
    phase: Phase,
    secret: Secret,
    text: String,
}

/// One canary found where its phase forbids it, or a proof canary missing.
#[derive(Debug)]
struct Violation {
    step: &'static str,
    what: String,
}

/// A canary of printable text with a quote in it, so its JSON form differs
/// from its raw bytes.
fn canary_text(random: &RandomState, counter: &mut u64) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut text: String = (0..CANARY_CHARS)
        .map(|_| {
            *counter += 1;
            let draw = random.hash_one(*counter);
            let index = usize::try_from(draw % ALPHABET.len() as u64)
                .expect("remainder is smaller than the alphabet");
            char::from(ALPHABET[index])
        })
        .collect();
    text.insert(CANARY_CHARS / 2, '"');
    text
}

/// One key the person presses in a secure window.
#[derive(Clone, Copy, Debug)]
enum Key<'a> {
    Text(&'a str),
    /// To the next field.
    Tab,
    /// Done: the window's default answer from a one-line field.
    Done,
    /// Done from a note, whose field takes the Return key for itself.
    #[cfg(target_os = "linux")]
    DoneFromNote,
    /// Hide, or Cancel.
    #[cfg(target_os = "linux")]
    Escape,
}

/// What the world reads on a platform: the app's memory, and the web
/// view's where it can (none where it cannot).
trait Inspect {
    fn scan_app(&mut self, scanner: &Scanner) -> Checked;
    fn scan_web_view(&mut self, scanner: &Scanner) -> Vec<Checked>;
}

/// What the world drives on a platform that runs the page's own commands:
/// start one and learn how it ended, press keys in the secure window titled
/// so, follow the window a lock replaces, and plant a canary in the page.
#[cfg(target_os = "linux")]
trait Desktop: Inspect {
    /// Start `command` with `args` from the page, as the page does: as the
    /// bytes of its JSON when `raw`. Returns at once.
    fn begin(&mut self, command: &str, args: &Value, raw: bool) -> Pending;
    /// How `pending` ended.
    fn finish(&mut self, pending: Pending) -> Result<Value, String>;
    /// Wait for the secure window titled `title`, then press `keys` in it.
    fn press(&mut self, title: &str, keys: &[Key<'_>]);
    /// Lock from the page, and follow the window the lock makes in its
    /// place, once its page is ready. The page that asked is gone, so the
    /// lock's reply goes nowhere.
    fn lock(&mut self);
    /// Keep `text` in the page's own heap.
    fn plant_in_page(&mut self, text: &str);
}

/// A command the page started, by the number the world gave it.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug)]
struct Pending(u64);

struct World<D> {
    desktop: D,
    random: RandomState,
    counter: u64,
    canaries: Vec<Canary>,
    violations: Vec<Violation>,
    /// The page planted in now holds its canary.
    page_planted: bool,
}

impl<D: Inspect> World<D> {
    fn new(desktop: D) -> Self {
        let mut world = Self {
            desktop,
            random: RandomState::new(),
            counter: 0,
            canaries: Vec::new(),
            violations: Vec::new(),
            page_planted: false,
        };
        world.track(Kind::Planted, Phase::InWindow, PLANTED.to_owned());
        world
    }

    fn text(&mut self) -> String {
        canary_text(&self.random, &mut self.counter)
    }

    fn track(&mut self, kind: Kind, phase: Phase, text: String) -> usize {
        self.canaries.push(Canary {
            kind,
            phase,
            secret: Secret::new(text.clone().into_bytes()).expect("canaries are long enough"),
            text,
        });
        self.canaries.len() - 1
    }

    fn set(&mut self, canary: usize, phase: Phase) {
        self.canaries[canary].phase = phase;
    }

    fn lock_all(&mut self) {
        for canary in &mut self.canaries {
            if !canary.kind.proof() {
                canary.phase = Phase::Locked;
            }
        }
    }

    /// Read the app and the web view, and note every canary out of place.
    fn check(&mut self, step: &'static str) {
        eprintln!("native memory check: {step}");
        let secrets: Vec<Secret> = self
            .canaries
            .iter()
            .map(|canary| canary.secret.clone())
            .collect();
        let scanner = Scanner::new(&secrets).expect("a scanner over the canaries");
        let app = self.desktop.scan_app(&scanner);
        for (index, canary) in self.canaries.iter().enumerate() {
            if canary.phase == Phase::InWindow && !canary.kind.proof() {
                assert!(
                    app.found().iter().any(|found| found.hit.canary == index),
                    "{step}: {:?} was not found in its native window",
                    canary.kind,
                );
            }
        }
        let mut planted_found = false;
        for found in app.found() {
            let canary = &self.canaries[found.hit.canary];
            if canary.kind == Kind::Planted {
                planted_found = true;
            } else if !canary.kind.proof() && !canary.phase.allowed_in_app() {
                self.violations.push(Violation {
                    step,
                    what: format!(
                        "{:?} ({:?}) in the app as {:?}, {}",
                        canary.kind,
                        canary.phase,
                        found.hit.encoding,
                        found.place()
                    ),
                });
            }
        }
        if !planted_found {
            self.violations.push(Violation {
                step,
                what: "the canary planted in the app's environment was not found: \
                       the scan did not read its memory"
                    .to_owned(),
            });
        }
        let mut page_found = false;
        for checked in self.desktop.scan_web_view(&scanner) {
            for found in checked.found() {
                let canary = &self.canaries[found.hit.canary];
                // The app's own environment is inherited, so only the
                // page's own proof canary says the page was read.
                if canary.kind.proof() {
                    page_found |= canary.kind != Kind::Planted;
                } else {
                    self.violations.push(Violation {
                        step,
                        what: format!(
                            "{:?} ({:?}) in the web view as {:?}, {}",
                            canary.kind,
                            canary.phase,
                            found.hit.encoding,
                            found.place()
                        ),
                    });
                }
            }
        }
        if self.page_planted && !page_found {
            self.violations.push(Violation {
                step,
                what: "the canary planted in the page was not found: \
                       the scan did not read the web view's memory"
                    .to_owned(),
            });
        }
    }

    /// Fail with every violation noted.
    fn report(&self) {
        if self.violations.is_empty() {
            return;
        }
        let report: Vec<String> = self
            .violations
            .iter()
            .map(|violation| format!("{}: {}", violation.step, violation.what))
            .collect();
        panic!(
            "{} canaries out of place:\n{}",
            report.len(),
            report.join("\n")
        );
    }
}

#[cfg(target_os = "linux")]
impl<D: Desktop> World<D> {
    fn plant_page(&mut self) {
        let text = self.text();
        self.desktop.plant_in_page(&text);
        // Canary indexes are identities retained by the schedule. Replacing
        // the page proof must not move the password or entry canaries.
        if let Some(canary) = self
            .canaries
            .iter_mut()
            .find(|canary| canary.kind == Kind::PagePlanted)
        {
            canary.secret =
                Secret::new(text.clone().into_bytes()).expect("canaries are long enough");
            canary.text = text;
            canary.phase = Phase::InWindow;
        } else {
            self.track(Kind::PagePlanted, Phase::InWindow, text);
        }
        self.page_planted = true;
    }

    /// Run a command of the page's to its end.
    fn run(&mut self, step: &'static str, command: &str, args: &Value, raw: bool) -> Value {
        let pending = self.desktop.begin(command, args, raw);
        self.desktop
            .finish(pending)
            .unwrap_or_else(|error| panic!("{step}: {command} was refused: {error}"))
    }

    fn execute(&mut self, step: &'static str, request: &Value) -> Value {
        self.run(step, "execute", request, true)
    }

    /// Ask for `fill` into `slot`, type `keys` into the secure window
    /// titled `title`, check after typing and before Done, and see the slot
    /// filled.
    fn enter(
        &mut self,
        step: &'static str,
        slot: &str,
        fill: &Value,
        title: &str,
        typing: &[Key<'_>],
        typed: &[usize],
    ) {
        let pending = self.desktop.begin(
            "enter_secret",
            &json!({"enter": {"slot": slot, "fill": fill}}),
            false,
        );
        self.desktop.press(title, typing);
        self.check(step);
        let done = if matches!(fill["lines"].as_str(), Some("several")) {
            Key::DoneFromNote
        } else {
            Key::Done
        };
        self.desktop.press(title, &[done]);
        let entered = self
            .desktop
            .finish(pending)
            .unwrap_or_else(|error| panic!("{step}: the secure window failed: {error}"));
        assert_eq!(entered["kind"], "entered", "{step}: {entered}");
        for canary in typed {
            self.set(*canary, Phase::InSlot);
        }
        self.check(step);
    }

    /// The vault's one entry's current revision.
    fn revision(&mut self, key: &str) -> Value {
        let directory = self.execute("list", &json!({"kind": "list"}));
        directory["shared"][0]["entries"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["key"] == key))
            .and_then(|row| row["revisions"].get(0).cloned())
            .unwrap_or_else(|| panic!("no revision of {key} in {directory}"))
    }

    fn lock(&mut self, step: &'static str) {
        self.desktop.lock();
        self.page_planted = false;
        self.lock_all();
        self.plant_page();
        self.check(step);
    }

    /// Type the vault's password, or another, and open with it.
    fn unlock(&mut self, step: &'static str, password: usize) -> Result<Value, String> {
        let text = self.canaries[password].text.clone();
        self.set(password, Phase::InWindow);
        self.enter(
            step,
            "password",
            &json!({"kind": "password"}),
            UNLOCK_TITLE,
            &[Key::Text(&text)],
            &[password],
        );
        let pending = self.desktop.begin(
            "execute",
            &json!({"kind": "open", "password": {"entered": "password"}}),
            true,
        );
        self.desktop.finish(pending)
    }

    /// The whole schedule.
    fn play(&mut self) {
        self.plant_page();
        self.check("start");

        let password = self.text();
        let password = self.track(Kind::VaultPassword, Phase::InWindow, password);
        let text = self.canaries[password].text.clone();
        self.enter(
            "create",
            "new-password",
            &json!({"kind": "new_password"}),
            NEW_PASSWORD_TITLE,
            &[Key::Text(&text), Key::Tab, Key::Text(&text)],
            &[password],
        );
        self.execute(
            "create",
            &json!({"kind": "create", "password": {"entered": "new-password"}}),
        );
        self.set(password, Phase::Entered);
        self.check("create");
        self.execute("create shared", &json!({"kind": "create_shared"}));
        self.check("create shared");

        self.lock("lock");

        self.unlock("first reopen", password)
            .unwrap_or_else(|error| {
                panic!("first reopen: the vault's password was refused: {error}")
            });
        self.set(password, Phase::Entered);
        self.check("first reopen");
        self.lock("lock after first reopen");

        let wrong = self.text();
        let wrong = self.track(Kind::WrongPassword, Phase::InWindow, wrong);
        assert!(
            self.unlock("wrong password", wrong).is_err(),
            "a mistyped password opened the vault"
        );
        // A refused command keeps its slot, until the page leaves the form.
        self.check("wrong password");
        self.run("close secrets", "close_secrets", &json!({}), false);
        self.set(wrong, Phase::Entered);
        self.check("close secrets");

        self.unlock("open", password)
            .unwrap_or_else(|error| panic!("open: the vault's password was refused: {error}"));
        self.set(password, Phase::Entered);
        self.check("open");

        let field = self.text();
        let field = self.track(Kind::EntryPassword, Phase::InWindow, field);
        let typed = self.canaries[field].text.clone();
        self.enter(
            "type a masked field",
            "field-password",
            &json!({"kind": "field", "label": "password", "lines": "one"}),
            "^type password$",
            &[Key::Text(&typed)],
            &[field],
        );
        let note = self.text();
        let note = self.track(Kind::EntryNote, Phase::InWindow, note);
        let typed = self.canaries[note].text.clone();
        self.enter(
            "type a note",
            "field-notes",
            &json!({"kind": "field", "label": "notes", "lines": "several"}),
            "^type notes$",
            &[Key::Text(&typed)],
            &[note],
        );
        self.execute(
            "save",
            &json!({"kind": "set_value", "vault": {"shared": 0}, "key": ENTRY,
                    "value": {"fields": [
                        {"name": "password", "kind": "secret", "value": {"entered": "field-password"}},
                        {"name": "notes", "kind": "secret", "value": {"entered": "field-notes"}},
                    ], "files": []},
                    "expected": []}),
        );
        self.set(field, Phase::Saved);
        self.set(note, Phase::Saved);
        self.check("save");

        let revision = self.revision(ENTRY);
        let reveal = json!({"kind": "reveal", "vault": {"shared": 0}, "revision": revision,
                            "field": "password"});
        let pending = self.desktop.begin("show_secret", &reveal, true);
        self.desktop.press("^password$", &[]);
        self.set(field, Phase::InWindow);
        self.check("show");
        self.desktop.press("^password$", &[Key::Escape]);
        self.desktop
            .finish(pending)
            .unwrap_or_else(|error| panic!("show: {error}"));
        self.set(field, Phase::Revealed);
        self.check("hide");

        self.run("copy", "copy", &reveal, true);
        self.set(field, Phase::OnClipboard);
        self.check("copy");

        self.lock("lock after copy");
        self.report();
    }
}

#[cfg(target_os = "linux")]
const ENTRY: &str = "Logins/desktop";
/// The secure windows' titles, as patterns: the questions
/// `vor_app::native_secrets` asks.
#[cfg(target_os = "linux")]
const NEW_PASSWORD_TITLE: &str = "^choose a password$";
#[cfg(target_os = "linux")]
const UNLOCK_TITLE: &str = "^your vault.*s password$";

/// Wait until `ready` gives a value, saying what was awaited if it never
/// does.
fn until<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let start = std::time::Instant::now();
    loop {
        if let Some(value) = ready() {
            return value;
        }
        assert!(start.elapsed() < PATIENCE, "gave up waiting for {what}");
        std::thread::sleep(POLL);
    }
}

/// The desktop binary under test, from `VOR_DESKTOP`.
fn desktop_binary() -> PathBuf {
    let binary = std::env::var_os("VOR_DESKTOP").map(PathBuf::from).expect(
        "VOR_DESKTOP names the vor-desktop binary to read: run scripts/memory-world.sh \
         --desktop (Linux) or --macos",
    );
    assert!(binary.is_file(), "{} is missing", binary.display());
    binary
}

/// A private home for the app, owned by `owner` when the world runs as
/// root for someone else.
fn home(root: &Path, owner: Option<u32>) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))
        .expect("open the temporary folder to the app's user");
    let home = root.join("home");
    std::fs::create_dir(&home).expect("a home folder");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700))
        .expect("a private home folder");
    if let Some(owner) = owner {
        std::os::unix::fs::chown(&home, Some(owner), Some(owner)).expect("the app's home");
    }
    home
}

/// The Linux desktop: `Xvfb`, a window manager, `WebKitWebDriver` starting the
/// app as `nobody`, and `xdotool`.
#[cfg(target_os = "linux")]
mod linux {
    use super::{until, Desktop, Key, Pending};
    use serde_json::{json, Value};
    use std::{
        collections::BTreeMap,
        io::{Read, Write},
        net::TcpStream,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        time::Duration,
    };
    use vor_forensics::{
        checked::Checked,
        process::{Process, ProcessError},
        scan::Scanner,
    };

    const DISPLAY: &str = ":99";
    const DRIVER_PORT: u16 = 4444;
    /// The unprivileged user the app runs as: `nobody`.
    pub const USER: u32 = 65534;

    /// A program the world starts and ends with itself.
    struct Running(Child);

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn start(program: &str, args: &[&str]) -> Running {
        Running(
            Command::new(program)
                .args(args)
                .env("DISPLAY", DISPLAY)
                .stdout(Stdio::null())
                .spawn()
                .unwrap_or_else(|error| panic!("start {program}: {error}")),
        )
    }

    pub struct Linux {
        session: String,
        binary: PathBuf,
        started: u64,
        driver: Running,
        _window_manager: Running,
        _display: Running,
    }

    impl Linux {
        pub fn new(binary: &Path, home: &Path) -> Self {
            let display = start("Xvfb", &[DISPLAY, "-screen", "0", "1280x900x24", "-ac"]);
            until("the virtual display", || {
                Command::new("xdpyinfo")
                    .env("DISPLAY", DISPLAY)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .ok()
                    .filter(std::process::ExitStatus::success)
            });
            let window_manager = start("openbox", &[]);
            // The driver, and the app it starts, run as `nobody` with a
            // session bus of their own, the planted canary in their
            // environment.
            let port = format!("--port={DRIVER_PORT}");
            let driver = Running(
                Command::new("/usr/bin/setpriv")
                    .args([
                        "--reuid=65534",
                        "--regid=65534",
                        "--clear-groups",
                        "dbus-run-session",
                        "--",
                        "WebKitWebDriver",
                        port.as_str(),
                    ])
                    .env_clear()
                    .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                    .env("HOME", home)
                    .env("DISPLAY", DISPLAY)
                    .env("PLANTED", super::PLANTED)
                    .env("TAURI_WEBVIEW_AUTOMATION", "true")
                    // The container has no user namespaces for WebKit's
                    // own sandbox.
                    .env("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS", "1")
                    .current_dir(home)
                    .spawn()
                    .expect("start WebKitWebDriver"),
            );
            until("WebKitWebDriver to listen", || {
                http("GET", "/status", &Value::Null)
                    .ok()
                    .filter(|status| status["ready"] == true)
            });
            let created = http(
                "POST",
                "/session",
                &json!({"capabilities": {"alwaysMatch": {"webkitgtk:browserOptions": {
                    "binary": binary, "args": []}}}}),
            )
            .unwrap_or_else(|error| panic!("WebKitWebDriver could not start the app: {error}"));
            let session = created["sessionId"]
                .as_str()
                .unwrap_or_else(|| panic!("no session in {created}"))
                .to_owned();
            let linux = Self {
                session,
                binary: std::fs::canonicalize(binary).expect("the desktop executable"),
                started: 0,
                driver,
                _window_manager: window_manager,
                _display: display,
            };
            linux.await_page();
            linux
        }

        fn session_path(&self, path: &str) -> String {
            format!("/session/{}{path}", self.session)
        }

        /// Run `script` in the page with `args`, and its value.
        fn script(&self, script: &str, args: &Value) -> Result<Value, String> {
            http(
                "POST",
                &self.session_path("/execute/sync"),
                &json!({"script": script, "args": args}),
            )
        }

        fn await_page(&self) {
            until("the page to load", || {
                self.script(
                    "return document.readyState === 'complete' && \
                     typeof window.__TAURI__ === 'object';",
                    &json!([]),
                )
                .ok()
                .filter(|ready| *ready == true)
            });
        }

        fn handles(&self) -> Vec<String> {
            http("GET", &self.session_path("/window/handles"), &Value::Null)
                .ok()
                .and_then(|handles| {
                    handles.as_array().map(|handles| {
                        handles
                            .iter()
                            .filter_map(|handle| handle.as_str().map(str::to_owned))
                            .collect()
                    })
                })
                .unwrap_or_default()
        }

        /// The processes the driver started, by parent.
        fn tree() -> BTreeMap<u32, Vec<(u32, String)>> {
            let mut children: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();
            for entry in std::fs::read_dir("/proc").expect("/proc").flatten() {
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse().ok())
                else {
                    continue;
                };
                let (Ok(stat), Ok(comm)) = (
                    std::fs::read_to_string(entry.path().join("stat")),
                    std::fs::read_to_string(entry.path().join("comm")),
                ) else {
                    continue;
                };
                let parent = stat
                    .rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                    .and_then(|parent| parent.parse().ok());
                if let Some(parent) = parent {
                    children
                        .entry(parent)
                        .or_default()
                        .push((pid, comm.trim().to_owned()));
                }
            }
            children
        }

        /// Every process below `root` whose name `wanted` accepts.
        fn below(root: u32, wanted: impl Fn(&str) -> bool) -> Vec<u32> {
            let tree = Self::tree();
            let (mut found, mut next) = (Vec::new(), vec![root]);
            while let Some(parent) = next.pop() {
                for (pid, name) in tree.get(&parent).into_iter().flatten() {
                    if wanted(name) {
                        found.push(*pid);
                    }
                    next.push(*pid);
                }
            }
            found
        }

        fn app(&self) -> u32 {
            let driver = self.driver.0.id();
            until("the app's process", || {
                // Hardening re-execs /proc/self/exe, changing comm to "exe".
                // Match the actual executable, not that mutable process name.
                Self::below(driver, |_| true).into_iter().find(|pid| {
                    std::fs::read_link(format!("/proc/{pid}/exe"))
                        .is_ok_and(|binary| binary == self.binary)
                })
            })
        }

        fn xdotool(args: &[&str]) -> Result<String, String> {
            let output = Command::new("xdotool")
                .args(args)
                .env("DISPLAY", DISPLAY)
                .output()
                .map_err(|error| error.to_string())?;
            if output.status.success() {
                Ok(String::from_utf8_lossy(&output.stdout).into_owned())
            } else {
                Err(String::from_utf8_lossy(&output.stderr).into_owned())
            }
        }
    }

    impl super::Inspect for Linux {
        fn scan_app(&mut self, scanner: &Scanner) -> Checked {
            let app = Process::new(self.app()).expect("the app's process");
            let hardening = app
                .hardening()
                .unwrap_or_else(|error| panic!("read the app's hardening: {error}"));
            assert_eq!(
                hardening.core_limit,
                (Some(0), Some(0)),
                "core dumps are on"
            );
            assert!(!hardening.dumpable, "the kernel would dump the app");
            app.scan(scanner)
                .unwrap_or_else(|error| panic!("read the app's memory: {error}"))
        }

        fn scan_web_view(&mut self, scanner: &Scanner) -> Vec<Checked> {
            let web = Self::below(self.app(), |name| name.starts_with("WebKit"));
            assert!(!web.is_empty(), "the app runs no web view processes");
            web.into_iter()
                .filter_map(|pid| {
                    match Process::new(pid).and_then(|process| process.scan(scanner)) {
                        Ok(checked) => Some(checked),
                        // A process that ended since the listing holds nothing.
                        Err(ProcessError::Ended) => None,
                        Err(error) => panic!("read web view process {pid}: {error}"),
                    }
                })
                .collect()
        }
    }

    impl Desktop for Linux {
        fn begin(&mut self, command: &str, args: &Value, raw: bool) -> Pending {
            self.started += 1;
            let id = self.started;
            eprintln!("native memory driver: command {id} ({command})");
            self.script(
                "const [id, command, args, raw] = arguments; \
                 const started = window.__vorWorld = window.__vorWorld || {}; \
                 started[id] = {state: 'running'}; \
                 const sent = raw ? new TextEncoder().encode(JSON.stringify(args)) : args; \
                 window.__TAURI__.core.invoke(command, sent).then( \
                   value => { started[id] = {state: 'done', value: value === undefined ? null : value}; }, \
                   error => { started[id] = {state: 'refused', error: String(error)}; }); \
                 return true;",
                &json!([id, command, args, raw]),
            )
            .unwrap_or_else(|error| panic!("start {command}: {error}"));
            Pending(id)
        }

        fn finish(&mut self, pending: Pending) -> Result<Value, String> {
            let ended = until("a command to end", || {
                let state = self
                    .script(
                        "return (window.__vorWorld || {})[arguments[0]] || null;",
                        &json!([pending.0]),
                    )
                    .unwrap_or_else(|error| panic!("observe command {}: {error}", pending.0));
                (state["state"] != "running" && !state.is_null()).then_some(state)
            });
            match ended["state"].as_str() {
                Some("done") => Ok(ended["value"].clone()),
                _ => Err(ended["error"].as_str().unwrap_or("refused").to_owned()),
            }
        }

        fn press(&mut self, title: &str, keys: &[Key<'_>]) {
            // Native prompts use the generic title Vor: their full message is
            // in the dialog body. Select this app's modal window, never the
            // main window that happens to have the same title.
            let pid = self.app().to_string();
            let window = until(&format!("the secure window for {title}"), || {
                let ids = Self::xdotool(&["search", "--onlyvisible", "--pid", &pid, "--name", "."])
                    .ok()?;
                ids.lines().find_map(|id| {
                    Command::new("xprop")
                        .args(["-id", id, "_NET_WM_STATE"])
                        .env("DISPLAY", DISPLAY)
                        .output()
                        .ok()
                        .filter(|output| {
                            output.status.success()
                                && String::from_utf8_lossy(&output.stdout)
                                    .contains("_NET_WM_STATE_MODAL")
                        })
                        .map(|_| id.to_owned())
                })
            });
            Self::xdotool(&["windowactivate", "--sync", &window])
                .unwrap_or_else(|error| panic!("focus the secure window: {error}"));
            for key in keys {
                let done = match key {
                    Key::Text(text) => {
                        Self::xdotool(&["type", "--clearmodifiers", "--delay", "15", "--", *text])
                    }
                    Key::Tab => Self::xdotool(&["key", "--clearmodifiers", "Tab"]),
                    Key::Done => Self::xdotool(&["key", "--clearmodifiers", "Return"]),
                    // From the note, the only field, focus wraps back to
                    // the last button, Done.
                    Key::DoneFromNote => {
                        Self::xdotool(&["key", "--clearmodifiers", "shift+Tab", "Return"])
                    }
                    Key::Escape => Self::xdotool(&["key", "--clearmodifiers", "Escape"]),
                };
                done.unwrap_or_else(|error| panic!("press {key:?}: {error}"));
            }
        }

        fn lock(&mut self) {
            eprintln!("native memory driver: replacing the locked window");
            let before = self.handles();
            self.begin("execute", &json!({"kind": "lock"}), true);
            let fresh = until("the window the lock makes", || {
                let now = self.handles();
                let fresh: Vec<String> = now
                    .iter()
                    .filter(|handle| !before.contains(handle))
                    .cloned()
                    .collect();
                (now.len() == 1 && fresh.len() == 1).then(|| fresh[0].clone())
            });
            http(
                "POST",
                &self.session_path("/window"),
                &json!({"handle": fresh}),
            )
            .unwrap_or_else(|error| panic!("follow the fresh window: {error}"));
            // The fresh window starts minimized; bring it back, as the
            // person would, so the secure windows open over it.
            if let Ok(windows) = Self::xdotool(&["search", "--class", "vor-desktop"]) {
                for window in windows.lines() {
                    let _ = Self::xdotool(&["windowactivate", window]);
                }
            }
            self.await_page();
            eprintln!("native memory driver: replacement page ready");
        }

        fn plant_in_page(&mut self, text: &str) {
            self.script(
                "window.__vorPlanted = [arguments[0]].join(''); return true;",
                &json!([text]),
            )
            .unwrap_or_else(|error| panic!("plant in the page: {error}"));
        }
    }

    impl Drop for Linux {
        fn drop(&mut self) {
            let _ = http("DELETE", &self.session_path(""), &Value::Null);
        }
    }

    /// One `WebDriver` request to the local driver, and the `value` of its
    /// answer, or its error message.
    fn http(method: &str, path: &str, body: &Value) -> Result<Value, String> {
        let mut stream =
            TcpStream::connect(("127.0.0.1", DRIVER_PORT)).map_err(|error| error.to_string())?;
        // The driver may keep a request open after the app dies. Bound both
        // directions so startup failure cannot strand the memory campaign.
        let timeout = Some(Duration::from_secs(30));
        stream
            .set_read_timeout(timeout)
            .and_then(|()| stream.set_write_timeout(timeout))
            .map_err(|error| error.to_string())?;
        let body = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{DRIVER_PORT}\r\n\
             Content-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|error| error.to_string())?;
        let mut answer = Vec::new();
        stream
            .read_to_end(&mut answer)
            .map_err(|error| error.to_string())?;
        let split = answer
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .ok_or("an answer without headers")?;
        let headers = String::from_utf8_lossy(&answer[..split]).to_ascii_lowercase();
        let status = headers
            .split_whitespace()
            .nth(1)
            .and_then(|status| status.parse::<u16>().ok())
            .ok_or("an answer without an HTTP status")?;
        let mut content = answer[split + 4..].to_vec();
        if headers.contains("transfer-encoding: chunked") {
            content = unchunk(&content)?;
        }
        let answer: Value = serde_json::from_slice(&content).map_err(|error| error.to_string())?;
        response_value(status, answer)
    }

    fn response_value(status: u16, mut answer: Value) -> Result<Value, String> {
        let value = answer.get_mut("value").map_or(Value::Null, Value::take);
        // A successful script may return an application object containing an
        // `error` field. Only an HTTP failure is a WebDriver protocol error.
        if (200..300).contains(&status) {
            Ok(value)
        } else {
            Err(format!(
                "{}: {}",
                value["error"],
                value["message"].as_str().unwrap_or("")
            ))
        }
    }

    #[test]
    fn an_application_refusal_is_not_a_driver_failure() {
        let refused = json!({"state": "refused", "error": "wrong password"});
        assert_eq!(
            response_value(200, json!({"value": refused})).unwrap(),
            refused
        );
        assert!(response_value(
            500,
            json!({"value": {"error": "javascript error", "message": "script failed"}}),
        )
        .is_err());
    }

    /// A chunked HTTP body, joined.
    fn unchunk(mut body: &[u8]) -> Result<Vec<u8>, String> {
        let mut joined = Vec::new();
        loop {
            let line = body
                .windows(2)
                .position(|window| window == b"\r\n")
                .ok_or("a broken chunk")?;
            let size = std::str::from_utf8(&body[..line])
                .ok()
                .and_then(|size| usize::from_str_radix(size.split(';').next()?.trim(), 16).ok())
                .ok_or("a broken chunk size")?;
            body = &body[line + 2..];
            if size == 0 {
                return Ok(joined);
            }
            joined.extend_from_slice(body.get(..size).ok_or("a short chunk")?);
            body = body.get(size + 2..).ok_or("a short chunk")?;
        }
    }

    #[test]
    fn a_chunked_body_is_joined() {
        assert_eq!(
            unchunk(b"4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n").unwrap(),
            b"{\"a\":1}"
        );
    }
}

/// The macOS desktop: the app started here, its page and sheets driven
/// through the Accessibility API, its memory read through its task.
#[cfg(target_os = "macos")]
#[path = "desktop_world/macos.rs"]
mod macos;

#[cfg(target_os = "macos")]
impl Inspect for macos::Mac {
    fn scan_app(&mut self, scanner: &Scanner) -> Checked {
        self.scan(scanner)
    }

    fn scan_web_view(&mut self, _: &Scanner) -> Vec<Checked> {
        Vec::new()
    }
}

/// The macOS schedule, through the page's own controls: make the vault in
/// the sheet that asks for a new password, lock, mistype the password,
/// unlock, lock. Entry fields wait for the editor's control names to
/// settle; the Linux world types and shows them through the page's
/// commands.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs sudo, a debug vor-desktop signed with get-task-allow and Accessibility \
            access: scripts/memory-world.sh --macos"]
fn macos_desktop_world_keeps_typed_secrets_in_their_phases() {
    use macos::Control;
    assert!(
        rustix::process::geteuid().is_root(),
        "the macOS desktop world reads another process's task: run scripts/memory-world.sh --macos"
    );
    // Root's own temporary folder is closed to the person the app runs as.
    let root = tempfile::tempdir_in("/private/tmp").expect("a temporary folder");
    let home = home(root.path(), None);
    let mut world = World::new(macos::Mac::new(&desktop_binary(), &home));
    world.check("start");

    let password = world.text();
    let password = world.track(Kind::VaultPassword, Phase::InWindow, password);
    let text = world.canaries[password].text.clone();
    world.desktop.press(&Control::Id("create"));
    world
        .desktop
        .type_in_sheet(&[Key::Text(&text), Key::Tab, Key::Text(&text)]);
    world.check("create: typed");
    world.desktop.type_in_sheet(&[Key::Done]);
    world.desktop.shows(&Control::Id("lock"));
    world.set(password, Phase::Entered);
    world.check("create");

    world.desktop.press(&Control::Id("lock"));
    world.desktop.shows(&Control::Id("unlock"));
    world.lock_all();
    world.check("lock");

    let wrong = world.text();
    let wrong = world.track(Kind::WrongPassword, Phase::InWindow, wrong);
    let text = world.canaries[wrong].text.clone();
    world.desktop.press(&Control::Id("unlock"));
    world.desktop.type_in_sheet(&[Key::Text(&text)]);
    world.check("wrong password: typed");
    world.desktop.type_in_sheet(&[Key::Done]);
    world.desktop.shows(&Control::Id("unlock"));
    // A refused unlock keeps its slot while the form stays.
    world.set(wrong, Phase::InSlot);
    world.check("wrong password");

    let text = world.canaries[password].text.clone();
    world.set(password, Phase::InWindow);
    world.desktop.press(&Control::Id("unlock"));
    world.desktop.type_in_sheet(&[Key::Text(&text), Key::Done]);
    world.desktop.shows(&Control::Id("lock"));
    world.set(password, Phase::Entered);
    // The right password took the slot the wrong one held.
    world.set(wrong, Phase::Entered);
    world.check("open");

    world.desktop.press(&Control::Id("lock"));
    world.desktop.shows(&Control::Id("unlock"));
    world.lock_all();
    world.check("lock again");
    world.report();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs Xvfb, openbox, xdotool, WebKitWebDriver and root with CAP_SYS_PTRACE: \
            scripts/memory-world.sh --desktop"]
fn desktop_world_keeps_typed_and_shown_secrets_in_their_phases() {
    assert!(
        rustix::process::geteuid().is_root(),
        "the desktop world reads another process's memory: run scripts/memory-world.sh --desktop"
    );
    let root = tempfile::tempdir().expect("a temporary folder");
    let home = home(root.path(), Some(linux::USER));
    World::new(linux::Linux::new(&desktop_binary(), &home)).play();
}
