//! The memory world: a production `vor-headless` process, run as an
//! unprivileged user under its own crash-dump hardening and driven over its
//! stdio commands, while this test, as root with `CAP_SYS_PTRACE`, reads
//! its whole live memory after every reply.
//!
//! Each seed plants canaries: the vault password, a mistyped one, each
//! entry's password, note, custom field and 2FA setup key (as typed and as
//! decoded key bytes), generated passwords, a file's contents, recovery
//! codes, new passwords, and the master key and the keys derived from it.
//! Every canary moves through a [`Phase`] as the commands and their replies
//! go by, and after every step each one is searched for in every
//! mapping, in every [`Encoding`](vor_forensics::canary::Encoding). Only a
//! key the open vault uses may be there; every other canary must be gone
//! once the reply that carried it, or the job that used it, is done, and
//! everything must be gone after lock. `/proc` must also show the process
//! with core dumps off and not dumpable.
//!
//! Failures shrink to regressions under `tests/regressions/`.
//!
//! Two opt-in worlds follow what the operating system writes to disk. The
//! swap world runs the process in a cgroup v2 group, evicts its pages to a
//! swap device of its own after every step, and reads that device after
//! lock: a group that may swap shows the planted canary there, and a group
//! that never swaps, as Vor's own scope is, shows none.
//! The sleep world hibernates a QEMU guest running the process with its
//! vault locked, and reads the hibernation image for every canary.
#![cfg(target_os = "linux")]
use rand::{Rng, RngExt};
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    io::{BufRead, BufReader, Seek, SeekFrom, Write},
    num::NonZeroUsize,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};
use vor_forensics::{
    canary::{Encoding, Secret},
    checked::Found,
    process::Process,
    scan::{Hit, Scanner},
};
use vor_sim::{
    regression::{self, Regression, Status},
    replay, run, shrink, Seed, StateDigest,
};

const WORLD: &str = "memory";
/// The unprivileged user the process runs as: `nobody`.
const USER: u32 = 65534;
const SEEDS: u64 = 8;
const STEPS: usize = 30;
/// How many more runs a violation gets to show again before it is reported
/// as one that comes and goes.
const REPRODUCTIONS: usize = 3;
const FILE_BYTES: usize = 64 * 1024;
const CANARY_CHARS: usize = 28;
/// A canary every process carries in its environment, which the oracle
/// must find: proof that it reads the process's memory.
const PLANTED: &str = "Planted-7Hq2Lw9Xz4Rt6Mv8Np3Ks5";

/// One scheduled command of the person's.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum Action {
    Create,
    Open,
    WrongPassword,
    Lock,
    Restart,
    AddEntry,
    EditEntry { entry: u8 },
    DeleteEntry { entry: u8 },
    Reveal { entry: u8 },
    Totp { entry: u8 },
    Generate,
    ShareFile,
    SaveCopy { file: u8 },
    Backup,
    ChangePassword,
    RecoveryCode,
    Prune { entry: u8 },
    History { entry: u8 },
    Search,
}

/// What a canary stands for.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
enum Kind {
    VaultPassword,
    OldPassword,
    WrongPassword,
    EntryPassword,
    EntryNote,
    CustomField,
    /// A 2FA setup key as typed, in base32.
    TotpSecret,
    /// The key bytes that setup key decodes to.
    TotpKey,
    GeneratedPassword,
    FileContents,
    RecoveryCode,
    MasterKey,
    StoreKey,
    LocalStoreKey,
    EntrySealKey,
    NoiseSeed,
    /// The seed of the device's static ML-KEM-768 key pair.
    KemSeed,
    OnionIdentitySeed,
    OnionDiscoverySeed,
}

impl Kind {
    /// The master key and the keys derived from it.
    fn is_key(self) -> bool {
        matches!(
            self,
            Self::MasterKey
                | Self::StoreKey
                | Self::LocalStoreKey
                | Self::EntrySealKey
                | Self::NoiseSeed
                | Self::KemSeed
                | Self::OnionIdentitySeed
                | Self::OnionDiscoverySeed
        )
    }
}

const KINDS: [Kind; 19] = [
    Kind::VaultPassword,
    Kind::OldPassword,
    Kind::WrongPassword,
    Kind::EntryPassword,
    Kind::EntryNote,
    Kind::CustomField,
    Kind::TotpSecret,
    Kind::TotpKey,
    Kind::GeneratedPassword,
    Kind::FileContents,
    Kind::RecoveryCode,
    Kind::MasterKey,
    Kind::StoreKey,
    Kind::LocalStoreKey,
    Kind::EntrySealKey,
    Kind::NoiseSeed,
    Kind::KemSeed,
    Kind::OnionIdentitySeed,
    Kind::OnionDiscoverySeed,
];

/// Where a canary is in its life, which says whether it may be in the
/// process's memory. Each phase begins once the reply, or the job, that
/// moved the canary there is done.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
enum Phase {
    /// Typed into an unlock, a password change or a failed unlock.
    Entered,
    /// Saved in an entry, and not opened since the vault unlocked.
    Saved,
    /// Returned by `reveal`.
    Revealed,
    /// Its 2FA code was read with `totp`.
    CodeRead,
    /// Returned in a reply: a generated password or a recovery code.
    Shown,
    /// In a file whose share or saved copy finished.
    Transferred,
    /// Typed or shown while the vault was unlocked before.
    EarlierSession,
    /// A key the open vault uses: the one phase that may be in memory.
    InUse,
    /// The vault locked, or the process restarted, since.
    Locked,
}

const PHASES: [Phase; 9] = [
    Phase::Entered,
    Phase::Saved,
    Phase::Revealed,
    Phase::CodeRead,
    Phase::Shown,
    Phase::Transferred,
    Phase::EarlierSession,
    Phase::InUse,
    Phase::Locked,
];

/// An invariant identity: which rule broke, never where or which bytes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
enum Violation {
    /// The process's core-size limit is not zero.
    CoreDumps,
    /// The kernel would dump the process.
    Dumpable,
    /// A canary is in memory where its phase forbids it.
    Leak { canary: Kind, phase: Phase },
    /// A command the model expects to work was refused.
    Refused { command: String, error: String },
}

fn every_identity() -> Vec<Violation> {
    let mut all = vec![Violation::CoreDumps, Violation::Dumpable];
    for canary in KINDS {
        for phase in PHASES {
            all.push(Violation::Leak { canary, phase });
        }
    }
    all
}

/// Which violations a world reports. A refused command is always reported.
#[derive(Clone, Debug)]
enum Watch {
    /// Every one but these: the open regressions already recorded.
    Except(BTreeSet<Violation>),
    /// Only this one, as a regression of it replays.
    Only(Violation),
    /// Refused commands only.
    Commands,
}

impl Watch {
    fn reports(&self, violation: &Violation) -> bool {
        match (self, violation) {
            (_, Violation::Refused { .. }) => true,
            (Self::Except(known), violation) => !known.contains(violation),
            (Self::Only(only), violation) => only == violation,
            (Self::Commands, _) => false,
        }
    }

    /// Whether a derived key can be among what this watch reports, so the
    /// world must derive them: deriving one costs an Argon2id stretching.
    fn needs_keys(&self) -> bool {
        match self {
            Self::Except(_) => true,
            Self::Only(Violation::Leak { canary, .. }) => canary.is_key(),
            Self::Only(_) | Self::Commands => false,
        }
    }

    /// The watch that replays a regression recorded with `violation`.
    fn replaying(violation: &str) -> Self {
        every_identity()
            .into_iter()
            .find(|identity| format!("{identity:?}") == violation)
            .map_or(Self::Commands, Self::Only)
    }
}

/// One canary and where it is in its life.
struct Tracked {
    kind: Kind,
    phase: Phase,
    secret: Secret,
    /// The entry version, or the file, that holds it.
    holder: Option<Holder>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Holder {
    Entry { entry: usize, version: usize },
    File(usize),
}

struct Entry {
    key: String,
    versions: usize,
    deleted: bool,
}

struct SharedFile {
    key: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VaultState {
    None,
    Closed,
    Unlocked,
}

/// How the world starts `vor-headless`.
#[derive(Clone, Debug)]
enum Launch {
    /// As `nobody`, straight away.
    Direct,
    /// As `nobody`, inside the cgroup v2 group at this path from its first
    /// instruction on, with an 8 MiB locked memory limit, as most desktops
    /// set it, so its group alone decides whether its memory swaps.
    InGroup(PathBuf),
}

/// Joins the group named by `$1`, takes the usual locked memory limit and
/// becomes `nobody`, then runs `$2` in its place: the process keeps the
/// shell's id, so it starts inside the group.
const IN_GROUP: &str = "echo $$ > \"$1/cgroup.procs\" && ulimit -l 8192 && \
    exec /usr/bin/setpriv --reuid=65534 --regid=65534 --clear-groups \"$2\" --api-stdio --read-write";

/// The production process and its pipes.
struct Headless {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    process: Process,
}

impl Headless {
    /// Start the process in `home`, with `planted` in its environment.
    fn spawn(home: &Path, log: &Path, planted: &str, launch: &Launch) -> Self {
        let binary = headless_binary();
        let log = std::fs::File::create(log).expect("process log");
        let mut command = match launch {
            Launch::Direct => {
                let mut command = Command::new(&binary);
                command
                    .args(["--api-stdio", "--read-write"])
                    .uid(USER)
                    .gid(USER);
                command
            }
            Launch::InGroup(group) => {
                let mut command = Command::new("/bin/sh");
                command.args(["-c", IN_GROUP, "sh"]).arg(group).arg(&binary);
                command
            }
        };
        let mut child = command
            .env_clear()
            .env("HOME", home)
            .env("PLANTED", planted)
            .current_dir(home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log)
            .spawn()
            .unwrap_or_else(|error| panic!("spawn {}: {error}", binary.display()));
        let input = child.stdin.take().expect("piped stdin");
        let output = BufReader::new(child.stdout.take().expect("piped stdout"));
        let process = Process::new(child.id()).expect("a process id");
        let mut host = Self {
            child,
            input,
            output,
            process,
        };
        // The first answer comes once the process has hardened itself.
        host.send(&json!({"kind": "list"}))
            .expect("a fresh process lists its vaults");
        host
    }

    /// Send one command and read its whole reply line.
    fn send(&mut self, request: &Value) -> Result<Value, String> {
        exchange(&mut self.input, &mut self.output, request)
    }
}

/// Send one command line to `vor-headless` and read its whole reply line.
fn exchange(
    input: &mut impl Write,
    output: &mut impl BufRead,
    request: &Value,
) -> Result<Value, String> {
    let mut line = request.to_string();
    line.push('\n');
    input
        .write_all(line.as_bytes())
        .and_then(|()| input.flush())
        .expect("the process reads its commands");
    let mut reply = String::new();
    let read = output.read_line(&mut reply).expect("a reply line");
    assert!(
        read > 0,
        "vor-headless ended; its log is in the world's home"
    );
    let reply: Value = serde_json::from_str(&reply).expect("a JSON reply");
    match reply["status"].as_str() {
        Some("success") => Ok(reply["value"].clone()),
        _ => Err(reply["error"]
            .as_str()
            .unwrap_or("no error text")
            .to_owned()),
    }
}

impl Drop for Headless {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The production binary, built on its own with `cargo build --release -p
/// vor-app --bin vor-headless`, so no test feature reaches it.
fn headless_binary() -> PathBuf {
    let binary = std::env::var_os("VOR_HEADLESS").map_or_else(
        || {
            std::env::current_exe()
                .expect("the test binary's path")
                .parent()
                .and_then(Path::parent)
                .expect("the target directory")
                .join("vor-headless")
        },
        PathBuf::from,
    );
    let mode = std::fs::metadata(&binary)
        .unwrap_or_else(|error| {
            panic!(
                "{}: {error}. Build it first (cargo build --release -p vor-app --bin \
                 vor-headless) or run scripts/memory-world.sh",
                binary.display()
            )
        })
        .permissions()
        .mode();
    // An unreadable binary would make exec itself mark the process
    // non-dumpable, hiding whether Vor's own hardening did.
    assert_eq!(
        mode & 0o005,
        0o005,
        "{} must be readable and executable by everyone",
        binary.display()
    );
    binary
}

struct Memory {
    watch: Watch,
    verbose: bool,
    launch: Launch,
    rng: ChaCha20Rng,
    _root: tempfile::TempDir,
    home: PathBuf,
    log: PathBuf,
    host: Option<Headless>,
    vault: VaultState,
    password: Option<String>,
    this_device: Option<String>,
    keys_derived: bool,
    entries: Vec<Entry>,
    files: Vec<SharedFile>,
    generated: Option<usize>,
    canaries: Vec<Tracked>,
    copies: usize,
    outcomes: Vec<String>,
}

/// A canary of printable text with a quote in it, so its JSON form differs
/// from its raw bytes.
fn canary_text(rng: &mut ChaCha20Rng) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut text: String = (0..CANARY_CHARS)
        .map(|_| char::from(ALPHABET[rng.random_range(0..ALPHABET.len())]))
        .collect();
    text.insert(CANARY_CHARS / 2, '"');
    text
}

fn require_root() {
    assert!(
        rustix::process::geteuid().is_root(),
        "the memory world reads another process's memory, which needs root with \
         CAP_SYS_PTRACE: run scripts/memory-world.sh, or this test as root on Linux"
    );
}

fn chown(path: &Path) {
    std::os::unix::fs::chown(path, Some(USER), Some(USER)).expect("chown to the process's user");
}

impl Memory {
    fn new(seed: Seed, watch: Watch, verbose: bool) -> Self {
        Self::launched(seed, watch, verbose, Launch::Direct)
    }

    fn launched(seed: Seed, watch: Watch, verbose: bool, launch: Launch) -> Self {
        require_root();
        let root = tempfile::tempdir().expect("a temporary folder");
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755))
            .expect("open the temporary folder to the process's user");
        let home = root.path().join("home");
        for folder in ["", "sources", "Downloads"] {
            let path = home.join(folder);
            std::fs::create_dir_all(&path).expect("a home folder");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("a private home folder");
            chown(&path);
        }
        let log = root.path().join("vor-headless.log");
        let host = Some(Headless::spawn(&home, &log, PLANTED, &launch));
        Self {
            watch,
            verbose,
            launch,
            rng: seed.stream("canaries"),
            _root: root,
            home,
            log,
            host,
            vault: VaultState::None,
            password: None,
            this_device: None,
            keys_derived: false,
            entries: Vec::new(),
            files: Vec::new(),
            generated: None,
            canaries: Vec::new(),
            copies: 0,
            outcomes: Vec::new(),
        }
    }

    fn host(&mut self) -> &mut Headless {
        self.host.as_mut().expect("the process runs")
    }

    /// Run `request`, and note its outcome for the digest.
    fn send(&mut self, name: &str, request: &Value) -> Result<Value, String> {
        let reply = self.host().send(request);
        let outcome = match &reply {
            Ok(value) => format!(
                "{name}: {} {}",
                value["kind"].as_str().unwrap_or(""),
                value["status"].as_str().unwrap_or("")
            ),
            Err(error) => format!("{name}: refused: {error}"),
        };
        self.outcomes.push(outcome);
        reply
    }

    /// Run `request`, which the model expects to work.
    fn expect(&mut self, name: &str, request: &Value) -> Result<Value, Violation> {
        self.send(name, request)
            .map_err(|error| Violation::Refused {
                command: name.to_owned(),
                error,
            })
    }

    /// A canary of printable text with a quote in it, so its JSON form
    /// differs from its raw bytes.
    fn text(&mut self) -> String {
        canary_text(&mut self.rng)
    }

    fn track(&mut self, kind: Kind, phase: Phase, bytes: Vec<u8>, holder: Option<Holder>) -> usize {
        self.canaries.push(Tracked {
            kind,
            phase,
            secret: Secret::new(bytes).expect("canaries are long enough"),
            holder,
        });
        self.canaries.len() - 1
    }

    fn set_phase(&mut self, holder: Holder, phase: Phase) {
        for canary in &mut self.canaries {
            if canary.holder == Some(holder) {
                canary.phase = phase;
            }
        }
    }

    fn lock_all(&mut self) {
        for canary in &mut self.canaries {
            canary.phase = Phase::Locked;
        }
    }

    /// The directory's row for `key`.
    fn row(&mut self, key: &str) -> Result<Value, Violation> {
        let directory = self.expect("list", &json!({"kind": "list"}))?;
        Ok(directory["shared"][0]["entries"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["key"] == key))
            .cloned()
            .unwrap_or(Value::Null))
    }

    fn revisions(&mut self, key: &str) -> Result<Value, Violation> {
        Ok(self.row(key)?["revisions"].clone())
    }

    fn pick_entry(&self, entry: u8, live: bool) -> Option<usize> {
        let candidates: Vec<usize> = (0..self.entries.len())
            .filter(|index| !live || !self.entries[*index].deleted)
            .collect();
        (!candidates.is_empty()).then(|| candidates[usize::from(entry) % candidates.len()])
    }

    /// Derive the master key and its subkeys outside the process, as the
    /// process's own user, and track them.
    fn derive_keys(&mut self) {
        if self.keys_derived || !self.watch.needs_keys() {
            return;
        }
        let Some(password) = self.password.clone() else {
            return;
        };
        let device = self.this_device.clone();
        let vaults = self.home.join(".vor");
        let keys = std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    rustix::thread::set_thread_res_uid(
                        None,
                        Some(rustix::process::Uid::from_raw(USER)),
                        None,
                    )
                    .expect("act as the process's user on this thread");
                    derived_keys(&vaults, password, device.as_deref())
                })
                .join()
                .expect("derive the vault's keys")
        });
        for (kind, bytes) in keys {
            self.track(kind, Phase::InUse, bytes, None);
        }
        self.keys_derived = true;
    }

    fn unlocked(&mut self, directory: &Value) {
        self.vault = VaultState::Unlocked;
        if let Some(device) = directory["shared"][0]["this_device"].as_str() {
            self.this_device = Some(device.to_owned());
        }
        for canary in &mut self.canaries {
            canary.phase = match (canary.kind.is_key(), canary.holder) {
                (true, _) => Phase::InUse,
                (false, Some(_)) => Phase::Saved,
                (false, None) => Phase::EarlierSession,
            };
        }
        self.derive_keys();
    }

    fn act(&mut self, action: &Action) -> Result<(), Violation> {
        match (action, self.vault) {
            (Action::Create, VaultState::None) => self.create(),
            (Action::Open, VaultState::Closed) => self.open(),
            (Action::WrongPassword, VaultState::Closed | VaultState::None) => self.wrong_password(),
            (Action::Lock, VaultState::Unlocked) => self.lock(),
            (Action::Restart, _) => {
                self.restart();
                Ok(())
            }
            (Action::AddEntry, VaultState::Unlocked) => self.add_entry(),
            (Action::EditEntry { entry }, VaultState::Unlocked) => {
                match self.pick_entry(*entry, false) {
                    Some(entry) => self.write_entry(entry),
                    None => Ok(()),
                }
            }
            (Action::DeleteEntry { entry }, VaultState::Unlocked) => self.delete_entry(*entry),
            (Action::Reveal { entry }, VaultState::Unlocked) => self.read_entry(*entry, false),
            (Action::Totp { entry }, VaultState::Unlocked) => self.read_entry(*entry, true),
            (Action::Generate, VaultState::Unlocked) => self.generate(),
            (Action::ShareFile, VaultState::Unlocked) => self.share_file(),
            (Action::Backup, VaultState::Unlocked) => self.backup(),
            (Action::SaveCopy { file }, VaultState::Unlocked) if !self.files.is_empty() => {
                self.save_copy(usize::from(*file) % self.files.len())
            }
            (Action::ChangePassword, VaultState::Unlocked) => self.change_password(),
            (Action::RecoveryCode, VaultState::Unlocked) => self.recovery_code(),
            (Action::Prune { entry }, VaultState::Unlocked) => self.prune(*entry),
            (Action::History { entry }, VaultState::Unlocked) => {
                if let Some(entry) = self.pick_entry(*entry, false) {
                    let key = self.entries[entry].key.clone();
                    self.expect(
                        "history",
                        &json!({"kind": "history", "vault": {"shared": 0}, "key": key}),
                    )?;
                }
                Ok(())
            }
            (Action::Search, VaultState::Unlocked) => {
                self.expect("search", &json!({"kind": "search", "query": "user"}))?;
                Ok(())
            }
            _ => {
                self.outcomes.push(format!("{action:?}: not now"));
                Ok(())
            }
        }
    }

    fn lock(&mut self) -> Result<(), Violation> {
        self.expect("lock", &json!({"kind": "lock"}))?;
        self.vault = VaultState::Closed;
        self.lock_all();
        Ok(())
    }

    fn restart(&mut self) {
        self.host = None;
        self.host = Some(Headless::spawn(
            &self.home,
            &self.log,
            PLANTED,
            &self.launch,
        ));
        if self.vault == VaultState::Unlocked {
            self.vault = VaultState::Closed;
        }
        self.lock_all();
    }

    fn delete_entry(&mut self, entry: u8) -> Result<(), Violation> {
        let Some(entry) = self.pick_entry(entry, true) else {
            return Ok(());
        };
        let key = self.entries[entry].key.clone();
        let expected = self.revisions(&key)?;
        self.expect(
            "delete",
            &json!({"kind": "delete", "vault": {"shared": 0}, "key": key, "expected": expected}),
        )?;
        self.entries[entry].deleted = true;
        Ok(())
    }

    fn generate(&mut self) -> Result<(), Violation> {
        let reply = self.expect(
            "generate_password",
            &json!({"kind": "generate_password", "length": 32,
                    "characters": ["letters", "digits", "symbols"]}),
        )?;
        let password = reply["password"].as_str().unwrap_or("").as_bytes().to_vec();
        self.generated = Some(self.track(Kind::GeneratedPassword, Phase::Shown, password, None));
        Ok(())
    }

    fn change_password(&mut self) -> Result<(), Violation> {
        let old = self
            .password
            .clone()
            .expect("an unlocked vault has a password");
        let new = self.text();
        self.expect(
            "change_password",
            &json!({"kind": "change_password", "password": old, "new_password": new}),
        )?;
        for canary in &mut self.canaries {
            if canary.kind == Kind::VaultPassword {
                canary.kind = Kind::OldPassword;
                canary.phase = Phase::Entered;
            }
        }
        self.track(
            Kind::VaultPassword,
            Phase::Entered,
            new.clone().into_bytes(),
            None,
        );
        self.password = Some(new);
        Ok(())
    }

    fn recovery_code(&mut self) -> Result<(), Violation> {
        let password = self
            .password
            .clone()
            .expect("an unlocked vault has a password");
        let reply = self.expect(
            "create_recovery_code",
            &json!({"kind": "create_recovery_code", "password": password}),
        )?;
        let code = reply["recovery_code"].as_str().unwrap_or("").to_owned();
        self.track(
            Kind::RecoveryCode,
            Phase::Shown,
            code.clone().into_bytes(),
            None,
        );
        self.track(
            Kind::RecoveryCode,
            Phase::Shown,
            code.replace('-', "").into_bytes(),
            None,
        );
        Ok(())
    }

    fn create(&mut self) -> Result<(), Violation> {
        let password = self.text();
        let private = self.expect("create", &json!({"kind": "create", "password": password}))?;
        let directory = if std::env::var("VOR_MEMORY_PRIVATE_ONLY").as_deref() == Ok("1") {
            assert_eq!(private["status"], "open");
            private
        } else {
            self.expect("create_shared", &json!({"kind": "create_shared"}))?
        };
        self.password = Some(password.clone());
        self.unlocked(&directory);
        self.track(
            Kind::VaultPassword,
            Phase::Entered,
            password.into_bytes(),
            None,
        );
        Ok(())
    }

    fn open(&mut self) -> Result<(), Violation> {
        let password = self
            .password
            .clone()
            .expect("a created vault has a password");
        let directory = self.expect("open", &json!({"kind": "open", "password": password}))?;
        self.unlocked(&directory);
        for canary in &mut self.canaries {
            if canary.kind == Kind::VaultPassword {
                canary.phase = Phase::Entered;
            }
        }
        Ok(())
    }

    fn wrong_password(&mut self) -> Result<(), Violation> {
        let wrong = self.text();
        self.track(
            Kind::WrongPassword,
            Phase::Entered,
            wrong.clone().into_bytes(),
            None,
        );
        match self.send("open", &json!({"kind": "open", "password": wrong})) {
            Err(_) => Ok(()),
            Ok(_) => Err(Violation::Refused {
                command: "open".into(),
                error: "a mistyped password opened the vault".into(),
            }),
        }
    }

    fn add_entry(&mut self) -> Result<(), Violation> {
        let index = self.entries.len();
        self.entries.push(Entry {
            key: format!("Logins/site-{index}"),
            versions: 0,
            deleted: false,
        });
        self.write_entry(index)
    }

    /// Save a new version of `entry` with fresh canaries, the person's
    /// latest generated password among them if one is waiting.
    fn write_entry(&mut self, entry: usize) -> Result<(), Violation> {
        let key = self.entries[entry].key.clone();
        let expected = if self.entries[entry].versions == 0 {
            json!([])
        } else {
            self.revisions(&key)?
        };
        let holder = Holder::Entry {
            entry,
            version: self.entries[entry].versions,
        };
        let password = match self.generated.take() {
            Some(generated) => {
                self.canaries[generated].holder = Some(holder);
                String::from_utf8(self.canaries[generated].secret.as_bytes().to_vec())
                    .expect("generated passwords are text")
            }
            None => self.text(),
        };
        let (note, custom) = (self.text(), self.text());
        let mut totp_key = [0u8; 30];
        self.rng.fill_bytes(&mut totp_key);
        let totp = data_encoding::BASE32_NOPAD.encode(&totp_key);
        // An edit of a live entry keeps its custom field as it was saved,
        // filled in by the app from the version the edit replaces.
        let kept = match (self.entries[entry].deleted, expected.get(0)) {
            (false, Some(from)) if self.entries[entry].versions > 0 => Some(json!({"from": from})),
            _ => None,
        };
        let recovery = if kept.is_some() {
            json!({"name": "recovery words", "kind": "secret", "kept": "recovery words"})
        } else {
            json!({"name": "recovery words", "kind": "secret", "value": custom})
        };
        let value = json!({"fields": [
            {"name": "username", "kind": "plain", "value": format!("user-{entry}")},
            {"name": "password", "kind": "secret", "value": password},
            {"name": "url", "kind": "plain", "value": "https://example.org"},
            {"name": "notes", "kind": "secret", "value": note},
            {"name": "2FA", "kind": "totp", "value": totp},
            recovery,
        ], "files": []});
        let mut request = json!({"kind": "set_value", "vault": {"shared": 0}, "key": key,
                                 "value": value, "expected": expected});
        if let Some(keep) = &kept {
            request["keep"] = keep.clone();
        }
        self.expect("set_value", &request)?;
        if !self
            .canaries
            .iter()
            .any(|canary| canary.holder == Some(holder) && canary.kind == Kind::GeneratedPassword)
        {
            self.track(
                Kind::EntryPassword,
                Phase::Saved,
                password.into_bytes(),
                Some(holder),
            );
        }
        self.track(
            Kind::EntryNote,
            Phase::Saved,
            note.into_bytes(),
            Some(holder),
        );
        if kept.is_some() {
            let replaced = Holder::Entry {
                entry,
                version: self.entries[entry].versions - 1,
            };
            for canary in &mut self.canaries {
                if canary.holder == Some(replaced) && canary.kind == Kind::CustomField {
                    canary.holder = Some(holder);
                }
            }
        } else {
            self.track(
                Kind::CustomField,
                Phase::Saved,
                custom.into_bytes(),
                Some(holder),
            );
        }
        self.track(
            Kind::TotpSecret,
            Phase::Saved,
            totp.into_bytes(),
            Some(holder),
        );
        self.track(Kind::TotpKey, Phase::Saved, totp_key.to_vec(), Some(holder));
        self.set_phase(holder, Phase::Saved);
        self.entries[entry].versions += 1;
        self.entries[entry].deleted = false;
        Ok(())
    }

    /// Reveal the current version of an entry, or read its 2FA code.
    fn read_entry(&mut self, entry: u8, totp: bool) -> Result<(), Violation> {
        let Some(entry) = self.pick_entry(entry, true) else {
            return Ok(());
        };
        let key = self.entries[entry].key.clone();
        let row = self.row(&key)?;
        let Some(revision) = row["revisions"].get(0).cloned() else {
            return Ok(());
        };
        let holder = Holder::Entry {
            entry,
            version: self.entries[entry].versions - 1,
        };
        if totp {
            self.expect(
                "totp",
                &json!({"kind": "totp", "vault": {"shared": 0}, "revision": revision}),
            )?;
            for canary in &mut self.canaries {
                if canary.holder == Some(holder)
                    && matches!(canary.kind, Kind::TotpSecret | Kind::TotpKey)
                {
                    canary.phase = Phase::CodeRead;
                }
            }
        } else {
            let opened = self.expect(
                "entry",
                &json!({"kind": "entry", "vault": {"shared": 0}, "revision": revision}),
            )?;
            let secret: Vec<Value> = opened["fields"]
                .as_array()
                .map(|fields| {
                    fields
                        .iter()
                        .filter(|field| field["secret"] == true)
                        .map(|field| field["name"].clone())
                        .collect()
                })
                .unwrap_or_default();
            for field in secret {
                self.expect(
                    "reveal",
                    &json!({"kind": "reveal", "vault": {"shared": 0}, "revision": revision,
                            "field": field}),
                )?;
            }
            self.set_phase(holder, Phase::Revealed);
        }
        Ok(())
    }

    fn share_file(&mut self) -> Result<(), Violation> {
        let index = self.files.len();
        let mut contents = vec![0u8; FILE_BYTES];
        self.rng.fill_bytes(&mut contents);
        let source = self
            .home
            .join("sources")
            .join(format!("report-{index}.bin"));
        std::fs::write(&source, &contents).expect("write the file to share");
        chown(&source);
        let key = format!("Files/report-{index}");
        self.files.push(SharedFile { key: key.clone() });
        let job = self.expect(
            "set_value",
            &json!({"kind": "set_value", "vault": {"shared": 0}, "key": key, "value": {"fields": [], "files": []},
                "attach": [{"field": "file", "source": source}], "expected": []}),
        )?;
        self.finish("set_value", &json!({"shared": 0}), &job, &["shared"])?;
        for at in [0, FILE_BYTES / 2, FILE_BYTES - 32] {
            self.track(
                Kind::FileContents,
                Phase::Transferred,
                contents[at..at + 32].to_vec(),
                Some(Holder::File(index)),
            );
        }
        Ok(())
    }

    fn save_copy(&mut self, file: usize) -> Result<(), Violation> {
        let key = self.files[file].key.clone();
        let row = self.row(&key)?;
        let version = &row["versions"][0];
        let revision = version["revision"].clone();
        let file_id = version["files"][0]["id"].clone();
        if !revision.is_string() || !file_id.is_string() {
            return Err(Violation::Refused {
                command: "save_copy".into(),
                error: "the tracked attachment is missing from its entry".into(),
            });
        }
        let job = self.expect(
            "save_copy",
            &json!({"kind": "save_copy", "vault": {"shared": 0}, "revision": revision, "file": file_id,
                    "directory": self.home.join("Downloads")}),
        )?;
        self.finish(
            "save_copy",
            &json!({"shared": 0}),
            &job,
            &["saved", "saved_unconfirmed"],
        )?;
        self.copies += 1;
        self.set_phase(Holder::File(file), Phase::Transferred);
        Ok(())
    }

    fn backup(&mut self) -> Result<(), Violation> {
        let text = self.text();
        let key = format!("Backup/private-{}", self.canaries.len());
        let mut contents = vec![0u8; FILE_BYTES];
        self.rng.fill_bytes(&mut contents);
        let source = self.home.join("sources/private-backup.bin");
        std::fs::write(&source, &contents).expect("private attachment source");
        chown(&source);
        let job = self.expect(
            "set_value",
            &json!({"kind":"set_value", "vault":"private", "key":key,
                "value":{"fields": [{"name": "notes", "kind": "secret", "value": text}], "files": []}, "expected":[],
                "attach":[{"field":"file", "source":source}]}),
        )?;
        self.finish("set_value", &json!("private"), &job, &["shared"])?;
        self.track(Kind::EntryNote, Phase::Saved, text.into_bytes(), None);
        for at in [0, FILE_BYTES / 2, FILE_BYTES - 32] {
            self.track(
                Kind::FileContents,
                Phase::Transferred,
                contents[at..at + 32].to_vec(),
                None,
            );
        }
        let password = self
            .password
            .clone()
            .expect("an unlocked vault has a password");
        let job = self.expect(
            "backup",
            &json!({"kind":"backup", "password":password, "scope":"private_only",
                "name":"private.vor", "directory":self.home.join("Downloads")}),
        )?;
        self.finish("backup", &json!("private"), &job, &["saved"])
    }

    /// Wait until the file job `job` ends in one of `done`.
    fn finish(
        &mut self,
        name: &str,
        vault: &Value,
        job: &Value,
        done: &[&str],
    ) -> Result<(), Violation> {
        let id = job["job"].clone();
        let mut status = job["status"].clone();
        loop {
            match status["kind"].as_str() {
                Some(kind) if done.contains(&kind) => return Ok(()),
                Some("starting" | "running") => {}
                _ => {
                    return Err(Violation::Refused {
                        command: name.to_owned(),
                        error: status.to_string(),
                    })
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            status = self.expect(
                "file_job_status",
                &json!({"kind": "file_job_status", "vault": vault, "job": id}),
            )?["status"]
                .clone();
        }
    }

    fn prune(&mut self, entry: u8) -> Result<(), Violation> {
        let Some(entry) = self.pick_entry(entry, false) else {
            return Ok(());
        };
        let key = self.entries[entry].key.clone();
        let history = self.expect(
            "history",
            &json!({"kind": "history", "vault": {"shared": 0}, "key": key}),
        )?;
        let old: Vec<Value> = history["versions"]
            .as_array()
            .map(|versions| {
                versions
                    .iter()
                    .filter(|version| version["current"] == false)
                    .map(|version| version["revision"].clone())
                    .collect()
            })
            .unwrap_or_default();
        if old.is_empty() {
            return Ok(());
        }
        let shown = self.expect(
            "remove_versions",
            &json!({"kind": "remove_versions", "vault": {"shared": 0}, "key": key, "revisions": old}),
        )?;
        let password = self
            .password
            .clone()
            .expect("an unlocked vault has a password");
        self.expect(
            "approve",
            &json!({"kind": "approve", "plan": shown["approval"]["plan"], "password": password}),
        )?;
        let remaining = self.expect(
            "history",
            &json!({"kind": "history", "vault": {"shared": 0}, "key": key}),
        )?;
        let versions = remaining["versions"]
            .as_array()
            .ok_or_else(|| Violation::Refused {
                command: "history after prune".into(),
                error: "history omitted its versions".into(),
            })?;
        if versions
            .iter()
            .any(|version| old.contains(&version["revision"]))
        {
            return Err(Violation::Refused {
                command: "approve prune".into(),
                error: "approved revisions remain in history".into(),
            });
        }
        Ok(())
    }

    fn hardening(&self) -> Option<Violation> {
        let host = self.host.as_ref()?;
        let hardening = host
            .process
            .hardening()
            .unwrap_or_else(|error| panic!("read the process's hardening: {error}"));
        if hardening.core_limit != (Some(0), Some(0)) {
            return Some(Violation::CoreDumps);
        }
        hardening.dumpable.then_some(Violation::Dumpable)
    }

    fn leaks(&self) -> Vec<(Violation, Found)> {
        let Some(host) = &self.host else {
            return Vec::new();
        };
        let checked: Vec<&Tracked> = self
            .canaries
            .iter()
            .filter(|canary| canary.phase != Phase::InUse)
            .collect();
        let secrets: Vec<Secret> = checked.iter().map(|canary| canary.secret.clone()).collect();
        let scanner = Scanner::new(&secrets).expect("a scanner over the canaries");
        let found = host
            .process
            .scan(&scanner)
            .unwrap_or_else(|error| panic!("read the process's memory: {error}"));
        found
            .into_found()
            .into_iter()
            .filter(|found| {
                // A setup key's base32 is the setup key as typed, which is
                // its own canary.
                checked[found.hit.canary].kind != Kind::TotpKey
                    || !matches!(found.hit.encoding, Encoding::Base32 { .. })
            })
            .map(|found| {
                let canary = checked[found.hit.canary];
                (
                    Violation::Leak {
                        canary: canary.kind,
                        phase: canary.phase,
                    },
                    found,
                )
            })
            .collect()
    }
}

/// Both storage roots and their subkeys, read outside the inspected process.
fn derived_keys(vaults: &Path, password: String, device: Option<&str>) -> Vec<(Kind, Vec<u8>)> {
    let password = vor_keys::Password::new(password).expect("a password");
    let homes = vor_vault::location::Homes::for_test(vaults.to_path_buf());
    let (private, private_vault) = homes
        .find_private_key_for_test(&password)
        .expect("read the private header")
        .expect("the password opens the private vault");
    let mut keys = storage_keys(&private, private_vault);
    let shared = homes
        .find_shared_for_test(&password)
        .expect("read the home");
    let Some((_, master, vault)) = shared else {
        return keys;
    };
    let device: vor_ids::DeviceKey =
        vor_ids::hex_id::decode(device.expect("a shared directory names its device"))
            .expect("the directory names this device");
    keys.extend(storage_keys(&master, vault));
    keys.extend([
        (Kind::NoiseSeed, master.noise_seed(vault, device).to_vec()),
        (Kind::KemSeed, master.kem_seed(vault, device).to_vec()),
        (
            Kind::OnionIdentitySeed,
            master.onion_identity_seed(vault, device).to_vec(),
        ),
        (
            Kind::OnionDiscoverySeed,
            master.onion_discovery_seed(vault, device).to_vec(),
        ),
    ]);
    keys
}

fn storage_keys(master: &vor_keys::MasterKey, vault: vor_ids::GroupId) -> Vec<(Kind, Vec<u8>)> {
    vec![
        (Kind::MasterKey, master.bytes_for_test().to_vec()),
        (Kind::StoreKey, master.store_key(vault).to_vec()),
        (Kind::LocalStoreKey, master.local_store_key(vault).to_vec()),
        (
            Kind::EntrySealKey,
            master
                .entry_seal_key(vault)
                .expect("pin the entry seal key")
                .bytes_for_test()
                .to_vec(),
        ),
    ]
}

impl vor_sim::World for Memory {
    type Action = Action;
    type Violation = Violation;

    fn step(&mut self, action: &Action) -> Result<(), Violation> {
        self.act(action)
    }

    fn check(&self) -> Result<(), Violation> {
        if let Some(violation) = self.hardening().filter(|found| self.watch.reports(found)) {
            return Err(violation);
        }
        let mut leaks: Vec<(Violation, Found)> = self
            .leaks()
            .into_iter()
            .filter(|(violation, _)| self.watch.reports(violation))
            .collect();
        leaks.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.hit.cmp(&b.1.hit)));
        if self.verbose {
            for (violation, found) in &leaks {
                eprintln!(
                    "  {violation:?} as {:?} in {}",
                    found.hit.encoding,
                    found.place()
                );
            }
        }
        leaks
            .into_iter()
            .next()
            .map_or(Ok(()), |(violation, _)| Err(violation))
    }

    fn observe(&self) -> StateDigest {
        let mut hash = Sha256::new();
        for outcome in &self.outcomes {
            hash.update(outcome.as_bytes());
            hash.update([0]);
        }
        StateDigest::new(hash.finalize().into())
    }
}

fn draw(rng: &mut ChaCha20Rng) -> Action {
    let entry = rng.random();
    match rng.random_range(0..33u8) {
        0..=3 => Action::Lock,
        4..=7 => Action::Open,
        8..=9 => Action::WrongPassword,
        10 => Action::Restart,
        11..=14 => Action::AddEntry,
        15..=16 => Action::EditEntry { entry },
        17 => Action::DeleteEntry { entry },
        18..=20 => Action::Reveal { entry },
        21..=22 => Action::Totp { entry },
        23..=24 => Action::Generate,
        25..=26 => Action::ShareFile,
        27 => Action::SaveCopy { file: entry },
        28 => Action::ChangePassword,
        29 => Action::RecoveryCode,
        30 => Action::Prune { entry },
        32 => Action::Backup,
        _ => {
            if entry % 2 == 0 {
                Action::History { entry }
            } else {
                Action::Search
            }
        }
    }
}

fn schedule(seed: Seed) -> Vec<Action> {
    let mut actions = vec![Action::Create];
    actions.extend(seed.generate(STEPS, draw));
    actions
}

fn world() -> regression::WorldName {
    regression::WorldName::new(WORLD.into()).expect("a valid world name")
}

fn regressions_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/regressions")
}

fn seed_range() -> std::ops::Range<u64> {
    regression::seed_range(SEEDS).unwrap_or_else(|error| panic!("{error}"))
}

fn factory(watch: Watch, verbose: bool) -> impl Fn(Seed) -> Memory {
    move |seed| Memory::new(seed, watch.clone(), verbose)
}

#[test]
fn private_backup_releases_plaintext_and_lock_releases_its_keys() {
    let trace = run(
        Seed(0x00ba_c002),
        &[
            Action::Create,
            Action::Backup,
            Action::Lock,
            Action::Open,
            Action::Lock,
        ],
        &factory(Watch::Except(BTreeSet::new()), false),
    );
    assert!(trace.is_ok(), "{trace:?}");
}

#[test]
fn saved_attachment_copies_are_exercised_and_release_plaintext() {
    let trace = run(
        Seed(0x00ba_c003),
        &[
            Action::Create,
            Action::ShareFile,
            Action::SaveCopy { file: 0 },
            Action::Lock,
        ],
        &factory(Watch::Except(BTreeSet::new()), false),
    );
    assert!(trace.is_ok(), "{trace:?}");
}

#[test]
fn approved_history_removal_releases_plaintext() {
    let trace = run(
        Seed(0x00ba_c006),
        &[
            Action::Create,
            Action::AddEntry,
            Action::EditEntry { entry: 0 },
            Action::Prune { entry: 0 },
            Action::Lock,
            Action::Open,
            Action::Lock,
        ],
        &factory(Watch::Except(BTreeSet::new()), false),
    );
    assert!(trace.is_ok(), "{trace:?}");
}

#[test]
fn restored_private_backup_releases_plaintext_and_keys() {
    use vor_sim::World;
    let mut source = Memory::new(Seed(0x00ba_c004), Watch::Except(BTreeSet::new()), false);
    source.create().unwrap();
    source.backup().unwrap();
    source.lock().unwrap();
    source.check().unwrap();

    let mut restored = Memory::new(Seed(0x00ba_c005), Watch::Except(BTreeSet::new()), false);
    restored.password.clone_from(&source.password);
    // A rejected archive must release even the private root used to open its
    // header. Keep the source's locked key canaries until that check finishes.
    restored.canaries = std::mem::take(&mut source.canaries);
    let archive = restored.home.join("sources/private.vor");
    std::fs::copy(source.home.join("Downloads/private.vor"), &archive).unwrap();
    chown(&archive);
    let damaged = restored.home.join("sources/damaged.vor");
    let mut bytes = std::fs::read(&archive).unwrap();
    let last_tag_byte = bytes.len() - 9; // eight-byte manifest-length trailer
    bytes[last_tag_byte] ^= 1;
    std::fs::write(&damaged, bytes).unwrap();
    chown(&damaged);
    assert!(restored
        .send(
            "restore_backup",
            &json!({
                "kind":"restore_backup", "password":restored.password, "source":damaged
            })
        )
        .is_err());
    restored.check().unwrap();
    // Follow the same plaintext into the successful restore. Derive its
    // private keys independently; shared storage is absent from this archive.
    restored.canaries.retain(|canary| !canary.kind.is_key());
    let directory = restored
        .expect(
            "restore_backup",
            &json!({
                "kind":"restore_backup", "password":restored.password,
                "source":archive
            }),
        )
        .unwrap();
    assert_eq!(directory["status"], "open");

    assert_eq!(directory["private"]["entries"].as_array().unwrap().len(), 1);
    restored.unlocked(&directory);
    assert!(
        restored.keys_derived,
        "the private-only restore must track keys"
    );
    restored.check().unwrap();
    restored.lock().unwrap();
    restored.check().unwrap();
    restored.open().unwrap();
    restored.check().unwrap();
    restored.lock().unwrap();
    restored.check().unwrap();
}

/// Every seed runs until it passes: each new violation is shrunk on its
/// own, recorded, and then left out so the seed can show the next one.
#[test]
fn seeded_memory_world_keeps_secrets_out_of_memory() {
    require_root();
    let mut known: BTreeSet<Violation> =
        regression::load_all::<Action>(&regressions_dir(), &world())
            .expect("load regressions")
            .into_iter()
            .filter(|(_, regression)| regression.status() == Status::Open)
            .filter_map(
                |(_, regression)| match Watch::replaying(regression.violation()) {
                    Watch::Only(violation) => Some(violation),
                    _ => None,
                },
            )
            .collect();
    let mut failures = Vec::new();
    for seed in seed_range().map(Seed) {
        loop {
            let explore = factory(Watch::Except(known.clone()), false);
            let trace = run(seed, &schedule(seed), &explore);
            let Err(failing) = &trace else {
                break;
            };
            let violation = failing.violation().clone();
            eprintln!("seed {}: {violation:?}; shrinking", seed.0);
            let focused = factory(Watch::Only(violation.clone()), false);
            let minimal =
                (0..REPRODUCTIONS).find_map(|_| match run(seed, &failing.actions(), &focused) {
                    Err(again) if *again.violation() == violation => shrink(&again, &focused).ok(),
                    _ => None,
                });
            let Some(minimal) = minimal else {
                failures.push(format!(
                    "seed {}: {violation:?} came and went in {REPRODUCTIONS} more runs of {:?}",
                    seed.0,
                    failing.actions()
                ));
                if matches!(violation, Violation::Refused { .. }) {
                    break;
                }
                known.insert(violation);
                continue;
            };
            eprintln!(
                "seed {}: {violation:?} after {:?}",
                seed.0,
                minimal.actions()
            );
            let _ = run(
                seed,
                &minimal.actions(),
                &factory(Watch::Only(violation.clone()), true),
            );
            let recorded = Regression::open(world(), &minimal);
            let path =
                regression::record(&regressions_dir(), &recorded).expect("record regression");
            failures.push(format!("{violation:?} -> {}", path.display()));
            if matches!(violation, Violation::Refused { .. }) {
                break;
            }
            known.insert(violation);
        }
    }
    assert!(
        failures.is_empty(),
        "shrunk failures recorded:\n{}",
        failures.join("\n")
    );
}

#[test]
fn committed_memory_regressions_replay() {
    require_root();
    let regressions =
        regression::load_all::<Action>(&regressions_dir(), &world()).expect("load regressions");
    let verbose = std::env::var_os("VOR_MEMORY_VERBOSE").is_some();
    let mut mismatches = Vec::new();
    for (path, regression) in regressions {
        if verbose {
            eprintln!("{}: {}", path.display(), regression.violation());
        }
        let focused = factory(Watch::replaying(regression.violation()), verbose);
        let trace = run(regression.seed(), regression.actions(), &focused);
        let observed = trace
            .as_ref()
            .err()
            .map(|failing| format!("{:?}", failing.violation()));
        if replay(&trace, &focused).is_err() {
            mismatches.push(format!(
                "{} did not replay exactly; its first run saw {observed:?}",
                path.display()
            ));
            continue;
        }
        match regression.status() {
            Status::Open if observed.as_deref() != Some(regression.violation()) => mismatches.push(
                format!("{} no longer reproduces; mark it fixed", path.display()),
            ),
            Status::Fixed if observed.is_some() => {
                mismatches.push(format!("{} regressed: {observed:?}", path.display()));
            }
            Status::Open | Status::Fixed => {}
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

/// The process runs hardened, its memory is readable, and the oracle finds
/// a canary that is really there: the one in its environment.
#[test]
fn the_oracle_finds_a_canary_planted_in_the_process() {
    let world = Memory::new(Seed(0), Watch::Except(BTreeSet::new()), false);
    assert_eq!(world.hardening(), None);
    let host = world.host.as_ref().expect("the process runs");
    let planted = Secret::new(PLANTED.as_bytes().to_vec()).expect("a canary");
    let found = host
        .process
        .scan(&Scanner::new(&[planted]).expect("a scanner"))
        .expect("read the process's memory")
        .into_found();
    assert!(
        found
            .iter()
            .any(|found| found.region.kind == vor_forensics::maps::RegionKind::Stack),
        "{found:?}"
    );
}

/// Where cgroup v2 is mounted.
const CGROUPS: &str = "/sys/fs/cgroup";
/// How much one eviction asks the kernel to take out of a group's RAM:
/// more than the process holds, so everything it can evict goes.
const EVICT: &str = "4G";
/// Reads of a swap device or image, at a time.
const SCAN_CHUNK: usize = 1 << 20;
/// The commands the swap world runs, evicting the group's pages after each.
const SWAP_SCHEDULE: [Action; 8] = [
    Action::Create,
    Action::AddEntry,
    Action::AddEntry,
    Action::Reveal { entry: 0 },
    Action::Totp { entry: 1 },
    Action::Generate,
    Action::AddEntry,
    Action::Lock,
];
/// What `computer_check` names for each group.
const NO_SWAP_GROUP: &str = "Vor and its window run in a group the system never swaps.";
const PINNED_KEYS: &str = "Vor's keys are locked in RAM; the rest of its memory can be swapped.";

/// Run `program`, which must succeed.
fn run_tool(program: &str, args: &[&OsStr]) {
    let status = Command::new(program)
        .args(args)
        .status()
        .unwrap_or_else(|error| panic!("run {program}: {error}"));
    assert!(status.success(), "{program} {args:?} failed: {status}");
}

/// Every form of every one of `secrets` in `path`, read whole.
fn scan_file(path: &Path, secrets: &[Secret]) -> Vec<Hit> {
    let mut file = std::fs::File::open(path)
        .unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
    let end = file
        .seek(SeekFrom::End(0))
        .expect("the size of what is scanned");
    let scanned = Scanner::new(secrets)
        .expect("a scanner over the canaries")
        .scan(
            &file,
            0,
            end,
            NonZeroUsize::new(SCAN_CHUNK).expect("a nonzero chunk"),
        );
    if let Some(skipped) = scanned.skipped.first() {
        panic!("{} could not be read whole: {skipped}", path.display());
    }
    scanned.hits
}

/// Overwrite all of `path` with zeroes.
fn zero(path: &Path) {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
    let end = file.seek(SeekFrom::End(0)).expect("the device's size");
    file.seek(SeekFrom::Start(0)).expect("the device's start");
    let zeroes = vec![0u8; SCAN_CHUNK];
    let mut left = end;
    while left > 0 {
        let count = usize::try_from(left).map_or(SCAN_CHUNK, |left| left.min(SCAN_CHUNK));
        file.write_all(&zeroes[..count]).expect("zero the device");
        left -= count as u64;
    }
    file.sync_all().expect("zeroes on the device");
}

/// The swap world's own swap device, from `VOR_MEMORY_SWAP_DEVICE`: a
/// block device nothing else uses (a loop device will do), which the
/// world zeroes, formats and turns on at the highest priority, so the
/// kernel fills it before any other swap.
struct SwapDevice(PathBuf);

impl SwapDevice {
    fn attach() -> Self {
        let device = std::env::var_os("VOR_MEMORY_SWAP_DEVICE").expect(
            "the swap world needs VOR_MEMORY_SWAP_DEVICE, a block device of its own \
             (scripts/memory-world.sh --swap makes a loop device)",
        );
        let zswap = std::fs::read_to_string("/sys/module/zswap/parameters/enabled")
            .unwrap_or_else(|_| "N".to_owned());
        assert_eq!(
            zswap.trim(),
            "N",
            "zswap compresses pages before they reach swap, hiding canaries: turn it off"
        );
        let swap = Self(PathBuf::from(device));
        swap.fresh();
        swap
    }

    /// The devices `/proc/swaps` lists as on.
    fn active() -> Vec<String> {
        std::fs::read_to_string("/proc/swaps")
            .expect("the list of swap")
            .lines()
            .skip(1)
            .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
            .collect()
    }

    /// Off, zeroed, formatted and on again, ahead of any other swap.
    fn fresh(&self) {
        let device = self.0.as_os_str();
        let path = self.0.to_string_lossy().into_owned();
        if Self::active().contains(&path) {
            run_tool("swapoff", &[device]);
        }
        zero(&self.0);
        run_tool("mkswap", &[device]);
        run_tool(
            "swapon",
            &[OsStr::new("--priority"), OsStr::new("32767"), device],
        );
        assert!(Self::active().contains(&path), "{path} is not on as swap");
    }

    fn scan(&self, secrets: &[Secret]) -> Vec<Hit> {
        scan_file(&self.0, secrets)
    }
}

impl Drop for SwapDevice {
    fn drop(&mut self) {
        let _ = Command::new("swapoff").arg(&self.0).status();
    }
}

/// A cgroup v2 group of the world's, removed once its process has ended.
struct Group(PathBuf);

impl Group {
    /// A new group that may swap, or never swaps (`memory.swap.max` 0, the
    /// limit Vor's own scope sets).
    fn new(name: &str, may_swap: bool) -> Self {
        delegate_memory();
        let path = Path::new(CGROUPS).join(format!("{name}-{}", std::process::id()));
        std::fs::create_dir(&path)
            .unwrap_or_else(|error| panic!("make the group {}: {error}", path.display()));
        std::fs::write(
            path.join("memory.swap.max"),
            if may_swap { "max" } else { "0" },
        )
        .expect("set the group's swap limit");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    /// Evict every page the kernel can take from the group's RAM: to swap,
    /// where the group may swap. The kernel answers that it took less than
    /// asked when the group holds less, which is expected.
    fn evict(&self) {
        let _ = std::fs::write(self.0.join("memory.reclaim"), EVICT);
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// Hand the memory controller to the groups below the mount. A container's
/// own group holds its processes, and a group with processes hands no
/// controller down, so they move into a leaf group first.
fn delegate_memory() {
    let root = Path::new(CGROUPS);
    let enable = || std::fs::write(root.join("cgroup.subtree_control"), "+memory");
    if enable().is_ok() {
        return;
    }
    let rest = root.join("vor-memory-world-rest");
    if !rest.is_dir() {
        std::fs::create_dir(&rest).expect("a leaf group for the container's processes");
    }
    let processes =
        std::fs::read_to_string(root.join("cgroup.procs")).expect("the group's processes");
    for process in processes.lines() {
        let _ = std::fs::write(rest.join("cgroup.procs"), process);
    }
    enable().expect("hand the memory controller to the world's groups");
}

/// What one swap world run found on the swap device after lock.
struct SwapRun {
    /// The canary every process carries in its environment.
    planted: bool,
    /// The tracked canaries there, by kind.
    found: BTreeSet<Kind>,
    /// What the process said about this computer as it started.
    findings: Vec<String>,
}

/// Run [`SWAP_SCHEDULE`] in a group that may swap or never swaps,
/// evicting the group's pages after every command, then read the swap
/// device for every canary the run planted.
fn swap_world(swap: &SwapDevice, may_swap: bool) -> SwapRun {
    swap.fresh();
    let group = Group::new(
        if may_swap {
            "vor-swap-world"
        } else {
            "vor-no-swap-world"
        },
        may_swap,
    );
    let mut world = Memory::launched(
        Seed(0x005a_0001),
        Watch::Except(BTreeSet::new()),
        false,
        Launch::InGroup(group.path().to_owned()),
    );
    let checked = world
        .expect("computer_check", &json!({"kind": "computer_check"}))
        .unwrap_or_else(|violation| panic!("{violation:?}"));
    for action in &SWAP_SCHEDULE {
        world
            .act(action)
            .unwrap_or_else(|violation| panic!("{action:?}: {violation:?}"));
        group.evict();
    }
    let mut secrets: Vec<Secret> = world
        .canaries
        .iter()
        .map(|canary| canary.secret.clone())
        .collect();
    let planted = secrets.len();
    secrets.push(Secret::new(PLANTED.as_bytes().to_vec()).expect("a canary"));
    let hits = swap.scan(&secrets);
    let run = SwapRun {
        planted: hits.iter().any(|hit| hit.canary == planted),
        found: hits
            .iter()
            .filter(|hit| hit.canary != planted)
            .map(|hit| world.canaries[hit.canary].kind)
            .collect(),
        findings: checked["findings"]
            .as_array()
            .map(|findings| {
                findings
                    .iter()
                    .filter_map(|finding| finding.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
    };
    // The process ends before its group goes.
    drop(world);
    drop(group);
    run
}

/// A group that may swap puts the planted canary on the swap device, which
/// proves the world reads swap; a group that never swaps, as the scope Vor
/// moves itself into at startup, leaves no canary there at all, and the
/// process names that protection.
#[test]
#[ignore = "needs root, cgroup v2 and a swap device of its own: \
            scripts/memory-world.sh --swap"]
fn swap_world_finds_no_canary_on_swap_when_vor_never_swaps() {
    require_root();
    let swap = SwapDevice::attach();
    let control = swap_world(&swap, true);
    assert!(
        control.planted,
        "a group that may swap must leave its planted canary on swap, or this world cannot \
         see swap; it also found {:?}",
        control.found
    );
    assert!(
        control
            .findings
            .iter()
            .any(|finding| finding == PINNED_KEYS),
        "{:?}",
        control.findings
    );
    let protected = swap_world(&swap, false);
    assert!(
        protected
            .findings
            .iter()
            .any(|finding| finding == NO_SWAP_GROUP),
        "the process names the group that never swaps: {:?}",
        protected.findings
    );
    assert!(
        !protected.planted && protected.found.is_empty(),
        "canaries reached swap from a group that never swaps: planted {}, {:?}",
        protected.planted,
        protected.found
    );
}

/// The sleep world's guest, from `VOR_SLEEP_GUEST`: a directory holding
/// `disk.qcow2`, a Linux guest image that
/// - runs `vor-headless --api-stdio --read-write` as `nobody` from boot,
///   its standard input and output on the virtio-serial port `vor`, with
///   `PLANTED` set to [`PLANTED`] in its environment;
/// - runs the QEMU guest agent on its usual port, `org.qemu.guest_agent.0`;
/// - swaps to its second disk, `/dev/vdb`, and hibernates there, uncompressed
///   (`resume=/dev/vdb hibernate=nocompress` on its kernel command line).
///
/// `VOR_QEMU` names the emulator (default `qemu-system-x86_64`).
fn sleep_guest() -> PathBuf {
    PathBuf::from(std::env::var_os("VOR_SLEEP_GUEST").expect(
        "the sleep world needs VOR_SLEEP_GUEST, a directory holding the guest image disk.qcow2",
    ))
}

/// The guest's swap disk, which receives its hibernation image.
const SLEEP_SWAP_BYTES: u64 = 2 << 30;
const SLEEP_SEED: Seed = Seed(0x005a_0002);

/// A Unix socket QEMU serves, once QEMU has made it.
fn connect(path: &Path) -> std::os::unix::net::UnixStream {
    let started = std::time::Instant::now();
    loop {
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(stream) => return stream,
            Err(error) if started.elapsed() > std::time::Duration::from_secs(60) => {
                panic!("connect to {}: {error}", path.display())
            }
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
}

/// Ask QEMU's guest agent to write the guest's hibernation image.
fn hibernate_guest(path: &Path) {
    let agent = connect(path);
    let mut replies = BufReader::new(agent.try_clone().expect("the agent's port"));
    let mut agent = agent;
    writeln!(
        agent,
        r#"{{"execute": "guest-sync", "arguments": {{"id": 1}}}}"#
    )
    .expect("reach the guest agent");
    let mut synced = String::new();
    replies
        .read_line(&mut synced)
        .expect("the guest agent answers");
    writeln!(agent, r#"{{"execute": "guest-suspend-disk"}}"#).expect("ask the guest to hibernate");
}

/// A guest with the vault open and then locked hibernates, and its image
/// holds the planted canary, which proves the image is read, and none of
/// the canaries the lock let go of.
#[test]
#[ignore = "needs QEMU and a guest image that hibernates: VOR_SLEEP_GUEST (see sleep_guest)"]
fn sleep_world_leaves_no_canary_in_the_hibernation_image() {
    let guest = sleep_guest();
    let root = tempfile::tempdir().expect("a temporary folder");
    let swap = root.path().join("swap.raw");
    std::fs::File::create(&swap)
        .and_then(|file| file.set_len(SLEEP_SWAP_BYTES))
        .expect("the guest's swap disk");
    let (vor, agent) = (root.path().join("vor.sock"), root.path().join("agent.sock"));
    let qemu = std::env::var("VOR_QEMU").unwrap_or_else(|_| "qemu-system-x86_64".to_owned());
    let socket = |id: &str, path: &Path| {
        format!("socket,id={id},path={},server=on,wait=off", path.display())
    };
    let mut emulator = Command::new(&qemu)
        .args([
            "-machine",
            "q35,accel=kvm:tcg",
            "-m",
            "1024",
            "-nographic",
            "-no-reboot",
        ])
        .arg("-drive")
        .arg(format!(
            "file={},if=virtio,snapshot=on",
            guest.join("disk.qcow2").display()
        ))
        .arg("-drive")
        .arg(format!("file={},if=virtio,format=raw", swap.display()))
        .args(["-device", "virtio-serial"])
        .arg("-chardev")
        .arg(socket("vor", &vor))
        .args(["-device", "virtserialport,chardev=vor,name=vor"])
        .arg("-chardev")
        .arg(socket("agent", &agent))
        .args([
            "-device",
            "virtserialport,chardev=agent,name=org.qemu.guest_agent.0",
        ])
        .stdout(Stdio::null())
        .spawn()
        .unwrap_or_else(|error| panic!("start {qemu}: {error}"));

    let stream = connect(&vor);
    let mut output = BufReader::new(stream.try_clone().expect("the guest's port"));
    let mut input = stream;
    let mut send = |request: Value| {
        exchange(&mut input, &mut output, &request)
            .unwrap_or_else(|error| panic!("{}: {error}", request["kind"]))
    };
    let mut rng = SLEEP_SEED.stream("canaries");
    let (password, secret, note) = (
        canary_text(&mut rng),
        canary_text(&mut rng),
        canary_text(&mut rng),
    );
    send(json!({"kind": "list"}));
    send(json!({"kind": "create", "password": password}));
    send(json!({"kind": "create_shared"}));
    send(
        json!({"kind": "set_value", "vault": {"shared": 0}, "key": "Logins/site",
                "value": {"fields": [{"name": "username", "kind": "secret", "value": "user"}, {"name": "password", "kind": "secret", "value": secret}, {"name": "notes", "kind": "secret", "value": note}], "files": []},
                "expected": []}),
    );
    let directory = send(json!({"kind": "list"}));
    let revision = directory["shared"][0]["entries"][0]["revisions"][0].clone();
    send(
        json!({"kind": "reveal", "vault": {"shared": 0}, "revision": revision, "field": "password"}),
    );
    let generated = send(json!({"kind": "generate_password", "length": 32,
                                "characters": ["letters", "digits", "symbols"]}));
    send(json!({"kind": "lock"}));

    hibernate_guest(&agent);
    let ended = emulator
        .wait()
        .expect("the guest powers off once hibernated");
    assert!(ended.success(), "{qemu} ended with {ended}");

    let mut secrets: Vec<Secret> = [password.as_str(), secret.as_str(), note.as_str()]
        .into_iter()
        .chain(generated["password"].as_str())
        .map(|text| Secret::new(text.as_bytes().to_vec()).expect("a canary"))
        .collect();
    let planted = secrets.len();
    secrets.push(Secret::new(PLANTED.as_bytes().to_vec()).expect("a canary"));
    let hits = scan_file(&swap, &secrets);
    assert!(
        hits.iter().any(|hit| hit.canary == planted),
        "the hibernation image must hold the planted canary of the live process; is it \
         compressed? (hibernate=nocompress)"
    );
    let leaked: Vec<&Hit> = hits.iter().filter(|hit| hit.canary != planted).collect();
    assert!(
        leaked.is_empty(),
        "canaries in the hibernation image after lock: {leaked:?}"
    );
}
