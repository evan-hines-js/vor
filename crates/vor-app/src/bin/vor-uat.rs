//! Test-only process host: the production native host over a loopback
//! network launcher, so Playwright exercises the same lifecycle as the desktop.
//! Its page reaches secrets through the same desk as the desktop's, over
//! the scripted native controls: a test says what the person types and
//! reads back what the native view showed them.
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use vor_app::{
    native_host::{Front, LockReason, NativeHost},
    native_secrets::{
        scripted::{Scripted, Typing},
        Desk, DeskError, Enter, Entered, Label, Slot,
    },
    network::{Launched, NetworkLauncher, StepReporter},
    stdio::serve,
    AppError, ConnectingStep, NetworkFailure, Reply, Request,
};
use vor_authenticator::software::{SoftwareKey, SoftwareKeys};
use zeroize::Zeroizing;

/// This process zeroes the memory it frees (`vor_fs::memory`).
#[global_allocator]
static ALLOCATOR: vor_fs::memory::WipeOnFree = vor_fs::memory::WipeOnFree(std::alloc::System);

/// Every process sharing `registry` reaches the services the others host.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Topology {
    registry: PathBuf,
    network: NetworkStart,
}
/// `Held` keeps every unlocked session connecting until the test sends SIGUSR1.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum NetworkStart {
    Ready,
    Held,
}

/// One loopback network for the whole process.
struct Loopback {
    network: Arc<vor_onion::Loopback>,
    released: tokio::sync::watch::Receiver<bool>,
    _release: Arc<tokio::sync::watch::Sender<bool>>,
}

/// The loopback launcher. Without a topology the host has no network at all:
/// startup stays at its first step and files are shared offline.
struct Launcher {
    loopback: Option<Loopback>,
}

#[async_trait]
impl NetworkLauncher for Launcher {
    async fn launch(
        &self,
        _: &Path,
        tor: &vor_onion::bridges::TorEntry,
        _: &vor_onion::RelayChoices,
        steps: &StepReporter,
    ) -> Result<Launched, NetworkFailure> {
        steps.send_replace(ConnectingStep::entering(tor));
        let Some(loopback) = &self.loopback else {
            return std::future::pending().await;
        };
        let mut released = loopback.released.clone();
        if released.wait_for(|released| *released).await.is_err() {
            return std::future::pending().await;
        }
        Ok(Launched {
            dial: loopback.network.clone(),
            host: loopback.network.clone(),
            relays: tokio::sync::watch::channel(vor_onion::RelayChoices::default()).1,
        })
    }

    /// Loopback sockets hold no key and send nothing between starts.
    fn rest(&self, _: &Path) {}
}

fn loopback(
    runtime: &tokio::runtime::Runtime,
    topology: Topology,
) -> Result<Loopback, Box<dyn std::error::Error>> {
    let network = vor_onion::Loopback::new(topology.registry);
    let (release, released) = tokio::sync::watch::channel(true);
    let release = Arc::new(release);
    if let NetworkStart::Held = topology.network {
        release.send_replace(false);
        let mut signal =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())?;
        let release = release.clone();
        runtime.spawn(async move {
            if signal.recv().await.is_some() {
                release.send_replace(true);
            }
        });
    }
    Ok(Loopback {
        network,
        released,
        _release: release,
    })
}

/// The software security key plugged in for this run: `VOR_UAT_SECURITY_KEY`
/// names it (its seed), and `VOR_UAT_SECURITY_KEY_PIN` gives it a PIN.
/// Without one, no key is plugged in.
fn security_keys() -> Result<Arc<SoftwareKeys>, Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    let keys = SoftwareKeys::default();
    if let Ok(name) = std::env::var("VOR_UAT_SECURITY_KEY") {
        let pin = match std::env::var("VOR_UAT_SECURITY_KEY_PIN") {
            Ok(pin) => Some(vor_authenticator::Pin::new(pin)?),
            Err(_) => None,
        };
        keys.plug(SoftwareKey::new(
            Sha256::digest(name.as_bytes()).into(),
            pin,
        ));
    }
    Ok(Arc::new(keys))
}

/// One frame from the test: an integration request, a command of the
/// desktop's page, or what the person does at the native controls.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Frame {
    Request(serde_json::Value),
    Page(Page),
    Person(Person),
}

/// The desktop page's commands, as the desktop runs them.
#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum Page {
    /// A command, as the bytes of its JSON.
    Execute {
        request: Vec<u8>,
    },
    EnterSecret {
        enter: Enter,
    },
    ShowSecret {
        request: Vec<u8>,
    },
    ShowEntered {
        slot: Slot,
        label: Label,
    },
    Copy {
        request: Vec<u8>,
    },
    CloseSecrets {},
    /// The page names the shown plan `plan`: the secure window shows it
    /// and takes the proof that approves it.
    Approve {
        plan: String,
    },
    /// A page starts watching for locks: it hears the latest lock it has
    /// not heard yet.
    WatchLocks {},
}

/// The scripted person at the native controls.
#[derive(Deserialize)]
#[serde(tag = "does", rename_all = "snake_case", deny_unknown_fields)]
enum Person {
    /// Chooses Approve or Cancel in the next native review, without typing.
    Decides {
        approve: bool,
    },
    /// Types `text` at the next field, into each of its lines.
    Types {
        text: String,
    },
    /// Types `text`, then `again` to confirm it.
    TypesTwice {
        text: String,
        again: String,
    },
    /// Leaves the next field as it starts.
    Keeps {},
    Cancels {},
    /// Reads every value the native view showed since the last read.
    Reads {},
    /// The label of every field asked for so far.
    Looks {},
    /// Pastes what Vor's copy left on the clipboard.
    Pastes {},
}

/// What a frame answers.
#[derive(Serialize)]
#[serde(untagged)]
enum Answer {
    Reply(Box<Reply>),
    Entered(Entered),
    /// What the native view showed: each value's label and text.
    Shown(Vec<ShownValue>),
    Asked(Vec<String>),
    Copied {
        text: Zeroizing<String>,
    },
    /// Vor's copy on the clipboard, or none.
    Pasted {
        pasted: Option<Zeroizing<String>>,
    },
    /// The lock a page that starts watching hears, or none.
    Lock(Option<LockNotice>),
    /// What an approval answers, or none when the person cancelled.
    Approved(Option<Box<Reply>>),
    Done,
}

#[derive(Serialize)]
struct ShownValue {
    label: String,
    value: Zeroizing<String>,
}

/// A frame, decoded.
enum Decoded {
    Request(Request),
    Page(Page),
    Person(Person),
}

fn decode(frame: &[u8]) -> Result<Decoded, String> {
    match serde_json::from_slice::<Frame>(frame).map_err(|_| "Invalid frame".to_owned())? {
        Frame::Request(request) => {
            vor_app::stdio::request(&Zeroizing::new(request.to_string().into_bytes()))
                .map(Decoded::Request)
        }
        Frame::Page(page) => Ok(Decoded::Page(page)),
        Frame::Person(person) => Ok(Decoded::Person(person)),
    }
}

/// The host and its desk, as the desktop runs them: every lock, the ones a
/// command makes inside the app included, clears the desk and takes Vor's
/// copy off the clipboard.
struct Uat {
    host: NativeHost,
    desk: Desk<Scripted>,
    /// What Vor last copied, while the clipboard holds it.
    clipboard: Mutex<Option<Zeroizing<String>>>,
    /// The latest lock, which a fresh page hears as it watches for locks,
    /// as the desktop's page does after the window is replaced.
    locks: Mutex<Locks>,
}

#[derive(Default)]
struct Locks {
    generation: u64,
    unheard: Option<LockNotice>,
}

/// A lock as the page hears it.
#[derive(Clone, Copy, Serialize)]
struct LockNotice {
    generation: u64,
    reason: LockReason,
}

impl Front for Uat {
    fn clear_secrets(&self) {
        self.desk.clear();
        self.clipboard().take();
    }

    fn lock_path(
        &self,
        reason: LockReason,
        lock: &mut dyn FnMut() -> Result<Reply, AppError>,
    ) -> Result<Reply, AppError> {
        self.desk.clear();
        let reply = lock();
        self.clipboard().take();
        let mut locks = self.locks();
        locks.generation += 1;
        locks.unheard = Some(LockNotice {
            generation: locks.generation,
            reason,
        });
        reply
    }
}

impl Uat {
    fn run(&self, request: Request) -> Result<Reply, String> {
        self.host
            .run_for(self, request)
            .map_err(|error| error.to_string())
    }

    fn locks(&self) -> std::sync::MutexGuard<'_, Locks> {
        self.locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn clipboard(&self) -> std::sync::MutexGuard<'_, Option<Zeroizing<String>>> {
        self.clipboard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn answer(&self, decoded: Decoded) -> Result<Answer, String> {
        let run = |request: Request| self.run(request);
        let refused = |error: DeskError| error.to_string();
        match decoded {
            Decoded::Request(request) => self
                .run(request)
                .map(|reply| Answer::Reply(Box::new(reply))),
            Decoded::Page(Page::Execute { request }) => self
                .desk
                .execute(&Zeroizing::new(request), run)
                .map(|reply| Answer::Reply(Box::new(reply)))
                .map_err(refused),
            Decoded::Page(Page::EnterSecret { enter }) => self
                .desk
                .enter(enter, run)
                .map(Answer::Entered)
                .map_err(refused),
            Decoded::Page(Page::ShowSecret { request }) => self
                .desk
                .show(&Zeroizing::new(request), run)
                .map(|()| Answer::Done)
                .map_err(refused),
            Decoded::Page(Page::ShowEntered { slot, label }) => self
                .desk
                .show_entered(&slot, label)
                .map(|()| Answer::Done)
                .map_err(refused),
            Decoded::Page(Page::Copy { request }) => self
                .desk
                .copy(&Zeroizing::new(request), run, |pending| {
                    let mut clipboard = self.clipboard();
                    let text = pending.take().map_err(|error| error.to_string())?;
                    *clipboard = Some(text.clone());
                    Ok(Answer::Copied { text })
                })
                .map_err(refused),
            Decoded::Page(Page::Approve { plan }) => self
                .desk
                .approve(&plan, run)
                .map(|reply| Answer::Approved(reply.map(Box::new)))
                .map_err(refused),
            Decoded::Page(Page::CloseSecrets {}) => {
                self.desk.clear();
                Ok(Answer::Done)
            }
            Decoded::Page(Page::WatchLocks {}) => Ok(Answer::Lock(self.locks().unheard.take())),
            Decoded::Person(person) => Ok(self.person(person)),
        }
    }

    fn person(&self, person: Person) -> Answer {
        let native = self.desk.native();
        let typing = match person {
            Person::Decides { approve } => {
                native.decides(approve);
                return Answer::Done;
            }
            Person::Types { text } => Typing::Text(Zeroizing::new(text)),
            Person::TypesTwice { text, again } => {
                Typing::Twice(Zeroizing::new(text), Zeroizing::new(again))
            }
            Person::Keeps {} => Typing::Keep,
            Person::Cancels {} => Typing::Cancel,
            Person::Reads {} => {
                return Answer::Shown(
                    native
                        .read()
                        .into_iter()
                        .map(|shown| ShownValue {
                            label: shown.label,
                            value: shown.value,
                        })
                        .collect(),
                )
            }
            Person::Looks {} => return Answer::Asked(native.asked()),
            Person::Pastes {} => {
                return Answer::Pasted {
                    pasted: self.clipboard().clone(),
                }
            }
        };
        native.types(typing);
        Answer::Done
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let home = PathBuf::from(std::env::var_os("VOR_UAT_HOME").ok_or("missing test home")?);
    vor_app::diagnostics::harden(&vor_app::diagnostics::vault_folder(home.clone()), &home)?;
    vor_app::diagnostics::init()?;
    let runtime = tokio::runtime::Runtime::new()?;
    // Loopback adapters register their sockets with this runtime.
    let _context = runtime.enter();
    let loopback = match std::env::var("VOR_UAT_TRANSPORT") {
        Ok(encoded) => Some(loopback(&runtime, serde_json::from_str(&encoded)?)?),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let launcher = Launcher { loopback };
    let host = NativeHost::new(
        home,
        runtime.handle().clone(),
        Arc::new(launcher),
        vor_crypto::Provider::default(),
    )
    .with_authenticator(security_keys()?)?;
    let uat = Uat {
        host,
        desk: Desk::new(Scripted::default()),
        clipboard: Mutex::new(None),
        locks: Mutex::new(Locks::default()),
    };
    let (input, output) = vor_app::stdio::unbuffered()?;
    serve(decode, |decoded| uat.answer(decoded), input, output)?;
    Ok(())
}
