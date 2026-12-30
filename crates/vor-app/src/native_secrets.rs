//! The person types and reads secrets in Vor's own native controls, never
//! in the web view. A page asks for a secret into a named slot
//! ([`Desk::enter`]): a native secure field ([`NativeSecrets`]) takes the
//! typed text straight into wiped memory here, and the page learns only
//! that a value was entered. Its requests name the slot where they would
//! carry the text ([`Desk::execute`]). A value the page asks to see opens
//! in a native view ([`Desk::show`]), and only the person reads it there.
//!
//! The desk is the one place this is checked: every secret a page request
//! carries comes from a slot, and every reply that carries a secret goes to
//! the native view or the clipboard, never back to the page.
#![deny(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::as_conversions
)]
use crate::{
    generator, refusal::Refusal, values, ChangeRequest, ReadRequest, Reply, Request, TotpReply,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex, MutexGuard, PoisonError,
    },
};
use zeroize::Zeroizing;

#[cfg(any(test, feature = "uat"))]
pub mod scripted;

/// The top-level fields of a request that carry a secret, each of them
/// filled from a slot.
const SECRET_FIELDS: [&str; 4] = ["password", "new_password", "pin", "recovery_code"];
/// The request whose draft's secret and one-time code fields are each
/// filled from a slot; its plain fields carry the page's own text.
const DRAFTS: &str = "set_value";
/// The field of a [`DRAFTS`] request that holds its draft.
const DRAFT: &str = "value";
/// What stands in a page request for the text of slot `s`: `{"entered": s}`.
const ENTERED: &str = "entered";

/// What the native view says beside a new recovery code.
pub const RECOVERY_CODE_WARNING: &str = "Write this down on paper and keep it somewhere safe. It is shown only this once. With your password, it unlocks this vault if you lose your security keys. Losing every key and this code loses the vault for good. Anyone who has it and your password can unlock the vault.";

/// The native controls: a secure field to type into, and a view to read a
/// value in, each in a small window or sheet owned by Vor's window. One
/// adapter per platform, and a scripted one for tests.
pub trait NativeSecrets: Send + Sync + 'static {
    /// Show a native review with explicit Approve and Cancel actions.
    /// Closing it without approving drops `decision` unanswered.
    ///
    /// # Errors
    /// Returns a fault if unavailable, busy, or its lifetime has ended.
    fn confirm(
        &self,
        review: Shown,
        decision: Decision,
        lifetime: ViewLifetime,
    ) -> Result<(), NativeFault>;
    /// Open a native field for `prompt` and return at once. `answer` hears
    /// what the person typed; dropping it unanswered means they cancelled.
    ///
    /// # Errors
    /// Returns a native fault if the control is unavailable or already busy.
    fn ask(
        &self,
        prompt: Prompt,
        answer: Answer,
        lifetime: ViewLifetime,
    ) -> Result<(), NativeFault>;
    /// Show `shown` in a native view and return at once. `hidden` hears
    /// when the person hides it, or when it closes.
    ///
    /// # Errors
    /// Returns a native fault if the view is unavailable or already busy.
    fn show(&self, shown: Shown, hidden: Hidden, lifetime: ViewLifetime)
        -> Result<(), NativeFault>;
    /// Close every open field and view at once, wiping their text. Their
    /// answers go unanswered.
    fn close(&self);
}

/// A native control could not open.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum NativeFault {
    #[error("Vor could not open its secure window. Try again.")]
    Unavailable,
    #[error("Finish what Vor’s secure window is asking first.")]
    Busy,
    #[error("That view was closed. Open the entry again.")]
    Cleared,
}

/// A native operation's lifetime. Adapters must check this on the window
/// thread immediately before opening a control, serialized with `close`.
/// Checking before dispatch would let an old queued operation reopen a secret.
#[derive(Clone, Default)]
pub struct ViewLifetime(Arc<AtomicBool>);

impl ViewLifetime {
    /// Refuse an operation whose view has already closed.
    ///
    /// # Errors
    /// Returns [`NativeFault::Cleared`] after the desk clears this lifetime.
    pub fn check(&self) -> Result<(), NativeFault> {
        if self.0.load(Ordering::Acquire) {
            Err(NativeFault::Cleared)
        } else {
            Ok(())
        }
    }
}

/// A copy awaiting publication. Its contents stay private until the clipboard
/// adapter checks its lifetime under the same lock used to clear the clipboard.
pub struct PendingCopy {
    value: Zeroizing<String>,
    lifetime: ViewLifetime,
}

impl PendingCopy {
    /// Consume under the clipboard's lock, immediately before writing it.
    ///
    /// # Errors
    /// Returns [`NativeFault::Cleared`] if the originating view closed.
    pub fn take(self) -> Result<Zeroizing<String>, NativeFault> {
        self.lifetime.check()?;
        Ok(self.value)
    }
}

/// What one native field asks for.
pub struct Prompt {
    /// The question, as the window's heading says it.
    pub message: String,
    /// What the field holds, beside it.
    pub label: String,
    /// A line of help under the field.
    pub hint: Option<&'static str>,
    pub field: Field,
    /// The text the field starts with: a saved field being changed.
    pub start: Option<Zeroizing<String>>,
}

/// The kind of native field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    /// One masked line.
    Masked,
    /// One masked line, then the same again to confirm it.
    MaskedTwice,
    /// Several lines, shown as typed: a note.
    Lines,
}

/// What the person typed into a native field.
pub enum Typed {
    /// Into a [`Field::Masked`] or [`Field::Lines`] field.
    Once(Zeroizing<String>),
    /// Into a [`Field::MaskedTwice`] field: the text, then again.
    Twice(Zeroizing<String>, Zeroizing<String>),
}

/// Where a native field's answer goes, once.
pub struct Answer(mpsc::SyncSender<Typed>);

/// A single explicit approval from a native review, never from its close event.
pub struct Decision(pub(crate) mpsc::SyncSender<()>);

impl Decision {
    /// Report an explicit click on Approve. Dropping this value cancels instead.
    pub fn approve(self) {
        let _ = self.0.send(());
    }
}

impl Answer {
    /// The person finished typing.
    pub fn typed(self, typed: Typed) {
        let _ = self.0.send(typed);
    }
}

/// A value shown in the native view.
pub struct Shown {
    /// What the value is, as its heading says it.
    pub label: String,
    pub value: Zeroizing<String>,
    /// A line of plain help under the value.
    pub note: Option<String>,
}

/// Where the native view says it was hidden, once.
pub struct Hidden(mpsc::SyncSender<()>);

impl Hidden {
    /// The person hid the value, or the view closed.
    pub fn hidden(self) {
        let _ = self.0.send(());
    }
}

/// The name a page gives one entered secret: 1 to 64 ASCII letters, digits
/// and dashes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Slot(String);

impl Slot {
    const LONGEST: usize = 64;

    fn new(name: &str) -> Option<Self> {
        let valid = (1..=Self::LONGEST).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        valid.then(|| Self(name.to_owned()))
    }
}

impl<'de> Deserialize<'de> for Slot {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        Self::new(&String::deserialize(decoder)?)
            .ok_or_else(|| crate::refusal::refuse(Refusal::Command))
    }
}

/// What a field is called where the person reads it: 1 to 128 characters,
/// with no control characters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label(String);

impl Label {
    const LONGEST: usize = 128;
}

impl<'de> Deserialize<'de> for Label {
    fn deserialize<D: serde::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let label = String::deserialize(decoder)?;
        let valid = (1..=Self::LONGEST).contains(&label.chars().count())
            && !label.chars().any(char::is_control);
        if valid {
            Ok(Self(label))
        } else {
            Err(crate::refusal::refuse(Refusal::Command))
        }
    }
}

/// How a draft field is typed: on one masked line, or on several.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lines {
    One,
    Several,
}

/// One secret the page asks for, into `slot`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enter {
    pub slot: Slot,
    pub fill: Fill,
}

/// How a slot gets its text.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Fill {
    /// The vault's password.
    Password {},
    /// A new password for the vault, typed twice.
    NewPassword {},
    /// A security key's PIN, empty when the key has none.
    Pin {},
    RecoveryCode {},
    /// A `KeePass` database's password, empty when its key file alone opens it.
    KeepassPassword {},
    /// One field of an entry's draft, as `label` names it. `saved`, the
    /// `reveal` command of a saved version's field, starts it from that
    /// text, which goes from the vault to the native field; without it the
    /// field starts from what the slot holds.
    Field {
        label: Label,
        lines: Lines,
        #[serde(default)]
        saved: Option<ReadRequest>,
    },
    /// A new random password, made by the app; nothing is typed.
    Generated {
        #[serde(deserialize_with = "generator::decode_length")]
        length: generator::Length,
        #[serde(deserialize_with = "generator::decode_characters")]
        characters: generator::CharacterSets,
    },
}

impl Fill {
    fn prompt(&self) -> Option<(String, String, Option<&'static str>, Field)> {
        let (message, label, hint, field) = match self {
            Self::Password {} => ("your vault’s password", "Password", None, Field::Masked),
            Self::NewPassword {} => (
                "choose a password",
                "New password",
                Some("if you forget it, there’s no way back in."),
                Field::MaskedTwice,
            ),
            Self::Pin {} => (
                "your security key’s PIN",
                "Security key PIN",
                Some("leave it empty if your key has no PIN."),
                Field::Masked,
            ),
            Self::RecoveryCode {} => (
                "your recovery code",
                "Recovery code",
                Some("ten groups of five, like ABCDE-FGHJK-…"),
                Field::Masked,
            ),
            Self::KeepassPassword {} => (
                "the KeePass database’s password",
                "KeePass password",
                Some("leave it empty if a key file alone opens it."),
                Field::Masked,
            ),
            Self::Field { label, lines, .. } => {
                let field = match lines {
                    Lines::One => Field::Masked,
                    Lines::Several => Field::Lines,
                };
                return Some((format!("type {}", label.0), label.0.clone(), None, field));
            }
            Self::Generated { .. } => return None,
        };
        Some((message.to_owned(), label.to_owned(), hint, field))
    }
}

/// What a page hears after asking for a secret.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entered {
    /// The slot holds what the person typed, or the app made.
    Entered,
    /// The person left the field empty; the slot holds nothing.
    Empty,
    /// The person cancelled, or the field closed; the slot is as it was.
    Cancelled,
}

/// Why the desk refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum DeskError {
    /// The request was refused as it was decoded.
    #[error("{0}")]
    Refused(Refusal),
    /// The command ran and failed.
    #[error("{0}")]
    Command(String),
    #[error(transparent)]
    Native(#[from] NativeFault),
    #[error("The two passwords are not the same. Type the same one twice.")]
    Mismatch,
    /// A page request carried a secret's text itself.
    #[error("Type secrets in Vor’s secure window.")]
    Typed,
    /// A page request named a slot that holds nothing.
    #[error("That secret is gone. Type it again.")]
    NotEntered,
    /// A page request asked for a reply that carries a secret.
    #[error("Vor shows this only in its secure window.")]
    ShownNatively,
    #[error("This entry has no 2FA code.")]
    NoCode,
    /// A page request carried an approval, which only the secure window
    /// makes.
    #[error("Vor asks for approvals only in its secure window.")]
    ApprovedNatively,
    #[error("Vor could not read that.")]
    Unexpected,
}

/// What a request reads, as the native view shows it.
enum Reading {
    Field(String),
    Totp,
    RecoveryCode,
}

impl Reading {
    fn of(request: &Request) -> Option<Self> {
        match request {
            Request::Read(ReadRequest::Reveal { field, .. }) => {
                Some(Self::Field(field.as_str().to_owned()))
            }
            Request::Read(ReadRequest::Totp { .. }) => Some(Self::Totp),
            Request::Change(change) => matches!(
                **change,
                ChangeRequest::Home(crate::HomeChange::CreateRecoveryCode { .. })
            )
            .then_some(Self::RecoveryCode),
            Request::Read(_) | Request::Session(_) => None,
        }
    }

    fn shown(self, reply: Reply) -> Result<Shown, DeskError> {
        match (self, reply) {
            (Self::Field(label), Reply::Field { value }) => Ok(Shown {
                label,
                value,
                note: None,
            }),
            (
                Self::Totp,
                Reply::Totp {
                    totp:
                        TotpReply::Code {
                            code,
                            remaining,
                            period,
                        },
                },
            ) => Ok(Shown {
                label: "2FA code".to_owned(),
                value: code,
                note: Some(format!(
                    "a new code comes every {period} seconds; this one works for {remaining} more."
                )),
            }),
            (
                Self::Totp,
                Reply::Totp {
                    totp: TotpReply::Absent,
                },
            ) => Err(DeskError::NoCode),
            (Self::RecoveryCode, Reply::RecoveryCode { recovery_code }) => Ok(Shown {
                label: "your recovery code".to_owned(),
                value: recovery_code,
                note: Some(RECOVERY_CODE_WARNING.to_owned()),
            }),
            _ => Err(DeskError::Unexpected),
        }
    }
}

/// Whether `request` approves a plan: only [`Desk::approve`] runs one, with
/// the proof the person typed into the secure window that showed the plan.
fn approves(request: &Request) -> bool {
    matches!(request, Request::Change(change) if matches!(
        **change,
        ChangeRequest::Approval(_)
    ))
}

/// What the secure window says under the password of an approval.
pub const APPROVAL_HINT: &str = "Vor asks for it again for every approval, so nobody can approve in your name while Vor is unlocked.";

/// What the secure window says when the person cancels an approval.
pub const NOT_APPROVED: &str = "Nothing was approved.";

/// Whether `request`'s reply carries a secret, which goes only to the
/// native view or the clipboard.
fn shows_secret(request: &Request) -> bool {
    Reading::of(request).is_some()
        || matches!(request, Request::Read(ReadRequest::GeneratePassword { .. }))
}

/// The entered secrets and the lifetime shared by their native operations.
#[derive(Default)]
struct Slots {
    /// Invalidated at every clear; old operations never become valid again.
    lifetime: ViewLifetime,
    held: BTreeMap<Slot, Zeroizing<String>>,
}

/// The one way a page reaches a secret: through native fields and views.
pub struct Desk<N> {
    native: N,
    slots: Mutex<Slots>,
}

impl<N: NativeSecrets> Desk<N> {
    #[must_use]
    pub fn new(native: N) -> Self {
        Self {
            native,
            slots: Mutex::new(Slots::default()),
        }
    }

    #[must_use]
    pub fn native(&self) -> &N {
        &self.native
    }

    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Fill `enter.slot`: from a native field, started from a saved field
    /// when it names one, or with a password the app makes. `run` runs the
    /// command that reads the saved field or makes the password. Waits for
    /// the person; a clear meanwhile cancels.
    ///
    /// # Errors
    /// Returns an error if reading or generating the starting value fails,
    /// the saved request or reply is invalid, the native field cannot open,
    /// or the typed confirmation does not match. Cancellation is not an error.
    pub fn enter(
        &self,
        enter: Enter,
        run: impl FnOnce(Request) -> Result<Reply, String>,
    ) -> Result<Entered, DeskError> {
        let Enter { slot, fill } = enter;
        let lifetime = self.slots().lifetime.clone();
        let text = match fill {
            Fill::Generated { length, characters } => {
                match run(ReadRequest::GeneratePassword { length, characters }.into())
                    .map_err(DeskError::Command)?
                {
                    Reply::Password { password } => password,
                    _ => return Err(DeskError::Unexpected),
                }
            }
            fill => {
                let start = match &fill {
                    Fill::Field {
                        saved: Some(saved), ..
                    } => Some(saved_text(saved, run)?),
                    Fill::Field { saved: None, .. } => self.slots().held.get(&slot).cloned(),
                    _ => None,
                };
                let Some((message, label, hint, field)) = fill.prompt() else {
                    return Err(DeskError::Unexpected);
                };
                let prompt = Prompt {
                    message,
                    label,
                    hint,
                    field,
                    start,
                };
                match self.ask(prompt, &lifetime)? {
                    Some(text) => text,
                    None => return Ok(Entered::Cancelled),
                }
            }
        };
        let mut slots = self.slots();
        if lifetime.check().is_err() {
            return Ok(Entered::Cancelled);
        }
        if text.is_empty() {
            slots.held.remove(&slot);
            return Ok(Entered::Empty);
        }
        slots.held.insert(slot, text);
        Ok(Entered::Entered)
    }

    /// Ask the native field, and wait for the person. Text typed twice must
    /// match.
    fn ask(
        &self,
        prompt: Prompt,
        lifetime: &ViewLifetime,
    ) -> Result<Option<Zeroizing<String>>, DeskError> {
        let field = prompt.field;
        let (answer, answered) = mpsc::sync_channel(1);
        self.native.ask(prompt, Answer(answer), lifetime.clone())?;
        let Ok(typed) = answered.recv() else {
            return Ok(None);
        };
        if lifetime.check().is_err() {
            return Ok(None);
        }
        match (field, typed) {
            (Field::Masked | Field::Lines, Typed::Once(text)) => Ok(Some(text)),
            (Field::MaskedTwice, Typed::Twice(text, again)) if text == again => Ok(Some(text)),
            _ => Err(DeskError::Mismatch),
        }
    }

    /// Run the page's request, its secrets filled from their slots. A
    /// request whose reply would carry a secret is refused: it goes through
    /// [`Self::show`] or [`Self::copy`]. Once the request succeeds, the
    /// slots it used are dropped; a request that fails keeps them, so a
    /// draft stays as it was.
    ///
    /// # Errors
    /// Returns an error for an invalid request or missing secret slot, a
    /// request requiring native display or approval, or a failed command.
    pub fn execute(
        &self,
        page: &[u8],
        run: impl FnOnce(Request) -> Result<Reply, String>,
    ) -> Result<Reply, DeskError> {
        let lifetime = self.slots().lifetime.clone();
        let (request, used) = self.request(page)?;
        if shows_secret(&request) {
            return Err(DeskError::ShownNatively);
        }
        if approves(&request) {
            return Err(DeskError::ApprovedNatively);
        }
        let reply = run(request).map_err(DeskError::Command)?;
        self.used(&used, &lifetime);
        Ok(reply)
    }

    /// Approve the shown plan `plan`, a digest the page names: the secure
    /// window shows the plan as the app words it, never as the page does,
    /// and asks for the home's password, and for a security key's touch
    /// when the home has keys, or its recovery code when the person
    /// cancels the key's PIN. The proof goes from the window straight
    /// into the approval; the page hears only the reply, or `None` when
    /// the person cancelled and nothing was approved. A digest of any
    /// other plan than the one shown approves nothing.
    ///
    /// # Errors
    /// Returns an error for an invalid plan digest or credential, a failed
    /// plan read or approval, an unexpected reply, or a native input failure.
    pub fn approve(
        &self,
        plan: &str,
        mut run: impl FnMut(Request) -> Result<Reply, String>,
    ) -> Result<Option<Reply>, DeskError> {
        let lifetime = self.slots().lifetime.clone();
        let reply = self.approve_stage(plan, &lifetime, &mut run)?;
        if let Some(Reply::Approval { approval }) = reply {
            let result = self.approve_stage(&approval.plan, &lifetime, &mut run);
            if result.is_err() {
                if let Ok(bytes) = vor_ids::hex_id::decode_array(&approval.plan) {
                    let _ = run(
                        ChangeRequest::Approval(crate::ApprovalChange::CancelApproval {
                            plan: vor_vault::approve::PlanDigest::from_bytes(bytes),
                        })
                        .into(),
                    );
                }
            }
            let reply = result?;
            if matches!(reply, Some(Reply::Approval { .. })) {
                return Err(DeskError::Unexpected);
            }
            Ok(reply)
        } else {
            Ok(reply)
        }
    }

    fn confirm_review(
        &self,
        digest: vor_vault::approve::PlanDigest,
        approval: crate::approve::PlanReply,
        lifetime: &ViewLifetime,
        run: &mut impl FnMut(Request) -> Result<Reply, String>,
    ) -> Result<Option<Reply>, DeskError> {
        let result = (|| {
            let (send, receive) = mpsc::sync_channel(1);
            self.native.confirm(
                Shown {
                    label: approval.heading,
                    value: Zeroizing::new(approval.lines.join("\n\n")),
                    note: None,
                },
                Decision(send),
                lifetime.clone(),
            )?;
            if receive.recv().is_err() {
                return Ok(None);
            }
            lifetime.check()?;
            run(
                ChangeRequest::Approval(crate::ApprovalChange::ConfirmApproval { plan: digest })
                    .into(),
            )
            .map(Some)
            .map_err(DeskError::Command)
        })();
        // Also dispose on native-window failure or a late answer after locking.
        // A completed approval has already consumed this exact review.
        let cancelled = run(
            ChangeRequest::Approval(crate::ApprovalChange::CancelApproval { plan: digest }).into(),
        );
        if result.is_ok() {
            cancelled.map_err(DeskError::Command)?;
        }
        result
    }

    fn approve_stage(
        &self,
        plan: &str,
        lifetime: &ViewLifetime,
        run: &mut impl FnMut(Request) -> Result<Reply, String>,
    ) -> Result<Option<Reply>, DeskError> {
        lifetime.check()?;
        let digest = vor_ids::hex_id::decode_array(plan)
            .map(vor_vault::approve::PlanDigest::from_bytes)
            .map_err(|_| DeskError::Refused(Refusal::Command))?;
        let Reply::Approval { approval } =
            run(ReadRequest::ApprovalPlan { plan: digest }.into()).map_err(DeskError::Command)?
        else {
            return Err(DeskError::Unexpected);
        };
        let message = std::iter::once(approval.heading.clone())
            .chain(approval.lines.iter().cloned())
            .collect::<Vec<_>>()
            .join("\n\n");
        let factor = match approval.requirement {
            crate::approve::Requirement::Authenticate { factor } => factor,
            crate::approve::Requirement::Confirm => {
                return self.confirm_review(digest, approval, lifetime, run);
            }
        };
        let Some(password) = self.ask(
            Prompt {
                message: message.clone(),
                label: "Your password".to_owned(),
                hint: Some(APPROVAL_HINT),
                field: Field::Masked,
                start: None,
            },
            lifetime,
        )?
        else {
            return Ok(None);
        };
        let password = vor_keys::Password::new(password.as_str().to_owned())
            .map_err(|_| DeskError::NotEntered)?;
        let request = match factor {
            crate::approve::Factor::Password => {
                ChangeRequest::Approval(crate::ApprovalChange::Approve {
                    plan: digest,
                    password,
                })
            }
            crate::approve::Factor::SecurityKey => {
                let Some(pin) = self.ask(Prompt {
                    message: message.clone(),
                    label: "Security key PIN".to_owned(),
                    hint: Some("Touch your security key to approve. Leave the PIN empty if your key has none. Cancel to use your recovery code instead."),
                    field: Field::Masked,
                    start: None,
                }, lifetime)?
                else {
                    let Some(code) = self.ask(Prompt {
                        message,
                        label: "Recovery code".to_owned(),
                        hint: Some("Type your recovery code to approve with it instead of a security key."),
                        field: Field::Masked,
                        start: None,
                    }, lifetime)?
                    else {
                        return Ok(None);
                    };
                    let recovery_code = vor_keys::header::RecoveryCode::parse(&code)
                        .map_err(|error| DeskError::Refused(Refusal::RecoveryCode(error)))?;
                    return run(ChangeRequest::Approval(crate::ApprovalChange::ApproveWithRecoveryCode {
                        plan: digest,
                        password,
                        recovery_code,
                    })
                    .into())
                    .map(Some)
                    .map_err(DeskError::Command);
                };
                let pin = if pin.is_empty() {
                    None
                } else {
                    Some(
                        vor_authenticator::Pin::new(pin.as_str().to_owned())
                            .map_err(|_| DeskError::Refused(Refusal::SecurityKey))?,
                    )
                };
                ChangeRequest::Approval(crate::ApprovalChange::ApproveWithKey {
                    plan: digest,
                    password,
                    pin,
                })
            }
        };
        run(request.into()).map(Some).map_err(DeskError::Command)
    }

    /// Run the page's request that reads a field, a 2FA code or a new
    /// recovery code, and show what it reads in the native view, returning
    /// once the person hides it.
    ///
    /// # Errors
    /// Returns an error for an invalid request or missing secret slot, a
    /// failed command, an unexpected reply or absent code, or a native view
    /// that cannot open.
    pub fn show(
        &self,
        page: &[u8],
        run: impl FnOnce(Request) -> Result<Reply, String>,
    ) -> Result<(), DeskError> {
        let (shown, lifetime) = self.read(page, run)?;
        self.display(shown, &lifetime)
    }

    /// Show what `slot` holds in the native view, under `label`, returning
    /// once the person hides it.
    ///
    /// # Errors
    /// Returns an error if the slot has no entered value or the native view
    /// cannot open.
    pub fn show_entered(&self, slot: &Slot, label: Label) -> Result<(), DeskError> {
        let (value, lifetime) = {
            let slots = self.slots();
            (
                slots.held.get(slot).cloned().ok_or(DeskError::NotEntered)?,
                slots.lifetime.clone(),
            )
        };
        self.display(
            Shown {
                label: label.0,
                value,
                note: None,
            },
            &lifetime,
        )
    }

    /// Copy a field or 2FA code within the requesting view's lifetime.
    /// `publish` writes the native clipboard synchronously; it must not call
    /// back into this desk. A clear cannot interleave with publication.
    ///
    /// # Errors
    /// Returns an error unless the request reads a field or 2FA code, or if
    /// decoding, slot lookup, command execution, or reply validation fails.
    /// An absent 2FA code is also an error.
    pub fn copy<T>(
        &self,
        page: &[u8],
        run: impl FnOnce(Request) -> Result<Reply, String>,
        publish: impl FnOnce(PendingCopy) -> Result<T, String>,
    ) -> Result<T, DeskError> {
        let lifetime = self.slots().lifetime.clone();
        let (request, _) = self.request(page)?;
        match Reading::of(&request) {
            Some(reading @ (Reading::Field(_) | Reading::Totp)) => {
                let reply = run(request).map_err(DeskError::Command)?;
                let value = reading.shown(reply)?.value;
                lifetime.check()?;
                publish(PendingCopy { value, lifetime }).map_err(DeskError::Command)
            }
            Some(Reading::RecoveryCode) | None => Err(DeskError::Refused(Refusal::Command)),
        }
    }

    fn read(
        &self,
        page: &[u8],
        run: impl FnOnce(Request) -> Result<Reply, String>,
    ) -> Result<(Shown, ViewLifetime), DeskError> {
        let lifetime = self.slots().lifetime.clone();
        let (request, used) = self.request(page)?;
        let reading = Reading::of(&request).ok_or(DeskError::Refused(Refusal::Command))?;
        let reply = run(request).map_err(DeskError::Command)?;
        self.used(&used, &lifetime);
        reading.shown(reply).map(|shown| (shown, lifetime))
    }

    fn display(&self, shown: Shown, lifetime: &ViewLifetime) -> Result<(), DeskError> {
        let (hidden, closed) = mpsc::sync_channel(1);
        self.native.show(shown, Hidden(hidden), lifetime.clone())?;
        let _ = closed.recv();
        Ok(())
    }

    /// Drop every entered secret and close every native field and view: at
    /// lock, and whenever the page leaves what it was showing.
    pub fn clear(&self) {
        {
            let mut slots = self.slots();
            slots.lifetime.0.store(true, Ordering::Release);
            slots.lifetime = ViewLifetime::default();
            slots.held.clear();
        }
        self.native.close();
    }

    /// Drop the slots a successful request used, unless a clear came first.
    fn used(&self, used: &[Slot], lifetime: &ViewLifetime) {
        let mut slots = self.slots();
        if lifetime.check().is_ok() {
            for slot in used {
                slots.held.remove(slot);
            }
        }
    }

    /// The page's request, decoded once its slots are filled in, and the
    /// slots it named.
    fn request(&self, page: &[u8]) -> Result<(Request, Vec<Slot>), DeskError> {
        let (filled, used) = self.fill(page)?;
        let request = crate::refusal::decode(&filled).map_err(DeskError::Refused)?;
        Ok((request, used))
    }

    /// The page's request with every secret field's `{"entered": slot}`
    /// replaced by that slot's text. A secret field that holds anything else,
    /// or a slot named anywhere else, is refused. The copies serde makes are
    /// freed into this process's wiping allocator.
    fn fill(&self, page: &[u8]) -> Result<(Zeroizing<Vec<u8>>, Vec<Slot>), DeskError> {
        let mut request: serde_json::Value =
            serde_json::from_slice(page).map_err(|_| DeskError::Refused(Refusal::Command))?;
        let mut used = Vec::new();
        if let Some(fields) = request.as_object_mut() {
            let slots = self.slots();
            let drafts = fields.get("kind").and_then(serde_json::Value::as_str) == Some(DRAFTS);
            for (name, value) in fields.iter_mut() {
                if SECRET_FIELDS.contains(&name.as_str()) {
                    *value = take(value, &slots, &mut used)?;
                } else if drafts && name == DRAFT {
                    fill_draft(value, &slots, &mut used)?;
                } else if names_slot(value) {
                    return Err(DeskError::Refused(Refusal::Command));
                }
            }
        }
        let filled =
            values::exact_json(&request, 0).map_err(|_| DeskError::Refused(Refusal::Command))?;
        Ok((filled, used))
    }
}

/// Fill a draft's typed secret and one-time code fields from their slots.
/// Such a field holding anything but a slot is refused, and so is a slot
/// anywhere else: a plain field carries the page's own text.
fn fill_draft(
    draft: &mut serde_json::Value,
    slots: &Slots,
    used: &mut Vec<Slot>,
) -> Result<(), DeskError> {
    let Some(fields) = draft
        .get_mut("fields")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return if names_slot(draft) {
            Err(DeskError::Refused(Refusal::Command))
        } else {
            Ok(())
        };
    };
    for field in fields {
        let hidden = field
            .get("kind")
            .and_then(|kind| crate::values::Kind::deserialize(kind).ok())
            .is_some_and(crate::values::Kind::hidden);
        let Some(value) = field.get_mut("value") else {
            if names_slot(field) {
                return Err(DeskError::Refused(Refusal::Command));
            }
            continue;
        };
        if hidden {
            *value = take(value, slots, used)?;
        } else if names_slot(value) {
            return Err(DeskError::Refused(Refusal::Command));
        }
    }
    if draft.get("files").is_some_and(names_slot) {
        return Err(DeskError::Refused(Refusal::Command));
    }
    Ok(())
}

/// The text of the saved field `saved` reads: a `reveal` command.
fn saved_text(
    saved: &ReadRequest,
    run: impl FnOnce(Request) -> Result<Reply, String>,
) -> Result<Zeroizing<String>, DeskError> {
    let ReadRequest::Reveal {
        vault,
        revision,
        field,
    } = saved
    else {
        return Err(DeskError::Refused(Refusal::Command));
    };
    let reveal = ReadRequest::Reveal {
        vault: *vault,
        revision: *revision,
        field: field.clone(),
    };
    match run(reveal.into()).map_err(DeskError::Command)? {
        Reply::Field { value } => Ok(value),
        _ => Err(DeskError::Unexpected),
    }
}

/// The slot `value` names, as `{"entered": slot}`.
fn slot_of(value: &serde_json::Value) -> Option<Slot> {
    let object = value.as_object()?;
    if object.len() != 1 {
        return None;
    }
    Slot::new(object.get(ENTERED)?.as_str()?)
}

/// The text of the slot `value` names, recording the slot in `used`.
fn take(
    value: &serde_json::Value,
    slots: &Slots,
    used: &mut Vec<Slot>,
) -> Result<serde_json::Value, DeskError> {
    let slot = slot_of(value).ok_or(DeskError::Typed)?;
    let text = slots.held.get(&slot).ok_or(DeskError::NotEntered)?;
    used.push(slot);
    Ok(serde_json::Value::String(text.as_str().to_owned()))
}

/// Whether `value` names a slot anywhere inside it.
fn names_slot(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(object) => {
            object.contains_key(ENTERED) || object.values().any(names_slot)
        }
        serde_json::Value::Array(items) => items.iter().any(names_slot),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::scripted::{Scripted, Typing};
    use super::*;
    use serde_json::json;

    fn desk() -> Desk<Scripted> {
        Desk::new(Scripted::default())
    }

    #[test]
    fn native_confirmation_requires_an_explicit_live_decision() {
        let desk = desk();
        let lifetime = desk.slots().lifetime.clone();
        let review = || Shown {
            label: "Review deletions".into(),
            value: Zeroizing::new("Delete two old versions".into()),
            note: None,
        };
        for choice in [None, Some(false), Some(true)] {
            if let Some(choice) = choice {
                desk.native().decides(choice);
            }
            let (send, receive) = mpsc::sync_channel(1);
            desk.native()
                .confirm(review(), Decision(send), lifetime.clone())
                .unwrap();
            assert_eq!(receive.recv().is_ok(), choice == Some(true));
        }
        desk.clear();
        desk.native().decides(true);
        let (send, receive) = mpsc::sync_channel(1);
        assert_eq!(
            desk.native().confirm(review(), Decision(send), lifetime),
            Err(NativeFault::Cleared)
        );
        assert!(receive.recv().is_err(), "a revoked view cannot approve");
    }

    fn enter(desk: &Desk<Scripted>, fill: &serde_json::Value) -> Result<Entered, DeskError> {
        let enter: Enter =
            serde_json::from_value(json!({"slot": "password", "fill": fill})).unwrap();
        desk.enter(enter, |_| Err("nothing runs".to_owned()))
    }

    fn page(request: &serde_json::Value) -> Vec<u8> {
        request.to_string().into_bytes()
    }

    /// The text the request carried once filled, for checks.
    fn filled(desk: &Desk<Scripted>, request: &serde_json::Value) -> Result<String, DeskError> {
        desk.fill(&page(request))
            .map(|(bytes, _)| String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[test]
    fn a_typed_password_fills_the_request_that_names_its_slot() {
        let desk = desk();
        desk.native().types(Typing::text("correct horse"));
        assert_eq!(
            enter(&desk, &json!({"kind": "password"})),
            Ok(Entered::Entered)
        );
        assert_eq!(desk.native().asked(), ["Password"]);
        let opened = filled(
            &desk,
            &json!({"kind": "open", "password": {"entered": "password"}}),
        );
        assert_eq!(
            opened.unwrap(),
            r#"{"kind":"open","password":"correct horse"}"#
        );
        let mut ran = false;
        desk.execute(
            &page(&json!({"kind": "open", "password": {"entered": "password"}})),
            |request| {
                ran = matches!(
                    request,
                    Request::Session(crate::SessionRequest::Open { .. })
                );
                Ok(Reply::Drives { drives: Vec::new() })
            },
        )
        .unwrap();
        assert!(ran);
        assert_eq!(
            filled(
                &desk,
                &json!({"kind": "open", "password": {"entered": "password"}})
            ),
            Err(DeskError::NotEntered),
            "a request that succeeded drops the slots it used"
        );
    }

    #[test]
    fn a_page_request_carrying_a_secret_itself_is_refused() {
        let desk = desk();
        for request in [
            json!({"kind": "open", "password": "typed in the page"}),
            json!({"kind": "change_password", "password": {"entered": "a"}, "new_password": "b"}),
            json!({"kind": "set_value", "vault": "private", "key": "Mail", "expected": [], "value": {"fields": [{"name": "Password", "kind": "secret", "value": "hunter2"}], "files": []}}),
            json!({"kind": "set_value", "vault": "private", "key": "Mail", "expected": [], "value": {"fields": [{"name": "2FA", "kind": "totp", "value": "JBSWY3DP"}], "files": []}}),
            json!({"kind": "unlock_with_key", "pin": "1234"}),
            json!({"kind": "unlock_with_recovery_code", "recovery_code": "ABCDE"}),
        ] {
            assert_eq!(
                filled(&desk, &request).err(),
                Some(DeskError::Typed),
                "{request}"
            );
        }
    }

    /// A plain field's text is the page's own: it passes as typed, and a
    /// slot never stands in for it.
    #[test]
    fn a_plain_field_carries_the_pages_text_and_never_a_slot() {
        let desk = desk();
        let save = json!({"kind": "set_value", "vault": "private", "key": "Mail", "expected": [], "value": {"fields": [{"name": "Username", "kind": "plain", "value": "ada"}], "files": []}});
        assert!(filled(&desk, &save).unwrap().contains(r#""value":"ada""#));
        desk.native().types(Typing::text("typed"));
        let field: Enter = serde_json::from_value(
            json!({"slot": "field-1", "fill": {"kind": "field", "label": "Username", "lines": "one"}}),
        )
        .unwrap();
        desk.enter(field, |_| Err("nothing runs".to_owned()))
            .unwrap();
        let slotted = json!({"kind": "set_value", "vault": "private", "key": "Mail", "expected": [], "value": {"fields": [{"name": "Username", "kind": "plain", "value": {"entered": "field-1"}}], "files": []}});
        assert_eq!(
            filled(&desk, &slotted).err(),
            Some(DeskError::Refused(Refusal::Command))
        );
    }

    #[test]
    fn a_slot_named_outside_a_secret_field_or_never_entered_is_refused() {
        let desk = desk();
        assert_eq!(
            filled(
                &desk,
                &json!({"kind": "entry_key", "folder": "", "title": {"entered": "x"}})
            ),
            Err(DeskError::Refused(Refusal::Command))
        );
        assert_eq!(
            filled(
                &desk,
                &json!({"kind": "open", "password": {"entered": "x"}})
            ),
            Err(DeskError::NotEntered)
        );
    }

    #[test]
    fn a_draft_takes_each_field_from_its_slot_and_keeps_them_when_the_save_fails() {
        let desk = desk();
        desk.native().types(Typing::text("hunter2"));
        let field: Enter = serde_json::from_value(
            json!({"slot": "field-1", "fill": {"kind": "field", "label": "Password", "lines": "one"}}),
        )
        .unwrap();
        assert_eq!(
            desk.enter(field, |_| Err("nothing runs".to_owned())),
            Ok(Entered::Entered)
        );
        let save = json!({"kind": "set_value", "vault": "private", "key": "Mail", "expected": [], "value": {"fields": [{"name": "Password", "kind": "secret", "value": {"entered": "field-1"}}], "files": []}});
        assert_eq!(
            desk.execute(&page(&save), |_| Err("Could not save.".to_owned()))
                .err(),
            Some(DeskError::Command("Could not save.".to_owned()))
        );
        assert!(
            filled(&desk, &save)
                .unwrap()
                .contains(r#""value":"hunter2""#),
            "a failed save keeps its draft"
        );
    }

    #[test]
    fn a_new_password_must_be_typed_the_same_twice() {
        let desk = desk();
        desk.native().types(Typing::Twice(
            Zeroizing::new("one".to_owned()),
            Zeroizing::new("two".to_owned()),
        ));
        assert_eq!(
            enter(&desk, &json!({"kind": "new_password"})),
            Err(DeskError::Mismatch)
        );
        desk.native().types(Typing::text("same"));
        assert_eq!(
            enter(&desk, &json!({"kind": "new_password"})),
            Ok(Entered::Entered)
        );
    }

    #[test]
    fn an_empty_or_cancelled_field_fills_nothing() {
        let desk = desk();
        desk.native().types(Typing::text(""));
        assert_eq!(enter(&desk, &json!({"kind": "pin"})), Ok(Entered::Empty));
        desk.native().types(Typing::Cancel);
        assert_eq!(
            enter(&desk, &json!({"kind": "password"})),
            Ok(Entered::Cancelled)
        );
        assert_eq!(
            enter(&desk, &json!({"kind": "password"})),
            Ok(Entered::Cancelled),
            "nothing typed is a cancel"
        );
        assert_eq!(
            filled(
                &desk,
                &json!({"kind": "open", "password": {"entered": "password"}})
            ),
            Err(DeskError::NotEntered)
        );
    }

    #[test]
    fn a_saved_field_starts_its_native_field_and_a_generated_password_needs_no_typing() {
        let desk = desk();
        desk.native().types(Typing::Keep);
        let field: Enter = serde_json::from_value(json!({
            "slot": "field-1",
            "fill": {"kind": "field", "label": "Notes", "lines": "several", "saved": {
                "kind": "reveal", "vault": "private", "revision": "00".repeat(32), "field": "notes"}}
        }))
        .unwrap();
        assert_eq!(
            desk.enter(field, |request| {
                assert!(matches!(request, Request::Read(ReadRequest::Reveal { .. })));
                Ok(Reply::Field {
                    value: Zeroizing::new("the saved note".to_owned()),
                })
            }),
            Ok(Entered::Entered)
        );
        let generated: Enter = serde_json::from_value(json!({
            "slot": "field-2",
            "fill": {"kind": "generated", "length": 20, "characters": ["digits"]}
        }))
        .unwrap();
        assert_eq!(
            desk.enter(generated, |_| Ok(Reply::Password {
                password: Zeroizing::new("12345678901234567890".to_owned())
            })),
            Ok(Entered::Entered)
        );
        assert_eq!(desk.native().asked(), ["Notes"], "only the note was typed");
        let save = filled(
            &desk,
            &json!({"kind": "set_value", "value": {"fields": [
            {"name": "Notes", "kind": "secret", "value": {"entered": "field-1"}},
            {"name": "Password", "kind": "secret", "value": {"entered": "field-2"}},
        ], "files": []}}),
        )
        .unwrap();
        assert!(save.contains(r#""value":"the saved note""#), "{save}");
        assert!(save.contains(r#""value":"12345678901234567890""#), "{save}");
    }

    #[test]
    fn a_draft_field_typed_again_starts_from_what_its_slot_holds() {
        let desk = desk();
        let field = || -> Enter {
            serde_json::from_value(json!({
                "slot": "field-1",
                "fill": {"kind": "field", "label": "Notes", "lines": "several"}
            }))
            .unwrap()
        };
        desk.native().types(Typing::text("first draft"));
        desk.enter(field(), |_| Err("nothing runs".to_owned()))
            .unwrap();
        desk.native().types(Typing::Keep);
        desk.enter(field(), |_| Err("nothing runs".to_owned()))
            .unwrap();
        let save = filled(
            &desk,
            &json!({"kind": "set_value", "value": {"fields": [{"name": "Notes", "kind": "secret", "value": {"entered": "field-1"}}], "files": []}}),
        )
        .unwrap();
        assert!(save.contains(r#""value":"first draft""#), "{save}");
    }

    #[cfg(feature = "networked")]
    #[test]
    fn a_refusal_at_decoding_reaches_the_page_as_its_plain_reason() {
        let desk = desk();
        let Err(refused) = desk.execute(
            &page(&json!({"kind": "set_bridges", "shared": 0, "bridges": "hello", "programs": ""})),
            |_| panic!("never runs"),
        ) else {
            panic!("a bad bridge line decodes")
        };
        assert_eq!(
            refused.to_string(),
            "Bridge line 1 is not a bridge Vor can use. Copy it exactly as you received it."
        );
    }

    /// A page cannot approve: a request carrying an approval, its password
    /// from any slot, is refused before it runs; the secure window shows
    /// the plan as the app words it for the digest the page names, takes
    /// the password itself, and a digest of another plan approves nothing.
    #[test]
    fn a_page_cannot_change_a_shown_plan() {
        let desk = desk();
        desk.native().types(Typing::text("correct horse"));
        enter(&desk, &json!({"kind": "password"})).unwrap();
        let plan = "11".repeat(32);
        assert_eq!(
            desk.execute(
                &page(
                    &json!({"kind": "approve", "plan": plan, "password": {"entered": "password"}})
                ),
                |_| panic!("never runs"),
            )
            .err(),
            Some(DeskError::ApprovedNatively)
        );
        let mut ran = Vec::new();
        let refused = desk.approve(&plan, |request| {
            ran.push(matches!(
                request,
                Request::Read(ReadRequest::ApprovalPlan { .. })
            ));
            Err(crate::AppError::PlanChanged.to_string())
        });
        assert!(matches!(
            refused,
            Err(DeskError::Command(error)) if error == crate::AppError::PlanChanged.to_string()
        ));
        assert_eq!(ran, [true], "only the plan was read");
        let shown = crate::approve::PlanReply {
            plan: plan.clone(),
            heading: "Approve for “shared vault 1”".to_owned(),
            lines: vec!["Keep every version of each entry.".to_owned()],
            requirement: crate::approve::Requirement::Authenticate {
                factor: crate::approve::Factor::Password,
            },
        };
        desk.native().types(Typing::text("approval password"));
        let mut approved = None;
        let reply = desk.approve(&plan, |request| match request {
            Request::Read(ReadRequest::ApprovalPlan { .. }) => Ok(Reply::Approval {
                approval: shown.clone(),
            }),
            Request::Change(change) => {
                approved = Some(matches!(
                    *change,
                    ChangeRequest::Approval(crate::ApprovalChange::Approve { .. })
                ));
                Ok(Reply::Drives { drives: Vec::new() })
            }
            _ => panic!("nothing else runs"),
        });
        assert!(matches!(reply, Ok(Some(Reply::Drives { .. }))));
        assert_eq!(approved, Some(true));
        assert_eq!(desk.native().asked(), ["Password", "Your password"]);
    }

    #[test]
    fn carried_history_requires_a_second_native_decision_and_clear_cancels_it() {
        for mode in 0..3 {
            let desk = desk();
            desk.native().types(Typing::text("open history password"));
            desk.native().decides(mode != 1);
            let opening = vor_vault::approve::PlanDigest::from_bytes([31; 32]);
            let prepared = vor_vault::approve::PlanDigest::from_bytes([32; 32]);
            let shown = |digest: vor_vault::approve::PlanDigest| crate::approve::PlanReply {
                plan: vor_ids::hex_id::encode_bytes(digest.as_bytes()),
                heading: "Review history".into(),
                lines: vec!["Delete two old versions".into()],
                requirement: if digest == opening {
                    crate::approve::Requirement::Authenticate {
                        factor: crate::approve::Factor::Password,
                    }
                } else {
                    crate::approve::Requirement::Confirm
                },
            };
            let mut signed = false;
            let mut cancelled = false;
            let result = desk.approve(&shown(opening).plan, |request| match request {
                Request::Read(ReadRequest::ApprovalPlan { plan }) => Ok(Reply::Approval {
                    approval: shown(plan),
                }),
                Request::Change(change) => match *change {
                    ChangeRequest::Approval(crate::ApprovalChange::Approve { plan, .. }) => {
                        assert_eq!(plan, opening);
                        if mode == 2 {
                            desk.clear();
                        }
                        Ok(Reply::Approval {
                            approval: shown(prepared),
                        })
                    }
                    ChangeRequest::Approval(crate::ApprovalChange::ConfirmApproval { plan }) => {
                        assert_eq!(plan, prepared);
                        signed = true;
                        Ok(Reply::Drives { drives: Vec::new() })
                    }
                    ChangeRequest::Approval(crate::ApprovalChange::CancelApproval { plan }) => {
                        assert_eq!(plan, prepared);
                        cancelled = true;
                        Ok(Reply::Drives { drives: Vec::new() })
                    }
                    _ => panic!("unexpected change"),
                },
                _ => panic!("unexpected command"),
            });
            assert_eq!(signed, mode == 0);
            assert!(cancelled, "every terminal path disposes of the review");
            assert_eq!(desk.native().asked(), ["Your password"]);
            match mode {
                0 => assert!(matches!(result, Ok(Some(Reply::Drives { .. })))),
                1 => assert!(matches!(result, Ok(None))),
                _ => assert_eq!(result.err(), Some(DeskError::Native(NativeFault::Cleared))),
            }
        }
    }

    /// A home with security keys approves in the secure window with the
    /// password and a key's touch, or, when the person cancels the key's
    /// PIN, with the password and the recovery code. Cancelling both
    /// approves nothing and runs nothing.
    #[test]
    fn a_keyed_home_approves_with_its_key_or_its_recovery_code() {
        let plan = "22".repeat(32);
        let shown = crate::approve::PlanReply {
            plan: plan.clone(),
            heading: "Approve for “shared vault 1”".to_owned(),
            lines: vec!["Keep every version of each entry.".to_owned()],
            requirement: crate::approve::Requirement::Authenticate {
                factor: crate::approve::Factor::SecurityKey,
            },
        };
        let approve = |desk: &Desk<Scripted>| {
            let mut asked = Vec::new();
            let reply = desk.approve(&plan, |request| match request {
                Request::Read(ReadRequest::ApprovalPlan { .. }) => Ok(Reply::Approval {
                    approval: shown.clone(),
                }),
                Request::Change(change) => {
                    asked.push(match *change {
                        ChangeRequest::Approval(crate::ApprovalChange::ApproveWithKey {
                            pin,
                            ..
                        }) => {
                            format!("key {}", pin.map_or(0, |pin| pin.as_str().len()))
                        }
                        ChangeRequest::Approval(
                            crate::ApprovalChange::ApproveWithRecoveryCode { .. },
                        ) => "recovery code".to_owned(),
                        _ => "other".to_owned(),
                    });
                    Ok(Reply::Drives { drives: Vec::new() })
                }
                _ => panic!("nothing else runs"),
            });
            (reply.map(|reply| reply.is_some()), asked)
        };
        let desk = desk();
        desk.native().types(Typing::text("approval password"));
        desk.native().types(Typing::text("1234"));
        assert_eq!(approve(&desk), (Ok(true), vec!["key 4".to_owned()]));
        let desk = self::desk();
        desk.native().types(Typing::text("approval password"));
        desk.native().types(Typing::Cancel);
        desk.native().types(Typing::text(
            "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG-HHHHH-JJJJJ-KKKKK",
        ));
        assert_eq!(approve(&desk), (Ok(true), vec!["recovery code".to_owned()]));
        assert_eq!(
            desk.native().asked(),
            ["Your password", "Security key PIN", "Recovery code"]
        );
        let desk = self::desk();
        desk.native().types(Typing::text("approval password"));
        desk.native().types(Typing::Cancel);
        desk.native().types(Typing::Cancel);
        assert_eq!(approve(&desk), (Ok(false), Vec::new()));
    }

    #[test]
    fn replies_that_carry_a_secret_never_go_back_to_the_page() {
        let desk = desk();
        let revision = "00".repeat(32);
        for request in [
            json!({"kind": "reveal", "vault": "private", "revision": revision, "field": "password"}),
            json!({"kind": "totp", "vault": "private", "revision": revision}),
            json!({"kind": "generate_password", "length": 20, "characters": ["digits"]}),
        ] {
            assert_eq!(
                desk.execute(&page(&request), |_| panic!("never runs"))
                    .err(),
                Some(DeskError::ShownNatively),
                "{request}"
            );
        }
    }

    #[test]
    fn a_shown_value_goes_to_the_native_view() {
        let desk = desk();
        let reveal = json!({"kind": "reveal", "vault": "private", "revision": "00".repeat(32), "field": "password"});
        desk.show(&page(&reveal), |_| {
            Ok(Reply::Field {
                value: Zeroizing::new("hunter2".to_owned()),
            })
        })
        .unwrap();
        let shown = desk.native().read();
        assert_eq!(shown.len(), 1);
        assert_eq!(
            (shown[0].label.as_str(), shown[0].value.as_str()),
            ("password", "hunter2")
        );
        assert_eq!(
            desk.show(&page(&json!({"kind": "list"})), |_| panic!("never runs")),
            Err(DeskError::Refused(Refusal::Command)),
            "only a read of a secret is shown"
        );
    }

    #[test]
    fn a_secret_read_finishing_after_clear_never_reopens_the_native_view() {
        let desk = desk();
        let reveal = page(
            &json!({"kind": "reveal", "vault": "private", "revision": "00".repeat(32), "field": "password"}),
        );
        let result = desk.show(&reveal, |_| {
            desk.clear();
            Ok(Reply::Field {
                value: Zeroizing::new("late secret".to_owned()),
            })
        });
        assert_eq!(result, Err(DeskError::Native(NativeFault::Cleared)));
        assert!(desk.native().read().is_empty());
    }

    #[test]
    fn a_copy_read_finishing_after_clear_never_repopulates_the_clipboard() {
        let desk = desk();
        let reveal = page(
            &json!({"kind": "reveal", "vault": "private", "revision": "00".repeat(32), "field": "password"}),
        );
        let result = desk.copy(
            &reveal,
            |_| {
                desk.clear();
                Ok(Reply::Field {
                    value: Zeroizing::new("late secret".to_owned()),
                })
            },
            |_| -> Result<(), String> { panic!("a cleared view published its secret") },
        );
        assert_eq!(result, Err(DeskError::Native(NativeFault::Cleared)));
    }

    #[test]
    fn clearing_between_copy_read_and_publication_rejects_the_pending_copy() {
        let desk = desk();
        let reveal = page(
            &json!({"kind": "reveal", "vault": "private", "revision": "00".repeat(32), "field": "password"}),
        );
        let result = desk.copy(
            &reveal,
            |_| {
                Ok(Reply::Field {
                    value: Zeroizing::new("late secret".to_owned()),
                })
            },
            |pending| {
                // The clipboard acquired its own lock only after clear completed.
                desk.clear();
                assert!(matches!(pending.take(), Err(NativeFault::Cleared)));
                Ok(())
            },
        );
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn queued_native_controls_check_the_lifetime_when_they_execute() {
        let desk = desk();
        let queued = desk.slots().lifetime.clone();
        desk.clear();
        let (answer, _) = mpsc::sync_channel(1);
        assert_eq!(
            desk.native().ask(
                Prompt {
                    message: "Old approval".to_owned(),
                    label: "Password".to_owned(),
                    hint: None,
                    field: Field::Masked,
                    start: None,
                },
                Answer(answer),
                queued.clone()
            ),
            Err(NativeFault::Cleared)
        );
        let (hidden, _) = mpsc::sync_channel(1);
        assert_eq!(
            desk.native().show(
                Shown {
                    label: "Password".to_owned(),
                    value: Zeroizing::new("old secret".to_owned()),
                    note: None,
                },
                Hidden(hidden),
                queued.clone()
            ),
            Err(NativeFault::Cleared)
        );
        assert_eq!(desk.native().asked().len(), 0);
        assert!(desk.native().read().is_empty());
        // A fresh view works, while any number of subsequent clears cannot
        // make a token from the old view valid again.
        desk.native().types(Typing::text("new password"));
        assert_eq!(
            enter(&desk, &json!({"kind": "password"})),
            Ok(Entered::Entered)
        );
        desk.clear();
        assert_eq!(queued.check(), Err(NativeFault::Cleared));
    }

    #[test]
    fn an_old_command_finishing_after_clear_keeps_newly_entered_slots() {
        let desk = desk();
        desk.native().types(Typing::text("old password"));
        enter(&desk, &json!({"kind": "password"})).unwrap();
        let request = json!({"kind": "open", "password": {"entered": "password"}});
        desk.execute(&page(&request), |_| {
            desk.clear();
            desk.native().types(Typing::text("new password"));
            enter(&desk, &json!({"kind": "password"})).unwrap();
            Ok(Reply::Drives { drives: Vec::new() })
        })
        .unwrap();
        assert!(filled(&desk, &request).unwrap().contains("new password"));
    }

    #[test]
    fn a_clear_drops_every_slot_and_closes_the_native_controls() {
        let desk = desk();
        desk.native().types(Typing::text("correct horse"));
        enter(&desk, &json!({"kind": "password"})).unwrap();
        desk.clear();
        assert_eq!(desk.native().closes(), 1);
        assert_eq!(
            filled(
                &desk,
                &json!({"kind": "open", "password": {"entered": "password"}})
            ),
            Err(DeskError::NotEntered)
        );
    }

    /// A field the person is still typing into: its answer waits here.
    #[derive(Default)]
    struct Open(Mutex<Option<Answer>>);
    impl NativeSecrets for Open {
        fn confirm(
            &self,
            _: Shown,
            _: Decision,
            lifetime: ViewLifetime,
        ) -> Result<(), NativeFault> {
            lifetime.check()
        }
        fn ask(
            &self,
            _: Prompt,
            answer: Answer,
            lifetime: ViewLifetime,
        ) -> Result<(), NativeFault> {
            let mut held = self.0.lock().unwrap();
            lifetime.check()?;
            *held = Some(answer);
            Ok(())
        }
        fn show(
            &self,
            _: Shown,
            hidden: Hidden,
            lifetime: ViewLifetime,
        ) -> Result<(), NativeFault> {
            lifetime.check()?;
            hidden.hidden();
            Ok(())
        }
        fn close(&self) {}
    }

    #[test]
    fn an_approval_answer_after_clear_never_submits_the_approval() {
        let desk = Desk::new(Open::default());
        std::thread::scope(|scope| {
            let approving = scope.spawn(|| {
                desk.approve(&"11".repeat(32), |request| {
                    assert!(
                        matches!(request, Request::Read(ReadRequest::ApprovalPlan { .. })),
                        "a cleared prompt must not submit approval credentials"
                    );
                    Ok(Reply::Approval {
                        approval: crate::approve::PlanReply {
                            plan: "11".repeat(32),
                            heading: "Approve".to_owned(),
                            lines: Vec::new(),
                            requirement: crate::approve::Requirement::Authenticate {
                                factor: crate::approve::Factor::Password,
                            },
                        },
                    })
                })
            });
            let answer = loop {
                if let Some(answer) = desk.native().0.lock().unwrap().take() {
                    break answer;
                }
                std::thread::yield_now();
            };
            desk.clear();
            answer.typed(Typed::Once(Zeroizing::new("old password".to_owned())));
            assert!(matches!(approving.join().unwrap(), Ok(None)));
        });
    }

    #[test]
    fn an_answer_that_arrives_after_a_clear_fills_nothing() {
        let desk = Desk::new(Open::default());
        let enter: Enter =
            serde_json::from_value(json!({"slot": "password", "fill": {"kind": "password"}}))
                .unwrap();
        std::thread::scope(|scope| {
            let entering = scope.spawn(|| desk.enter(enter, |_| Err("nothing runs".to_owned())));
            let answer = loop {
                if let Some(answer) = desk.native().0.lock().unwrap().take() {
                    break answer;
                }
                std::thread::yield_now();
            };
            desk.clear();
            answer.typed(Typed::Once(Zeroizing::new("too late".to_owned())));
            assert_eq!(entering.join().unwrap(), Ok(Entered::Cancelled));
        });
        assert!(desk.slots().held.is_empty());
    }
}
