//! The native controls of a scripted person, for unit tests and the UAT
//! host Playwright drives. Each field takes the next typing queued for it
//! and answers at once; each shown value is read at once and kept for the
//! test to read back.
use super::{
    Answer, Decision, Field, Hidden, NativeFault, NativeSecrets, Prompt, Shown, Typed, ViewLifetime,
};
use std::{
    collections::VecDeque,
    sync::{Mutex, MutexGuard, PoisonError},
};
use zeroize::Zeroizing;

/// What the person does at the next native field.
pub enum Typing {
    /// Types `text` into every field it shows: twice for a new password.
    Text(Zeroizing<String>),
    /// Types `text`, then `again` into the confirming field.
    Twice(Zeroizing<String>, Zeroizing<String>),
    /// Leaves the text the field starts with as it is.
    Keep,
    /// Cancels.
    Cancel,
}

impl Typing {
    #[must_use]
    pub fn text(text: &str) -> Self {
        Self::Text(Zeroizing::new(text.to_owned()))
    }
}

#[derive(Default)]
struct Person {
    typing: VecDeque<Typing>,
    /// The label of each field asked for.
    asked: Vec<String>,
    /// Every value shown, since the test last read them.
    shown: Vec<Shown>,
    closes: usize,
    decisions: VecDeque<bool>,
}

#[derive(Default)]
pub struct Scripted(Mutex<Person>);

impl Scripted {
    /// Queue an explicit native review decision; no queued decision cancels.
    pub fn decides(&self, approve: bool) {
        self.person().decisions.push_back(approve);
    }
    fn person(&self) -> MutexGuard<'_, Person> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the person does at the next field.
    pub fn types(&self, typing: Typing) {
        self.person().typing.push_back(typing);
    }

    /// The label of every field asked for so far.
    #[must_use]
    pub fn asked(&self) -> Vec<String> {
        self.person().asked.clone()
    }

    /// Every value shown since the last read.
    #[must_use]
    pub fn read(&self) -> Vec<Shown> {
        std::mem::take(&mut self.person().shown)
    }

    /// How many times every field and view was closed.
    #[must_use]
    pub fn closes(&self) -> usize {
        self.person().closes
    }
}

impl NativeSecrets for Scripted {
    fn confirm(
        &self,
        review: Shown,
        decision: Decision,
        lifetime: ViewLifetime,
    ) -> Result<(), NativeFault> {
        let mut person = self.person();
        lifetime.check()?;
        person.shown.push(review);
        if person.decisions.pop_front() == Some(true) {
            decision.approve();
        }
        Ok(())
    }
    /// A field with nothing queued for it is cancelled.
    fn ask(
        &self,
        prompt: Prompt,
        answer: Answer,
        lifetime: ViewLifetime,
    ) -> Result<(), NativeFault> {
        let mut person = self.person();
        lifetime.check()?;
        person.asked.push(prompt.label);
        let typed = match (person.typing.pop_front(), prompt.field) {
            (Some(Typing::Text(text)), Field::MaskedTwice) => Typed::Twice(text.clone(), text),
            (Some(Typing::Text(text)), Field::Masked | Field::Lines) => Typed::Once(text),
            (Some(Typing::Twice(text, again)), _) => Typed::Twice(text, again),
            (Some(Typing::Keep), _) => Typed::Once(
                prompt
                    .start
                    .unwrap_or_else(|| Zeroizing::new(String::new())),
            ),
            (Some(Typing::Cancel) | None, _) => return Ok(()),
        };
        answer.typed(typed);
        Ok(())
    }

    fn show(
        &self,
        shown: Shown,
        hidden: Hidden,
        lifetime: ViewLifetime,
    ) -> Result<(), NativeFault> {
        let mut person = self.person();
        lifetime.check()?;
        person.shown.push(shown);
        hidden.hidden();
        Ok(())
    }

    fn close(&self) {
        let mut person = self.person();
        person.closes = person.closes.saturating_add(1);
    }
}
