//! What the window shows while the vault locks. Every lock takes the window
//! off screen before the vault locks, then replaces the page with a fresh
//! one, so the web view processes that held its secrets end, and then tells
//! the page. The window comes
//! back once the page says it has cleared every revealed value, and only for
//! the person: right away after they pressed Lock, otherwise when they
//! return to Vor. Vor never brings itself to the front after a lock. Locks
//! may overlap, and the window stays off screen until every one has run.
#[cfg(all(test, vor_loom))]
use loom::sync::{Arc, Mutex, MutexGuard};
use std::sync::PoisonError;
#[cfg(not(all(test, vor_loom)))]
use std::sync::{Arc, Mutex, MutexGuard};
use vor_app::native_host::LockReason;

/// The desktop window.
pub trait Window: Send + Sync + 'static {
    /// Take the window off screen, returning once it is.
    fn conceal(&self) -> Result<(), String>;
    /// Run `task` on the thread that owns the window, after every window
    /// change already requested.
    fn on_window_thread(&self, task: Box<dyn FnOnce() + Send>);
    /// Put the window back on screen; runs on the window's thread.
    fn reveal(&self) -> Result<(), String>;
    /// Replace the web view with a fresh one showing the lock screen, off
    /// screen as the window was, returning once the earlier one is gone.
    fn renew(&self) -> Result<(), String>;
}

/// The page in the window, told about each lock.
pub trait Page: Send + 'static {
    /// Lock `generation` ran, for `reason`.
    fn locked(&self, generation: u64, reason: LockReason) -> Result<(), String>;
}

/// Whether the person was at the window when the lock began.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// They pressed Lock.
    Here,
    /// Sleep, the screen lock or inactivity locked the vault.
    Away,
}

pub struct Screen<W, P> {
    window: Arc<W>,
    state: Arc<Mutex<State<P>>>,
}

struct State<P> {
    /// Advances with every lock.
    generation: u64,
    /// Why the latest lock ran, which the page hears with it.
    reason: LockReason,
    /// How many locks begun have not run yet. Locks overlap, so the page
    /// hears about the latest one only once none is running.
    running: u64,
    /// Present from a lock until the window comes back.
    concealed: Option<Concealment>,
    page: Option<P>,
}

/// What a concealed window waits for: the page's clear and the person.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Concealment {
    /// Neither has come yet.
    Waiting,
    /// The page cleared; the person is away.
    Cleared,
    /// The person is here; the page has not cleared.
    Present,
    /// Both came: the window is coming back.
    Returning,
}

impl Concealment {
    /// The person's presence when the lock began.
    fn began(presence: Presence) -> Self {
        match presence {
            Presence::Here => Self::Present,
            Presence::Away => Self::Waiting,
        }
    }

    /// After the page's clear.
    fn cleared(self) -> Self {
        match self {
            Self::Waiting | Self::Cleared => Self::Cleared,
            Self::Present | Self::Returning => Self::Returning,
        }
    }

    /// After the person came back.
    fn present(self) -> Self {
        match self {
            Self::Waiting | Self::Present => Self::Present,
            Self::Cleared | Self::Returning => Self::Returning,
        }
    }
}

/// The window was taken off screen for one lock; only [`Screen::conceal`]
/// makes one, so a lock cannot skip it.
#[must_use]
pub struct Concealed {
    generation: u64,
    reason: LockReason,
}

impl Concealed {
    /// This lock runs for `reason`; a lock runs for
    /// [`LockReason::Locked`] unless it says otherwise.
    pub fn because(self, reason: LockReason) -> Self {
        Self { reason, ..self }
    }

    /// Lock the vault with `lock` while `screen` is concealed, then replace
    /// the page. Once every lock begun has run, tell the page about the
    /// latest, with its reason; until then the window stays off screen.
    pub fn lock<W: Window, P: Page, R>(self, screen: &Screen<W, P>, lock: impl FnOnce() -> R) -> R {
        let Self { generation, reason } = self;
        let locked = lock();
        let _ = screen.window.renew();
        let mut state = screen.state();
        if generation == state.generation {
            state.reason = reason;
        }
        state.running = state
            .running
            .checked_sub(1)
            .expect("every lock runs after its own concealment");
        if state.every_lock_ran() {
            if let Some(page) = &state.page {
                let _ = page.locked(state.generation, state.reason);
            }
        }
        locked
    }
}

impl<W: Window, P: Page> Screen<W, P> {
    pub fn new(window: W) -> Self {
        Self {
            window: Arc::new(window),
            state: Arc::new(Mutex::new(State {
                generation: 0,
                reason: LockReason::Locked,
                running: 0,
                concealed: None,
                page: None,
            })),
        }
    }

    pub fn window(&self) -> &W {
        &self.window
    }

    fn state(&self) -> MutexGuard<'_, State<P>> {
        lock_state(&self.state)
    }

    /// Take the window off screen now, on the calling thread. The latest
    /// lock decides whether the person is at the window. The state is never
    /// held across a window call, which may wait for the window's thread.
    pub fn conceal(&self, presence: Presence) -> Concealed {
        let generation = {
            let mut state = self.state();
            state.generation += 1;
            state.reason = LockReason::Locked;
            state.running += 1;
            state.concealed = Some(Concealment::began(presence));
            state.generation
        };
        let _ = self.window.conceal();
        Concealed {
            generation,
            reason: LockReason::Locked,
        }
    }

    /// The page that hears about locks. A page that arrives while the
    /// window is concealed, as each fresh page after a lock does, hears
    /// about that lock and its reason at once.
    pub fn watch(&self, page: P) {
        let mut state = self.state();
        if state.concealed.is_some() && state.every_lock_ran() {
            let _ = page.locked(state.generation, state.reason);
        }
        state.page = Some(page);
    }

    /// The page cleared everything for lock `generation`, which counts only
    /// for the latest lock once every lock has run.
    pub fn cleared(&self, generation: u64) {
        let concealment = {
            let mut state = self.state();
            if generation != state.generation || !state.every_lock_ran() {
                return;
            }
            let Some(concealment) = state.concealed.as_mut() else {
                return;
            };
            *concealment = concealment.cleared();
            *concealment
        };
        if concealment == Concealment::Returning {
            self.reveal(generation);
        }
    }

    /// The person came back to Vor. A window the page has cleared comes
    /// back; one it has not stays off screen until it has.
    pub fn activated(&self) {
        let (generation, concealment) = {
            let mut state = self.state();
            let generation = state.generation;
            let Some(concealment) = state.concealed.as_mut() else {
                return;
            };
            *concealment = concealment.present();
            (generation, *concealment)
        };
        if concealment == Concealment::Returning {
            self.reveal(generation);
        } else {
            let _ = self.window.conceal();
        }
    }

    /// Show the window for lock `generation`, on the window's thread, after
    /// any concealment a newer lock asked for; that lock keeps it hidden.
    fn reveal(&self, generation: u64) {
        let (window, state) = (self.window.clone(), self.state.clone());
        self.window.on_window_thread(Box::new(move || {
            let mut state = lock_state(&state);
            if state.generation == generation && state.concealed.take().is_some() {
                let _ = window.reveal();
            }
        }));
    }
}

impl<P> State<P> {
    fn every_lock_ran(&self) -> bool {
        self.running == 0
    }
}

fn lock_state<P>(state: &Mutex<State<P>>) -> MutexGuard<'_, State<P>> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Every interleaving of locks on the blocking pool and the system-event
/// thread, the page's clears and the person's return. One model thread is
/// the window's thread: it runs window tasks in the order they were asked
/// for, and the person's return arrives there, as the event loop delivers it.
#[cfg(all(test, vor_loom))]
mod loom_models {
    use super::{Page, Presence, Screen, Window};
    use loom::sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    };
    use std::collections::VecDeque;

    type Task = Box<dyn FnOnce() + Send>;

    /// What the model has seen happen, recorded before the screen hears
    /// about it.
    #[derive(Default)]
    struct Witness {
        showing: AtomicBool,
        /// Locks whose window was taken off screen.
        concealed: AtomicU64,
        /// Locks whose backend lock has run.
        locked: AtomicU64,
        /// Locks that returned and whose page clears were sent.
        finished: AtomicU64,
        /// The latest lock the page cleared.
        cleared: AtomicU64,
        /// The person pressed Lock, or came back.
        person: AtomicBool,
    }

    struct ModelWindow {
        seen: Arc<Witness>,
        tasks: Arc<Mutex<VecDeque<Task>>>,
    }
    impl Window for ModelWindow {
        fn conceal(&self) -> Result<(), String> {
            self.seen.showing.store(false, Ordering::SeqCst);
            Ok(())
        }
        fn on_window_thread(&self, task: Task) {
            self.tasks.lock().expect("tasks").push_back(task);
        }
        fn reveal(&self) -> Result<(), String> {
            let seen = &self.seen;
            let concealed = seen.concealed.load(Ordering::SeqCst);
            assert!(
                seen.locked.load(Ordering::SeqCst) >= concealed,
                "revealed while a lock was still running"
            );
            assert!(
                seen.cleared.load(Ordering::SeqCst) >= concealed.max(1),
                "revealed before the page cleared the latest lock"
            );
            assert!(
                seen.person.load(Ordering::SeqCst),
                "revealed without the person"
            );
            seen.showing.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn renew(&self) -> Result<(), String> {
            assert!(
                !self.seen.showing.load(Ordering::SeqCst),
                "the page was replaced while the window was showing"
            );
            Ok(())
        }
    }

    /// The page: the locks it has been told about and not yet cleared.
    struct ModelPage(Arc<Mutex<Vec<u64>>>);
    impl Page for ModelPage {
        fn locked(&self, generation: u64, _: super::LockReason) -> Result<(), String> {
            self.0.lock().expect("page").push(generation);
            Ok(())
        }
    }

    struct World {
        screen: Screen<ModelWindow, ModelPage>,
        seen: Arc<Witness>,
        tasks: Arc<Mutex<VecDeque<Task>>>,
        told: Arc<Mutex<Vec<u64>>>,
    }

    impl World {
        fn new() -> Arc<Self> {
            let seen = Arc::new(Witness::default());
            seen.showing.store(true, Ordering::SeqCst);
            let tasks = Arc::new(Mutex::new(VecDeque::new()));
            let told = Arc::new(Mutex::new(Vec::new()));
            let screen = Screen::new(ModelWindow {
                seen: seen.clone(),
                tasks: tasks.clone(),
            });
            screen.watch(ModelPage(told.clone()));
            Arc::new(Self {
                screen,
                seen,
                tasks,
                told,
            })
        }

        /// One lock, as `Desktop::lock` runs it, then the page clearing
        /// every lock it has been told about.
        fn lock(&self, presence: Presence) {
            if presence == Presence::Here {
                self.seen.person.store(true, Ordering::SeqCst);
            }
            let concealed = self.screen.conceal(presence);
            self.seen.concealed.fetch_add(1, Ordering::SeqCst);
            concealed.lock(&self.screen, || {
                assert!(
                    !self.seen.showing.load(Ordering::SeqCst),
                    "the vault locked while the window was showing"
                );
                self.seen.locked.fetch_add(1, Ordering::SeqCst);
            });
            let told = std::mem::take(&mut *self.told.lock().expect("page"));
            for generation in told {
                self.seen.cleared.fetch_max(generation, Ordering::SeqCst);
                self.screen.cleared(generation);
            }
            self.seen.finished.fetch_add(1, Ordering::SeqCst);
        }

        /// Run window tasks as the window's thread until `done` holds with
        /// none left. `done` is read first, so every task asked for before
        /// it held is run.
        fn serve_window(&self, done: impl Fn(&Witness) -> bool) {
            loop {
                let finished = done(&self.seen);
                let task = self.tasks.lock().expect("tasks").pop_front();
                match task {
                    Some(task) => task(),
                    None if finished => return,
                    None => loom::thread::yield_now(),
                }
            }
        }
    }

    fn model(test: impl Fn() + Sync + Send + 'static) {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(test);
    }

    /// The person presses Lock as sleep locks too: each lock keeps the
    /// window off screen until it has run, and the window comes back.
    #[test]
    fn overlapping_locks_keep_the_window_off_screen_until_both_have_run() {
        model(|| {
            let world = World::new();
            let locks: Vec<_> = (0..2)
                .map(|_| {
                    let world = world.clone();
                    loom::thread::spawn(move || world.lock(Presence::Here))
                })
                .collect();
            world.serve_window(|seen| seen.finished.load(Ordering::SeqCst) == 2);
            for lock in locks {
                lock.join().expect("lock");
            }
            assert!(
                world.seen.showing.load(Ordering::SeqCst),
                "the person who pressed Lock gets the window back"
            );
        });
    }

    /// Sleep locks while the person comes back: the window returns only
    /// after the lock ran, the page cleared, and the person returned.
    #[test]
    fn a_lock_while_away_comes_back_only_for_the_returning_person() {
        model(|| {
            let world = World::new();
            let lock = loom::thread::spawn({
                let world = world.clone();
                move || world.lock(Presence::Away)
            });
            world.serve_window(|seen| seen.concealed.load(Ordering::SeqCst) == 1);
            world.seen.person.store(true, Ordering::SeqCst);
            world.screen.activated();
            world.serve_window(|seen| seen.finished.load(Ordering::SeqCst) == 1);
            lock.join().expect("lock");
            assert!(
                world.seen.showing.load(Ordering::SeqCst),
                "the returning person gets the window back"
            );
        });
    }
}

#[cfg(all(test, not(vor_loom)))]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<String>>>);
    impl Log {
        fn push(&self, event: impl Into<String>) {
            self.0.lock().unwrap().push(event.into());
        }
        fn take(&self) -> Vec<String> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    struct FakeWindow {
        log: Log,
        showing: Mutex<bool>,
    }
    impl Window for FakeWindow {
        fn conceal(&self) -> Result<(), String> {
            self.log.push("conceal");
            *self.showing.lock().unwrap() = false;
            Ok(())
        }
        fn on_window_thread(&self, task: Box<dyn FnOnce() + Send>) {
            task();
        }
        fn reveal(&self) -> Result<(), String> {
            self.log.push("reveal");
            *self.showing.lock().unwrap() = true;
            Ok(())
        }
        fn renew(&self) -> Result<(), String> {
            assert!(!*self.showing.lock().unwrap(), "renewed while showing");
            self.log.push("renew");
            Ok(())
        }
    }

    struct FakePage(Log);
    impl Page for FakePage {
        fn locked(&self, generation: u64, reason: LockReason) -> Result<(), String> {
            self.0.push(match reason {
                LockReason::Locked => format!("page {generation}"),
                reason => format!("page {generation} {reason:?}"),
            });
            Ok(())
        }
    }

    fn screen() -> (Screen<FakeWindow, FakePage>, Log) {
        let log = Log::default();
        let screen = Screen::new(FakeWindow {
            log: log.clone(),
            showing: Mutex::new(true),
        });
        screen.watch(FakePage(log.clone()));
        (screen, log)
    }

    #[test]
    fn the_window_is_off_screen_before_the_vault_locks_and_back_only_when_the_person_returns() {
        let (screen, log) = screen();
        let concealed = screen.conceal(Presence::Away);
        assert_eq!(log.take(), ["conceal"], "concealed on the calling thread");
        let showing = &screen.window.showing;
        concealed.lock(&screen, || {
            assert!(!*showing.lock().unwrap(), "concealed while the vault locks");
            log.push("vault locked");
        });
        assert_eq!(
            log.take(),
            ["vault locked", "renew", "page 1"],
            "the page is replaced after the vault locks, before it hears"
        );
        screen.cleared(1);
        assert_eq!(
            log.take(),
            Vec::<String>::new(),
            "no reveal without the person"
        );
        screen.activated();
        assert_eq!(log.take(), ["reveal"]);
        screen.activated();
        screen.cleared(1);
        assert_eq!(log.take(), Vec::<String>::new(), "revealed once");
    }

    #[test]
    fn a_return_before_the_page_clears_waits_for_the_clear() {
        let (screen, log) = screen();
        let concealed = screen.conceal(Presence::Away);
        concealed.lock(&screen, || ());
        screen.activated();
        assert_eq!(
            log.take(),
            ["conceal", "renew", "page 1", "conceal"],
            "kept off screen until the page clears"
        );
        screen.cleared(1);
        assert_eq!(log.take(), ["reveal"]);
    }

    #[test]
    fn a_lock_the_person_pressed_comes_back_once_the_page_clears() {
        let (screen, log) = screen();
        let concealed = screen.conceal(Presence::Here);
        concealed.lock(&screen, || ());
        assert_eq!(log.take(), ["conceal", "renew", "page 1"]);
        screen.cleared(1);
        assert_eq!(log.take(), ["reveal"]);
    }

    #[test]
    fn only_the_latest_lock_brings_the_window_back() {
        let (screen, log) = screen();
        let first = screen.conceal(Presence::Here);
        let second = screen.conceal(Presence::Away);
        first.lock(&screen, || ());
        second.lock(&screen, || ());
        assert_eq!(
            log.take(),
            ["conceal", "conceal", "renew", "renew", "page 2"]
        );
        screen.cleared(1);
        assert_eq!(log.take(), Vec::<String>::new(), "an earlier lock's clear");
        screen.cleared(2);
        assert_eq!(
            log.take(),
            Vec::<String>::new(),
            "the latest lock found the person away"
        );
        screen.activated();
        assert_eq!(log.take(), ["reveal"]);
    }

    #[test]
    fn a_lock_still_running_keeps_the_window_off_screen_after_a_newer_lock_clears() {
        let (screen, log) = screen();
        let first = screen.conceal(Presence::Away);
        let second = screen.conceal(Presence::Here);
        second.lock(&screen, || ());
        assert_eq!(
            log.take(),
            ["conceal", "conceal", "renew"],
            "the page hears nothing while the first lock runs"
        );
        screen.cleared(2);
        assert_eq!(log.take(), Vec::<String>::new());
        let showing = &screen.window.showing;
        first.lock(&screen, || {
            assert!(!*showing.lock().unwrap(), "concealed while the vault locks");
        });
        assert_eq!(
            log.take(),
            ["renew", "page 2"],
            "told once every lock has run"
        );
        screen.cleared(2);
        assert_eq!(log.take(), ["reveal"]);
    }

    /// A lock a command made, such as forgetting the home, tells the page
    /// why, and so does the fresh page that replaces it; the next lock
    /// runs for Lock again.
    #[test]
    fn a_page_hears_why_the_home_locked_and_so_does_the_page_that_replaces_it() {
        let (screen, log) = screen();
        screen
            .conceal(Presence::Here)
            .because(LockReason::Forgotten)
            .lock(&screen, || ());
        assert_eq!(log.take(), ["conceal", "renew", "page 1 Forgotten"]);
        screen.watch(FakePage(log.clone()));
        assert_eq!(log.take(), ["page 1 Forgotten"], "the fresh page hears it");
        screen.cleared(1);
        assert_eq!(log.take(), ["reveal"]);
        screen.conceal(Presence::Here).lock(&screen, || ());
        assert_eq!(log.take(), ["conceal", "renew", "page 2"]);
    }

    #[test]
    fn a_return_with_nothing_concealed_changes_nothing() {
        let (screen, log) = screen();
        screen.activated();
        assert_eq!(log.take(), Vec::<String>::new());
    }

    #[test]
    fn a_page_that_arrives_during_a_lock_hears_about_it() {
        let log = Log::default();
        let screen = Screen::new(FakeWindow {
            log: log.clone(),
            showing: Mutex::new(true),
        });
        let concealed = screen.conceal(Presence::Here);
        concealed.lock(&screen, || ());
        assert_eq!(log.take(), ["conceal", "renew"]);
        screen.watch(FakePage(log.clone()));
        assert_eq!(log.take(), ["page 1"]);
        screen.cleared(1);
        assert_eq!(log.take(), ["reveal"]);
        screen.watch(FakePage(log.clone()));
        assert_eq!(log.take(), Vec::<String>::new(), "nothing is concealed now");
    }
}
