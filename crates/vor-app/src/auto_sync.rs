//! When this device may next pull, and whether it starts a Sync on its own
//! while the vault is open. The automatic Sync is this device's own setting
//! for one vault, kept encrypted in that vault and never shared with its
//! members. It is off until the person turns it on.
//!
//! The vault's pacing (`vor_vault::pacing`) answers when the next Sync may
//! dial, for the person's Sync and the automatic one alike: one random pace
//! window after the last Sync ended, and no sooner than the window this
//! device opened when it last dialed each member.
//! The automatic Sync starts when it opens; a person's Sync pressed earlier
//! is banked and dials then.

pub(crate) use vor_overlay::driver::{run, Host};
pub(crate) type Next = vor_overlay::driver::Next<vor_gossip::goal::Status>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::watch;
    use tokio::time::Instant;
    use vor_gossip::goal::{GoalEnd, Status};

    /// The pace of the two-device vault these tests model.
    fn pace() -> vor_vault::pacing::Pace {
        vor_vault::pacing::Pace::of(2)
    }

    /// The rest the vault's pacing opens after each Sync: one drawn window.
    struct Pacer {
        provider: vor_crypto::Provider,
        rest: Mutex<Option<Instant>>,
    }
    impl Pacer {
        fn ended(&self) {
            let window = pace().draw(&self.provider).unwrap();
            *self.rest.lock().unwrap() = Some(Instant::now() + window);
        }
        fn opens(&self) -> Option<Instant> {
            (*self.rest.lock().unwrap()).filter(|opens| *opens > Instant::now())
        }
    }

    /// A session whose Syncs each stay live for `length`, recording when
    /// each one started and ended, paced as the vault paces a Sync.
    struct Session {
        pacer: Arc<Pacer>,
        length: Duration,
        changes: watch::Sender<()>,
        state: Mutex<State>,
    }
    #[derive(Default)]
    struct State {
        on: bool,
        ended: bool,
        goal: Option<watch::Sender<Status>>,
        started: Vec<Instant>,
        finished: Arc<Mutex<Vec<Instant>>>,
        automatic: usize,
        banked: bool,
    }
    impl State {
        fn live(&self) -> bool {
            self.goal
                .as_ref()
                .is_some_and(|goal| !matches!(*goal.borrow(), Status::Done(_)))
        }
    }

    impl Session {
        fn new(seed: u64, length: Duration) -> Arc<Self> {
            Arc::new(Self {
                pacer: Arc::new(Pacer {
                    provider: vor_test_fixtures::provider(
                        seed,
                        "auto-sync",
                        &vor_test_fixtures::clock(),
                    ),
                    rest: Mutex::new(None),
                }),
                length,
                changes: watch::Sender::new(()),
                state: Mutex::default(),
            })
        }
        fn begin(&self, state: &mut State) {
            assert!(!state.live(), "a Sync started while one was live");
            let goal = watch::Sender::new(Status::Starting);
            state.started.push(Instant::now());
            let (ending, finished, length) = (goal.clone(), state.finished.clone(), self.length);
            let pacer = self.pacer.clone();
            tokio::spawn(async move {
                tokio::time::sleep(length).await;
                pacer.ended();
                ending.send_replace(Status::Done(GoalEnd::Stopped));
                finished.lock().unwrap().push(Instant::now());
            });
            state.goal = Some(goal);
            self.changes.send_replace(());
        }
        /// The person presses Sync: it joins a live or banked one, starts
        /// now when the pacer is open, and is banked until it opens otherwise.
        fn press(self: &Arc<Self>) {
            let mut state = self.state.lock().unwrap();
            if state.live() || state.banked {
                return;
            }
            match self.pacer.opens() {
                None => self.begin(&mut state),
                Some(opens) => {
                    state.banked = true;
                    let session = self.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep_until(opens).await;
                        let mut state = session.state.lock().unwrap();
                        state.banked = false;
                        if !state.live() {
                            session.begin(&mut state);
                        }
                    });
                }
            }
        }
        fn set(&self, on: bool) {
            self.state.lock().unwrap().on = on;
            self.changes.send_replace(());
        }
        fn lock(&self) {
            self.state.lock().unwrap().ended = true;
        }
        fn automatic(&self) -> usize {
            self.state.lock().unwrap().automatic
        }
        fn started(&self) -> Vec<Instant> {
            self.state.lock().unwrap().started.clone()
        }
        fn finished(&self) -> Vec<Instant> {
            self.state.lock().unwrap().finished.lock().unwrap().clone()
        }
    }
    impl Host for Session {
        type Status = Status;
        fn finished(status: &Status) -> bool {
            matches!(status, Status::Done(_))
        }
        fn next(&self) -> impl std::future::Future<Output = Option<Next>> + Send {
            let state = self.state.lock().unwrap();
            std::future::ready((!state.ended).then(|| {
                match &state.goal {
                    Some(goal) if state.live() => Next::Live(goal.subscribe()),
                    _ if !state.on => Next::Rest,
                    _ => Next::After(
                        self.pacer
                            .opens()
                            .map_or(Duration::ZERO, |opens| opens - Instant::now()),
                    ),
                }
            }))
        }
        fn start(&self) -> impl std::future::Future<Output = Option<()>> + Send {
            let mut state = self.state.lock().unwrap();
            std::future::ready((!state.ended).then(|| {
                if !state.live() {
                    state.automatic += 1;
                    self.begin(&mut state);
                }
            }))
        }
    }

    fn spawn(session: &Arc<Session>) -> tokio::task::JoinHandle<()> {
        let (host, changes) = (session.clone(), session.changes.subscribe());
        tokio::spawn(async move { run(host.as_ref(), changes).await })
    }

    fn within_gap(from: Instant, to: Instant) -> bool {
        (pace().shortest()..=pace().longest()).contains(&(to - from))
    }

    #[tokio::test(start_paused = true)]
    async fn each_sync_follows_the_previous_one_ending_by_a_random_gap() {
        let session = Session::new(1201, Duration::from_secs(12));
        session.set(true);
        let begun = Instant::now();
        let task = spawn(&session);
        tokio::time::sleep(Duration::from_mins(30)).await;
        let (started, finished) = (session.started(), session.finished());
        assert!(started.len() > 30, "{} Syncs", started.len());
        assert!(
            started[0] - begun < Duration::from_secs(1),
            "nothing to wait for yet"
        );
        for (ended, next) in finished.iter().zip(&started[1..]) {
            assert!(within_gap(*ended, *next), "{:?}", *next - *ended);
        }
        let gaps: std::collections::BTreeSet<_> = finished
            .iter()
            .zip(&started[1..])
            .map(|(ended, next)| *next - *ended)
            .collect();
        assert!(gaps.len() > 5, "the gap is drawn afresh: {gaps:?}");
        task.abort();
    }

    /// A person's Sync pressed inside the window is banked: further presses
    /// join it, and it starts once, when the window opens.
    #[tokio::test(start_paused = true)]
    async fn a_person_s_sync_inside_the_window_is_banked_until_it_opens() {
        let session = Session::new(1202, Duration::from_secs(4));
        let task = spawn(&session);
        session.press();
        tokio::time::sleep(Duration::from_secs(10)).await;
        session.press();
        tokio::time::sleep(Duration::from_secs(2)).await;
        session.press();
        assert_eq!(session.started().len(), 1, "banked, not started");
        tokio::time::sleep(Duration::from_secs(60)).await;
        let (started, finished) = (session.started(), session.finished());
        assert_eq!(started.len(), 2, "{started:?}");
        assert!(
            within_gap(finished[0], started[1]),
            "{:?}",
            started[1] - finished[0]
        );
        assert_eq!(session.automatic(), 0);
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_starts_on_its_own_while_the_setting_is_off() {
        let session = Session::new(1203, Duration::from_secs(4));
        let task = spawn(&session);
        session.press();
        tokio::time::sleep(Duration::from_hours(1)).await;
        assert_eq!(session.automatic(), 0);
        session.set(true);
        let on = Instant::now();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(session.automatic(), 1);
        assert!(
            session.started()[1] - on < Duration::from_secs(1),
            "the pacer was open"
        );
        // Turning it off during the next gap cancels the wait: the 4 s Sync
        // ends, and the next starts no sooner than one shortest window later.
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(Duration::from_secs(1 + 5) < Duration::from_secs(4) + pace().shortest());
        session.set(false);
        tokio::time::sleep(Duration::from_hours(1)).await;
        assert_eq!(session.automatic(), 1);
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn locking_ends_the_wait_and_nothing_starts_after() {
        let session = Session::new(1204, Duration::from_secs(4));
        session.set(true);
        let task = spawn(&session);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(session.automatic(), 1);
        // Inside the gap after the 4 s Sync, as above.
        tokio::time::sleep(Duration::from_secs(5)).await;
        session.lock();
        tokio::time::sleep(Duration::from_hours(1)).await;
        assert_eq!(session.automatic(), 1);
        assert!(task.is_finished(), "the schedule ended with its session");
    }
}
