use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::watch, time::Instant};
use vor_overlay::driver::{self, Host, Next};

#[derive(Clone, Copy)]
enum Progress {
    Working,
    Finished,
}

/// Whether the host's session may start work on its own.
#[derive(Clone, Copy)]
enum Intent {
    AnswerOnly,
    Automatic,
}

enum State {
    Ready { intent: Intent, due: Instant },
    Running(watch::Sender<Progress>),
    Ended,
}
struct Session {
    state: Mutex<State>,
    started: Mutex<Vec<Instant>>,
    wake: watch::Sender<()>,
}
impl Session {
    fn ready(intent: Intent) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::Ready {
                intent,
                due: Instant::now() + Duration::from_secs(30),
            }),
            started: Mutex::default(),
            wake: watch::Sender::new(()),
        })
    }
    fn set(&self, state: State) {
        *self.state.lock().unwrap() = state;
        self.wake.send_replace(());
    }
}
impl Host for Session {
    type Status = Progress;
    fn finished(status: &Progress) -> bool {
        matches!(status, Progress::Finished)
    }
    fn next(&self) -> impl std::future::Future<Output = Option<Next<Progress>>> + Send {
        std::future::ready(match &*self.state.lock().unwrap() {
            State::Ended => None,
            State::Running(goal) => Some(Next::Live(goal.subscribe())),
            State::Ready {
                intent: Intent::AnswerOnly,
                ..
            } => Some(Next::Rest),
            State::Ready { due, .. } => {
                Some(Next::After(due.saturating_duration_since(Instant::now())))
            }
        })
    }
    fn start(&self) -> impl std::future::Future<Output = Option<()>> + Send {
        let mut state = self.state.lock().unwrap();
        let result = match &mut *state {
            State::Ended => None,
            State::Ready {
                intent: Intent::AnswerOnly,
                ..
            }
            | State::Running(_) => Some(()),
            State::Ready { due, .. } => {
                // Revalidate even if cancellation and the timer race.
                if Instant::now() >= *due {
                    self.started.lock().unwrap().push(Instant::now());
                    *due = Instant::now() + Duration::from_secs(30);
                }
                Some(())
            }
        };
        std::future::ready(result)
    }
}
fn spawn(host: &Arc<Session>) -> tokio::task::JoinHandle<()> {
    let host = host.clone();
    let wake = host.wake.subscribe();
    tokio::spawn(async move { driver::run(host.as_ref(), wake).await })
}

#[tokio::test(start_paused = true)]
async fn wake_flood_cannot_advance_or_postpone_the_saved_deadline() {
    let host = Session::ready(Intent::Automatic);
    let task = spawn(&host);
    let start = Instant::now();
    for _ in 0..29 {
        for _ in 0..100 {
            host.wake.send_replace(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(host.started.lock().unwrap().is_empty());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        *host.started.lock().unwrap(),
        vec![start + Duration::from_secs(30)]
    );
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn cancelling_a_wait_prevents_it_starting_later() {
    let host = Session::ready(Intent::Automatic);
    let task = spawn(&host);
    tokio::time::sleep(Duration::from_secs(29)).await;
    host.set(State::Ready {
        intent: Intent::AnswerOnly,
        due: Instant::now(),
    });
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(host.started.lock().unwrap().is_empty());
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn ending_the_session_does_not_wait_for_a_stuck_exchange_producer() {
    let host = Session::ready(Intent::Automatic);
    let producer = watch::Sender::new(Progress::Working);
    host.set(State::Running(producer.clone()));
    let task = spawn(&host);
    tokio::task::yield_now().await;
    host.set(State::Ended);
    tokio::task::yield_now().await;
    assert!(task.is_finished());
    task.await.unwrap();
    // Retaining the producer must not retain the online scheduling session.
    assert!(matches!(*producer.borrow(), Progress::Working));
}

#[tokio::test(start_paused = true)]
async fn a_completed_exchange_uses_the_next_host_deadline() {
    let host = Session::ready(Intent::Automatic);
    let producer = watch::Sender::new(Progress::Working);
    host.set(State::Running(producer.clone()));
    let task = spawn(&host);
    tokio::task::yield_now().await;
    let due = Instant::now() + Duration::from_secs(30);
    // Install pacing before reporting completion, as the production host must.
    *host.state.lock().unwrap() = State::Ready {
        intent: Intent::Automatic,
        due,
    };
    producer.send_replace(Progress::Finished);
    tokio::time::sleep(Duration::from_secs(29)).await;
    assert!(host.started.lock().unwrap().is_empty());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(*host.started.lock().unwrap(), vec![due]);
    task.abort();
}
