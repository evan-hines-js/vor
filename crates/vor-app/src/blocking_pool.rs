//! Where the application runs its blocking work: vault and file-store
//! calls, file encryption, and every call the network lifecycle makes into
//! the application. The desktop runs each job on the runtime's blocking
//! pool, beside the runtime's own threads; a simulation supplies a pool that
//! runs each job to its end before the runtime runs anything else, so a
//! seeded run replays exactly.
use tokio::{runtime::Handle, task::JoinHandle};

/// One job of blocking work.
pub type Job = Box<dyn FnOnce() + Send + 'static>;

pub trait BlockingPool: Send + Sync {
    /// Run `job` off the runtime's own threads, in `runtime`'s context. The
    /// handle finishes once `job` returned.
    fn spawn(&self, runtime: &Handle, job: Job) -> JoinHandle<()>;
}

/// The runtime's blocking pool.
pub struct RuntimePool;

impl BlockingPool for RuntimePool {
    fn spawn(&self, runtime: &Handle, job: Job) -> JoinHandle<()> {
        runtime.spawn_blocking(job)
    }
}

/// An unlock scan's key derivations, each run as one job on the pool. A
/// derivation holds the typed password, so each job zeroes its thread's
/// stack once done, and [`Workers::settle`] waits for every job to end.
pub(crate) struct Workers {
    pool: std::sync::Arc<dyn BlockingPool>,
    runtime: Handle,
    running: std::sync::Arc<Running>,
}

/// How many jobs have not ended yet.
#[derive(Default)]
struct Running {
    count: std::sync::Mutex<usize>,
    ended: std::sync::Condvar,
}

impl Running {
    fn change(&self, by: impl FnOnce(usize) -> usize) {
        let mut count = self
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count = by(*count);
        self.ended.notify_all();
    }
}

impl Workers {
    pub(crate) fn new(pool: std::sync::Arc<dyn BlockingPool>, runtime: Handle) -> Self {
        Self {
            pool,
            runtime,
            running: std::sync::Arc::default(),
        }
    }

    /// Wait until every job spawned so far has ended, its password copies
    /// and its stack wiped.
    pub(crate) fn settle(&self) {
        let mut count = self
            .running
            .count
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *count > 0 {
            count = self
                .running
                .ended
                .wait(count)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

impl vor_vault::location::Workers for Workers {
    fn spawn(&self, job: vor_vault::location::Job) {
        self.running.change(|count| count + 1);
        let running = self.running.clone();
        // The scan waits for each job's answer itself, and `settle` for its
        // end, so the handle is not needed.
        drop(self.pool.spawn(
            &self.runtime,
            Box::new(move || {
                job();
                vor_fs::memory::scrub_stack();
                running.change(|count| count - 1);
            }),
        ));
    }
}

/// A pool that runs each job to its end before `spawn` returns, so a
/// test's command answers with its job already done.
#[cfg(test)]
pub(crate) struct Immediate;

#[cfg(test)]
impl BlockingPool for Immediate {
    fn spawn(&self, runtime: &Handle, job: Job) -> JoinHandle<()> {
        std::thread::scope(|scope| scope.spawn(job).join().expect("the job ran"));
        runtime.spawn(async {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use vor_vault::location::Workers as _;

    /// A scan's answer can arrive before its job ends; `settle` waits for
    /// the end, so nothing the job held outlives the command.
    #[test]
    fn settling_waits_for_every_job_to_end() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let workers = Workers::new(Arc::new(RuntimePool), runtime.handle().clone());
        let ended = Arc::new(AtomicUsize::new(0));
        for _ in 0..3 {
            let ended = ended.clone();
            workers.spawn(Box::new(move || {
                std::thread::sleep(std::time::Duration::from_millis(50));
                ended.fetch_add(1, Ordering::SeqCst);
            }));
        }
        workers.settle();
        assert_eq!(ended.load(Ordering::SeqCst), 3);
    }
}
