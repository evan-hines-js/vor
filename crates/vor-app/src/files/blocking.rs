//! File jobs on the blocking pool, which abort cannot stop. Each job is
//! counted from the moment it is admitted, before the pool runs it, until it
//! returns and its worker stack is scrubbed, or is dropped unrun. Dropping
//! [`Blocking`] waits for the count to reach zero, so once it returns no job
//! is running, and none can start: every job was admitted through it.
#[cfg(all(test, vor_loom))]
use loom::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::sync::PoisonError;
#[cfg(not(all(test, vor_loom)))]
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

pub(super) struct Blocking {
    jobs: Arc<Jobs>,
    pool: std::sync::Arc<dyn crate::blocking_pool::BlockingPool>,
}

struct Jobs {
    running: Mutex<usize>,
    stopped: Condvar,
}

impl Jobs {
    fn running(&self) -> MutexGuard<'_, usize> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One admitted job's place in the count, given up when it is dropped.
struct Admitted(Arc<Jobs>);

impl Drop for Admitted {
    fn drop(&mut self) {
        let mut running = self.0.running();
        *running -= 1;
        if *running == 0 {
            self.0.stopped.notify_all();
        }
    }
}

impl Blocking {
    pub(super) fn new(pool: std::sync::Arc<dyn crate::blocking_pool::BlockingPool>) -> Self {
        Self {
            jobs: Arc::new(Jobs {
                running: Mutex::new(0),
                stopped: Condvar::new(),
            }),
            pool,
        }
    }

    /// `job`, counted from now until it returns or is dropped unrun.
    fn admit(&self, job: impl FnOnce() + Send + 'static) -> impl FnOnce() + Send + 'static {
        *self.jobs.running() += 1;
        let admitted = Admitted(self.jobs.clone());
        move || {
            job();
            drop(admitted);
        }
    }

    pub(super) fn spawn(
        &self,
        runtime: &tokio::runtime::Handle,
        job: impl FnOnce() + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        self.pool.spawn(
            runtime,
            Box::new(self.admit(move || {
                let _scrub = ScrubOnReturn;
                run_file_job(job);
            })),
        )
    }
}

// Keep the file and backup cryptography below the frame that scrubs the
// worker before its place in the job count is released.
#[inline(never)]
fn run_file_job(job: impl FnOnce()) {
    job();
}

struct ScrubOnReturn;

impl Drop for ScrubOnReturn {
    fn drop(&mut self) {
        vor_fs::memory::scrub_stack();
    }
}

impl Drop for Blocking {
    fn drop(&mut self) {
        let mut running = self.jobs.running();
        while *running > 0 {
            running = self
                .jobs
                .stopped
                .wait(running)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Every interleaving of jobs on pool threads, some not yet started, with
/// the lock dropping [`Blocking`].
#[cfg(all(test, vor_loom))]
mod loom_models {
    use super::Blocking;
    use loom::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    #[test]
    fn when_the_lock_returns_no_job_is_running_or_can_start() {
        let mut builder = loom::model::Builder::new();
        builder.preemption_bound = Some(3);
        builder.check(|| {
            let blocking = Blocking::new(std::sync::Arc::new(crate::blocking_pool::RuntimePool));
            let (started, finished) =
                (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let pool: Vec<_> = (0..2)
                .map(|_| {
                    let (started, finished) = (started.clone(), finished.clone());
                    let job = blocking.admit(move || {
                        started.fetch_add(1, Ordering::SeqCst);
                        finished.fetch_add(1, Ordering::SeqCst);
                    });
                    loom::thread::spawn(job)
                })
                .collect();
            // A job the pool drops unrun gives up its place too.
            drop(blocking.admit(|| unreachable!("dropped unrun")));
            drop(blocking);
            assert_eq!(finished.load(Ordering::SeqCst), 2, "a job is still running");
            assert_eq!(started.load(Ordering::SeqCst), 2, "a job could still start");
            for thread in pool {
                thread.join().expect("pool thread");
            }
        });
    }
}
