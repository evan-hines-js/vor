//! Wall-clock input used when validating time-bound MLS credentials.
#[cfg(not(target_arch = "wasm32"))]
pub use std::time::SystemTime;
#[cfg(not(target_arch = "wasm32"))]
use std::time::UNIX_EPOCH;
#[cfg(target_arch = "wasm32")]
pub use web_time::SystemTime;
#[cfg(target_arch = "wasm32")]
use web_time::UNIX_EPOCH;

/// Supplies Unix time in seconds. Implementations must not return monotonic time.
/// Returning `None` fails time-dependent validation closed.
pub trait OpenMlsClock: Send + Sync {
    fn unix_seconds(&self) -> Option<u64>;

    /// Timestamp for epoch-secret retention. Implementations with finer clock
    /// precision may override this; the default uses supplied Unix seconds.
    fn system_time(&self) -> Option<SystemTime> {
        UNIX_EPOCH.checked_add(std::time::Duration::from_secs(self.unix_seconds()?))
    }
}

/// Production wall clock; no global override or simulation state.
#[derive(Debug, Default)]
pub struct SystemClock;

impl OpenMlsClock for SystemClock {
    fn system_time(&self) -> Option<SystemTime> {
        Some(SystemTime::now())
    }

    fn unix_seconds(&self) -> Option<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|time| time.as_secs())
    }
}
