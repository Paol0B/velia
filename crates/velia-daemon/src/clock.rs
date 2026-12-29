//! The wall clock. Certificate times are calendar times, while tokio's timers
//! are monotonic and stop while the system sleeps: every calendar
//! time the daemon reads goes through [`crate::Daemon::now`], and every wait
//! for a calendar time is worked out again at each wake-up.

use std::time::{SystemTime, UNIX_EPOCH};

pub trait Clock: Send + Sync {
    /// Unix time in seconds.
    fn unix_now(&self) -> i64;
}

/// The system's clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn unix_now(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
            })
    }
}
