//! Limits of "Cambia server", as `ChangeServerModerator.cs` of win-app.

use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeServerLimits {
    pub attempts: u32,
    pub short_delay: Duration,
    pub long_delay: Duration,
}

impl Default for ChangeServerLimits {
    fn default() -> Self {
        ChangeServerLimits {
            attempts: 4,
            short_delay: Duration::from_secs(90),
            long_delay: Duration::from_secs(1200),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeServerState {
    pub attempts: u32,
    /// Unix seconds.
    pub last_attempt: Option<u64>,
}

impl ChangeServerState {
    /// Unix second from which the next change is allowed; 0 if none was made.
    pub fn available_at(&self, limits: &ChangeServerLimits) -> u64 {
        let Some(last) = self.last_attempt else {
            return 0;
        };
        let wait = if self.attempts >= limits.attempts {
            limits.long_delay
        } else {
            limits.short_delay
        };
        last.saturating_add(wait.as_secs())
    }

    /// Counts a change made at `now`. With the limit reached, the counter
    /// starts again from 1.
    pub fn record(&mut self, limits: &ChangeServerLimits, now: u64) {
        self.attempts = if self.attempts >= limits.attempts {
            1
        } else {
            self.attempts.saturating_add(1)
        };
        self.last_attempt = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn change_server_timing() {
        let limits = ChangeServerLimits {
            attempts: 2,
            short_delay: Duration::from_secs(5),
            long_delay: Duration::from_secs(20),
        };
        let mut state = ChangeServerState::default();
        assert_eq!(state.available_at(&limits), 0);
        state.record(&limits, 100);
        assert_eq!(state.available_at(&limits), 105);
        state.record(&limits, 106);
        assert_eq!(state.available_at(&limits), 126);
        state.record(&limits, 127);
        assert_eq!(state.attempts, 1);
        assert_eq!(state.available_at(&limits), 132);
    }

    #[test]
    fn defaults_and_json() {
        let l = ChangeServerLimits::default();
        assert_eq!(l.attempts, 4);
        assert_eq!(l.short_delay, Duration::from_secs(90));
        assert_eq!(l.long_delay, Duration::from_secs(1200));
        let s = ChangeServerState {
            attempts: 3,
            last_attempt: Some(9),
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: ChangeServerState = serde_json::from_str(&json).unwrap();
        assert_eq!((back.attempts, back.last_attempt), (3, Some(9)));
    }
}
