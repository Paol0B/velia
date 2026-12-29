//! Waits between reconnection attempts.

use std::time::Duration;

use rand::{Rng, RngExt};

pub const RECONNECT_MAX_EXPONENT: u32 = 8;

/// `2^min(attempt, 8)` seconds scaled by a factor drawn uniformly from [0.9, 1.1].
pub fn reconnect_delay<R: Rng + ?Sized>(attempt: u32, rng: &mut R) -> Duration {
    let base = Duration::from_secs(1 << attempt.min(RECONNECT_MAX_EXPONENT));
    base.mul_f64(rng.random_range(0.9..=1.1))
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;

    #[test]
    fn reconnect_delays() {
        let mut rng = StdRng::seed_from_u64(11);
        for attempt in 0..=12u32 {
            let base = f64::from(1u32 << attempt.min(8));
            for _ in 0..1000 {
                let d = reconnect_delay(attempt, &mut rng).as_secs_f64();
                assert!((base * 0.9..=base * 1.1).contains(&d), "{attempt}: {d}");
            }
        }
    }
}
