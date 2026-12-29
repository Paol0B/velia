use std::time::Duration;

use rand::{Rng, RngExt};

/// `base` scaled by a factor drawn uniformly from [0.78, 1.22].
/// A result beyond `Duration::MAX` saturates there.
pub fn jittered<R: Rng + ?Sized>(base: Duration, rng: &mut R) -> Duration {
    let secs = base.as_secs_f64() * rng.random_range(0.78..=1.22);
    Duration::try_from_secs_f64(secs).unwrap_or(Duration::MAX)
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;

    #[test]
    fn jitter_stays_within_22_percent() {
        let mut rng = StdRng::seed_from_u64(7);
        let base = Duration::from_secs(1000);
        for _ in 0..1000 {
            let d = jittered(base, &mut rng).as_secs_f64();
            assert!((780.0..=1220.0).contains(&d), "{d}");
        }
    }

    #[test]
    fn jitter_survives_absurd_bases() {
        let mut rng = StdRng::seed_from_u64(7);
        for _ in 0..100 {
            let _ = jittered(Duration::MAX, &mut rng);
            let _ = jittered(Duration::from_secs(u64::MAX / 2), &mut rng);
        }
    }
}
