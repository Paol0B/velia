//! Volume and speed of the tunnel, from the counters of its interface in
//! `/sys/class/net/<Interface>/statistics`. Read only when the QML asks
//! (`Traffic.sample()`, from a timer that runs only while connected).

use std::collections::VecDeque;
use std::io;
use std::path::Path;
use std::time::Instant;

/// How many speed samples the graph keeps.
const SAMPLES: usize = 60;

/// `^[A-Za-z0-9_.-]{1,15}$`, but not `.` or `..`: a name that stays inside
/// `/sys/class/net`.
pub fn valid_interface(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && name != "."
        && name != ".."
}

fn counter(path: &Path) -> io::Result<u64> {
    std::fs::read_to_string(path)?
        .trim()
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not a counter"))
}

/// `(rx_bytes, tx_bytes)` of `interface`; `sys_class_net` is
/// `/sys/class/net` outside tests.
pub fn read_counters(sys_class_net: &Path, interface: &str) -> io::Result<(u64, u64)> {
    if !valid_interface(interface) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not an interface name",
        ));
    }
    let statistics = sys_class_net.join(interface).join("statistics");
    Ok((
        counter(&statistics.join("rx_bytes"))?,
        counter(&statistics.join("tx_bytes"))?,
    ))
}

/// The speeds of the last 60 samples, in bytes per second.
#[derive(Debug, Default)]
pub struct Speedometer {
    last: Option<(u64, u64, Instant)>,
    speeds: VecDeque<(f64, f64)>,
}

impl Speedometer {
    /// Adds the counters read at `at`. A counter that went back gives a
    /// speed of 0.
    pub fn push(&mut self, rx: u64, tx: u64, at: Instant) {
        if let Some((last_rx, last_tx, last_at)) = self.last {
            let seconds = at.saturating_duration_since(last_at).as_secs_f64();
            let speed = |now: u64, before: u64| {
                if seconds > 0.0 && now >= before {
                    (now - before) as f64 / seconds
                } else {
                    0.0
                }
            };
            if self.speeds.len() == SAMPLES {
                self.speeds.pop_front();
            }
            self.speeds
                .push_back((speed(rx, last_rx), speed(tx, last_tx)));
        }
        self.last = Some((rx, tx, at));
    }

    /// The last (rx, tx) speed; zero before two samples.
    pub fn speeds(&self) -> (f64, f64) {
        self.speeds.back().copied().unwrap_or((0.0, 0.0))
    }

    /// The (rx, tx) speeds, oldest first.
    pub fn history(&self) -> Vec<(f64, f64)> {
        self.speeds.iter().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn interface_names_are_checked() {
        assert!(valid_interface("velia0"));
        assert!(valid_interface("wg-velia.1_a"));
        assert!(valid_interface("abcdefghijklmno"));
        for bad in [
            "",
            ".",
            "..",
            "../etc",
            "a/b",
            "abcdefghijklmnop",
            "a b",
            "ä",
        ] {
            assert!(!valid_interface(bad), "{bad:?}");
        }
    }

    #[test]
    fn counters_from_a_fake_sysfs() {
        let dir = tempfile::tempdir().unwrap();
        let stats = dir.path().join("velia0/statistics");
        fs::create_dir_all(&stats).unwrap();
        fs::write(stats.join("rx_bytes"), "123456\n").unwrap();
        fs::write(stats.join("tx_bytes"), "7890\n").unwrap();
        assert_eq!(
            read_counters(dir.path(), "velia0").unwrap(),
            (123_456, 7890)
        );
        assert!(read_counters(dir.path(), "missing0").is_err());
        let refused = read_counters(dir.path(), "../velia0").unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        fs::write(stats.join("tx_bytes"), "lots\n").unwrap();
        let bad = read_counters(dir.path(), "velia0").unwrap_err();
        assert_eq!(bad.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn speed_from_two_samples() {
        let mut meter = Speedometer::default();
        assert_eq!(meter.speeds(), (0.0, 0.0));
        let start = Instant::now();
        meter.push(1000, 2000, start);
        assert_eq!(meter.speeds(), (0.0, 0.0));
        assert!(meter.history().is_empty());
        meter.push(3000, 6000, start + Duration::from_secs(2));
        assert_eq!(meter.speeds(), (1000.0, 2000.0));
        assert_eq!(meter.history(), vec![(1000.0, 2000.0)]);
        // A counter that went back (the interface came up again) is no speed.
        meter.push(10, 10, start + Duration::from_secs(3));
        assert_eq!(meter.speeds(), (0.0, 0.0));
        // At most 60 samples are kept.
        for second in 4..200 {
            meter.push(second * 100, 0, start + Duration::from_secs(second));
        }
        assert_eq!(meter.history().len(), 60);
        assert_eq!(meter.speeds(), (100.0, 0.0));
    }
}
