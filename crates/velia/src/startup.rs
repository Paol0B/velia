//! `VELIA_TRACE_STARTUP=1`: the time from the start of the process to the
//! first frame of the window, for the measure of `vm/guest/measure-gui.sh`.

/// The ticks of `USER_HZ` that Linux counts the time of `/proc/<pid>/stat` in.
const USER_HZ: u64 = 100;

/// The start time of the process, in clock ticks since the boot: field 22 of
/// the text of `/proc/<pid>/stat`. The name in field 2 may hold spaces and
/// parentheses, so the fields count from the last `)`.
pub fn start_ticks(stat: &str) -> Option<u64> {
    let after_name = stat.rsplit_once(')')?.1;
    // Field 3 is the first after the name: field 22 is the 20th.
    after_name.split_whitespace().nth(19)?.parse().ok()
}

/// The start of this process in nanoseconds of `CLOCK_BOOTTIME`, the clock
/// `/proc` counts from.
pub fn process_start_ns() -> Option<u64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    start_ticks(&stat)?.checked_mul(1_000_000_000 / USER_HZ)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_ticks_counts_from_the_last_parenthesis() {
        let stat = "4242 (my (odd) name) S 1 4242 4242 0 -1 4194560 100 0 0 0 7 3 0 0 20 0 5 0 987654 1000000 500 18446744073709551615";
        assert_eq!(start_ticks(stat), Some(987_654));
        assert_eq!(start_ticks("no parenthesis"), None);
        assert_eq!(start_ticks("1 (a) S 1 2"), None);
    }

    #[test]
    fn this_process_has_a_start_time() {
        assert!(process_start_ns().is_some_and(|ns| ns > 0));
    }
}
