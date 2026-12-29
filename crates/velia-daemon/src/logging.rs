//! Logs through `tracing`: to journald under systemd, to stderr otherwise.
//! Never secrets and never the account name.

use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Filter in the `tracing_subscriber::filter::Targets` syntax, such as
/// `info` or `velia_daemon=debug,warn`.
const FILTER_VAR: &str = "VELIA_LOG";
const JOURNAL_STREAM_VAR: &str = "JOURNAL_STREAM";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogTarget {
    Journald,
    Stderr,
}

/// `Journald` when `JOURNAL_STREAM` has the `<device>:<inode>` form that
/// systemd sets for a service whose output goes to the journal.
pub fn log_target(journal_stream: Option<&str>) -> LogTarget {
    let is_stream = journal_stream
        .and_then(|value| value.split_once(':'))
        .is_some_and(|(device, inode)| {
            device.parse::<u64>().is_ok() && inode.parse::<u64>().is_ok()
        });
    if is_stream {
        LogTarget::Journald
    } else {
        LogTarget::Stderr
    }
}

/// Installs the global subscriber, once, at start. The level filter comes
/// from `VELIA_LOG`, `info` when it is unset or invalid.
pub fn init_logging() {
    let default = || Targets::new().with_default(LevelFilter::INFO);
    let (filter, bad_filter) = match std::env::var(FILTER_VAR).ok().map(|v| v.parse::<Targets>()) {
        None => (default(), None),
        Some(Ok(filter)) => (filter, None),
        Some(Err(e)) => (default(), Some(e)),
    };

    let journal_stream = std::env::var(JOURNAL_STREAM_VAR).ok();
    let (journald, journald_error) = match log_target(journal_stream.as_deref()) {
        LogTarget::Journald => match tracing_journald::layer() {
            Ok(layer) => (Some(layer), None),
            Err(e) => (None, Some(e)),
        },
        LogTarget::Stderr => (None, None),
    };
    let stderr = journald
        .is_none()
        .then(|| tracing_subscriber::fmt::layer().with_writer(std::io::stderr));

    tracing_subscriber::registry()
        .with(filter)
        .with(journald)
        .with(stderr)
        .init();

    if let Some(e) = journald_error {
        tracing::warn!("cannot log to journald, logging to stderr: {e}");
    }
    if let Some(e) = bad_filter {
        tracing::warn!("{FILTER_VAR} is not a valid filter, using info: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journald_only_under_systemd() {
        assert_eq!(log_target(Some("8:123")), LogTarget::Journald);
        assert_eq!(log_target(None), LogTarget::Stderr);
        assert_eq!(log_target(Some("")), LogTarget::Stderr);
        assert_eq!(log_target(Some("not-a-stream")), LogTarget::Stderr);
    }
}
