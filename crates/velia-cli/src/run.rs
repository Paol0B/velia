//! `velia-cli run`: starts a program in a systemd scope of its own, so that
//! split tunneling can recognise it. The scope is named
//! `app-velia\x2dsplit-<16 hex digits>.scope`, which the daemon reads as the
//! app `velia-split`. The user service manager creates the scope on the
//! session bus (`StartTransientUnit`) around this process; then the process
//! becomes the program (`exec`, no shell), so the program and everything it
//! starts stay in the scope.
//!
//! In exclude mode the helper takes the scopes of `run` (app `velia-split`)
//! outside the tunnel whatever the list holds, a few milliseconds after
//! systemd made them; a program that opened its first socket before would
//! send it through the tunnel. So, while a tunnel is up or coming, `run`
//! waits before the `exec` until a socket made in the scope carries the split
//! mark (`getsockopt(SO_MARK)`, which needs no privilege). Asking the daemon
//! and waiting share one budget, [`MARK_WAIT`]; then the command starts
//! anyway, with a warning. Without a daemon, with split tunneling off, in
//! include mode (the scope stays in the tunnel at once) or without a tunnel,
//! it does not wait at all.

use std::fmt;
use std::io::ErrorKind;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

use futures_util::StreamExt;
use velia_core::{DAEMON_BUS_NAME, DAEMON_INTERFACE, DAEMON_OBJECT_PATH};
use velia_dbus::helper::VELIA_FWMARK;
use velia_dbus::{connection_state, keys, split_tunneling};
use zbus::OwnedVariant;
use zbus::names::{BusName, InterfaceName};
use zbus::zvariant::Variant;
use zbus::{ObjectPath, OwnedObjectPath};

/// How long to wait for the job that creates the scope.
pub const JOB_WAIT: Duration = Duration::from_secs(10);

/// The longest wait before the `exec`: asking the daemon, then waiting for
/// the split mark of the scope, together.
pub const MARK_WAIT: Duration = Duration::from_secs(2);
/// The first pause between two looks at the mark; it doubles up to
/// [`MAX_POLL`].
const FIRST_POLL: Duration = Duration::from_millis(1);
const MAX_POLL: Duration = Duration::from_millis(50);

/// The slice of desktop applications of the user.
const SLICE: &str = "app.slice";

/// The exit status of a command that was not found, and of one that cannot
/// be executed (the shell's).
pub const EXIT_NOT_FOUND: u8 = 127;
pub const EXIT_NOT_EXECUTABLE: u8 = 126;

#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
trait SystemdManager {
    fn start_transient_unit(
        &self,
        name: &str,
        mode: &str,
        properties: &[(&str, Variant<'_>)],
        aux: &[(&str, &[(&str, Variant<'_>)])],
    ) -> zbus::Result<OwnedObjectPath>;

    #[zbus(signal)]
    fn job_removed(
        &self,
        id: u32,
        job: ObjectPath<'_>,
        unit: &str,
        result: &str,
    ) -> zbus::Result<()>;
}

/// A failure of `run`: what to print on stderr and the exit status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFailure {
    pub code: u8,
    pub message: String,
}

impl fmt::Display for RunFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RunFailure {}

fn scope_failure(reason: impl fmt::Display) -> RunFailure {
    RunFailure {
        code: 1,
        message: format!("Cannot start a split tunneling scope: {reason}"),
    }
}

/// `app-velia\x2dsplit-` and 16 random hex digits: the name `velia-split`
/// with its `-` escaped, as systemd does inside a unit name.
pub fn split_scope_name<R: rand::Rng + ?Sized>(rng: &mut R) -> String {
    format!("app-velia\\x2dsplit-{:016x}.scope", rng.next_u64())
}

/// Asks the user service manager for the scope `name` around `pid`, and
/// waits until the job is `done`. Subscribes to `JobRemoved` first, so the
/// end of a quick job is not missed.
pub async fn start_scope(
    conn: &zbus::Connection,
    name: &str,
    pid: u32,
    wait: Duration,
) -> Result<(), RunFailure> {
    let manager = SystemdManagerProxy::new(conn)
        .await
        .map_err(scope_failure)?;
    let mut removed = manager.receive_job_removed().await.map_err(scope_failure)?;
    let properties = [
        ("PIDs", Variant::from(vec![pid])),
        ("Slice", Variant::from(SLICE)),
    ];
    let job = manager
        .start_transient_unit(name, "fail", &properties, &[])
        .await
        .map_err(scope_failure)?;
    let result = tokio::time::timeout(wait, async {
        while let Some(signal) = removed.next().await {
            let Ok(args) = signal.args() else { continue };
            if args.job.as_str() == job.as_str() {
                return Some(args.result.to_string());
            }
        }
        None
    })
    .await;
    match result {
        Ok(Some(result)) if result == "done" => Ok(()),
        Ok(Some(result)) => Err(scope_failure(format!("the job ended with {result}"))),
        Ok(None) => Err(scope_failure("the connection to the bus closed")),
        Err(_) => Err(scope_failure(format!(
            "the job did not end within {} s",
            wait.as_secs()
        ))),
    }
}

/// Whether `run` waits for the split mark of its scope: split tunneling is in
/// exclude mode, where the helper takes the scopes of `run` outside the tunnel
/// whatever the list holds, and a tunnel is up or coming (`connection` is the
/// daemon's `ConnectionState`). Otherwise the scope is never marked (no
/// tunnel, split off), or stays in the tunnel at once (include mode): no
/// wait.
pub fn waits_for_mark(split_mode: &str, connection: &str) -> bool {
    split_mode == split_tunneling::EXCLUDE
        && matches!(
            connection,
            connection_state::CONNECTING
                | connection_state::CONNECTED
                | connection_state::RECONNECTING
        )
}

/// Asks the daemon, when it runs, whether to wait ([`waits_for_mark`]),
/// within `limit`. It is never started for this: the question goes to the
/// unique name of the process that owns the daemon's name now (a unique name
/// is never activated), and a name without an owner means no wait. Any
/// failure to read it in time means no wait: `run` does not depend on the
/// daemon.
pub async fn split_wait_wanted(conn: &zbus::Connection, limit: Duration) -> bool {
    let read = async {
        let dbus = zbus::fdo::DBusProxy::new(conn).await.ok()?;
        let name = BusName::try_from(DAEMON_BUS_NAME).ok()?;
        let owner = dbus.get_name_owner(name).await.ok()?;
        let properties = zbus::fdo::PropertiesProxy::builder(conn)
            .destination(owner)
            .path(DAEMON_OBJECT_PATH)
            .build()
            .await
            .ok()?;
        let interface = InterfaceName::try_from(DAEMON_INTERFACE).ok()?;
        let all = properties.get_all(interface).await.ok()?;
        let state = String::try_from(all.get("ConnectionState")?.try_clone().ok()?).ok()?;
        let settings = std::collections::HashMap::<String, OwnedVariant>::try_from(
            all.get("Settings")?.try_clone().ok()?,
        )
        .ok()?;
        let text = |key: &str| -> Option<String> {
            String::try_from(settings.get(key)?.try_clone().ok()?).ok()
        };
        let mode = text(keys::SPLIT_TUNNELING)?;
        Some(waits_for_mark(&mode, &state))
    };
    matches!(tokio::time::timeout(limit, read).await, Ok(Some(true)))
}

/// How the wait for the mark ended.
#[derive(Debug)]
pub enum MarkWait {
    Marked,
    TimedOut,
    /// A probe socket could not be made or read.
    Failed(std::io::Error),
}

/// Looks at `probe` (the mark of a new socket) until it is `mark`, with a
/// pause that starts at 1 ms and doubles up to 50 ms, for at most `limit`.
pub async fn wait_for_mark(
    mark: u32,
    limit: Duration,
    mut probe: impl FnMut() -> std::io::Result<u32>,
) -> MarkWait {
    let start = tokio::time::Instant::now();
    let mut pause = FIRST_POLL;
    loop {
        match probe() {
            Ok(m) if m == mark => return MarkWait::Marked,
            Ok(_) => {}
            Err(e) => return MarkWait::Failed(e),
        }
        let elapsed = start.elapsed();
        if elapsed >= limit {
            return MarkWait::TimedOut;
        }
        tokio::time::sleep(pause.min(limit - elapsed)).await;
        pause = (pause * 2).min(MAX_POLL);
    }
}

/// The mark of a new IPv4 socket of this process: the one the split program
/// gives (or not) to sockets made in this cgroup.
pub fn mark_of_a_new_socket() -> std::io::Result<u32> {
    socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?.mark()
}

/// The exit status and the message for a command that did not start.
pub fn exec_failure(program: &str, error: &std::io::Error) -> RunFailure {
    match error.kind() {
        ErrorKind::NotFound => RunFailure {
            code: EXIT_NOT_FOUND,
            message: format!("velia-cli: {program}: command not found"),
        },
        _ => RunFailure {
            code: EXIT_NOT_EXECUTABLE,
            message: format!("velia-cli: {program}: cannot execute: {error}"),
        },
    }
}

/// Replaces this process with `command` (`command[0]` looked up in `PATH`,
/// the others as arguments, environment and directory unchanged). Returns
/// only when that failed.
pub fn exec_command(command: &[String]) -> RunFailure {
    let Some((program, arguments)) = command.split_first() else {
        return RunFailure {
            code: EXIT_NOT_FOUND,
            message: "velia-cli: no command".into(),
        };
    };
    let error = Command::new(program).args(arguments).exec();
    exec_failure(program, &error)
}

/// Puts `pid` in a new scope, then calls `launch` with the command. `launch`
/// replaces the process; it returns only when it failed to.
pub async fn run_in_scope(
    conn: &zbus::Connection,
    command: &[String],
    pid: u32,
    wait: Duration,
    launch: impl FnOnce(&[String]) -> RunFailure,
) -> RunFailure {
    let name = split_scope_name(&mut rand::rng());
    if let Err(failure) = start_scope(conn, &name, pid, wait).await {
        return failure;
    }
    // One budget for the question and the wait.
    let deadline = tokio::time::Instant::now() + MARK_WAIT;
    if split_wait_wanted(conn, MARK_WAIT).await {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        match wait_for_mark(VELIA_FWMARK, left, mark_of_a_new_socket).await {
            MarkWait::Marked => {}
            MarkWait::TimedOut => eprintln!(
                "warning: split tunneling did not take the command's scope within {} s; \
                 it starts anyway, and its first connections may go through the tunnel",
                MARK_WAIT.as_secs()
            ),
            MarkWait::Failed(e) => eprintln!(
                "warning: cannot check that split tunneling took the command's scope ({e}); \
                 it starts anyway, and its first connections may go through the tunnel"
            ),
        }
    }
    launch(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_name_shape() {
        let mut rng = rand::rng();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let name = split_scope_name(&mut rng);
            let digits = name
                .strip_prefix("app-velia\\x2dsplit-")
                .and_then(|rest| rest.strip_suffix(".scope"))
                .unwrap_or_else(|| panic!("shape: {name}"));
            assert_eq!(digits.len(), 16, "{name}");
            assert!(
                digits
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{name}"
            );
            assert!(seen.insert(name), "repeated name");
        }
    }

    #[test]
    fn missing_command_is_127_and_the_rest_126() {
        let missing = exec_failure("nope", &std::io::Error::from(ErrorKind::NotFound));
        assert_eq!(missing.code, 127);
        assert_eq!(missing.message, "velia-cli: nope: command not found");
        let denied = exec_failure("./x", &std::io::Error::from(ErrorKind::PermissionDenied));
        assert_eq!(denied.code, 126);
        assert!(
            denied
                .message
                .starts_with("velia-cli: ./x: cannot execute: ")
        );
    }

    #[test]
    fn exec_reports_a_missing_program() {
        let failure = exec_command(&["/nonexistent/velia-test-program".into()]);
        assert_eq!(failure.code, 127);
        assert!(failure.message.contains("/nonexistent/velia-test-program"));
    }

    #[test]
    fn exec_reports_a_file_that_is_not_a_program() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain");
        std::fs::write(&file, "text").unwrap();
        let failure = exec_command(&[file.display().to_string()]);
        assert_eq!(failure.code, 126, "{failure}");
    }

    #[test]
    fn waits_in_exclude_mode_while_engaged() {
        for state in ["connecting", "connected", "reconnecting"] {
            assert!(waits_for_mark("exclude", state), "{state}");
        }
        // No tunnel: nothing is marked, so nothing to wait for.
        for state in ["disconnected", "disconnecting", ""] {
            assert!(!waits_for_mark("exclude", state), "{state}");
        }
        // Split off, or include mode (the scope stays in the tunnel at once).
        assert!(!waits_for_mark("off", "connected"));
        assert!(!waits_for_mark("include", "connected"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_ends_when_the_mark_is_there() {
        let mut calls = 0;
        let start = tokio::time::Instant::now();
        let outcome = wait_for_mark(0x5645_4C41, MARK_WAIT, || {
            calls += 1;
            Ok(if calls < 4 { 0 } else { 0x5645_4C41 })
        })
        .await;
        assert!(matches!(outcome, MarkWait::Marked), "{outcome:?}");
        assert_eq!(calls, 4);
        // 1 + 2 + 4 ms of backoff.
        assert_eq!(start.elapsed(), Duration::from_millis(7));
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_gives_up_after_its_limit_with_few_probes() {
        let mut calls = 0;
        let start = tokio::time::Instant::now();
        let outcome = wait_for_mark(0x5645_4C41, MARK_WAIT, || {
            calls += 1;
            Ok(0)
        })
        .await;
        assert!(matches!(outcome, MarkWait::TimedOut), "{outcome:?}");
        assert_eq!(start.elapsed(), MARK_WAIT);
        // Backoff up to 50 ms: about 45 probes in 2 s, not thousands.
        assert!(calls < 60, "{calls}");
        // A mark that is not the split mark does not count.
        let outcome = wait_for_mark(0x5645_4C41, MARK_WAIT, || Ok(7)).await;
        assert!(matches!(outcome, MarkWait::TimedOut));
    }

    #[tokio::test(start_paused = true)]
    async fn a_probe_that_fails_ends_the_wait() {
        let outcome = wait_for_mark(0x5645_4C41, MARK_WAIT, || {
            Err(std::io::Error::from(ErrorKind::PermissionDenied))
        })
        .await;
        assert!(matches!(outcome, MarkWait::Failed(_)), "{outcome:?}");
    }
}
