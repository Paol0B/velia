//! `velia-helper`: the privileged service of Velia. Without arguments it
//! serves `io.github.paol0b.Velia.Helper1` on the system bus until it is idle or
//! stopped; `--boot` puts the saved advanced kill switch in place before the
//! network; `--recover` (root) removes everything of Velia; `--version`
//! prints the version.
#![deny(unsafe_code)]

/// A line on standard output. A write error is ignored: a closed terminal
/// or pipe must never stop `--recover` halfway; `println!` would
/// panic.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

/// The same on standard error.
macro_rules! say_err {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($arg)*);
    }};
}

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

use velia_helper::authority::PolkitAuthority;
use velia_helper::caller::BusCallers;
use velia_helper::kernel::LiveKernel;
use velia_helper::modes::{
    BOOT_FAILED_FLAG, Booted, LOCK_DIR, LOCK_WAIT, MaskState, Masked, Mode, SERVICE_STARTED,
    UNMASK_HINT, boot, check_user, make_lock_dir, mark_service_started, recover,
    service_ran_this_boot, service_stopped, service_uid, stop_service, take_lock,
};
use velia_helper::service::{ExitGuard, Helper, IDLE_EXIT, Options, serve};
use velia_helper::store::{FileStore, STATE_DIR};

fn main() -> ExitCode {
    // `args_os`: an argument that is not UTF-8 is refused, not a panic.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mode = match args.as_slice() {
        [] => Mode::Serve,
        [flag] if flag == "--version" => {
            say!("velia-helper {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [flag] if flag == "--boot" => Mode::Boot,
        [flag] if flag == "--recover" => Mode::Recover,
        _ => {
            say_err!("usage: velia-helper [--version | --boot | --recover]");
            return ExitCode::from(2);
        }
    };
    if let Err(text) = check_user(mode, rustix::process::geteuid().is_root()) {
        say_err!("{text}");
        return ExitCode::FAILURE;
    }
    match mode {
        Mode::Serve => run_service(),
        Mode::Boot => run_boot(),
        Mode::Recover => run_recover(),
    }
}

/// The lock shared with the other modes, for the service and `--boot`:
/// their own runtime directory. One line and `None` when it cannot be had.
fn lock() -> Option<std::os::fd::OwnedFd> {
    let me = rustix::process::geteuid().as_raw();
    match take_lock(Path::new(LOCK_DIR), &[me], LOCK_WAIT) {
        Ok(fd) => Some(fd),
        Err(e) => {
            say_err!("velia-helper: cannot take the lock {LOCK_DIR}: {e}");
            None
        }
    }
}

/// The locked kernel functions spawn tasks: every mode runs in a runtime.
fn runtime() -> Option<tokio::runtime::Runtime> {
    match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => Some(rt),
        Err(e) => {
            say_err!("velia-helper: cannot start the runtime: {e}");
            None
        }
    }
}

fn run_boot() -> ExitCode {
    // Before the lock: a running service holds it, and waiting for it
    // would fail the unit.
    if service_ran_this_boot(Path::new(SERVICE_STARTED)) {
        say!("{}", Booted::ServiceRan.line());
        return ExitCode::SUCCESS;
    }
    let Some(_lock) = lock() else {
        return ExitCode::FAILURE;
    };
    let Some(rt) = runtime() else {
        return ExitCode::FAILURE;
    };
    match rt.block_on(boot(
        &LiveKernel,
        Path::new(STATE_DIR),
        Path::new(SERVICE_STARTED),
    )) {
        Ok(done) => {
            say!("{}", done.line());
            ExitCode::SUCCESS
        }
        Err(line) => {
            say_err!("{line}");
            ExitCode::FAILURE
        }
    }
}

/// A failed `--recover`: the line, the manual unmask, exit 1.
fn recover_failed(line: &str) -> ExitCode {
    say!("{line}");
    say!("velia-helper: {UNMASK_HINT}");
    ExitCode::FAILURE
}

fn run_recover() -> ExitCode {
    let Some(rt) = runtime() else {
        return recover_failed("velia-helper: recovery incomplete");
    };
    // SIGINT, SIGTERM and SIGHUP are caught (and ignored) from here to the
    // end: an interrupted recovery would leave the service masked.
    // tokio keeps a handler, once registered, for the life of the process.
    let _signals: Vec<_> = {
        let _context = rt.enter();
        use tokio::signal::unix::{SignalKind, signal};
        [
            SignalKind::interrupt(),
            SignalKind::terminate(),
            SignalKind::hangup(),
        ]
        .into_iter()
        .filter_map(|kind| signal(kind).ok())
        .collect()
    };
    // Masked first, so that no D-Bus activation starts the service again
    // while the kernel is cleaned; unmasked when this returns, if the mask
    // is ours.
    let mut masked = Masked::new();
    match masked.state() {
        MaskState::Added => {}
        MaskState::AlreadyMasked => {
            say!("velia-helper: velia-helper.service was masked already: left masked");
        }
        MaskState::Failed => {
            say!("velia-helper: velia-helper.service could not be masked for the recovery");
        }
    }
    if let Some(line) = stop_service() {
        say!("{line}");
    }
    // The lock: the service's runtime directory, owned by root (made here
    // when missing, 0700) or by velia-helper, open to nobody else. Nothing
    // in it is created or followed.
    let owners: Vec<u32> = std::iter::once(0).chain(service_uid()).collect();
    let dir = Path::new(LOCK_DIR);
    let (_lock, untrusted) =
        match make_lock_dir(dir).and_then(|()| take_lock(dir, &owners, LOCK_WAIT)) {
            Ok(fd) => (Some(fd), None),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return recover_failed(&format!(
                    "velia-helper: cannot take the lock {LOCK_DIR}: {e}"
                ));
            }
            Err(e) => (
                None,
                Some(format!(
                    "velia-helper: the lock {LOCK_DIR} cannot be used: {e}"
                )),
            ),
        };
    // Without the lock the cleanup runs only when no service can write
    // alongside: masked, and no main process.
    if let Some(line) = &untrusted
        && !(masked.effective() && service_stopped())
    {
        say!("{line}");
        return recover_failed(
            "velia-helper: nothing was removed: without the lock the service must be masked and stopped",
        );
    }
    let done = rt.block_on(recover(
        &LiveKernel,
        Path::new(STATE_DIR),
        Path::new(BOOT_FAILED_FLAG),
    ));
    for line in &done.lines {
        say!("{line}");
    }
    if let Some(line) = &untrusted {
        say!("{line}");
    }
    // The mask goes explicitly, and its failure is a failure of the
    // recovery.
    let unmasked = masked.finish();
    if !unmasked {
        say!("velia-helper: velia-helper.service could not be unmasked");
    }
    if done.failed || untrusted.is_some() || !unmasked {
        recover_failed("velia-helper: recovery incomplete")
    } else {
        announce_recovery(&rt);
        say!("velia-helper: recovery done");
        ExitCode::SUCCESS
    }
}

/// The hint of a finished recovery on the system bus:
/// the daemons read `State` again, so that none shows a block that
/// is gone. Within 2 s; a failure is one line, and the recovery stands.
fn announce_recovery(rt: &tokio::runtime::Runtime) {
    // The timer is made inside the runtime: `timeout` needs its reactor.
    let sent = rt.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let connection = zbus::connection::Builder::address(SYSTEM_BUS)
                .build()
                .await?;
            connection
                .emit_signal(
                    None::<&str>,
                    velia_dbus::helper::OBJECT_PATH,
                    velia_dbus::helper::RECOVERY_INTERFACE,
                    velia_dbus::helper::RECOVERED,
                    &(),
                )
                .await
        })
        .await
    });
    match sent {
        Ok(Ok(())) => {}
        Ok(Err(e)) => say!(
            "velia-helper: the daemons could not be told ({e}): `velia-cli status` may show the \
             old state until the daemon restarts"
        ),
        Err(_) => say!(
            "velia-helper: the daemons could not be told in time: `velia-cli status` may show \
             the old state until the daemon restarts"
        ),
    }
}

/// Logs go to stderr, which systemd sends to the journal; info and above.
fn init_logging() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .init();
}

fn run_service() -> ExitCode {
    init_logging();
    // Held for the whole life of the process: `--boot` and `--recover`
    // never write alongside it.
    let Some(lock) = lock() else {
        return ExitCode::FAILURE;
    };
    let fresh_boot = !service_ran_this_boot(Path::new(SERVICE_STARTED));
    if let Err(e) = mark_service_started(Path::new(SERVICE_STARTED)) {
        tracing::warn!("cannot write {SERVICE_STARTED}: {e}");
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!("cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = match runtime.block_on(service(fresh_boot)) {
        Ok(guard) => {
            // The guard keeps every kernel write from starting until the
            // runtime, its tasks and the bus connection are gone.
            drop(runtime);
            drop(guard);
            ExitCode::SUCCESS
        }
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    };
    drop(lock);
    code
}

/// Completes on SIGTERM (systemd's stop) or SIGINT.
async fn stop_requested() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// The system bus, by its fixed path: never from the environment
/// (`DBUS_SYSTEM_BUS_ADDRESS`), which would choose who answers for the
/// callers' credentials and for polkit.
const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";

async fn service(fresh_boot: bool) -> Result<ExitGuard, String> {
    let connection = zbus::connection::Builder::address(SYSTEM_BUS)
        .build()
        .await
        .map_err(|e| format!("system bus: {e}"))?;
    let helper = Helper::start(
        LiveKernel,
        PolkitAuthority::new(&connection),
        BusCallers::new(&connection),
        Options {
            store: std::sync::Arc::new(FileStore::new(STATE_DIR)),
            fresh_boot,
            ..Options::default()
        },
    )
    .await;
    let guard = serve(&connection, helper, IDLE_EXIT, stop_requested())
        .await
        .map_err(|e| e.to_string())?;
    tracing::info!("exiting");
    Ok(guard)
}
