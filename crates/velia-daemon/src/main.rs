//! `velia-daemon`: Velia's user service on the session bus.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::signal::unix::{Signal, SignalKind, signal};
use velia_api::{ApiClient, ClientIdentity};
use velia_daemon::{
    BoxFuture, Config, DaemonBuilder, LazyStore, RESTORE_LIMIT, SecretServiceStore, ServeError,
    SessionStore, StoreError, SystemGuiLauncher, SystemLauncher, VERSION, init_logging, serve,
};
use velia_net::NetworkManagerTunnel;
use velia_net::events::SystemBusEvents;

/// Longest wait at stop. A token refresh caught by the stop may take 65 s:
/// 5 s to fail the connection, 15 s to find the alternative route, then up to
/// three attempts of 15 s; the store then gets 10 s to connect, for at most
/// 5 s, and save the new tokens. Waits of `Retry-After` between attempts are
/// left out: the API renewed nothing then. `velia-daemon.service` gives the
/// stop 90 s (`TimeoutStopSec`), 15 s more than this.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(75);

fn main() -> ExitCode {
    let mapped = keep_large_allocations_mapped();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("velia-daemon: cannot start the runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    init_logging();
    if !mapped {
        tracing::warn!("cannot set the allocator's mmap threshold");
    }
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(e) => {
            tracing::error!("{e}");
            return ExitCode::FAILURE;
        }
    };
    // Reads /etc/os-release here, outside the runtime's threads.
    let identity = ClientIdentity::from_os_release(VERSION);
    runtime.block_on(run(config, identity))
}

async fn run(config: Config, identity: ClientIdentity) -> ExitCode {
    // Before the name is taken, so that a stop request is never missed.
    let (mut terminate, mut interrupt) = match stop_signals() {
        Ok(signals) => signals,
        Err(e) => {
            tracing::error!("cannot watch SIGTERM and SIGINT: {e}");
            return ExitCode::FAILURE;
        }
    };
    let api = match api_client(&config, identity) {
        Ok(api) => api,
        Err(e) => {
            tracing::error!("cannot set up the API client: {e}");
            return ExitCode::FAILURE;
        }
    };
    let conn = match zbus::Connection::session().await {
        Ok(conn) => conn,
        Err(e) => {
            tracing::error!("cannot connect to the session bus: {e}");
            return ExitCode::FAILURE;
        }
    };
    // The owner the profiles carry in `connection.permissions`.
    let owner = config.login_name.clone();
    // The Secret Service and the user service manager share the daemon's
    // connection: one bus connection.
    let mut builder = DaemonBuilder::new(config, api)
        .store(session_store(conn.clone()))
        .launcher(Arc::new(SystemLauncher::new(conn.clone())))
        .gui(Arc::new(SystemGuiLauncher::new(conn.clone())));
    match NetworkManagerTunnel::system(owner).await {
        Ok(tunnel) => builder = builder.tunnel(Arc::new(tunnel)),
        Err(e) => tracing::warn!("no tunnels: cannot reach NetworkManager ({e})"),
    }
    match SystemBusEvents::system().await {
        Ok(events) => builder = builder.events(Arc::new(events)),
        Err(e) => tracing::warn!("no sleep and network events: cannot reach the system bus ({e})"),
    }
    let daemon = builder.build();
    match serve(&conn, daemon.clone()).await {
        Ok(()) => tracing::info!("velia-daemon {VERSION} ready"),
        Err(ServeError::AlreadyRunning) => {
            eprintln!("velia-daemon is already running");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            tracing::error!("cannot serve on the session bus: {e}");
            return ExitCode::FAILURE;
        }
    }

    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    // The tunnel stays up: the next start takes it over.
    tracing::info!("stopping");
    if !daemon.shutdown(SHUTDOWN_WAIT).await {
        tracing::warn!(
            "the token refresh or the session store did not finish within {} s",
            SHUTDOWN_WAIT.as_secs()
        );
    }
    ExitCode::SUCCESS
}

/// Keeps glibc's mmap threshold at its default, 128 KiB. glibc raises it to
/// the size of the largest mapped block freed: after the first 5 MB server
/// list body, the next bodies and the list's large vectors came from the
/// heap arenas, which then kept the high-water mark of every refresh (12 MB
/// of free heap, PSS above the 30 MB budget). Mapped blocks go back to
/// the system when freed. A fixed threshold also fixes the trim threshold.
#[cfg(target_env = "gnu")]
fn keep_large_allocations_mapped() -> bool {
    // SAFETY: `mallopt` only sets a parameter of glibc's allocator, and is
    // called before any other thread exists.
    unsafe { libc::mallopt(libc::M_MMAP_THRESHOLD, 128 * 1024) == 1 }
}

/// Other C libraries, such as musl, have no such threshold to set.
#[cfg(not(target_env = "gnu"))]
fn keep_large_allocations_mapped() -> bool {
    true
}

/// The Secret Service on the session bus, reached when the session needs it,
/// so that one that starts after the daemon still serves it.
fn session_store(conn: zbus::Connection) -> Arc<dyn SessionStore> {
    let connect = move || -> BoxFuture<'static, Result<Arc<dyn SessionStore>, StoreError>> {
        let conn = conn.clone();
        Box::pin(async move {
            let store = SecretServiceStore::connect(Some(conn)).await?;
            Ok(Arc::new(store) as Arc<dyn SessionStore>)
        })
    };
    Arc::new(LazyStore::new(Arc::new(connect), RESTORE_LIMIT))
}

fn stop_signals() -> std::io::Result<(Signal, Signal)> {
    Ok((
        signal(SignalKind::terminate())?,
        signal(SignalKind::interrupt())?,
    ))
}

/// The pinned production client; in builds with the `insecure-test-transport`
/// feature, the test client when `VELIA_API_URL` names another API, asking
/// `VELIA_DOH_URL` for the alternative route when it is set.
fn api_client(config: &Config, identity: ClientIdentity) -> Result<ApiClient, velia_api::Error> {
    #[cfg(feature = "insecure-test-transport")]
    if config.api_base_url != velia_api::PROTON_VPN_API {
        tracing::warn!("test build: using the API at {}", config.api_base_url);
        let client = ApiClient::new_insecure_for_tests(&config.api_base_url, identity);
        if let Some(url) = &config.doh_url {
            tracing::warn!("test build: the alternative route asks {url}");
            client.set_doh_endpoints_for_tests(vec![url.clone()]);
        }
        return Ok(client);
    }
    #[cfg(feature = "insecure-test-transport")]
    if config.doh_url.is_some() {
        tracing::warn!("test build: VELIA_DOH_URL is ignored without VELIA_API_URL");
    }
    ApiClient::new(&config.api_base_url, identity)
}
