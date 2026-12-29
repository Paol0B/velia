//! `velia-daemon`: the user service that holds Velia's session and state and
//! offers them on the session bus through the `Daemon1` interface of
//! `velia-dbus`.
//!
//! The daemon runs on a multi-thread tokio runtime and never blocks its
//! threads: no `std` I/O, no `block_on`, no `std::sync::Mutex` held across an
//! `.await`. Heavy work goes to `spawn_blocking`. The service keeps answering
//! on D-Bus while the Secret Service, the API or NetworkManager do not.
//!
//! # The API client
//!
//! [`Daemon::api`] is shared by every task. Once a velia-api request is sent,
//! its future must run to completion: never put it under `select!`, a
//! timeout or any other cancellation. A `POST /auth/refresh` dropped in
//! flight loses the rotated refresh token, and the user has to log in again.
//! Work that may be cancelled runs the request in a task of its own and only
//! stops waiting for it.

mod agent;
mod auto_connect;
mod autostart;
mod cache;
mod certificate;
mod change_server;
mod clock;
mod config;
mod connection;
mod countries;
mod events;
mod features;
mod gui;
mod health;
#[doc(hidden)]
pub mod i18n;
mod interface;
mod launch;
mod logging;
mod notify;
mod profiles;
mod protection;
mod protocol;
mod recents;
mod servers;
mod session;
mod settings;
mod state;
mod store;
mod tray;
mod variant;
mod wifi;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio_util::sync::CancellationToken;
use velia_api::ApiClient;
use velia_api::keys::VpnKeys;
use velia_api::vpn::VpnCertificate;
use velia_core::profiles::{Profile, default_profiles};
use velia_core::settings::{Overrides, Settings};
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_dbus::DaemonError;
use velia_net::Tunnel;
use velia_net::events::SystemEvents;
use zbus::OwnedVariant;
use zbus::fdo::{RequestNameFlags, RequestNameReply};
use zbus::object_server::SignalEmitter;

use crate::interface::DaemonInterface;
use crate::session::Session;

pub use clock::{Clock, SystemClock};
pub use config::{AgentEndpoints, Config, HelperBus, Intervals, IsoCodes};
pub use countries::country_name;
pub use features::{agent_features, certificate_features};
pub use gui::{GuiLauncher, GuiMode, NoGuiLauncher, SystemGuiLauncher};
pub use i18n::{catalog_for, init as init_catalog};
pub use launch::{Launcher, NoLauncher, SystemLauncher};
pub use logging::{LogTarget, init_logging, log_target};
pub use protection::{Applied, Helper, HelperPolicy, SystemHelper};
pub use protocol::{TcpProbe, TunnelProbe};
pub use servers::CatalogView;
pub use session::{AccountInfo, RESTORE_LIMIT};
pub use state::{ConnectionDetails, DaemonState, StateHandle, UserLocation, WifiShown};
pub use store::{
    BoxFuture, LazyStore, NoStore, SECRET_ATTRIBUTES, SECRET_LABEL, SecretServiceStore,
    SessionStore, StoreError, StoredSession,
};
pub use tray::TrayLook;

/// Version of `velia-daemon`, the `Version` property.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// `serve` pings its own object server, and again after 50 ms, then twice as
/// long each time up to 1 s, while the earlier pings stay pending, for at most
/// 10 s.
const READY_RETRY_FIRST: Duration = Duration::from_millis(50);
const READY_RETRY_LAST: Duration = Duration::from_secs(1);
const READY_WAIT: Duration = Duration::from_secs(10);

pub struct Daemon {
    pub state: StateHandle,
    pub config: Config,
    /// Never cancel a request once sent: see the crate documentation.
    pub api: Arc<ApiClient>,
    session: Session,
    servers: servers::Servers,
    connection: connection::Connection,
    settings_store: settings::SettingsStore,
    certificates: certificate::Cache,
    clock: Arc<dyn Clock>,
    /// Counts the wake-ups of the system.
    wake_ups: watch::Sender<u64>,
    /// Whether NetworkManager has a network, as its last `NetworkUp` or
    /// `NetworkDown` said; `true` until one does.
    network: watch::Sender<bool>,
    events: Option<Arc<dyn SystemEvents>>,
    /// Tells whether a tunnel carries traffic.
    probe: Arc<dyn TunnelProbe>,
    /// Opens what a profile asks for once connected.
    launcher: Arc<dyn Launcher>,
    /// Starts and reaches the graphical app.
    gui: Arc<dyn GuiLauncher>,
    /// `velia-helper` and what the daemon gave it.
    protection: protection::Protection,
    /// Held by every change of the recent connections (see `recents`).
    recents: tokio::sync::Mutex<()>,
    /// The bus of NetworkManager for the Wi-Fi when a test gives one; the
    /// system bus otherwise.
    wifi_bus: Option<zbus::Connection>,
    /// The Wi-Fi network seen last, and the one where the user disconnected
    /// by hand until another network shows. Never logged.
    wifi_memory: std::sync::Mutex<wifi::Memory>,
}

impl Daemon {
    /// `true` while `SessionState` is `logged-in`. Work that needs the
    /// session follows it, and stops when it turns `false`.
    pub fn logged_in(&self) -> watch::Receiver<bool> {
        self.session.logged_in()
    }

    /// The plan of the account, read after every login and restore; `None`
    /// until then and while logged out.
    pub fn account(&self) -> watch::Receiver<Option<AccountInfo>> {
        self.session.account()
    }

    /// The VPN key pair of the session, while logged in.
    pub fn vpn_keys(&self) -> Option<Arc<VpnKeys>> {
        self.session.vpn_keys()
    }

    /// The settings as saved in `settings.toml`, profiles included; it
    /// changes once a change is written. The defaults until `serve` read the
    /// file.
    pub fn settings(&self) -> watch::Receiver<Arc<Settings>> {
        self.settings_store.subscribe()
    }

    /// The saved settings, as [`Daemon::settings`], but marked changed only
    /// when a key that applies at once changed: `KillSwitch`,
    /// `AllowLan`, `SplitTunneling` or one of the four split lists. Such a
    /// change is never pending: the protection follows it while connected,
    /// without a reconnection.
    pub fn protection_settings(&self) -> watch::Receiver<Arc<Settings>> {
        self.settings_store.subscribe_protection()
    }

    /// The connection profiles: the saved list, or the defaults while none
    /// was saved.
    pub fn profiles(&self) -> Vec<Profile> {
        self.settings_store
            .current()
            .profiles
            .clone()
            .unwrap_or_else(default_profiles)
    }

    /// Whether Proton's `protun` plugin is installed in one of
    /// `Config::vpn_plugin_dirs`, read now in `spawn_blocking`; the
    /// `StealthAvailable` property shows the answer.
    pub async fn stealth_available(&self) -> bool {
        let dirs = self.config.vpn_plugin_dirs.clone();
        let available =
            tokio::task::spawn_blocking(move || velia_net::protun_plugin_installed(&dirs))
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!("cannot look for the protun plugin: {e}");
                    false
                });
        self.state
            .update(|state| state.stealth_available = available)
            .await;
        available
    }

    /// Called when an API request ends with `velia_api::Error::SessionExpired`:
    /// `SessionState` becomes `logged-out`, the store forgets the session and
    /// `LastError` is `session-expired`. Without effect unless logged in.
    pub async fn session_expired(&self) {
        session::session_expired(self).await;
    }

    /// Unix time in seconds. Every calendar time the daemon reads comes from
    /// here.
    pub(crate) fn now(&self) -> i64 {
        self.clock.unix_now()
    }

    /// Changes at every wake-up of the system, after which a calendar time
    /// may have jumped ahead.
    pub(crate) fn wake_ups(&self) -> watch::Receiver<u64> {
        self.wake_ups.subscribe()
    }

    /// Whether NetworkManager has a network, as the system events say.
    pub(crate) fn network_is_up(&self) -> bool {
        *self.network.borrow()
    }

    /// Changes when the network goes down or comes back.
    pub(crate) fn network_changes(&self) -> watch::Receiver<bool> {
        self.network.subscribe()
    }

    /// Waits until the Unix time `deadline`, worked out again at every
    /// wake-up of the system, as tokio's timer stops while it sleeps.
    /// `false` if `stop` ends the wait first.
    pub(crate) async fn sleep_until_unix(&self, deadline: i64, stop: &CancellationToken) -> bool {
        let mut wake = self.wake_ups(); // Sender::subscribe(): one receiver, made once, before the loop
        loop {
            wake.borrow_and_update(); // marks the current value as seen: only a bump after this line wakes the loop
            let left = deadline.saturating_sub(self.now());
            if left <= 0 {
                return true;
            }
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(left.unsigned_abs())) => {}
                _ = wake.changed() => {}
                () = stop.cancelled() => return false,
            }
        }
    }

    /// Waits for `delay`, counted on the calendar across a sleep of the
    /// system: at a wake-up the rest is worked out again from the Unix time
    /// it ends at, with [`Daemon::sleep_until_unix`]. `false` if `stop`
    /// ends the wait first.
    pub(crate) async fn sleep_for(&self, delay: Duration, stop: &CancellationToken) -> bool {
        let millis = i64::try_from(delay.as_millis()).unwrap_or(i64::MAX);
        let deadline = self.now().saturating_add(millis.saturating_add(999) / 1000);
        let mut wake = self.wake_ups();
        wake.borrow_and_update();
        tokio::select! {
            () = tokio::time::sleep(delay) => true,
            _ = wake.changed() => self.sleep_until_unix(deadline, stop).await,
            () = stop.cancelled() => false,
        }
    }

    /// The certificate of the tunnel: `None` without a tunnel, and for a
    /// tunnel taken over until its certificate is renewed. A renewed
    /// certificate shows here once NetworkManager has its expiry.
    pub fn certificate_changes(&self) -> watch::Receiver<Option<Arc<VpnCertificate>>> {
        self.connection.certificate_changes()
    }

    /// What the profile of the connected tunnel replaces of the settings;
    /// nothing without a tunnel or a profile.
    pub fn connection_overrides(&self) -> Overrides {
        self.connection.overrides()
    }

    /// Renews the certificate of the tunnel of `epoch` now, as when it was
    /// refused: waits for the renewal in flight, or asks for a certificate
    /// unless a try for this tunnel ended in the last 30 s.
    pub(crate) async fn renew_certificate_now(self: &Arc<Self>, epoch: u64) {
        connection::renew_now(self, epoch).await;
    }

    /// Connects again at once with the request the connection keeps, from
    /// `connected` or `reconnecting`, for `reason`, which the log names:
    /// [`Daemon::reconnect_to`] with that request and no server chosen.
    pub(crate) async fn reconnect(
        self: &Arc<Self>,
        reason: &'static str,
    ) -> Result<(), DaemonError> {
        connection::reconnect_to(self, None, reason).await.map(drop)
    }

    /// Connects again at once, from `connected` or `reconnecting`, with
    /// `request`, which the reconnection keeps for every later attempt. The
    /// first attempt goes to `chosen_server`, if any, without a new choice;
    /// when it fails, the reconnection goes on as usual with `request`.
    /// Returns once `ConnectionState` is `reconnecting`, with what tells
    /// whether that first attempt brings up the server it chose and ends
    /// `connected`; a Velia tunnel found running and taken over instead does
    /// not count. `InvalidState` from any other state, and without a
    /// session.
    pub(crate) async fn reconnect_to(
        self: &Arc<Self>,
        request: connection::ConnectRequest,
        chosen_server: Option<String>,
        reason: &'static str,
    ) -> Result<oneshot::Receiver<bool>, DaemonError> {
        connection::reconnect_to(self, Some((request, chosen_server)), reason).await
    }

    /// [`Daemon::reconnect_to`] with the request of a `Connect` target: the
    /// way in for the tests, as the request is not public.
    #[doc(hidden)]
    pub async fn reconnect_to_for_tests(
        self: &Arc<Self>,
        target: HashMap<String, OwnedVariant>,
        chosen_server: Option<String>,
    ) -> Result<oneshot::Receiver<bool>, DaemonError> {
        let request = connection::connect_request(target)?;
        self.reconnect_to(request, chosen_server, "test").await
    }

    /// Holds the lock of the cache files and of the count of "Cambia
    /// server", which the count of a change waits for.
    #[doc(hidden)]
    pub async fn lock_cache_for_tests(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.servers.cache.lock().await
    }

    /// At SIGTERM: waits for a token refresh in flight, then for the store
    /// to save the newest tokens and finish its queue, such as the delete of
    /// a logout just before the stop, and for the forget-session marker of
    /// such a logout to be on disk. Whether everything finished within
    /// `limit`.
    pub async fn shutdown(&self, limit: Duration) -> bool {
        self.session.shutdown(&self.api, limit).await
    }
}

pub struct DaemonBuilder {
    config: Config,
    api: ApiClient,
    store: Arc<dyn SessionStore>,
    tunnel: Option<Arc<dyn Tunnel>>,
    clock: Arc<dyn Clock>,
    events: Option<Arc<dyn SystemEvents>>,
    probe: Arc<dyn TunnelProbe>,
    launcher: Arc<dyn Launcher>,
    gui: Arc<dyn GuiLauncher>,
    helper: Option<Arc<dyn Helper>>,
    wifi_bus: Option<zbus::Connection>,
}

impl DaemonBuilder {
    pub fn new(config: Config, api: ApiClient) -> Self {
        let probe = Arc::new(TcpProbe {
            addr: config.agent.agent,
            interface: config.agent.interface.clone(),
            timeout: protocol::PROBE_TIMEOUT,
        });
        Self {
            config,
            api,
            store: Arc::new(NoStore),
            tunnel: None,
            clock: Arc::new(SystemClock),
            events: None,
            probe,
            launcher: Arc::new(NoLauncher),
            gui: Arc::new(NoGuiLauncher),
            helper: None,
            wifi_bus: None,
        }
    }

    /// The bus whose NetworkManager the Wi-Fi follows when `Config::wifi`
    /// is on. Default: the system bus. Tests give a private bus with a fake
    /// NetworkManager.
    #[doc(hidden)]
    pub fn wifi_bus(mut self, system: zbus::Connection) -> Self {
        self.wifi_bus = Some(system);
        self
    }

    /// The privileged service `velia-helper`. Default: the one
    /// `Config::helper` names, [`SystemHelper`] on the system bus outside
    /// tests.
    pub fn helper(mut self, helper: Arc<dyn Helper>) -> Self {
        self.helper = Some(helper);
        self
    }

    /// Where the session survives a restart. Default: [`NoStore`].
    pub fn store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.store = store;
        self
    }

    /// The tunnels' NetworkManager. Default: none, and every tunnel
    /// operation fails with `NetError::NetworkManagerMissing`.
    pub fn tunnel(mut self, tunnel: Arc<dyn Tunnel>) -> Self {
        self.tunnel = Some(tunnel);
        self
    }

    /// The wall clock. Default: [`SystemClock`].
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sleep, resume and network changes. Default: none, as a system that
    /// never sleeps.
    pub fn events(mut self, events: Arc<dyn SystemEvents>) -> Self {
        self.events = Some(events);
        self
    }

    /// Tells whether a tunnel carries traffic. Default: a [`TcpProbe`] to
    /// the local agent, `Config::agent`'s `agent` through its `interface`, within
    /// 10 s.
    pub fn probe(mut self, probe: Arc<dyn TunnelProbe>) -> Self {
        self.probe = probe;
        self
    }

    /// Opens what a profile asks for once connected. Default:
    /// [`NoLauncher`], which opens nothing.
    pub fn launcher(mut self, launcher: Arc<dyn Launcher>) -> Self {
        self.launcher = launcher;
        self
    }

    /// Starts and reaches the graphical app, for the tray and the
    /// notifications. Default: [`NoGuiLauncher`]. Used only when
    /// `Config::gui` is on.
    pub fn gui(mut self, gui: Arc<dyn GuiLauncher>) -> Self {
        self.gui = gui;
        self
    }

    pub fn build(self) -> Arc<Daemon> {
        let helper = self
            .helper
            .unwrap_or_else(|| protection::helper_of(&self.config.helper));
        let protection = protection::Protection::new(helper, &self.config.state_dir);
        let gui: Arc<dyn GuiLauncher> = if self.config.gui {
            self.gui
        } else {
            Arc::new(NoGuiLauncher)
        };
        Arc::new(Daemon {
            state: StateHandle::new(),
            settings_store: settings::SettingsStore::new(&self.config.config_dir),
            config: self.config,
            api: Arc::new(self.api),
            session: Session::new(self.store),
            servers: servers::Servers::new(),
            connection: connection::Connection::new(self.tunnel),
            certificates: certificate::Cache::default(),
            clock: self.clock,
            wake_ups: watch::Sender::new(0),
            network: watch::Sender::new(true),
            events: self.events,
            probe: self.probe,
            launcher: self.launcher,
            gui,
            protection,
            recents: tokio::sync::Mutex::new(()),
            wifi_bus: self.wifi_bus,
            wifi_memory: std::sync::Mutex::new(wifi::Memory::default()),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("another process owns {DAEMON_BUS_NAME}")]
    AlreadyRunning,
    #[error("D-Bus: {0}")]
    DBus(#[from] zbus::Error),
}

/// Serves the object at DAEMON_OBJECT_PATH, reads `settings.toml` and looks
/// for the `protun` plugin, begins the restore of the saved session, requests
/// DAEMON_BUS_NAME with DoNotQueue once the object answers method calls, then
/// starts the background work, among it the system events, the take-over
/// of a running Velia tunnel and the protection of `velia-helper`. With the
/// kill switch on or `engaged.json` there, the work that talks to the API
/// starts once the first `Apply` answered.
pub async fn serve(conn: &zbus::Connection, daemon: Arc<Daemon>) -> Result<(), ServeError> {
    let emitter = SignalEmitter::new(conn, DAEMON_OBJECT_PATH)?.into_owned();
    if daemon.config.catalog {
        i18n::init(i18n::catalog_for(&daemon.config));
    }
    // Before the object answers, so that no change is written over a file
    // not read yet, and before the restore, which may take the alternative
    // route to the API only if the settings allow it.
    settings::load(&daemon).await;
    recents::load(&daemon).await;
    let server = conn.object_server();
    let interface = DaemonInterface::new(daemon.clone());
    if server.at(DAEMON_OBJECT_PATH, interface).await?.is_some() {
        // This connection already serves a daemon.
        return Err(ServeError::AlreadyRunning);
    }
    if !daemon.stealth_available().await {
        tracing::info!("Stealth is not available: Proton's protun plugin is not installed");
    }
    // Before the name is taken, so that clients see `restoring` from the start.
    let restore = session::begin_restore(&daemon).await;

    let failure = match object_server_ready(conn).await {
        Ok(()) => match conn
            .request_name_with_flags(DAEMON_BUS_NAME, RequestNameFlags::DO_NOT_QUEUE)
            .await
        {
            Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => None,
            Ok(_) | Err(zbus::Error::NameTaken) => Some(ServeError::AlreadyRunning),
            Err(e) => Some(ServeError::DBus(e)),
        },
        Err(e) => Some(e),
    };
    if let Some(failure) = failure {
        // Best effort: the object is useless without the name.
        let _ = server
            .remove::<DaemonInterface, _>(DAEMON_OBJECT_PATH)
            .await;
        return Err(failure);
    }

    daemon.state.attach(emitter);
    // Under an active kill switch, or with an engaged connection to
    // resume, nothing in the background talks to the API before the first
    // `Apply` renews the daemon's API exception.
    let wait = protection::must_wait(&daemon).await;
    if wait {
        events::start(&daemon);
        connection::start(&daemon);
        protection::start(&daemon);
        let daemon = Arc::clone(&daemon);
        tokio::spawn(async move {
            protection::started(&daemon).await;
            session::start(&daemon, restore);
            servers::start(&daemon);
            change_server::start(&daemon);
        });
    } else {
        protection::mark_started(&daemon);
        session::start(&daemon, restore);
        events::start(&daemon);
        // Before the server list: the location waits for the take-over.
        connection::start(&daemon);
        protection::start(&daemon);
        servers::start(&daemon);
        change_server::start(&daemon);
    }
    // After the state is attached: the tray and the notifications follow
    // its changes.
    if daemon.config.tray {
        tray::start(conn, &daemon).await;
    }
    if daemon.config.notifications {
        notify::start(conn, &daemon).await;
    }
    if daemon.config.wifi {
        wifi::start(&daemon);
    }
    if daemon.config.autostart {
        autostart::start(&daemon);
        auto_connect::start(&daemon);
    }
    Ok(())
}

/// Returns once the object server of `conn` answers method calls.
///
/// zbus reads method calls for the object server in a task that it spawns on
/// the first `Connection::object_server`, and drops every call that reaches
/// the connection before that task listens. Taken earlier, the name lets in a
/// call that is lost, and its caller waits forever: the call that D-Bus
/// activation queued for the daemon arrives as soon as the name is taken. A
/// `Peer.Ping` to this connection gets an answer only once that task listens.
async fn object_server_ready(conn: &zbus::Connection) -> Result<(), ServeError> {
    // Only a bus connection has a name to take.
    let Some(me) = conn.unique_name().cloned() else {
        return Ok(());
    };
    let deadline = tokio::time::Instant::now() + READY_WAIT;
    let mut wait = READY_RETRY_FIRST;
    // A ping that arrived before the task listened is lost, and a slow answer
    // still counts: every ping stays pending until one is answered.
    let mut pings = tokio::task::JoinSet::new();
    loop {
        pings.spawn(ping(conn.clone(), me.clone()));
        let next = (tokio::time::Instant::now() + wait).min(deadline);
        tokio::select! {
            answered = pings.join_next() => {
                return match answered {
                    Some(Ok(Ok(()))) => Ok(()),
                    Some(Ok(Err(e))) => Err(ServeError::DBus(e)),
                    Some(Err(e)) => Err(ServeError::DBus(zbus::Error::Failure(format!(
                        "the ping of the object server failed: {e}"
                    )))),
                    None => unreachable!("a ping was just spawned"),
                };
            }
            () = tokio::time::sleep_until(next) => {}
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(ServeError::DBus(zbus::Error::Failure(format!(
                "the object server did not answer within {} s",
                READY_WAIT.as_secs()
            ))));
        }
        wait = (wait * 2).min(READY_RETRY_LAST);
    }
}

/// `Peer.Ping` to the object server of `conn`, whose unique name is `me`.
async fn ping(conn: zbus::Connection, me: zbus::names::OwnedUniqueName) -> zbus::Result<()> {
    conn.call_method(
        Some(me.as_str()),
        DAEMON_OBJECT_PATH,
        Some("org.freedesktop.DBus.Peer"),
        "Ping",
        &(),
    )
    .await
    .map(|_| ())
}
