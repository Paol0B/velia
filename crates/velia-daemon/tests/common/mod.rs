//! Helpers shared by the daemon tests: a daemon on a private bus against the
//! fake Proton API, session stores, and waits on asynchronous state.
//!
//! Every test binary uses only part of this file.
#![allow(dead_code)]

pub mod fake_desktop;
pub mod fake_events;
pub mod fake_helper;
pub mod fake_tunnel;
pub mod held_back;

use std::collections::HashMap;
use std::fmt::Debug;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use tempfile::TempDir;
use tokio::sync::{Semaphore, watch};
use velia_api::keys::VpnKeys;
use velia_api::{ApiClient, ClientIdentity, auth};
use velia_core::profiles::ConnectAndGo;
use velia_core::{DAEMON_BUS_NAME, DAEMON_INTERFACE, DAEMON_OBJECT_PATH};
use velia_daemon::{
    BoxFuture, Clock, Config, Daemon, DaemonBuilder, GuiLauncher, Launcher, SessionStore,
    StoreError, StoredSession, TunnelProbe, serve,
};
use velia_dbus::{Daemon1Proxy, DaemonError};
use velia_net::Tunnel;
use velia_net::events::SystemEvents;
use velia_testkit::{EventLog, FakeAgent, FakeHelper, FakeProton, PrivateBus};
use zbus::names::InterfaceName;
use zbus::proxy::CacheProperties;
use zbus::{OwnedVariant, Variant};
use zeroize::Zeroizing;

/// The account of the default `FakeConfig`.
pub const USERNAME: &str = "velia-test";
pub const PASSWORD: &str = "correct horse battery staple";
pub const TOTP: &str = "918273";

/// How long a test waits for asynchronous state.
pub const WAIT: Duration = Duration::from_secs(5);

/// A `Login` or `SubmitTotp` reply.
pub type Reply = (String, HashMap<String, OwnedVariant>);

/// A daemon served on a private bus, with a client proxy that reads every
/// property from the daemon instead of a cache.
pub struct TestDaemon {
    pub proxy: Daemon1Proxy<'static>,
    pub daemon: Arc<Daemon>,
    /// The connection the daemon serves on.
    pub service: zbus::Connection,
    pub bus: PrivateBus,
    /// The privileged service in memory, the given one or one of its own.
    pub helper: Arc<FakeHelper>,
    _dir: TempDir,
}

pub struct TestDaemonBuilder {
    config: Config,
    store: Option<Arc<dyn SessionStore>>,
    tunnel: Option<Arc<dyn Tunnel>>,
    clock: Option<Arc<dyn Clock>>,
    events: Option<Arc<dyn SystemEvents>>,
    probe: Option<Arc<dyn TunnelProbe>>,
    launcher: Option<Arc<dyn Launcher>>,
    gui: Option<Arc<dyn GuiLauncher>>,
    bus: Option<PrivateBus>,
    helper: Option<Arc<FakeHelper>>,
    wifi: Option<zbus::Connection>,
    dir: TempDir,
}

impl TestDaemon {
    /// A daemon against `fake`, with no session store, every directory under
    /// a temporary one and the default intervals.
    #[expect(
        clippy::new_ret_no_self,
        reason = "the plan names the entry point `TestDaemon::new(&fake)…start()`"
    )]
    pub fn new(fake: &FakeProton) -> TestDaemonBuilder {
        let dir = TempDir::new().expect("temporary directory");
        TestDaemonBuilder {
            config: Config {
                api_base_url: fake.uri(),
                ..Config::for_tests(dir.path())
            },
            store: None,
            tunnel: None,
            clock: None,
            events: None,
            probe: None,
            launcher: None,
            gui: None,
            bus: None,
            helper: None,
            wifi: None,
            dir,
        }
    }
}

impl TestDaemonBuilder {
    pub fn store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.store = Some(store);
        self
    }

    /// The tunnel in place of NetworkManager. Default: none, as without
    /// NetworkManager.
    pub fn tunnel(mut self, tunnel: Arc<dyn Tunnel>) -> Self {
        self.tunnel = Some(tunnel);
        self
    }

    /// The wall clock. Default: the system's.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// The sleep and network events. Default: none.
    pub fn events(mut self, events: Arc<dyn SystemEvents>) -> Self {
        self.events = Some(events);
        self
    }

    /// The probe of the tunnel. Default: a [`FakeProbe`] that passes, so
    /// that no test probes 10.2.0.1.
    pub fn probe(mut self, probe: Arc<dyn TunnelProbe>) -> Self {
        self.probe = Some(probe);
        self
    }

    /// What opens "connect and go" targets. Default: a [`FakeLauncher`] that
    /// works, so that no test opens a program.
    pub fn launcher(mut self, launcher: Arc<dyn Launcher>) -> Self {
        self.launcher = Some(launcher);
        self
    }

    /// What starts and reaches the graphical app. Default: none, and the
    /// configuration's `gui` stays off unless a test turns it on.
    pub fn gui(mut self, gui: Arc<dyn GuiLauncher>) -> Self {
        self.gui = Some(gui);
        self
    }

    /// A private bus that already runs fakes, in place of a new one.
    pub fn bus(mut self, bus: PrivateBus) -> Self {
        self.bus = Some(bus);
        self
    }

    /// The fake agent and its NAT-PMP gateway in place of the server's, its
    /// CA among the roots. Default: both at a closed port of 127.0.0.1, so
    /// that no test reaches 10.2.0.1.
    pub fn agent(mut self, agent: &FakeAgent) -> Self {
        self.config.agent.agent = agent.agent_addr();
        self.config.agent.nat_pmp = agent.nat_pmp_addr();
        self.config.agent.roots =
            velia_agent::AgentRoots::with_test_root(&agent.ca_pem()).expect("the fake agent's CA");
        self
    }

    /// `velia-helper` in memory. Default: a `FakeHelper` with a log of its
    /// own, never the system's service.
    pub fn helper(mut self, helper: Arc<FakeHelper>) -> Self {
        self.helper = Some(helper);
        self
    }

    /// Follows the Wi-Fi of the NetworkManager on `system`, a connection to
    /// a private bus with a fake NetworkManager, and turns `Config::wifi` on.
    pub fn wifi(mut self, system: zbus::Connection) -> Self {
        self.config.wifi = true;
        self.wifi = Some(system);
        self
    }

    /// Writes `text` as `name` in the configured `state_dir`, as an earlier
    /// run of the daemon would have.
    pub fn state_file(self, name: &str, text: &str) -> Self {
        let dir = &self.config.state_dir;
        std::fs::create_dir_all(dir).expect("create the state folder");
        std::fs::write(dir.join(name), text).expect("write the state file");
        self
    }

    /// Changes the configuration: intervals, `cache_dir`, `state_dir`, the API
    /// URL.
    pub fn config(mut self, change: impl FnOnce(&mut Config)) -> Self {
        change(&mut self.config);
        self
    }

    /// Writes `text` as `settings.toml` in the configured `config_dir`, as
    /// the user would before the daemon starts.
    pub fn settings_file(self, text: &str) -> Self {
        let dir = &self.config.config_dir;
        std::fs::create_dir_all(dir).expect("create the configuration folder");
        std::fs::write(dir.join("settings.toml"), text).expect("write settings.toml");
        self
    }

    pub async fn start(self) -> TestDaemon {
        let bus = match self.bus {
            Some(bus) => bus,
            None => PrivateBus::start().expect("private bus"),
        };
        let service = bus.connect().await.expect("daemon connection");
        let api = ApiClient::new_insecure_for_tests(&self.config.api_base_url, identity());
        // As `main.rs` does in test builds.
        if let Some(url) = &self.config.doh_url {
            api.set_doh_endpoints_for_tests(vec![url.clone()]);
        }
        let mut builder = DaemonBuilder::new(self.config, api);
        if let Some(store) = self.store {
            builder = builder.store(store);
        }
        if let Some(tunnel) = self.tunnel {
            builder = builder.tunnel(tunnel);
        }
        if let Some(clock) = self.clock {
            builder = builder.clock(clock);
        }
        if let Some(events) = self.events {
            builder = builder.events(events);
        }
        let probe: Arc<dyn TunnelProbe> = match self.probe {
            Some(probe) => probe,
            None => FakeProbe::new(true),
        };
        let launcher: Arc<dyn Launcher> = match self.launcher {
            Some(launcher) => launcher,
            None => FakeLauncher::new(),
        };
        if let Some(gui) = self.gui {
            builder = builder.gui(gui);
        }
        if let Some(system) = self.wifi {
            builder = builder.wifi_bus(system);
        }
        let helper = self
            .helper
            .unwrap_or_else(|| FakeHelper::new(EventLog::default()));
        builder = builder
            .probe(probe)
            .launcher(launcher)
            .helper(Arc::new(fake_helper::TestHelper(Arc::clone(&helper))));
        let daemon = builder.build();
        serve(&service, daemon.clone()).await.expect("serve");
        let client = bus.connect().await.expect("client connection");
        let proxy = Daemon1Proxy::builder(&client)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .expect("Daemon1 proxy");
        TestDaemon {
            proxy,
            daemon,
            service,
            bus,
            helper,
            _dir: self.dir,
        }
    }
}

/// A probe of the tunnel whose answer a test sets, also while the daemon
/// runs.
pub struct FakeProbe {
    passes: AtomicBool,
    /// The next this many probes fail, whatever `passes` says.
    failures: AtomicUsize,
    delay_ms: AtomicU64,
    calls: AtomicUsize,
}

impl FakeProbe {
    pub fn new(passes: bool) -> Arc<Self> {
        Arc::new(Self {
            passes: AtomicBool::new(passes),
            failures: AtomicUsize::new(0),
            delay_ms: AtomicU64::new(0),
            calls: AtomicUsize::new(0),
        })
    }

    /// Every probe from now on passes, or fails.
    pub fn set_passes(&self, passes: bool) {
        self.passes.store(passes, Ordering::SeqCst);
    }

    /// The next `count` probes fail; the later ones follow `set_passes`.
    pub fn fail_next(&self, count: usize) {
        self.failures.store(count, Ordering::SeqCst);
    }

    /// Every probe takes `delay` before it answers.
    pub fn set_delay(&self, delay: Duration) {
        let millis = u64::try_from(delay.as_millis()).expect("a short delay");
        self.delay_ms.store(millis, Ordering::SeqCst);
    }

    /// How many probes started.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl TunnelProbe for FakeProbe {
    fn passes_traffic(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let delay = self.delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            !take_one(&self.failures) && self.passes.load(Ordering::SeqCst)
        })
    }
}

/// Records what it is asked to open, in place of `xdg-open` and `gio`.
pub struct FakeLauncher {
    opened: Mutex<Vec<ConnectAndGo>>,
    failure: Mutex<Option<String>>,
}

impl FakeLauncher {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            opened: Mutex::default(),
            failure: Mutex::default(),
        })
    }

    /// Every open from now on fails with `message`, after it is recorded.
    pub fn fail_with(&self, message: &str) {
        *self.failure.lock().unwrap() = Some(message.to_string());
    }

    /// What it was asked to open, in order.
    pub fn opened(&self) -> Vec<ConnectAndGo> {
        self.opened.lock().unwrap().clone()
    }
}

impl Launcher for FakeLauncher {
    fn open<'a>(&'a self, target: &'a ConnectAndGo) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            self.opened.lock().unwrap().push(target.clone());
            match self.failure.lock().unwrap().clone() {
                Some(message) => Err(message),
                None => Ok(()),
            }
        })
    }
}

/// A wall clock that a test moves forward, as across a suspend: the real
/// time plus `offset`, in seconds.
pub struct ManualClock {
    offset: AtomicI64,
}

impl ManualClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            offset: AtomicI64::new(0),
        })
    }

    pub fn advance(&self, by: Duration) {
        let seconds = i64::try_from(by.as_secs()).expect("a test duration");
        self.offset.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn unix_now(&self) -> i64 {
        let real = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after 1970")
            .as_secs();
        i64::try_from(real).expect("a time in range") + self.offset.load(Ordering::SeqCst)
    }
}

pub fn identity() -> ClientIdentity {
    ClientIdentity::new("0.1.0", "test", "1")
}

/// The read end of a closed pipe holding `password`.
pub fn password_fd(password: &str) -> OwnedFd {
    password_bytes_fd(password.as_bytes())
}

pub fn password_bytes_fd(password: &[u8]) -> OwnedFd {
    let (reader, mut writer) = std::io::pipe().expect("pipe");
    writer.write_all(password).expect("write the password");
    drop(writer);
    reader.into()
}

/// `Login` with no options.
pub async fn login(
    proxy: &Daemon1Proxy<'_>,
    username: &str,
    password: &str,
) -> Result<Reply, DaemonError> {
    proxy
        .login(username, password_fd(password).into(), HashMap::new())
        .await
}

/// `Login` repeated after a human verification.
pub async fn login_verified(
    proxy: &Daemon1Proxy<'_>,
    token: &str,
    kind: &str,
) -> Result<Reply, DaemonError> {
    let options = HashMap::from([
        (
            velia_dbus::keys::HUMAN_VERIFICATION_TOKEN,
            Variant::from(token),
        ),
        (
            velia_dbus::keys::HUMAN_VERIFICATION_TYPE,
            Variant::from(kind),
        ),
    ]);
    proxy
        .login(USERNAME, password_fd(PASSWORD).into(), options)
        .await
}

/// The `as` value of `key` in a reply's details.
pub fn strings(details: &HashMap<String, OwnedVariant>, key: &str) -> Vec<String> {
    let value = details
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in the details"));
    Vec::<String>::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not as: {e}"))
}

/// The `s` value of `key` in a reply's details.
pub fn string(details: &HashMap<String, OwnedVariant>, key: &str) -> String {
    let value = details
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in the details"));
    String::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

/// Reads `property` until `accept` takes its value, waking on every
/// PropertiesChanged, for at most [`WAIT`]. Panics naming the property.
pub async fn wait_until<T>(
    proxy: &Daemon1Proxy<'_>,
    property: &str,
    accept: impl Fn(&T) -> bool,
) -> T
where
    T: TryFrom<OwnedVariant> + Debug,
    <T as TryFrom<OwnedVariant>>::Error: Debug,
{
    wait_until_within(proxy, property, WAIT, accept).await
}

/// [`wait_until`] for at most `limit`.
pub async fn wait_until_within<T>(
    proxy: &Daemon1Proxy<'_>,
    property: &str,
    limit: Duration,
    accept: impl Fn(&T) -> bool,
) -> T
where
    T: TryFrom<OwnedVariant> + Debug,
    <T as TryFrom<OwnedVariant>>::Error: Debug,
{
    let properties = zbus::fdo::PropertiesProxy::builder(proxy.inner().connection())
        .destination(DAEMON_BUS_NAME)
        .path(DAEMON_OBJECT_PATH)
        .build()
        .await
        .expect("Properties proxy");
    // Subscribed before the first read, so no change falls in between.
    let mut changes = properties
        .receive_properties_changed()
        .await
        .expect("PropertiesChanged stream");
    let interface = InterfaceName::try_from(DAEMON_INTERFACE).expect("interface name");
    let deadline = Instant::now() + limit;
    loop {
        let raw = properties
            .get(interface.clone(), property)
            .await
            .unwrap_or_else(|e| panic!("cannot read {property}: {e}"));
        let value =
            T::try_from(raw).unwrap_or_else(|e| panic!("{property} has another type: {e:?}"));
        if accept(&value) {
            return value;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if tokio::time::timeout(left, changes.next()).await.is_err() {
            panic!("{property} did not change as expected within {limit:?}; it is {value:?}");
        }
    }
}

pub async fn wait_for_session_state(proxy: &Daemon1Proxy<'_>, expected: &str) {
    wait_until::<String>(proxy, "SessionState", |state| state == expected).await;
}

/// Polls `check` every 20 ms for at most [`WAIT`]; panics with `what`.
pub async fn wait_for(what: &str, check: impl AsyncFn() -> bool) {
    wait_for_within(what, WAIT, check).await;
}

/// [`wait_for`] for at most `limit`.
pub async fn wait_for_within(what: &str, limit: Duration, check: impl AsyncFn() -> bool) {
    let deadline = Instant::now() + limit;
    while !check().await {
        if Instant::now() >= deadline {
            panic!("{what}: not within {limit:?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Requests to the fake with `method` and `path`, in arrival order.
pub async fn requests_to(fake: &FakeProton, method: &str, path: &str) -> Vec<wiremock::Request> {
    fake.requests()
        .await
        .into_iter()
        .filter(|r| r.method.as_str() == method && r.url.path() == path)
        .collect()
}

/// The value of `name` in `request`, if any.
pub fn header<'a>(request: &'a wiremock::Request, name: &str) -> Option<&'a str> {
    request.headers.get(name).and_then(|v| v.to_str().ok())
}

/// A session the fake knows, made by a login of a client of its own, with a
/// new key seed. The fake must have no second factor.
pub async fn fake_session(fake: &FakeProton) -> StoredSession {
    let client = ApiClient::new_insecure_for_tests(&fake.uri(), identity());
    auth::login(&client, USERNAME, &PASSWORD.into())
        .await
        .expect("login to the fake");
    let tokens = client.session_tokens().expect("session tokens");
    StoredSession {
        uid: tokens.uid,
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
        account_name: USERNAME.to_string(),
        vpn_key_seed: VpnKeys::generate().seed(),
    }
}

/// A session store in memory that counts its calls. Its `load` can be held
/// until [`MemoryStore::release_load`], its saves can be slow, as a real
/// Secret Service, held or fail, and its next deletes can be held, fail,
/// meet a dismissed unlock prompt or never finish.
pub struct MemoryStore {
    bytes: Mutex<Option<Zeroizing<Vec<u8>>>>,
    loads: AtomicUsize,
    saves: AtomicUsize,
    deletes: AtomicUsize,
    load_gate: Option<Semaphore>,
    save_delay_ms: AtomicU64,
    failing_saves: AtomicUsize,
    failing_deletes: AtomicUsize,
    dismissed_deletes: AtomicUsize,
    hanging_deletes: AtomicUsize,
    /// While `true`, saves and deletes wait.
    saves_held: watch::Sender<bool>,
    deletes_held: watch::Sender<bool>,
    /// A file whose presence each delete records, in `seen_at_deletes`.
    watched_file: Mutex<Option<PathBuf>>,
    seen_at_deletes: Mutex<Vec<bool>>,
}

impl MemoryStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::with(None, None))
    }

    pub fn with_session(session: &StoredSession) -> Arc<Self> {
        Arc::new(Self::with(Some(session), None))
    }

    /// Holds the reply of `load` until [`Self::release_load`]. The reply is
    /// the session held when `load` was called, as a Secret Service that read
    /// the item and waits for an unlock prompt.
    pub fn holding_load(session: &StoredSession) -> Arc<Self> {
        Arc::new(Self::with(Some(session), Some(Semaphore::new(0))))
    }

    /// [`Self::holding_load`] of a store that holds no session.
    pub fn holding_empty_load() -> Arc<Self> {
        Arc::new(Self::with(None, Some(Semaphore::new(0))))
    }

    fn with(session: Option<&StoredSession>, load_gate: Option<Semaphore>) -> Self {
        Self {
            bytes: Mutex::new(session.map(StoredSession::to_secret_bytes)),
            loads: AtomicUsize::new(0),
            saves: AtomicUsize::new(0),
            deletes: AtomicUsize::new(0),
            load_gate,
            save_delay_ms: AtomicU64::new(0),
            failing_saves: AtomicUsize::new(0),
            failing_deletes: AtomicUsize::new(0),
            dismissed_deletes: AtomicUsize::new(0),
            hanging_deletes: AtomicUsize::new(0),
            saves_held: watch::Sender::new(false),
            deletes_held: watch::Sender::new(false),
            watched_file: Mutex::new(None),
            seen_at_deletes: Mutex::new(Vec::new()),
        }
    }

    /// Every save takes `delay` before it stores anything.
    pub fn set_save_delay(&self, delay: Duration) {
        let millis = u64::try_from(delay.as_millis()).expect("a short delay");
        self.save_delay_ms.store(millis, Ordering::SeqCst);
    }

    /// The next `count` deletes fail and keep the session.
    pub fn fail_next_deletes(&self, count: usize) {
        self.failing_deletes.store(count, Ordering::SeqCst);
    }

    /// The next `count` deletes end with a dismissed unlock prompt and keep
    /// the session.
    pub fn dismiss_next_deletes(&self, count: usize) {
        self.dismissed_deletes.store(count, Ordering::SeqCst);
    }

    /// The next `count` deletes never finish, as one waiting for an unlock
    /// prompt nobody answers.
    pub fn hang_next_deletes(&self, count: usize) {
        self.hanging_deletes.store(count, Ordering::SeqCst);
    }

    /// Saves wait until [`Self::release_saves`], as on an unlock prompt.
    pub fn hold_saves(&self) {
        self.saves_held.send_replace(true);
    }

    pub fn release_saves(&self) {
        self.saves_held.send_replace(false);
    }

    /// Deletes wait until [`Self::release_deletes`], then go on as set.
    pub fn hold_deletes(&self) {
        self.deletes_held.send_replace(true);
    }

    pub fn release_deletes(&self) {
        self.deletes_held.send_replace(false);
    }

    /// The next `count` saves fail and store nothing.
    pub fn fail_next_saves(&self, count: usize) {
        self.failing_saves.store(count, Ordering::SeqCst);
    }

    /// Every delete from now on records whether `path` exists when it
    /// starts: see [`Self::seen_at_deletes`].
    pub fn watch_file_on_delete(&self, path: PathBuf) {
        *self.watched_file.lock().unwrap() = Some(path);
    }

    /// Whether the watched file existed, one entry per delete.
    pub fn seen_at_deletes(&self) -> Vec<bool> {
        self.seen_at_deletes.lock().unwrap().clone()
    }

    pub fn release_load(&self) {
        if let Some(gate) = &self.load_gate {
            gate.add_permits(Semaphore::MAX_PERMITS);
        }
    }

    /// What the store holds now.
    pub fn session(&self) -> Option<StoredSession> {
        self.bytes.lock().unwrap().as_ref().map(|bytes| {
            StoredSession::from_secret_bytes(bytes).expect("the store holds a valid session")
        })
    }

    pub fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }

    pub fn saves(&self) -> usize {
        self.saves.load(Ordering::SeqCst)
    }

    pub fn deletes(&self) -> usize {
        self.deletes.load(Ordering::SeqCst)
    }
}

impl SessionStore for MemoryStore {
    fn load(&self) -> BoxFuture<'_, Result<Option<StoredSession>, StoreError>> {
        Box::pin(async move {
            self.loads.fetch_add(1, Ordering::SeqCst);
            let session = self.session();
            if let Some(gate) = &self.load_gate {
                let _permit = gate.acquire().await.expect("load gate open");
            }
            Ok(session)
        })
    }

    fn save<'a>(&'a self, session: &'a StoredSession) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.saves.fetch_add(1, Ordering::SeqCst);
            wait_released(&self.saves_held).await;
            let delay = self.save_delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if take_one(&self.failing_saves) {
                return Err(StoreError::Other("save failure set by the test".into()));
            }
            *self.bytes.lock().unwrap() = Some(session.to_secret_bytes());
            Ok(())
        })
    }

    fn delete(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            self.deletes.fetch_add(1, Ordering::SeqCst);
            let watched = self.watched_file.lock().unwrap().clone();
            if let Some(path) = watched {
                self.seen_at_deletes.lock().unwrap().push(path.exists());
            }
            wait_released(&self.deletes_held).await;
            if take_one(&self.hanging_deletes) {
                std::future::pending::<()>().await;
            }
            if take_one(&self.dismissed_deletes) {
                return Err(StoreError::Dismissed("dismissal set by the test".into()));
            }
            if take_one(&self.failing_deletes) {
                return Err(StoreError::Other("delete failure set by the test".into()));
            }
            *self.bytes.lock().unwrap() = None;
            Ok(())
        })
    }
}

/// Returns once `held` is `false`.
async fn wait_released(held: &watch::Sender<bool>) {
    let mut held = held.subscribe();
    held.wait_for(|held| !held)
        .await
        .expect("the store is alive");
}

/// Takes one from `counter` if it is above zero; whether it did.
fn take_one(counter: &AtomicUsize) -> bool {
    counter
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .is_ok()
}

/// A Secret Service that never answers `load` and `save`, as one waiting on
/// an unlock prompt nobody answers.
pub struct HangingStore;

impl SessionStore for HangingStore {
    fn load(&self) -> BoxFuture<'_, Result<Option<StoredSession>, StoreError>> {
        Box::pin(std::future::pending())
    }

    fn save<'a>(&'a self, _session: &'a StoredSession) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(std::future::pending())
    }

    fn delete(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async { Ok(()) })
    }
}

/// The bytes of a `.mo` file with these `(original, translation)` messages,
/// little endian, as `msgfmt` would write them.
pub fn mo_bytes(messages: &[(&str, &str)]) -> Vec<u8> {
    let mut messages = messages.to_vec();
    messages.sort_unstable();
    let count = messages.len() as u32;
    let originals = 28u32;
    let translations = originals + count * 8;
    let mut strings_at = translations + count * 8;
    let mut original_table = Vec::new();
    let mut translation_table = Vec::new();
    let mut strings = Vec::new();
    for (original, translation) in &messages {
        original_table.push((original.len() as u32, strings_at));
        strings.extend_from_slice(original.as_bytes());
        strings.push(0);
        strings_at += original.len() as u32 + 1;
        translation_table.push((translation.len() as u32, strings_at));
        strings.extend_from_slice(translation.as_bytes());
        strings.push(0);
        strings_at += translation.len() as u32 + 1;
    }
    let mut file = Vec::new();
    for word in [0x9504_12de_u32, 0, count, originals, translations, 0, 28] {
        file.extend_from_slice(&word.to_le_bytes());
    }
    for (length, offset) in original_table.iter().chain(&translation_table) {
        file.extend_from_slice(&length.to_le_bytes());
        file.extend_from_slice(&offset.to_le_bytes());
    }
    file.extend_from_slice(&strings);
    file
}
