//! The app's client of `Daemon1`, without Qt types: one tokio runtime on one
//! thread per process; every result goes to the sink.
//!
//! The state arrives only through `PropertiesChanged`, `ServersChanged` and
//! `ProfilesChanged`, with one `GetAll` each time the daemon's name gets an
//! owner. Nothing polls. Each request runs in a task of its own, so a long
//! call (`DisableKillSwitch` waits up to 150 s) never holds the updates.
//!
//! A login that ends in `human-verification-required` leaves the username,
//! the password and the challenge here, in the client and nowhere else,
//! until `SolveCaptcha` sends the second `Login`, `CancelCaptcha`, a new
//! `Login` or `Logout`, a change of session, the daemon going away or the
//! deadline; whatever comes first drops them.

mod calls;
mod snapshot;

use std::collections::{BTreeMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use secrecy::SecretString;
use tokio::sync::mpsc;
use velia_core::recents::TargetValue;
use velia_core::{DAEMON_BUS_NAME, DAEMON_INTERFACE, DAEMON_OBJECT_PATH};
use velia_dbus::Daemon1Proxy;
use velia_dbus::client::{CONNECTION_METHOD_TIMEOUT, CallLimits};
use zbus::message::{Sequence, Type as MessageType};
use zbus::proxy::CacheProperties;
use zbus::{MatchRule, Message, MessageStream};

pub use calls::busy_names;
pub use snapshot::{ConnectionInfo, LocationInfo, Snapshot, WifiView};

use snapshot::Dict;

/// The bus the daemon is on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bus {
    /// The session bus of `DBUS_SESSION_BUS_ADDRESS`.
    Session,
    /// A bus by address, for tests.
    Address(String),
}

/// The id of a request, given back with its reply.
/// Ids grow: a later request has a larger id.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct RequestId(pub u64);

/// A `Connect` target, as `Recents` and `ListProfiles` hold them.
pub type Target = BTreeMap<String, TargetValue>;

/// A value of `Settings`, `ProtectionApplied` or a profile's `Settings`.
#[derive(Clone, Debug, PartialEq)]
pub enum SettingValue {
    Bool(bool),
    Uint(u32),
    Text(String),
    List(Vec<String>),
    Dict(Target),
}

impl SettingValue {
    pub fn as_text(&self) -> Option<&str> {
        match self {
            SettingValue::Text(text) => Some(text),
            _ => None,
        }
    }
}

/// What `SaveProfile` sends; `id` `None` makes a new profile.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfileData {
    pub id: Option<String>,
    pub name: String,
    pub category: String,
    pub color: String,
    pub target: Target,
    pub settings: BTreeMap<String, SettingValue>,
    pub connect_and_go: BTreeMap<String, String>,
}

/// Why the CAPTCHA gave no token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptchaFailure {
    /// The window was closed, ran out of time or was cancelled.
    NotCompleted,
    /// The window could not open; the reason, for people.
    CouldNotOpen(String),
    /// The window opened but its page never loaded (no network, a blocked
    /// host, the kill switch).
    NotLoaded,
}

/// Shows the human verification of a login and returns its token.
pub trait CaptchaSolver: Send + Sync {
    /// Blocks until the window gives a token or ends.
    fn solve(&self, token: &str, methods: &[String]) -> Result<SecretString, CaptchaFailure>;
    /// Ends a `solve` in progress, which then gives `NotCompleted`.
    fn cancel(&self) {}
}

/// The CAPTCHA of a login.
#[derive(Clone)]
pub struct Captcha {
    pub solver: Arc<dyn CaptchaSolver>,
    /// How long the password is held for the second `Login`.
    pub deadline: Duration,
}

/// Without a window: every `SolveCaptcha` fails.
struct NoWindow;

impl CaptchaSolver for NoWindow {
    fn solve(&self, _: &str, _: &[String]) -> Result<SecretString, CaptchaFailure> {
        Err(CaptchaFailure::CouldNotOpen(
            "this build has no verification window".into(),
        ))
    }
}

/// What the app asks the daemon.
#[derive(Debug)]
pub enum Request {
    Login {
        username: String,
        password: SecretString,
    },
    SubmitTotp(String),
    Logout,
    Connect(Target),
    Disconnect,
    Reconnect,
    ChangeServer,
    DisableKillSwitch,
    ListCountries,
    ListServers {
        country: Option<String>,
        query: Option<String>,
    },
    ListProfiles,
    PinRecent(Target, bool),
    RemoveRecent(Target),
    /// `StartServiceByName` of the daemon's name (D-Bus activation).
    StartService,
    /// Every key of the map; refused while one of them is in flight.
    SetSettings(BTreeMap<String, SettingValue>),
    ResetSettings,
    SaveProfile(ProfileData),
    DeleteProfile(String),
    NetShieldStats,
    /// Shows the CAPTCHA of the last login, then logs in again with its
    /// token and the password held since.
    SolveCaptcha,
    /// Drops the held login and closes the CAPTCHA window.
    CancelCaptcha,
}

/// What the sink receives.
#[derive(Clone, Debug)]
pub enum Event {
    /// The name has an owner: after one `GetAll`.
    Appeared(Snapshot),
    /// After `PropertiesChanged`: the new snapshot and the names of the
    /// properties that changed.
    Changed(Snapshot, Vec<&'static str>),
    /// No owner: the snapshot is `Snapshot::default()`.
    Vanished,
    ServersChanged,
    ProfilesChanged,
    Reply(RequestId, Result<Reply, CallError>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Reply {
    Done,
    Login(LoginOutcome),
    /// The server `Connect` or `ChangeServer` chose.
    Server(String),
    Countries(Vec<CountryRow>),
    Servers(Vec<ServerRow>),
    Profiles(Vec<ProfileRow>),
    /// The keys of `SetSettings` or `ResetSettings` that apply from the next
    /// connection.
    Pending(Vec<String>),
    ProfileId(String),
    Stats {
        malware: u32,
        ads: u32,
        trackers: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoginOutcome {
    LoggedIn,
    TwoFactor { methods: Vec<String> },
    HumanVerification,
}

/// A failed request.
#[derive(Clone, Debug, PartialEq)]
pub struct CallError {
    /// The last part of the D-Bus error name (`WrongCredentials`), or
    /// `Timeout`, `NoService` or `Unknown`.
    pub name: String,
    /// For people.
    pub message: String,
}

/// One row of `ListCountries`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CountryRow {
    pub code: String,
    pub servers: u32,
    pub available: u32,
    pub features: u32,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// One row of `ListServers`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServerRow {
    pub name: String,
    pub exit_country: String,
    pub entry_country: String,
    pub city: Option<String>,
    pub tier: u32,
    pub features: u32,
    pub load: u32,
    pub score: f64,
    pub enabled: bool,
    pub available: bool,
}

/// One row of `ListProfiles`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfileRow {
    pub id: String,
    pub name: String,
    pub category: String,
    pub color: String,
    pub target: Target,
    pub settings: BTreeMap<String, SettingValue>,
    pub connect_and_go: BTreeMap<String, String>,
}

type Sink = Arc<dyn Fn(Event) + Send + Sync>;

/// The process's runtime: one worker thread for every D-Bus connection of
/// the app.
pub fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("velia-dbus")
            .enable_all()
            .build()
            .expect("the tokio runtime of the app")
    })
}

struct Shared {
    next: AtomicU64,
    /// The busy names of the actions in flight.
    actions: Mutex<HashSet<String>>,
    /// The login waiting for its CAPTCHA.
    held: Mutex<Option<Held>>,
    captcha: Captcha,
}

/// A login that asked for a human verification: what the second `Login`
/// needs, until `until`.
struct Held {
    /// Changes with every held login: an older solve finds another one.
    serial: u64,
    username: String,
    password: SecretString,
    token: String,
    methods: Vec<String>,
    until: Instant,
}

/// The client. Dropping it ends its connection.
pub struct Client {
    shared: Arc<Shared>,
    requests: mpsc::UnboundedSender<(RequestId, Request)>,
}

impl Client {
    /// Connects in the background. The first event is `Vanished` when the
    /// daemon's name has no owner, otherwise `Appeared` once its `GetAll`
    /// worked (it is tried again while the owner stays).
    pub fn start(bus: Bus, limits: CallLimits, sink: Arc<dyn Fn(Event) + Send + Sync>) -> Client {
        let captcha = Captcha {
            solver: Arc::new(NoWindow),
            deadline: Duration::ZERO,
        };
        Client::start_with(bus, limits, sink, captcha)
    }

    /// As [`start`](Self::start), with a CAPTCHA window.
    pub fn start_with(
        bus: Bus,
        limits: CallLimits,
        sink: Arc<dyn Fn(Event) + Send + Sync>,
        captcha: Captcha,
    ) -> Client {
        let (tx, rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            next: AtomicU64::new(0),
            actions: Mutex::new(HashSet::new()),
            held: Mutex::new(None),
            captcha,
        });
        runtime().spawn(serve(bus, limits, sink, rx, shared.clone()));
        Client {
            shared,
            requests: tx,
        }
    }

    /// Sends `request`. `None` when one of its busy names
    /// ([`busy_names`]) is in flight: a second click does nothing.
    pub fn request(&self, request: Request) -> Option<RequestId> {
        let names = busy_names(&request);
        let mut actions = lock(&self.shared.actions);
        if names.iter().any(|name| actions.contains(name)) {
            return None;
        }
        actions.extend(names.iter().cloned());
        let id = RequestId(self.shared.next.fetch_add(1, Ordering::Relaxed) + 1);
        if self.requests.send((id, request)).is_err() {
            for name in &names {
                actions.remove(name);
            }
            return None;
        }
        Some(id)
    }

    /// Drops the login held for a CAPTCHA and closes its window, at once:
    /// for the end of the app.
    pub fn forget_login(&self) {
        forget(&self.shared);
    }
}

/// Drops the held login, if any, and ends its window.
fn forget(shared: &Shared) {
    if lock(&shared.held).take().is_some() {
        shared.captcha.solver.cancel();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn connect(bus: &Bus) -> zbus::Result<zbus::Connection> {
    let builder = match bus {
        Bus::Session => zbus::connection::Builder::session(),
        Bus::Address(address) => zbus::connection::Builder::address(address.as_str()),
    };
    // The limits of `CallLimits` come first: the connection waits longer.
    builder
        .method_timeout(CONNECTION_METHOD_TIMEOUT)
        .build()
        .await
}

/// What the loop knows of the daemon.
struct Watch {
    /// The unique name of the owner.
    owner: Option<String>,
    snapshot: Snapshot,
    /// Signals received before the last `GetAll` reply are older than it.
    since: Sequence,
    /// The snapshot of this owner is read: its signals apply.
    ready: bool,
    /// The signals of the owner received while its first read waits.
    held: Vec<Message>,
    /// Changes with every owner: a read for an older one is dropped, and its
    /// retries stop.
    epoch: Arc<AtomicU64>,
}

/// A `GetAll` that worked, for the owner of `epoch`.
struct Read {
    epoch: u64,
    all: Dict,
    at: Sequence,
}

/// The first wait before a failed `GetAll` is tried again; it doubles up
/// to [`READ_RETRY_MAX`].
const READ_RETRY_FIRST: Duration = Duration::from_secs(1);
const READ_RETRY_MAX: Duration = Duration::from_secs(30);
/// The most signals held while the first read of an owner waits.
const HELD_MAX: usize = 1024;

struct Streams {
    owners: MessageStream,
    signals: MessageStream,
}

async fn subscribe(conn: &zbus::Connection) -> zbus::Result<Streams> {
    let queue = NonZeroUsize::new(1024);
    let owners = MatchRule::builder()
        .msg_type(MessageType::Signal)
        .sender("org.freedesktop.DBus")
        .interface("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .arg(0, DAEMON_BUS_NAME)
        .build()?;
    let signals = MatchRule::builder()
        .msg_type(MessageType::Signal)
        .path(DAEMON_OBJECT_PATH)
        .build()?;
    Ok(Streams {
        owners: MessageStream::for_match_rule(owners, conn, queue).await?,
        signals: MessageStream::for_match_rule(signals, conn, queue).await?,
    })
}

/// Fails every request: the bus cannot be reached.
async fn without_bus(
    reason: String,
    sink: Sink,
    mut rx: mpsc::UnboundedReceiver<(RequestId, Request)>,
    shared: Arc<Shared>,
) {
    sink(Event::Vanished);
    while let Some((id, request)) = rx.recv().await {
        release(&shared, &busy_names(&request));
        sink(Event::Reply(id, Err(calls::no_bus(&reason))));
    }
}

fn release(shared: &Shared, names: &[String]) {
    let mut actions = lock(&shared.actions);
    for name in names {
        actions.remove(name);
    }
}

fn expired() -> CallError {
    CallError {
        name: "Expired".into(),
        message: "the login waiting for the verification is over: sign in again".into(),
    }
}

/// `Login`; a `human-verification-required` keeps the login in `shared`
/// until the deadline.
async fn login(
    shared: Arc<Shared>,
    proxy: &Daemon1Proxy<'static>,
    limits: &CallLimits,
    username: String,
    password: SecretString,
) -> Result<Reply, CallError> {
    let (reply, challenge) = calls::login(proxy, limits, &username, &password, None).await?;
    if let Some((token, methods)) = challenge {
        let serial = shared.next.fetch_add(1, Ordering::Relaxed);
        let deadline = shared.captcha.deadline;
        *lock(&shared.held) = Some(Held {
            serial,
            username,
            password,
            token,
            methods,
            until: Instant::now() + deadline,
        });
        let shared = shared.clone();
        tokio::spawn(async move {
            tokio::time::sleep(deadline).await;
            let mut held = lock(&shared.held);
            if held.as_ref().is_some_and(|h| h.serial == serial) {
                *held = None;
                drop(held);
                shared.captcha.solver.cancel();
            }
        });
    }
    Ok(reply)
}

/// The held login, while it is not over: its serial, token and methods.
fn challenge(shared: &Shared) -> Option<(u64, String, Vec<String>)> {
    let mut held = lock(&shared.held);
    match &*held {
        Some(h) if Instant::now() < h.until => Some((h.serial, h.token.clone(), h.methods.clone())),
        _ => {
            *held = None;
            None
        }
    }
}

/// Takes the held login `serial` out, if it is still there and not over.
fn take_held(shared: &Shared, serial: u64) -> Option<Held> {
    let mut held = lock(&shared.held);
    if !held.as_ref().is_some_and(|h| h.serial == serial) {
        return None;
    }
    held.take().filter(|h| Instant::now() < h.until)
}

/// Shows the CAPTCHA, then sends the second `Login`. The password goes
/// whatever the answer.
async fn solve(
    shared: Arc<Shared>,
    proxy: &Daemon1Proxy<'static>,
    limits: &CallLimits,
) -> Result<Reply, CallError> {
    let (serial, token, methods) = challenge(&shared).ok_or_else(expired)?;
    let solver = shared.captcha.solver.clone();
    let solved = tokio::task::spawn_blocking(move || solver.solve(&token, &methods))
        .await
        .unwrap_or_else(|e| Err(CaptchaFailure::CouldNotOpen(e.to_string())));
    let held = take_held(&shared, serial);
    let answer = match solved {
        Ok(answer) => answer,
        Err(CaptchaFailure::NotCompleted) => {
            return Err(CallError {
                name: "CaptchaNotCompleted".into(),
                message: String::new(),
            });
        }
        Err(CaptchaFailure::NotLoaded) => {
            return Err(CallError {
                name: "CaptchaNotLoaded".into(),
                message: String::new(),
            });
        }
        Err(CaptchaFailure::CouldNotOpen(reason)) => {
            return Err(CallError {
                name: "CaptchaFailed".into(),
                message: reason,
            });
        }
    };
    let held = held.ok_or_else(expired)?;
    calls::login(proxy, limits, &held.username, &held.password, Some(&answer))
        .await
        .map(|(reply, _)| reply)
}

async fn serve(
    bus: Bus,
    limits: CallLimits,
    sink: Sink,
    mut rx: mpsc::UnboundedReceiver<(RequestId, Request)>,
    shared: Arc<Shared>,
) {
    let ready = async {
        let conn = connect(&bus).await?;
        let streams = subscribe(&conn).await?;
        let proxy = Daemon1Proxy::builder(&conn)
            .cache_properties(CacheProperties::No)
            .build()
            .await?;
        zbus::Result::Ok((conn, streams, proxy))
    };
    let (conn, mut streams, proxy) = match ready.await {
        Ok(ready) => ready,
        Err(e) => return without_bus(e.to_string(), sink, rx, shared).await,
    };
    let mut watch = Watch {
        owner: None,
        snapshot: Snapshot::default(),
        since: Sequence::default(),
        ready: false,
        held: Vec::new(),
        epoch: Arc::new(AtomicU64::new(0)),
    };
    let (reads_tx, mut reads) = mpsc::unbounded_channel::<Read>();
    let owner = match zbus::fdo::DBusProxy::new(&conn).await {
        Ok(dbus) => match zbus::names::BusName::try_from(DAEMON_BUS_NAME) {
            Ok(name) => dbus.get_name_owner(name).await.ok().map(|o| o.to_string()),
            Err(_) => None,
        },
        Err(_) => None,
    };
    match owner {
        Some(owner) => appear(&conn, &limits, &reads_tx, &mut watch, owner),
        None => sink(Event::Vanished),
    }
    loop {
        tokio::select! {
            request = rx.recv() => {
                let Some((id, request)) = request else { break };
                if matches!(request, Request::Login { .. } | Request::Logout | Request::CancelCaptcha) {
                    forget(&shared);
                }
                let (conn, proxy, sink, shared) = (conn.clone(), proxy.clone(), sink.clone(), shared.clone());
                let names = busy_names(&request);
                tokio::spawn(async move {
                    let result = match request {
                        Request::Login { username, password } => {
                            login(shared.clone(), &proxy, &limits, username, password).await
                        }
                        Request::SolveCaptcha => solve(shared.clone(), &proxy, &limits).await,
                        Request::CancelCaptcha => Ok(Reply::Done),
                        request => calls::run(&conn, &proxy, &limits, &request).await,
                    };
                    release(&shared, &names);
                    sink(Event::Reply(id, result));
                });
            }
            Some(Ok(message)) = streams.owners.next() => {
                owner_changed(&conn, &limits, &reads_tx, &sink, &mut watch, &message);
                if watch.owner.is_none() || !watch.ready {
                    forget(&shared);
                }
            }
            Some(read) = reads.recv() => {
                if read.epoch == watch.epoch.load(Ordering::SeqCst) && watch.owner.is_some() {
                    watch.since = read.at;
                    watch.snapshot = Snapshot::from_properties(&read.all);
                    watch.ready = true;
                    sink(Event::Appeared(watch.snapshot.clone()));
                    for message in std::mem::take(&mut watch.held) {
                        signal(&sink, &mut watch, &message);
                    }
                }
            }
            Some(Ok(message)) = streams.signals.next() => {
                let before = watch.snapshot.session_state.clone();
                signal(&sink, &mut watch, &message);
                let now = &watch.snapshot.session_state;
                // A verification ends the login with `logged-out`; any other
                // session is not the one the held login was for.
                if *now != before && now != velia_dbus::session_state::LOGGED_OUT {
                    forget(&shared);
                }
            }
        }
    }
}

/// The name has the owner `owner`: its `GetAll` runs in a task of its own,
/// so requests and signals go on meanwhile. A failed read is tried again,
/// after 1 s and then twice as long each time up to 30 s, for as long as
/// the owner stays: the snapshot of a daemon that answers late still comes.
fn appear(
    conn: &zbus::Connection,
    limits: &CallLimits,
    reads: &mpsc::UnboundedSender<Read>,
    watch: &mut Watch,
    owner: String,
) {
    watch.owner = Some(owner.clone());
    watch.ready = false;
    watch.held.clear();
    let epoch = watch.epoch.fetch_add(1, Ordering::SeqCst) + 1;
    let (conn, limit, reads, current) = (
        conn.clone(),
        limits.call,
        reads.clone(),
        watch.epoch.clone(),
    );
    tokio::spawn(async move {
        let mut wait = READ_RETRY_FIRST;
        while current.load(Ordering::SeqCst) == epoch {
            let read = conn.call_method(
                Some(owner.as_str()),
                DAEMON_OBJECT_PATH,
                Some("org.freedesktop.DBus.Properties"),
                "GetAll",
                &(DAEMON_INTERFACE,),
            );
            if let Ok(Ok(reply)) = tokio::time::timeout(limit, read).await
                && let Ok(all) = reply.body().deserialize::<Dict>()
            {
                let _ = reads.send(Read {
                    epoch,
                    all,
                    at: reply.recv_position(),
                });
                return;
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(READ_RETRY_MAX);
        }
    });
}

fn owner_changed(
    conn: &zbus::Connection,
    limits: &CallLimits,
    reads: &mpsc::UnboundedSender<Read>,
    sink: &Sink,
    watch: &mut Watch,
    message: &Message,
) {
    let Ok((name, _old, new)) = message.body().deserialize::<(String, String, String)>() else {
        return;
    };
    if name != DAEMON_BUS_NAME {
        return;
    }
    if new.is_empty() {
        let had = watch.owner.take().is_some();
        watch.epoch.fetch_add(1, Ordering::SeqCst);
        watch.ready = false;
        watch.held.clear();
        watch.snapshot = Snapshot::default();
        if had {
            sink(Event::Vanished);
        }
    } else if watch.owner.as_deref() != Some(new.as_str()) {
        appear(conn, limits, reads, watch, new);
    }
}

fn signal(sink: &Sink, watch: &mut Watch, message: &Message) {
    let header = message.header();
    let from_owner = match (header.sender(), &watch.owner) {
        (Some(sender), Some(owner)) => sender.as_str() == owner,
        _ => false,
    };
    if !from_owner || message.recv_position() < watch.since {
        return;
    }
    if !watch.ready {
        if watch.held.len() < HELD_MAX {
            watch.held.push(message.clone());
        }
        return;
    }
    let interface = header.interface().map(|i| i.as_str());
    let member = header.member().map(|m| m.as_str());
    match (interface, member) {
        (Some("org.freedesktop.DBus.Properties"), Some("PropertiesChanged")) => {
            let Ok((iface, changed, _)) =
                message.body().deserialize::<(String, Dict, Vec<String>)>()
            else {
                return;
            };
            if iface != DAEMON_INTERFACE {
                return;
            }
            let names = watch.snapshot.apply(&changed);
            if !names.is_empty() {
                sink(Event::Changed(watch.snapshot.clone(), names));
            }
        }
        (Some(DAEMON_INTERFACE), Some("ServersChanged")) => sink(Event::ServersChanged),
        (Some(DAEMON_INTERFACE), Some("ProfilesChanged")) => sink(Event::ProfilesChanged),
        _ => {}
    }
}
