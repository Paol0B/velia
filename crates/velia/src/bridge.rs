//! The CXX-Qt objects of the QML module `Velia`. They only translate: the
//! state is in [`AppCore`], one per process, around the [`Client`].
//!
//! Every object subscribes to the core when QML creates it and gets the
//! events on its own thread through `CxxQtThread::queue`.

pub(crate) mod app;
mod app_info;
mod app_state;
mod apps;
pub(crate) mod daemon;
#[cfg(feature = "qml-tests")]
pub(crate) mod fake_control;
mod logs;
pub(crate) mod map;
pub(crate) mod models;
pub(crate) mod platform;
#[cfg(feature = "qml-tests")]
pub(crate) mod quicktest;
pub(crate) mod settings;
pub(crate) mod traffic;
mod validate;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use cxx_qt_lib::{QMap, QMapPair_QString_QVariant, QString, QVariant};
use velia_client::connect_hold::{ConnectHold, HOLD_LIMIT};
use velia_core::recents::TargetValue;
use velia_dbus::client::CallLimits;

use crate::client::{
    Bus, CallError, Captcha, CaptchaSolver, Client, Event, Reply, Request, RequestId, Snapshot,
    Target, busy_names,
};

pub(crate) type VariantMap = QMap<QMapPair_QString_QVariant>;

/// What the core tells the objects.
pub(crate) enum CoreEvent {
    Client(Box<Event>),
    /// The methods in flight changed: read [`AppCore::busy`].
    BusyChanged,
    /// The reply of an action of [`AppCore::action`], whoever asked.
    ActionDone {
        method: &'static str,
        /// The busy names it held (`SetSettings:KillSwitch`, …).
        names: Vec<String>,
        result: Result<Reply, CallError>,
    },
    /// `App1.Activate(mode)`.
    Activate(String),
    /// `App1.Quit()`.
    Quit,
}

type Listener = Box<dyn Fn(&Arc<CoreEvent>) + Send + Sync>;

#[derive(Default)]
struct CoreState {
    present: bool,
    snapshot: Snapshot,
    /// The methods in flight that `Daemon.busy` shows, with their busy
    /// names.
    busy: BTreeMap<RequestId, (&'static str, Vec<String>)>,
    answered_connect: ConnectHold,
}

/// The state of the app: the client, the daemon's snapshot, the methods in
/// flight and the localized country names.
pub(crate) struct AppCore {
    client: Client,
    state: Mutex<CoreState>,
    listeners: Mutex<Vec<(u64, Listener)>>,
    next_listener: AtomicU64,
    names: Mutex<HashMap<String, String>>,
    compact: Mutex<bool>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The CAPTCHA window of the app; in the QML tests, the one `FakeControl`
/// picks.
fn captcha_solver() -> Arc<dyn CaptchaSolver> {
    #[cfg(feature = "qml-tests")]
    {
        Arc::new(crate::testing::TestSolver)
    }
    #[cfg(not(feature = "qml-tests"))]
    {
        Arc::new(crate::captcha::solver())
    }
}

/// The core of the process, on the session bus.
pub(crate) fn core() -> &'static AppCore {
    static CORE: OnceLock<AppCore> = OnceLock::new();
    CORE.get_or_init(|| AppCore {
        client: Client::start_with(
            Bus::Session,
            CallLimits::default(),
            Arc::new(|event| core().dispatch(event)),
            Captcha {
                solver: captcha_solver(),
                deadline: velia_captcha::SOLVE_TIMEOUT,
            },
        ),
        state: Mutex::new(CoreState::default()),
        listeners: Mutex::new(Vec::new()),
        next_listener: AtomicU64::new(1),
        names: Mutex::new(HashMap::new()),
        compact: Mutex::new(false),
    })
}

impl AppCore {
    fn dispatch(&self, event: Event) {
        let mut busy_changed = false;
        {
            let mut state = lock(&self.state);
            match &event {
                Event::Appeared(snapshot) | Event::Changed(snapshot, _) => {
                    state.present = true;
                    state.snapshot = snapshot.clone();
                }
                Event::Vanished => {
                    state.present = false;
                    state.snapshot = Snapshot::default();
                }
                _ => {}
            }
            let state_moved = match &event {
                Event::Changed(_, names) => names.contains(&"ConnectionState"),
                Event::Appeared(_) | Event::Vanished => true,
                _ => false,
            };
            if state_moved && state.answered_connect.state_moved() {
                busy_changed = true;
            }
        }
        if busy_changed {
            self.broadcast(CoreEvent::BusyChanged);
        }
        if let Event::Reply(id, result) = &event {
            let method = {
                let mut state = lock(&self.state);
                let method = state.busy.remove(id);
                if let Some((name, names)) = &method
                    && *name == "Connect"
                {
                    let ok = result.is_ok()
                        && [
                            velia_dbus::connection_state::DISCONNECTED,
                            velia_dbus::connection_state::CONNECTED,
                        ]
                        .contains(&state.snapshot.connection_state.as_str());
                    if let Some(serial) = state.answered_connect.replied(*id, ok, names) {
                        crate::client::runtime().spawn(async move {
                            tokio::time::sleep(HOLD_LIMIT).await;
                            core().end_hold(serial);
                        });
                    }
                }
                method
            };
            if let Some((method, names)) = method {
                self.broadcast(CoreEvent::BusyChanged);
                self.broadcast(CoreEvent::ActionDone {
                    method,
                    names,
                    result: result.clone(),
                });
            }
        }
        self.broadcast(CoreEvent::Client(Box::new(event)));
    }

    /// The time limit of the `Connect` hold `serial`.
    fn end_hold(&self, serial: u64) {
        let ended = lock(&self.state).answered_connect.expire(serial);
        if ended {
            self.broadcast(CoreEvent::BusyChanged);
        }
    }

    pub(crate) fn broadcast(&self, event: CoreEvent) {
        let event = Arc::new(event);
        for (_, listener) in lock(&self.listeners).iter() {
            listener(&event);
        }
    }

    /// Calls `listener` with every event from now on, until
    /// [`unsubscribe`](Self::unsubscribe).
    pub(crate) fn subscribe(&self, listener: Listener) -> u64 {
        let id = self.next_listener.fetch_add(1, Ordering::Relaxed);
        lock(&self.listeners).push((id, listener));
        id
    }

    pub(crate) fn unsubscribe(&self, id: u64) {
        lock(&self.listeners).retain(|(listener, _)| *listener != id);
    }

    pub(crate) fn present(&self) -> bool {
        lock(&self.state).present
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        lock(&self.state).snapshot.clone()
    }

    pub(crate) fn logged_in(&self) -> bool {
        let state = lock(&self.state);
        state.present && state.snapshot.session_state == velia_dbus::session_state::LOGGED_IN
    }

    /// The busy names in flight, in the order they were asked.
    pub(crate) fn busy(&self) -> Vec<String> {
        let state = lock(&self.state);
        state
            .busy
            .values()
            .flat_map(|(_, names)| names.iter().cloned())
            .chain(state.answered_connect.held().iter().cloned())
            .collect()
    }

    /// Drops a login held for its CAPTCHA.
    pub(crate) fn forget_login(&self) {
        self.client.forget_login();
    }

    /// Sends a request whose reply only its asker reads (the lists).
    pub(crate) fn request(&self, request: Request) -> Option<RequestId> {
        self.client.request(request)
    }

    /// Sends the request of the `Daemon` method `method`; its busy names
    /// ([`busy_names`], else `method`) show in `Daemon.busy` until its
    /// reply. `None` when one of them is in flight: a second click does
    /// nothing.
    pub(crate) fn action(&self, method: &'static str, request: Request) -> Option<RequestId> {
        let mut names = busy_names(&request);
        if names.is_empty() {
            names.push(method.to_string());
        }
        let id = {
            let mut state = lock(&self.state);
            if state
                .busy
                .values()
                .any(|(_, held)| held.iter().any(|name| names.contains(name)))
                || state
                    .answered_connect
                    .held()
                    .iter()
                    .any(|name| names.contains(name))
            {
                return None;
            }
            let id = self.client.request(request)?;
            if method == "Connect" {
                state.answered_connect.sent(id);
            }
            state.busy.insert(id, (method, names));
            id
        };
        self.broadcast(CoreEvent::BusyChanged);
        Some(id)
    }

    /// `Connect` to `target`; while connected or reconnecting with `Switch`,
    /// so the kill switch never lets traffic out between the two servers.
    pub(crate) fn connect(&self, mut target: Target) -> Option<RequestId> {
        let state = self.snapshot().connection_state;
        if state == velia_dbus::connection_state::CONNECTED
            || state == velia_dbus::connection_state::RECONNECTING
        {
            target.insert(
                velia_dbus::keys::SWITCH.to_string(),
                TargetValue::Flag(true),
            );
        }
        self.action("Connect", Request::Connect(target))
    }

    /// The localized name of a country code, from `KCountry`. Call it on the
    /// Qt thread.
    pub(crate) fn country_name(&self, code: &str) -> String {
        if let Some(name) = lock(&self.names).get(code) {
            return name.clone();
        }
        let name = platform::ffi::velia_country_name(&QString::from(code)).to_string();
        lock(&self.names).insert(code.to_string(), name.clone());
        name
    }

    /// Whether the app started with `--compact`.
    pub(crate) fn compact(&self) -> bool {
        *lock(&self.compact)
    }

    pub(crate) fn set_compact(&self, compact: bool) {
        *lock(&self.compact) = compact;
    }
}

/// A `Connect` target from QML: the string and bool values of the map.
pub(crate) fn target_from_map(map: &VariantMap) -> Target {
    map.iter()
        .filter_map(|(key, value)| {
            let value = match value.type_name() {
                "bool" => TargetValue::Flag(value.value_or_default::<bool>()),
                "QString" => TargetValue::Text(value.value_or_default::<QString>().to_string()),
                _ => return None,
            };
            Some((key.to_string(), value))
        })
        .collect()
}

/// A target for QML.
pub(crate) fn map_from_target(target: &Target) -> VariantMap {
    let mut map = VariantMap::default();
    for (key, value) in target {
        let value = match value {
            TargetValue::Text(text) => QVariant::from(&QString::from(text.as_str())),
            TargetValue::Flag(flag) => QVariant::from(flag),
        };
        map.insert(QString::from(key.as_str()), value);
    }
    map
}
