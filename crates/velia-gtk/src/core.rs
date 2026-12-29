//! The state of the app, on the main thread: the client of the daemon, its
//! last snapshot, the calls in flight, the countries and the profiles.
//!
//! The client answers on a thread of its own; [`Core::start`] brings its
//! events to the main loop. A widget follows the state with
//! [`Core::watch`], and asks something of the daemon with [`Core::call`].

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use gtk::glib;
use gtk::prelude::*;
use tokio::sync::{mpsc, oneshot};
use velia_client::client::{
    Bus, CallError, Captcha, Client, CountryRow, Event, ProfileRow, Reply, Request, RequestId,
    Snapshot, busy_names,
};
use velia_client::connect_hold::{ConnectHold, HOLD_LIMIT};
use velia_client::settings_view::{
    KeyStatus, Settling, exclusive_call, key_status, keys_in_flight,
};
use velia_dbus::client::CallLimits;
use velia_dbus::{connection_state, session_state};

/// What changed, for the widgets that follow the state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// The daemon came or went, or its properties changed.
    State,
    /// A call started or ended.
    Busy,
    /// The countries, or the servers behind them, changed.
    Servers,
    /// The profiles changed.
    Profiles,
}

/// What NetShield blocked since the connection came up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Blocked {
    pub malware: u32,
    pub ads: u32,
    pub trackers: u32,
}

/// Whether the daemon is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    /// Not known yet: the app just started.
    Unknown,
    Missing,
    Present,
}

/// A watcher: `false` once its widget is gone.
type Watcher = Rc<dyn Fn(Change) -> bool>;
type Answer = Result<Reply, CallError>;

pub struct Core {
    client: Client,
    presence: Cell<Presence>,
    snapshot: RefCell<Rc<Snapshot>>,
    busy: RefCell<BTreeMap<RequestId, Vec<String>>>,
    hold: RefCell<ConnectHold>,
    settling: RefCell<Settling>,
    waiting: RefCell<HashMap<RequestId, oneshot::Sender<Answer>>>,
    countries: RefCell<Rc<Vec<CountryRow>>>,
    profiles: RefCell<Rc<Vec<ProfileRow>>>,
    blocked: Cell<Option<Blocked>>,
    watchers: RefCell<Vec<Watcher>>,
}

thread_local! {
    static CORE: OnceCell<Rc<Core>> = const { OnceCell::new() };
}

/// The core of the process. Only on the main thread, after [`Core::start`].
pub fn core() -> Rc<Core> {
    CORE.with(|core| core.get().expect("Core::start ran").clone())
}

impl Core {
    /// Connects to the daemon on `bus`; events reach the main loop.
    pub fn start(bus: Bus, captcha: Captcha) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let sink = Arc::new(move |event| {
            let _ = tx.send(event);
        });
        let core = Rc::new(Core {
            client: Client::start_with(bus, CallLimits::default(), sink, captcha),
            presence: Cell::new(Presence::Unknown),
            snapshot: RefCell::default(),
            busy: RefCell::default(),
            hold: RefCell::default(),
            settling: RefCell::default(),
            waiting: RefCell::default(),
            countries: RefCell::default(),
            profiles: RefCell::default(),
            blocked: Cell::default(),
            watchers: RefCell::default(),
        });
        CORE.with(|cell| {
            assert!(cell.set(core.clone()).is_ok(), "Core::start ran twice");
        });
        glib::spawn_future_local(async move {
            while let Some(event) = rx.recv().await {
                core.dispatch(event);
            }
        });
    }

    fn dispatch(self: &Rc<Self>, event: Event) {
        match event {
            Event::Appeared(snapshot) => {
                self.presence.set(Presence::Present);
                self.take(snapshot, true);
                self.read_lists();
            }
            Event::Changed(snapshot, names) => {
                let session = names.contains(&"SessionState");
                self.take(snapshot, names.contains(&"ConnectionState"));
                if session {
                    self.read_lists();
                }
            }
            Event::Vanished => {
                self.presence.set(Presence::Missing);
                self.countries.take();
                self.profiles.take();
                self.take(Snapshot::default(), true);
            }
            Event::ServersChanged => self.read_countries(),
            Event::ProfilesChanged => self.read_profiles(),
            Event::Reply(id, answer) => self.replied(id, answer),
        }
    }

    fn take(&self, snapshot: Snapshot, state_moved: bool) {
        if snapshot.connection.net_shield.unwrap_or(0) == 0 {
            self.blocked.set(None);
        }
        self.snapshot.replace(Rc::new(snapshot));
        if state_moved && self.hold.borrow_mut().state_moved() {
            self.notify(Change::Busy);
        }
        self.notify(Change::State);
    }

    fn replied(self: &Rc<Self>, id: RequestId, answer: Answer) {
        let names = self.busy.borrow_mut().remove(&id);
        if let Some(names) = names {
            self.settle(&names, &answer);
            // The reply came before the change of state it announces.
            let settled = [connection_state::DISCONNECTED, connection_state::CONNECTED]
                .contains(&self.snapshot().connection_state.as_str());
            let held = self
                .hold
                .borrow_mut()
                .replied(id, answer.is_ok() && settled, &names);
            if let Some(serial) = held {
                let core = self.clone();
                glib::timeout_add_local_once(HOLD_LIMIT, move || {
                    if core.hold.borrow_mut().expire(serial) {
                        core.notify(Change::Busy);
                    }
                });
            }
            self.notify(Change::Busy);
        }
        if let Some(waiting) = self.waiting.borrow_mut().remove(&id) {
            let _ = waiting.send(answer);
        }
    }

    /// A change of the protection was answered: it may still be on its way
    /// to the system service.
    fn settle(self: &Rc<Self>, names: &[String], answer: &Answer) {
        let keys = keys_in_flight(names, &self.snapshot());
        let mut settling = self.settling.borrow_mut();
        if answer.is_err() {
            settling.forget(&keys);
            return;
        }
        settling.answered(&keys, Instant::now());
        if let Some(end) = settling.next_end() {
            let core = self.clone();
            let wait = end.saturating_duration_since(Instant::now());
            glib::timeout_add_local_once(wait, move || core.notify(Change::State));
        }
    }

    fn notify(&self, change: Change) {
        // A watcher may add another one: none runs under the borrow.
        let watchers = self.watchers.borrow().clone();
        let gone: Vec<Watcher> = watchers.into_iter().filter(|w| !w(change)).collect();
        if !gone.is_empty() {
            self.watchers
                .borrow_mut()
                .retain(|w| !gone.iter().any(|g| Rc::ptr_eq(g, w)));
        }
    }

    /// Calls `follow` at every change for as long as `owner` lives, and once
    /// now.
    pub fn watch<W: IsA<glib::Object>>(&self, owner: &W, follow: impl Fn(&W, Change) + 'static) {
        follow(owner, Change::State);
        let weak = owner.downgrade();
        self.watchers.borrow_mut().push(Rc::new(move |change| {
            weak.upgrade().map(|owner| follow(&owner, change)).is_some()
        }));
    }

    pub fn presence(&self) -> Presence {
        self.presence.get()
    }

    pub fn snapshot(&self) -> Rc<Snapshot> {
        self.snapshot.borrow().clone()
    }

    pub fn countries(&self) -> Rc<Vec<CountryRow>> {
        self.countries.borrow().clone()
    }

    pub fn profiles(&self) -> Rc<Vec<ProfileRow>> {
        self.profiles.borrow().clone()
    }

    /// The last counts of NetShield, while it works.
    pub fn blocked(&self) -> Option<Blocked> {
        self.blocked.get()
    }

    /// Asks the server what NetShield blocked, for [`blocked`](Self::blocked).
    pub fn read_blocked(self: &Rc<Self>) {
        let core = self.clone();
        glib::spawn_future_local(async move {
            if let Some(Ok(Reply::Stats {
                malware,
                ads,
                trackers,
            })) = core.call(Request::NetShieldStats).await
            {
                core.blocked.set(Some(Blocked {
                    malware,
                    ads,
                    trackers,
                }));
                core.notify(Change::State);
            }
        });
    }

    pub fn logged_in(&self) -> bool {
        self.snapshot().session_state == session_state::LOGGED_IN
    }

    /// Whether the plan is known to be the free one.
    pub fn free_plan(&self) -> bool {
        self.presence() == Presence::Present && self.snapshot().max_tier == 0
    }

    /// The tunnel is up, or on its way back: a new connection is a switch.
    pub fn online(&self) -> bool {
        [connection_state::CONNECTED, connection_state::RECONNECTING]
            .contains(&self.snapshot().connection_state.as_str())
    }

    /// The busy names of the calls in flight.
    fn busy_names(&self) -> Vec<String> {
        self.busy
            .borrow()
            .values()
            .flatten()
            .chain(self.hold.borrow().held())
            .cloned()
            .collect()
    }

    /// Whether a call named `name` (`Connect`, `SetSettings:Ipv6`) is in
    /// flight.
    pub fn is_busy(&self, name: &str) -> bool {
        self.busy_names().iter().any(|busy| busy == name)
    }

    /// The call that holds every other change of the settings back:
    /// `ResetSettings` or `DisableKillSwitch`.
    pub fn exclusive(&self) -> Option<&'static str> {
        exclusive_call(&self.busy_names())
    }

    /// Whether the value of `key` in `Settings` is in effect.
    pub fn status(&self, key: &str) -> KeyStatus {
        let snapshot = self.snapshot();
        let mut in_flight: BTreeSet<String> = keys_in_flight(&self.busy_names(), &snapshot);
        in_flight.extend(self.settling.borrow_mut().keys(&snapshot, Instant::now()));
        key_status(key, &snapshot, &in_flight)
    }

    /// Sends `request` and waits for its answer. `None` when the same call
    /// is already in flight: a second click does nothing.
    pub async fn call(self: &Rc<Self>, request: Request) -> Option<Answer> {
        let names = busy_names(&request);
        if names.iter().any(|name| self.is_busy(name)) {
            return None;
        }
        let connect = matches!(request, Request::Connect(_));
        let id = self.client.request(request)?;
        let (tx, rx) = oneshot::channel();
        self.waiting.borrow_mut().insert(id, tx);
        if !names.is_empty() {
            if connect {
                self.hold.borrow_mut().sent(id);
            }
            self.busy.borrow_mut().insert(id, names);
            self.notify(Change::Busy);
        }
        rx.await.ok()
    }

    fn read_lists(self: &Rc<Self>) {
        if self.logged_in() {
            self.read_countries();
            self.read_profiles();
        } else {
            self.countries.take();
            self.profiles.take();
            self.notify(Change::Servers);
            self.notify(Change::Profiles);
        }
    }

    fn read_countries(self: &Rc<Self>) {
        let core = self.clone();
        glib::spawn_future_local(async move {
            if let Some(Ok(Reply::Countries(rows))) = core.call(Request::ListCountries).await {
                core.countries.replace(Rc::new(rows));
                core.notify(Change::Servers);
            }
        });
    }

    fn read_profiles(self: &Rc<Self>) {
        let core = self.clone();
        glib::spawn_future_local(async move {
            if let Some(Ok(Reply::Profiles(rows))) = core.call(Request::ListProfiles).await {
                core.profiles.replace(Rc::new(rows));
                core.notify(Change::Profiles);
            }
        });
    }

    /// Drops a login held for its CAPTCHA, at the end of the app.
    pub fn forget_login(&self) {
        self.client.forget_login();
    }
}
