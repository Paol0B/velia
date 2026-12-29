//! The server list: loaded from the cache and the API after every login or
//! restore, kept fresh on timers, and served by `ListCountries` and
//! `ListServers`.
//!
//! # Concurrency
//!
//! One task per login (`run`) does every fetch, one after the other, so
//! fetches never race each other. `refresh_location_if_stale` only signals
//! it, so no request ever runs in a caller's future. A signal never cuts
//! short the wait before a failed location is read again.
//!
//! `manage` starts the task when `SessionState` turns `logged-in` and ends it
//! by changing the generation: a task whose generation is no longer current
//! changes nothing and returns at its next step. A request already sent is
//! never cancelled, it runs to its end and its result is dropped. Every
//! change of memory or of the cache files checks the generation under the
//! lock the change needs, and a new generation empties them only after it is
//! current. The state of "Cambia server" lives here too: see `change_server`.
//!
//! A reading of the location is also shown in `Location`, and
//! emptied with the generation; a list or loads that change something emit
//! `ServersChanged` and show the load of the tunnel's server in
//! `Connection`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, watch};
use tokio::time::sleep_until;
use velia_api::servers::{self as api, ClientConfig};
use velia_api::{Conditional, Error};
use velia_core::change_server::ChangeServerLimits;
use velia_core::{
    CityNames, CountryCode, LoadUpdate, LogicalServer, ServerList, is_available, jittered,
    natural_cmp, parse_loads,
};
use velia_dbus::{DaemonError, keys};
use zbus::{OwnedVariant, Variant};

use crate::Daemon;
use crate::cache::Cache;
use crate::state::UserLocation;

/// The longest `Query` of a `ListServers` filter, in characters.
const MAX_QUERY: usize = 64;
/// The most servers a `Query` without `Country` gives.
const MAX_QUERY_RESULTS: usize = 200;

/// One dictionary of `ListCountries` or `ListServers`.
pub(crate) type Dict = HashMap<&'static str, Variant<'static>>;

/// The server list with what `Connect` needs from the account.
#[derive(Clone, Debug)]
pub struct CatalogView {
    pub list: Arc<ServerList>,
    pub max_tier: u8,
    pub wireguard_port: u16,
    /// The TLS ports of Stealth, `ClientConfig::wireguard_tls_ports`.
    pub stealth_ports: Vec<u16>,
    /// The limits of "Cambia server": `clientconfig`, or the defaults.
    pub change_server: ChangeServerLimits,
    /// The names of the cities in the daemon's language; empty
    /// in English and until they are read.
    pub names: Arc<CityNames>,
}

struct Located {
    /// The only part of the location that is kept: the IP is never stored.
    netzone: Option<String>,
    at: Instant,
}

pub(crate) struct Servers {
    /// Changed by every login, restore, logout and expiry.
    generation: watch::Sender<u64>,
    list: watch::Sender<Option<Arc<ServerList>>>,
    client_config: Mutex<Option<ClientConfig>>,
    location: Mutex<Option<Located>>,
    /// Held while the cache files change, and while the state of "Cambia
    /// server" changes with them.
    pub(crate) cache: tokio::sync::Mutex<()>,
    /// The state of "Cambia server", as `change-server.json` holds it, and the
    /// change not counted yet. A change of it holds `cache` and checks the
    /// generation.
    pub(crate) change_server: Mutex<crate::change_server::Memory>,
    /// A wish to read the location again if it is stale; the task of the
    /// session answers it.
    location_wanted: Notify,
    /// The wish is to read it whatever its age.
    location_forced: AtomicBool,
    /// The names of the cities in the daemon's language: from the cache,
    /// then from the API. They stay across sessions.
    names: Mutex<Arc<CityNames>>,
}

impl Servers {
    pub(crate) fn new() -> Self {
        Self {
            generation: watch::Sender::new(0),
            list: watch::Sender::new(None),
            client_config: Mutex::new(None),
            location: Mutex::new(None),
            cache: tokio::sync::Mutex::new(()),
            change_server: Mutex::new(crate::change_server::Memory::default()),
            location_wanted: Notify::new(),
            location_forced: AtomicBool::new(false),
            names: Mutex::new(Arc::new(CityNames::default())),
        }
    }

    pub(crate) fn is_current(&self, generation: u64) -> bool {
        *self.generation.borrow() == generation
    }

    pub(crate) fn generation(&self) -> u64 {
        *self.generation.borrow()
    }

    /// The limits of "Cambia server" the account has, or the defaults.
    pub(crate) fn change_server_limits(&self) -> ChangeServerLimits {
        lock(&self.client_config)
            .as_ref()
            .map(|config| {
                let limits = config.change_server;
                ChangeServerLimits {
                    attempts: limits.attempt_limit,
                    short_delay: Duration::from_secs(limits.short_delay_secs.into()),
                    long_delay: Duration::from_secs(limits.long_delay_secs.into()),
                }
            })
            .unwrap_or_default()
    }

    /// A new generation: whatever the old one still does changes nothing,
    /// and the memory is emptied.
    fn begin(&self) -> u64 {
        let mut generation = 0;
        self.generation.send_modify(|g| {
            *g += 1;
            generation = *g;
        });
        self.list.send_replace(None);
        *lock(&self.client_config) = None;
        *lock(&self.location) = None;
        generation
    }

    /// Publishes `list` for `generation`; whether it differs from the list
    /// it replaces (`ServersChanged`).
    fn set_list(&self, generation: u64, list: ServerList) -> bool {
        let mut changed = false;
        self.list.send_if_modified(|current| {
            let wanted = self.is_current(generation);
            if wanted {
                changed = current
                    .as_ref()
                    .is_none_or(|old| old.servers != list.servers);
                *current = Some(Arc::new(list));
            }
            wanted
        });
        changed
    }

    /// Applies `loads` to the list in place, so that a refresh never holds
    /// two lists. A list that a `CatalogView` still holds is copied first:
    /// it never changes under its reader. Whether a load, score or status
    /// changed.
    fn apply_loads(&self, generation: u64, loads: &[LoadUpdate]) -> bool {
        let mut changed = false;
        self.list.send_if_modified(|current| match current {
            Some(list) if self.is_current(generation) => {
                changed = Arc::make_mut(list).apply_loads(loads);
                true
            }
            _ => false,
        });
        changed
    }

    /// The list now, if any.
    fn current(&self) -> Option<Arc<ServerList>> {
        self.list.borrow().clone()
    }

    fn netzone(&self) -> Option<String> {
        lock(&self.location)
            .as_ref()
            .and_then(|located| located.netzone.clone())
    }

    /// The TLS ports of Stealth, once `clientconfig` was read.
    pub(crate) fn tls_ports(&self) -> Option<Vec<u16>> {
        lock(&self.client_config)
            .as_ref()
            .map(|config| config.wireguard_tls_ports.clone())
    }

    /// The UDP ports of WireGuard, once `clientconfig` was read.
    pub(crate) fn wireguard_udp_ports(&self) -> Option<Vec<u16>> {
        lock(&self.client_config)
            .as_ref()
            .map(|config| config.wireguard_udp_ports.clone())
    }

    /// The UDP port of WireGuard and the TLS ports of Stealth.
    fn ports(&self) -> (u16, Vec<u16>) {
        let config = lock(&self.client_config).clone().unwrap_or_default();
        let wireguard = config.wireguard_udp_ports.first().copied().unwrap_or(443);
        (wireguard, config.wireguard_tls_ports)
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Daemon {
    /// The server list and the plan of the account. Waits up to `wait` for
    /// the first list and the account information.
    ///
    /// `InvalidState` when logged out, or when they are not ready in time.
    pub async fn catalog(&self, wait: Duration) -> Result<CatalogView, DaemonError> {
        if !*self.logged_in().borrow() {
            return Err(DaemonError::InvalidState("not logged in".into()));
        }
        let mut list = self.servers.list.subscribe();
        let mut account = self.account();
        let ready = tokio::time::timeout(wait, async {
            let list = list
                .wait_for(Option::is_some)
                .await
                .ok()
                .and_then(|list| list.clone());
            let account = account
                .wait_for(Option::is_some)
                .await
                .ok()
                .and_then(|account| account.clone());
            list.zip(account)
        })
        .await;
        match ready {
            Ok(Some((list, account))) => {
                let (wireguard_port, stealth_ports) = self.servers.ports();
                Ok(CatalogView {
                    list,
                    max_tier: account.max_tier,
                    wireguard_port,
                    stealth_ports,
                    change_server: self.servers.change_server_limits(),
                    names: Arc::clone(&lock(&self.servers.names)),
                })
            }
            _ => Err(DaemonError::InvalidState(
                "the server list is not ready".into(),
            )),
        }
    }

    /// Asks the session's task to read the location again when it is older
    /// than `Intervals::location_max_age`. Meant for after a disconnection.
    /// Returns at once and never makes a request itself: dropping the
    /// future, or calling it many times, is harmless. Does nothing unless
    /// logged in and disconnected.
    pub async fn refresh_location_if_stale(&self) {
        if self.may_read_location() && self.location_is_stale() {
            self.servers.location_wanted.notify_one();
        }
    }

    /// Asks the session's task to read the location again now, whatever its
    /// age: it is renewed after every disconnection. Returns at once and
    /// never makes a request itself, like
    /// [`Daemon::refresh_location_if_stale`]. Does nothing unless logged in
    /// and disconnected.
    pub async fn refresh_location(&self) {
        if self.may_read_location() {
            self.servers
                .location_forced
                .store(true, AtomicOrdering::SeqCst);
            self.servers.location_wanted.notify_one();
        }
    }

    /// Logged in, and no tunnel, nor one being looked for at start or that
    /// NetworkManager may hold unknown.
    fn may_read_location(&self) -> bool {
        *self.logged_in().borrow() && self.connection.is_disconnected()
    }

    fn location_is_stale(&self) -> bool {
        lock(&self.servers.location)
            .as_ref()
            .is_none_or(|located| located.at.elapsed() >= self.config.intervals.location_max_age)
    }

    /// Reads the loads now, as their timer does, for the current session.
    #[doc(hidden)]
    pub async fn refresh_loads_for_tests(self: &Arc<Self>) {
        let generation = self.servers.generation();
        let _ = fetch_loads(self, generation).await;
    }
}

/// After a list or loads of `generation` that changed something:
/// `Connection` shows the new load, then `ServersChanged`.
async fn servers_changed(daemon: &Daemon, generation: u64) {
    if !daemon.servers.is_current(generation) {
        return;
    }
    if let Some(list) = daemon.servers.current() {
        crate::connection::show_load(daemon, &list).await;
    }
    daemon.state.servers_changed().await;
}

/// Deletes the cache files, the state of "Cambia server" among them: the end
/// of a session.
pub(crate) async fn clear_cache(daemon: &Daemon) {
    let _held = daemon.servers.cache.lock().await;
    let dir = daemon.config.cache_dir.clone();
    match tokio::task::spawn_blocking(move || Cache::new(&dir).clear()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!("cannot delete the cache: {e}"),
        Err(e) => tracing::warn!("cannot delete the cache: {e}"),
    }
}

/// Deletes the files of a server list that is not valid, unless `generation`
/// is over: the cache then belongs to a later session, whose list may be
/// valid.
async fn clear_list(daemon: &Daemon, generation: u64) {
    let _held = daemon.servers.cache.lock().await;
    if !daemon.servers.is_current(generation) {
        return;
    }
    let dir = daemon.config.cache_dir.clone();
    match tokio::task::spawn_blocking(move || Cache::new(&dir).clear_list()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!("cannot delete the server list cache: {e}"),
        Err(e) => tracing::warn!("cannot delete the server list cache: {e}"),
    }
}

/// Starts the task that follows the session.
pub(crate) fn start(daemon: &Arc<Daemon>) {
    tokio::spawn(manage(Arc::clone(daemon)));
}

async fn manage(daemon: Arc<Daemon>) {
    let mut logged_in = daemon.logged_in();
    let mut running = false;
    let mut first = true;
    loop {
        let on = *logged_in.borrow_and_update();
        let generation = daemon.servers.begin();
        // A cache found at start belongs to the session about to be
        // restored. Any later change ends the session it came from.
        if !first && (!on || running) {
            clear_cache(&daemon).await;
        }
        first = false;
        running = on;
        // The generation is new: a reading of the old one shows nothing.
        daemon.state.update(|state| state.location = None).await;
        crate::change_server::reset(&daemon).await;
        if on {
            tokio::spawn(run(Arc::clone(&daemon), generation));
        }
        if logged_in.changed().await.is_err() {
            return;
        }
    }
}

/// How a step ended.
#[derive(PartialEq, Eq)]
enum Outcome {
    Done,
    Retry,
    /// The session is over: end the task.
    Stop,
}

struct Timer {
    base: Duration,
    due: Instant,
    /// The next wait after a failure.
    retry: Duration,
    retry_first: Duration,
    /// The last fetch failed and `due` is the end of the wait before the
    /// next.
    backing_off: bool,
}

impl Timer {
    fn new(base: Duration, due: Instant, retry_first: Duration) -> Self {
        Self {
            base,
            due,
            retry: retry_first.min(base),
            retry_first,
            backing_off: false,
        }
    }

    fn finished(&mut self, outcome: &Outcome) {
        self.backing_off = *outcome == Outcome::Retry;
        if self.backing_off {
            self.due = Instant::now() + self.retry;
            self.retry = (self.retry * 2).min(self.base);
        } else {
            self.due = Instant::now() + jittered(self.base, &mut rand::rng());
            self.retry = self.retry_first.min(self.base);
        }
    }
}

async fn run(daemon: Arc<Daemon>, generation: u64) {
    let mut stop = daemon.servers.generation.subscribe();
    let intervals = daemon.config.intervals.clone();
    let now = Instant::now();
    let mut last_modified = None;

    crate::change_server::load(&daemon, generation).await;
    let from_cache = match load_cache(&daemon, generation).await {
        Some(modified) => {
            last_modified = modified;
            true
        }
        None => false,
    };
    let first = intervals.retry_first;
    let mut location = Timer::new(intervals.location_max_age, now, first);
    let mut config = Timer::new(intervals.client_config, now, first);
    let mut logicals = Timer::new(intervals.logicals, now, first);
    // A list from the cache may be old: its loads are read at once.
    let loads_due = if from_cache {
        now
    } else {
        now + jittered(intervals.loads, &mut rand::rng())
    };
    let mut loads = Timer::new(intervals.loads, loads_due, first);
    // The names of the cities, in a language other than English.
    let language = daemon.config.base_language();
    let mut cities = if language == "en" {
        None
    } else {
        let due = load_city_names(&daemon, &language, intervals.city_names).await;
        Some(Timer::new(intervals.city_names, due, first))
    };

    loop {
        if !daemon.servers.is_current(generation) {
            return;
        }
        let now = Instant::now();
        if location.due <= now {
            // Never from a tunnel: its address is not the user's.
            let outcome = if daemon.may_read_location() {
                fetch_location(&daemon, generation).await
            } else {
                Outcome::Done
            };
            if outcome == Outcome::Stop {
                return;
            }
            location.finished(&outcome);
        }
        if config.due <= now {
            let outcome = fetch_client_config(&daemon, generation).await;
            if outcome == Outcome::Stop {
                return;
            }
            config.finished(&outcome);
        }
        if logicals.due <= now {
            let outcome = fetch_logicals(&daemon, generation, &mut last_modified).await;
            if outcome == Outcome::Stop {
                return;
            }
            logicals.finished(&outcome);
        }
        if loads.due <= now {
            let outcome = fetch_loads(&daemon, generation).await;
            if outcome == Outcome::Stop {
                return;
            }
            loads.finished(&outcome);
        }
        if let Some(cities) = cities.as_mut().filter(|cities| cities.due <= now) {
            let outcome = fetch_city_names(&daemon, generation, &language).await;
            if outcome == Outcome::Stop {
                return;
            }
            cities.finished(&outcome);
        }
        let next = location
            .due
            .min(config.due)
            .min(logicals.due)
            .min(loads.due)
            .min(cities.as_ref().map_or(loads.due, |cities| cities.due));
        tokio::select! {
            () = sleep_until(next.into()) => {}
            // A new generation: the session ended.
            _ = stop.changed() => return,
            () = daemon.servers.location_wanted.notified() => {
                let forced = daemon.servers.location_forced.swap(false, AtomicOrdering::SeqCst);
                // A failed read waits its turn: the signal does not cut the
                // wait short, and the read after it answers the signal.
                if !location.backing_off
                    && daemon.may_read_location()
                    && (forced || daemon.location_is_stale())
                {
                    location.due = Instant::now();
                }
            }
        }
    }
}

impl Daemon {
    /// Reads the server list cache as the task of a login does, for the
    /// current generation or for one that is over; whether it published a
    /// list.
    #[doc(hidden)]
    pub async fn load_cache_for_tests(&self, current: bool) -> bool {
        let generation = self.servers.generation();
        let generation = if current {
            generation
        } else {
            generation.wrapping_sub(1)
        };
        load_cache(self, generation).await.is_some()
    }
}

/// Shows the names of the cities of the cache in `language`, if any; when
/// the next read from the API is due: at once without a cache, or once the
/// cache is `interval` old.
async fn load_city_names(daemon: &Daemon, language: &str, interval: Duration) -> Instant {
    let now = Instant::now();
    let dir = daemon.config.cache_dir.clone();
    let wanted = language.to_string();
    let cached = tokio::task::spawn_blocking(move || Cache::new(&dir).read_city_names(&wanted))
        .await
        .ok()
        .flatten();
    let Some((body, written)) = cached else {
        return now;
    };
    match CityNames::from_api_json(&body) {
        Ok(names) => {
            *lock(&daemon.servers.names) = Arc::new(names);
            let age = written.elapsed().unwrap_or(interval);
            now + interval.saturating_sub(age)
        }
        Err(e) => {
            tracing::warn!("the cache of the city names is not valid: {e}");
            now
        }
    }
}

/// `GET /vpn/v1/cities/names` in the daemon's language: the names are shown
/// and cached.
async fn fetch_city_names(daemon: &Daemon, generation: u64, language: &str) -> Outcome {
    let body = match api::get_city_names(&daemon.api, &daemon.config.language).await {
        Ok(body) => body,
        Err(e) => return failed(daemon, "names of the cities", &e).await,
    };
    let names = match CityNames::from_api_json(&body) {
        Ok(names) => names,
        Err(e) => {
            tracing::warn!("cannot read the names of the cities: {e}");
            return Outcome::Retry;
        }
    };
    if !daemon.servers.is_current(generation) {
        return Outcome::Done;
    }
    tracing::info!("names of the cities: {} in {language}", names.len());
    let cached = names.to_json();
    let changed = {
        let mut current = lock(&daemon.servers.names);
        let changed = **current != names;
        *current = Arc::new(names);
        changed
    };
    let dir = daemon.config.cache_dir.clone();
    let language = language.to_string();
    let written =
        tokio::task::spawn_blocking(move || Cache::new(&dir).write_city_names(&language, &cached))
            .await;
    match written {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!("cannot write the cache of the city names: {e}"),
        Err(e) => tracing::warn!("cannot write the cache of the city names: {e}"),
    }
    if changed {
        servers_changed(daemon, generation).await;
    }
    Outcome::Done
}

/// Publishes the list in the cache, if it is valid; its `Last-Modified`
/// (`Some(None)` when it has none). A cache that cannot be parsed is deleted.
async fn load_cache(daemon: &Daemon, generation: u64) -> Option<Option<String>> {
    let dir = daemon.config.cache_dir.clone();
    let cached = tokio::task::spawn_blocking(move || Cache::new(&dir).read())
        .await
        .ok()??;
    let last_modified = cached.last_modified;
    let (parsed, took, _body) = parse_list(cached.body).await?;
    match parsed {
        Ok(list) => {
            tracing::info!(
                "server list from the cache: {} servers, parsed in {} ms",
                list.servers.len(),
                took.as_millis()
            );
            if daemon.servers.set_list(generation, list) {
                servers_changed(daemon, generation).await;
            }
            Some(last_modified)
        }
        Err(e) => {
            tracing::warn!("the server list cache is not valid and is deleted: {e}");
            clear_list(daemon, generation).await;
            None
        }
    }
}

/// Parses `body` and gives it back, so that only one copy of it exists.
async fn parse_list(
    body: Vec<u8>,
) -> Option<(
    Result<ServerList, velia_core::ParseError>,
    Duration,
    Vec<u8>,
)> {
    tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let parsed = ServerList::from_api_json(&body);
        (parsed, started.elapsed(), body)
    })
    .await
    .ok()
}

/// What to do after a failed request.
async fn failed(daemon: &Daemon, what: &str, error: &Error) -> Outcome {
    if matches!(error, Error::SessionExpired) {
        daemon.session_expired().await;
        return Outcome::Stop;
    }
    tracing::warn!("cannot read the {what}: {error}");
    Outcome::Retry
}

async fn fetch_location(daemon: &Daemon, generation: u64) -> Outcome {
    match api::get_location(&daemon.api).await {
        Ok(location) => {
            // The location holds the user's IP: nothing of it is logged.
            // `Located` keeps only the netzone; the `Location` property
            // shows the rest, as the contract wants.
            let located = Located {
                netzone: location.netzone(),
                at: Instant::now(),
            };
            {
                let mut slot = lock(&daemon.servers.location);
                if daemon.servers.is_current(generation) {
                    *slot = Some(located);
                }
            }
            let shown = UserLocation {
                ip: location.ip,
                country: location.country,
                isp: location.isp.filter(|isp| !isp.is_empty()),
                latitude: location.lat.filter(|lat| lat.is_finite()),
                longitude: location.long.filter(|long| long.is_finite()),
            };
            daemon
                .state
                .update(|state| {
                    // Checked under the state lock: a new generation empties
                    // `Location` after it is current.
                    if daemon.servers.is_current(generation) {
                        state.location = Some(shown);
                    }
                })
                .await;
            Outcome::Done
        }
        Err(Error::SessionExpired) => {
            daemon.session_expired().await;
            Outcome::Stop
        }
        Err(_) => {
            tracing::warn!("cannot read the location");
            Outcome::Retry
        }
    }
}

async fn fetch_client_config(daemon: &Daemon, generation: u64) -> Outcome {
    match api::get_client_config(&daemon.api).await {
        Ok(config) => {
            {
                let mut slot = lock(&daemon.servers.client_config);
                if daemon.servers.is_current(generation) {
                    *slot = Some(config);
                }
            }
            // The limits of "Cambia server" may have changed.
            daemon.publish_change_server_at().await;
            // A Stealth tunnel adopted at start gets its real ports.
            crate::protection::client_config_known(daemon).await;
            Outcome::Done
        }
        Err(e) => failed(daemon, "client configuration", &e).await,
    }
}

async fn fetch_logicals(
    daemon: &Daemon,
    generation: u64,
    last_modified: &mut Option<String>,
) -> Outcome {
    let netzone = daemon.servers.netzone();
    let reply = api::get_logicals(&daemon.api, last_modified.as_deref(), netzone.as_deref()).await;
    let (body, modified) = match reply {
        Ok(Conditional::NotModified) => return Outcome::Done,
        Ok(Conditional::Modified {
            body,
            last_modified,
        }) => (body, last_modified),
        Err(e) => return failed(daemon, "server list", &e).await,
    };
    let Some((parsed, took, body)) = parse_list(body).await else {
        return Outcome::Retry;
    };
    let list = match parsed {
        Ok(list) => list,
        Err(e) => {
            tracing::warn!("cannot read the server list: {e}");
            return Outcome::Retry;
        }
    };
    tracing::info!(
        "server list: {} servers, parsed in {} ms",
        list.servers.len(),
        took.as_millis()
    );
    let changed = daemon.servers.set_list(generation, list);
    *last_modified = modified.clone();
    write_cache(daemon, generation, body, modified).await;
    if changed {
        servers_changed(daemon, generation).await;
    }
    Outcome::Done
}

async fn write_cache(daemon: &Daemon, generation: u64, body: Vec<u8>, modified: Option<String>) {
    let _held = daemon.servers.cache.lock().await;
    if !daemon.servers.is_current(generation) {
        return;
    }
    let dir = daemon.config.cache_dir.clone();
    let written =
        tokio::task::spawn_blocking(move || Cache::new(&dir).write(&body, modified.as_deref()))
            .await;
    match written {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::warn!("cannot write the server list cache: {e}"),
        Err(e) => tracing::warn!("cannot write the server list cache: {e}"),
    }
}

async fn fetch_loads(daemon: &Arc<Daemon>, generation: u64) -> Outcome {
    if daemon.servers.list.borrow().is_none() {
        return Outcome::Done;
    }
    let netzone = daemon.servers.netzone();
    let body = match api::get_loads(&daemon.api, netzone.as_deref()).await {
        Ok(body) => body,
        Err(e) => return failed(daemon, "server loads", &e).await,
    };
    let owner = Arc::clone(daemon);
    let applied = tokio::task::spawn_blocking(move || {
        let loads = parse_loads(&body)?;
        Ok::<_, velia_core::ParseError>(owner.servers.apply_loads(generation, &loads))
    })
    .await;
    match applied {
        Ok(Ok(changed)) => {
            if changed {
                servers_changed(daemon, generation).await;
            }
            Outcome::Done
        }
        Ok(Err(e)) => {
            tracing::warn!("cannot read the server loads: {e}");
            Outcome::Retry
        }
        Err(e) => {
            tracing::warn!("cannot read the server loads: {e}");
            Outcome::Retry
        }
    }
}

/// `ListCountries`.
pub(crate) fn country_dicts(view: &CatalogView) -> Vec<Dict> {
    view.list
        .countries(view.max_tier)
        .into_iter()
        .map(|country| {
            let mut dict = Dict::from([
                (keys::CODE, Variant::from(country.code.to_string())),
                (keys::SERVERS, Variant::from(country.servers)),
                (keys::AVAILABLE, Variant::from(country.available)),
                (keys::FEATURES, Variant::from(country.features.0)),
            ]);
            if let Some((latitude, longitude)) = country.location {
                dict.insert(keys::LATITUDE, Variant::from(latitude));
                dict.insert(keys::LONGITUDE, Variant::from(longitude));
            }
            dict
        })
        .collect()
}

/// A `ListServers` filter: `Country`, `Query` or both.
pub(crate) struct ListFilter {
    country: Option<CountryCode>,
    query: Option<String>,
}

/// Reads a `ListServers` filter by the rules of the contract.
pub(crate) fn list_filter(
    filter: &HashMap<String, OwnedVariant>,
) -> Result<ListFilter, DaemonError> {
    let country = filter
        .get(keys::COUNTRY)
        .map(|value| {
            let text = String::try_from(value.clone())
                .map_err(|_| DaemonError::InvalidArguments("Country must be a string".into()))?;
            text.parse().map_err(|_| {
                DaemonError::InvalidArguments("Country must be two letters, such as CH".into())
            })
        })
        .transpose()?;
    let query = filter
        .get(keys::QUERY)
        .map(|value| {
            let text = String::try_from(value.clone())
                .map_err(|_| DaemonError::InvalidArguments("Query must be a string".into()))?;
            let length = text.chars().count();
            if length == 0 || length > MAX_QUERY {
                return Err(DaemonError::InvalidArguments(format!(
                    "Query must hold 1 to {MAX_QUERY} characters"
                )));
            }
            Ok(text)
        })
        .transpose()?;
    if country.is_none() && query.is_none() {
        return Err(DaemonError::InvalidArguments(
            "the filter needs Country or Query".into(),
        ));
    }
    Ok(ListFilter { country, query })
}

/// `ListServers`: the servers that exit in the filter's country, Secure
/// Core included, in natural order of their names; with `Query`, those whose
/// name or city holds it, by country first, at most 200 without `Country`.
pub(crate) fn server_dicts(view: &CatalogView, filter: &ListFilter) -> Vec<Dict> {
    let servers: Vec<&LogicalServer> = match (&filter.query, filter.country) {
        (Some(text), country) => {
            let limit = if country.is_some() {
                usize::MAX
            } else {
                MAX_QUERY_RESULTS
            };
            view.list.query_named(text, country, limit, &view.names)
        }
        (None, Some(country)) => {
            let mut servers: Vec<_> = view
                .list
                .servers
                .iter()
                .filter(|server| server.exit_country == country)
                .collect();
            servers.sort_by(|a, b| natural_cmp(&a.name, &b.name));
            servers
        }
        (None, None) => Vec::new(),
    };
    servers
        .into_iter()
        .map(|server| {
            let mut dict = Dict::from([
                (keys::NAME, Variant::from(server.name.to_string())),
                (
                    keys::EXIT_COUNTRY,
                    Variant::from(server.exit_country.to_string()),
                ),
                (
                    keys::ENTRY_COUNTRY,
                    Variant::from(server.entry_country.to_string()),
                ),
                (keys::TIER, Variant::from(u32::from(server.tier))),
                (keys::FEATURES, Variant::from(server.features.0)),
                (keys::LOAD, Variant::from(u32::from(server.load))),
                (keys::SCORE, Variant::from(server.score)),
                (keys::ENABLED, Variant::from(server.is_enabled())),
                (
                    keys::AVAILABLE,
                    Variant::from(is_available(server, view.max_tier)),
                ),
            ]);
            if let Some(city) = &server.city {
                dict.insert(keys::CITY, Variant::from(city.to_string()));
                if let Some(name) = view.names.get(server.exit_country, city) {
                    dict.insert(keys::CITY_NAME, Variant::from(name.to_string()));
                }
            }
            if let Some(state) = view.list.state(server) {
                dict.insert(keys::STATE, Variant::from(state.to_string()));
            }
            dict
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one_server_list() -> ServerList {
        let body = br#"{"LogicalServers":[{"ID":"a","Name":"CH#1","EntryCountry":"CH",
            "ExitCountry":"CH","Load":10,"Score":1.0,"Status":1,"Servers":[]}]}"#;
        ServerList::from_api_json(body).unwrap()
    }

    fn load(load: u8) -> Vec<LoadUpdate> {
        vec![LoadUpdate {
            id: "a".into(),
            load,
            score: 1.0,
            status: 1,
        }]
    }

    fn current(servers: &Servers) -> Arc<ServerList> {
        servers.list.borrow().clone().unwrap()
    }

    #[test]
    fn loads_change_the_list_in_place_unless_it_is_read() {
        let servers = Servers::new();
        let generation = servers.generation();
        servers.set_list(generation, one_server_list());
        let before = Arc::as_ptr(&current(&servers));
        assert!(servers.apply_loads(generation, &load(20)));
        let after = current(&servers);
        assert_eq!(after.servers[0].load, 20);
        assert!(
            std::ptr::eq(Arc::as_ptr(&after), before),
            "the list was copied"
        );
        // A list someone reads never changes under them: it is copied.
        let held = after;
        servers.apply_loads(generation, &load(30));
        assert_eq!(held.servers[0].load, 20);
        assert_eq!(current(&servers).servers[0].load, 30);
        // A generation that is over changes nothing.
        servers.apply_loads(generation + 1, &load(40));
        assert_eq!(current(&servers).servers[0].load, 30);
    }

    #[test]
    fn names_sort_by_number() {
        let mut names = ["CH#10", "IS-CH#1", "CH#2", "CH#1", "CH#09"];
        names.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(names, ["CH#1", "CH#2", "CH#09", "CH#10", "IS-CH#1"]);
    }
}
