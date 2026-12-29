//! The route to the API: direct, or through an alternative host found with
//! DNS-over-HTTPS when the API does not answer.
//!
//! A search starts when a request cannot connect, or when the alternative
//! route expired. One search runs at a time, and the requests that wait for it
//! share its outcome. It pings the direct API and, with the alternative route
//! on, from [`DIRECT_WAIT`] after the failed attempt began or as soon as that
//! ping fails, asks the DNS-over-HTTPS providers for the TXT records of
//! [`alternative_domain`] and pings the hosts they name, with the alternative
//! pins only. The first route that answers wins; an alternative host stays the
//! route until the TTL of its record. When no new host answers, an expired
//! alternative host is tried last. The whole search ends [`SEARCH_LIMIT`]
//! after the failed attempt began.
//!
//! While the kill switch blocks the network, every name,
//! the direct API's and the alternative hosts', resolves with
//! DNS-over-HTTPS (`doh_resolve`), never with the system resolver, and only
//! with the alternative route on.
//!
//! Values and logic from Proton code:
//!
//! - Source: ProtonVPN/python-proton-core, commit
//!   9bd4662ddde2d439e4e8c900f0431e23958bd512,
//!   `proton/session/transports/alternativerouting.py` lines 42-54
//!   (`DNS_PROVIDERS`, `DELAY_DNS_REQUEST`), 65-67 (`_compute_ar_domain`) and
//!   105-170 (`_get_alternative_routes`), and
//!   `proton/session/transports/auto.py` lines 68-82 (`_ping_via_transport`:
//!   `/tests/ping` must answer `{"Code": 1000}`).
//! - Copyright (c) 2023 Proton AG. License: GPL-3.0-or-later.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rand::Rng;
use rand::seq::SliceRandom;
use reqwest::Url;
use serde_json::Value;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinSet;

use crate::Error;
use crate::doh::{self, AddressPolicy, BlockedResolver, DohResolver};
use crate::http::{client_builder, identity_headers, read, transport_error, write};
use crate::identity::ClientIdentity;
use crate::pins;

/// How long after the failed attempt began a search starts on the
/// alternative route, unless the direct ping fails sooner; the direct ping
/// itself goes on until the search ends. Also the limit of each alternative
/// host's ping.
pub const DIRECT_WAIT: Duration = Duration::from_secs(5);

/// The longest a search runs, counted from the start of the attempt that
/// could not connect (from the search's own start when an expired alternative
/// route is renewed).
pub const SEARCH_LIMIT: Duration = Duration::from_secs(15);

/// The DNS-over-HTTPS providers, Google then Quad9, asked at
/// `https://<address>/dns-query`.
pub const DOH_PROVIDERS: [&str; 8] = [
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "9.9.9.11",
    "149.112.112.11",
    "2620:fe::11",
    "2620:fe::fe:11",
];

const DOH_PATH: &str = "/dns-query";

/// Between two pairs of DoH queries (python-proton-core `DELAY_DNS_REQUEST`).
const DOH_STAGGER: Duration = Duration::from_secs(2);

/// The longest an alternative route is kept, whatever the TTL of its record,
/// which may be up to 136 years: a record must not keep the client off the
/// direct API for more than a day.
const MAX_ROUTE_LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// How long an expired alternative route kept by the last-resort ping stays
/// the route: while DoH is unusable, the following calls do not each search
/// again and ask Google or Quad9.
const LAST_RESORT_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// The name whose TXT records list the alternative hosts of `api_host`: `d`,
/// the base32 of the host without its padding, then `.protonpro.xyz`.
pub fn alternative_domain(api_host: &str) -> String {
    format!("d{}.protonpro.xyz", base32(api_host.as_bytes()))
}

/// RFC 4648 base32, upper case, without padding.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut text = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8 | u32::from(byte)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(ALPHABET[(buffer >> bits) as usize & 0x1f]));
        }
    }
    if bits > 0 {
        text.push(char::from(ALPHABET[(buffer << (5 - bits)) as usize & 0x1f]));
    }
    text
}

/// Where the requests go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// The base URL the client was built with.
    Direct,
    /// An alternative host found with DNS-over-HTTPS.
    Alternative { host: String },
}

/// The host of a TXT answer, when it is a plain host name: labels of 1 to 63
/// letters, digits and hyphens, no hyphen at either end, at most 253
/// characters, one trailing dot dropped. With `allow_port`, for test builds, a
/// `:<port>` may follow. Anything else, such as a URL, is refused, as
/// python-proton-core `DNSParser._is_valid_hostname` does. A name whose last
/// label is all digits or starts with `0x` is refused too, unless it is a
/// dotted-quad IPv4 address: no top-level domain is numeric, and the URL
/// parser would read `127.1`, `2130706433` or `0x7f.1` as an IPv4 address.
pub(crate) fn alternative_host(txt: &str, allow_port: bool) -> Option<String> {
    let (name, port) = match txt.split_once(':') {
        Some((name, port)) if allow_port => (name, Some(port)),
        Some(_) => return None,
        None => (txt, None),
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    if name.len() > 253 || !name.split('.').all(label_ok) {
        return None;
    }
    let last = name.rsplit('.').next().unwrap_or(name);
    let numeric = last.bytes().all(|b| b.is_ascii_digit())
        || last.starts_with("0x")
        || last.starts_with("0X");
    if numeric && name.parse::<std::net::Ipv4Addr>().is_err() {
        return None;
    }
    match port {
        None => Some(name.to_string()),
        Some(port) => {
            let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
            let port: u16 = port.parse().ok().filter(|_| digits)?;
            Some(format!("{name}:{port}"))
        }
    }
}

/// The DoH URLs of [`DOH_PROVIDERS`].
pub(crate) fn default_doh_endpoints() -> Vec<String> {
    DOH_PROVIDERS
        .iter()
        .map(|address| {
            if address.contains(':') {
                format!("https://[{address}]{DOH_PATH}")
            } else {
                format!("https://{address}{DOH_PATH}")
            }
        })
        .collect()
}

/// When to send each DoH query: the IPv4 and the IPv6 endpoints, each in a
/// random order, one of each at once, then one of each every
/// [`DOH_STAGGER`], as python-proton-core `_get_alternative_routes`.
pub(crate) fn doh_schedule(endpoints: &[String], rng: &mut impl Rng) -> Vec<(Duration, String)> {
    let (mut ipv6, mut ipv4): (Vec<&String>, Vec<&String>) = endpoints.iter().partition(|url| {
        Url::parse(url)
            .ok()
            .is_some_and(|url| url.host_str().is_some_and(|host| host.starts_with('[')))
    });
    ipv4.shuffle(rng);
    ipv6.shuffle(rng);
    let mut schedule = Vec::with_capacity(endpoints.len());
    for (step, delay) in (0..ipv4.len().max(ipv6.len())).zip((0..).map(|n| DOH_STAGGER * n)) {
        for endpoints in [&ipv4, &ipv6] {
            if let Some(url) = endpoints.get(step) {
                schedule.push((delay, (*url).clone()));
            }
        }
    }
    schedule
}

fn not_reachable() -> Error {
    Error::Network("the API is not reachable, directly or by the alternative route".into())
}

/// The first TLS refusal of a search, shared by its concurrent pings: a
/// refused server key must not read as a network outage. Never held across
/// an `.await`.
type Refusal = std::sync::Mutex<Option<Error>>;

fn note_refusal(refusal: &Refusal, err: Error) {
    let mut refusal = refusal.lock().unwrap_or_else(PoisonError::into_inner);
    if refusal.is_none() && matches!(err, Error::Tls(_)) {
        *refusal = Some(err);
    }
}

/// Where a request goes: the client and the base URL of a route.
pub(crate) struct Target {
    pub(crate) http: reqwest::Client,
    pub(crate) base_url: String,
    /// The route generation the target belongs to.
    generation: u64,
    /// When the search that gave this target began, if one did: a search
    /// after a failure towards it shares that search's limit.
    search_started: Option<Instant>,
    /// Whether `http` resolves names with DNS-over-HTTPS: the network was
    /// blocked when the target was chosen.
    pub(crate) blocked: bool,
}

enum Current {
    Direct,
    Alternative {
        host: String,
        base_url: String,
        expires: Instant,
    },
}

/// The route and the count of its changes, which move together under one lock.
struct RouteState {
    current: Current,
    generation: u64,
}

/// The outcome of the last search, for the requests that waited for it.
#[derive(Default)]
struct SearchLog {
    failure: Option<Error>,
}

/// The route of an [`ApiClient`](crate::ApiClient) and its search.
pub(crate) struct Router {
    /// The TLS configuration of the direct API, for its clients.
    direct_tls: rustls::ClientConfig,
    /// Never held across an `.await`.
    direct_http: RwLock<reqwest::Client>,
    direct_base: String,
    /// The host of `direct_base`, whose [`alternative_domain`] the DoH
    /// queries ask for.
    api_host: String,
    /// Sent with every ping.
    identity: ClientIdentity,
    /// The client accepts `http://`: test clients only.
    allow_http: bool,
    /// Shared with the DoH query tasks, which read it before they ask.
    enabled: Arc<AtomicBool>,
    /// The kill switch blocks the network and the system DNS.
    blocked: AtomicBool,
    /// Grows at every change of `blocked`, with `blocked_changed`: a search
    /// that began before ends with an error.
    blocked_epoch: AtomicU64,
    blocked_changed: Notify,
    /// Never held across an `.await`.
    state: RwLock<RouteState>,
    /// Held while a search runs, so that concurrent failures search once.
    search: Mutex<SearchLog>,
    searches_finished: AtomicU64,
    /// The DoH providers, their client and the resolutions while blocked.
    doh: Arc<DohResolver>,
    /// Never held across an `.await`.
    alternative_pins: RwLock<Vec<[u8; 32]>>,
    /// Built at the first search, not at start. Never held across
    /// an `.await`.
    alternative_http: RwLock<Option<reqwest::Client>>,
    /// The clients used while blocked, which resolve with DoH only: built
    /// at the first use and dropped, with their connections, when the
    /// blocked state changes. Never held across an `.await`.
    blocked_direct_http: RwLock<Option<reqwest::Client>>,
    blocked_alternative_http: RwLock<Option<reqwest::Client>>,
    /// The resolver that stands for the system's in tests. Never held
    /// across an `.await`.
    #[cfg(feature = "insecure-test-transport")]
    system_resolver: RwLock<Option<Arc<dyn reqwest::dns::Resolve>>>,
}

impl Router {
    /// The router of a client whose direct API is `direct_base`, reached with
    /// `direct_tls`. A test client (`allow_http`) starts without DoH
    /// endpoints, so that no test asks the real providers.
    pub(crate) fn new(
        direct_tls: rustls::ClientConfig,
        direct_base: String,
        identity: ClientIdentity,
        allow_http: bool,
    ) -> Result<Self, Error> {
        let direct_http = client_builder(direct_tls.clone())
            .https_only(!allow_http)
            .build()
            .map_err(|e| Error::Tls(format!("cannot build the HTTP client: {e}")))?;
        let api_host = Url::parse(&direct_base)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_default();
        let doh_endpoints = if allow_http {
            Vec::new()
        } else {
            default_doh_endpoints()
        };
        let enabled = Arc::new(AtomicBool::new(true));
        // Only a test client takes the test ranges; a build without
        // `insecure-test-transport` has no other policy than `Public`.
        #[cfg(feature = "insecure-test-transport")]
        let policy = if allow_http {
            AddressPolicy::TestRanges
        } else {
            AddressPolicy::Public
        };
        #[cfg(not(feature = "insecure-test-transport"))]
        let policy = AddressPolicy::Public;
        Ok(Self {
            direct_tls,
            direct_http: RwLock::new(direct_http),
            direct_base,
            api_host,
            identity,
            allow_http,
            doh: Arc::new(DohResolver::new(
                doh_endpoints,
                Arc::clone(&enabled),
                policy,
            )),
            enabled,
            blocked: AtomicBool::new(false),
            blocked_epoch: AtomicU64::new(0),
            blocked_changed: Notify::new(),
            state: RwLock::new(RouteState {
                current: Current::Direct,
                generation: 0,
            }),
            search: Mutex::new(SearchLog::default()),
            searches_finished: AtomicU64::new(0),
            alternative_pins: RwLock::new(pins::proton_ar_pins()),
            alternative_http: RwLock::new(None),
            blocked_direct_http: RwLock::new(None),
            blocked_alternative_http: RwLock::new(None),
            #[cfg(feature = "insecure-test-transport")]
            system_resolver: RwLock::new(None),
        })
    }

    pub(crate) fn direct_base(&self) -> &str {
        &self.direct_base
    }

    pub(crate) fn route(&self) -> Route {
        match &read(&self.state).current {
            Current::Direct => Route::Direct,
            Current::Alternative { host, .. } => Route::Alternative { host: host.clone() },
        }
    }

    /// Turning the alternative route off goes back to the direct route. The
    /// flag is stored before the state lock is taken, and [`Self::set_current`]
    /// reads it under that lock, so a search that ends meanwhile never stores
    /// an alternative route after this call.
    pub(crate) fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::SeqCst);
        if !enabled {
            let mut state = write(&self.state);
            if matches!(state.current, Current::Alternative { .. }) {
                state.current = Current::Direct;
                state.generation += 1;
            }
        }
    }

    fn enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// Changing the blocked state forgets the DoH resolutions, drops the
    /// clients used while blocked, with their open connections, ends the
    /// search in flight with an error, and leaves an alternative route
    /// whose IP-literal host the new state refuses.
    pub(crate) fn set_blocked(&self, blocked: bool) {
        if self.blocked.swap(blocked, Ordering::SeqCst) != blocked {
            self.blocked_epoch.fetch_add(1, Ordering::SeqCst);
            self.blocked_changed.notify_waiters();
            self.doh.clear();
            *write(&self.blocked_direct_http) = None;
            *write(&self.blocked_alternative_http) = None;
            {
                let mut state = write(&self.state);
                if let Current::Alternative { base_url, .. } = &state.current
                    && self.host_refusal(base_url, blocked).is_some()
                {
                    state.current = Current::Direct;
                    state.generation += 1;
                }
            }
            tracing::info!(
                blocked,
                "the API names now resolve with {}",
                resolver_name(blocked)
            );
        }
    }

    pub(crate) fn blocked(&self) -> bool {
        self.blocked.load(Ordering::SeqCst)
    }

    /// Forgets the DoH resolution of the host of `base_url`, so that the
    /// next connection asks DoH again.
    pub(crate) fn forget_resolution(&self, base_url: &str) {
        if let Some(host) = host_of(base_url) {
            self.doh.forget(&host);
        }
    }

    /// After a connection to the host of `base_url` failed: asks DoH again;
    /// whether the answer gives other addresses (see
    /// [`DohResolver::resolve_again`]).
    pub(crate) async fn resolve_again(&self, base_url: &str) -> bool {
        match host_of(base_url) {
            Some(host) => self.doh.resolve_again(&host).await,
            None => false,
        }
    }

    /// Why the alternative route `base_url` is refused (see
    /// [`url_host_refusal`]).
    fn host_refusal(&self, base_url: &str, blocked: bool) -> Option<&'static str> {
        url_host_refusal(base_url, self.doh.policy(), blocked)
    }

    #[cfg(feature = "insecure-test-transport")]
    pub(crate) fn set_doh_endpoints(&self, urls: Vec<String>) {
        self.doh.set_endpoints(urls);
    }

    #[cfg(feature = "insecure-test-transport")]
    pub(crate) fn set_alternative_pins(&self, pins: Vec<[u8; 32]>) {
        *write(&self.alternative_pins) = pins;
        *write(&self.alternative_http) = None;
        *write(&self.blocked_alternative_http) = None;
    }

    #[cfg(feature = "insecure-test-transport")]
    pub(crate) fn set_address_policy(&self, policy: AddressPolicy) {
        self.doh.set_policy(policy);
    }

    /// Builds the clients that resolve with the system again, with
    /// `resolver` instead.
    #[cfg(feature = "insecure-test-transport")]
    pub(crate) fn set_system_resolver(&self, resolver: Arc<dyn reqwest::dns::Resolve>) {
        *write(&self.system_resolver) = Some(resolver);
        let direct_http = self
            .with_system_resolver(client_builder(self.direct_tls.clone()))
            .https_only(!self.allow_http)
            .build()
            .expect("HTTP client for tests");
        *write(&self.direct_http) = direct_http;
        *write(&self.alternative_http) = None;
    }

    /// `builder`, with the stand-in for the system resolver when a test set
    /// one.
    fn with_system_resolver(&self, builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        #[cfg(feature = "insecure-test-transport")]
        if let Some(resolver) = read(&self.system_resolver).clone() {
            return builder.dns_resolver(resolver);
        }
        builder
    }

    /// The target of the current route, after a search when the alternative
    /// route expired.
    pub(crate) async fn target(&self) -> Result<Target, Error> {
        if self.blocked() && !self.enabled() {
            return Err(Error::KillSwitchBlocked);
        }
        if self.expired_alternative().is_some() {
            let started = Instant::now();
            self.search(started).await?;
            return Ok(Target {
                search_started: Some(started),
                ..self.current_target()?
            });
        }
        self.current_target()
    }

    /// The target to repeat a request on after it could not leave towards
    /// `failed` with `error`: the current route when another request already
    /// changed it, or the route a search finds. `started` is when the attempt
    /// that could not leave began: its time counts in the search's limit.
    /// When a search gave `failed`, the new search ends with that one's
    /// limit: one call never searches for more than [`SEARCH_LIMIT`].
    /// Without the alternative route there is nothing to search: `error` is
    /// returned.
    pub(crate) async fn recover(
        &self,
        failed: &Target,
        error: Error,
        started: Instant,
    ) -> Result<Target, Error> {
        if !self.enabled() {
            if self.blocked() {
                return Err(Error::KillSwitchBlocked);
            }
            return Err(error);
        }
        if read(&self.state).generation == failed.generation {
            self.search(failed.search_started.unwrap_or(started))
                .await?;
        }
        self.current_target()
    }

    /// The target of the route stored now. While blocked, an alternative
    /// route whose host the policy refuses is left for the direct one.
    fn current_target(&self) -> Result<Target, Error> {
        let blocked = self.blocked();
        let (base_url, generation) = {
            let mut state = write(&self.state);
            if let Current::Alternative { base_url, .. } = &state.current
                && blocked
                && self.host_refusal(base_url, true).is_some()
            {
                state.current = Current::Direct;
                state.generation += 1;
            }
            let base_url = match &state.current {
                Current::Direct => None,
                Current::Alternative { base_url, .. } => Some(base_url.clone()),
            };
            (base_url, state.generation)
        };
        Ok(match base_url {
            None => Target {
                http: self.direct_http(blocked)?,
                base_url: self.direct_base.clone(),
                generation,
                search_started: None,
                blocked,
            },
            Some(base_url) => Target {
                http: self.alternative_http(blocked)?,
                base_url,
                generation,
                search_started: None,
                blocked,
            },
        })
    }

    /// The alternative route when its TTL ran out: host and base URL.
    fn expired_alternative(&self) -> Option<(String, String)> {
        match &read(&self.state).current {
            Current::Alternative {
                host,
                base_url,
                expires,
            } if Instant::now() >= *expires => Some((host.clone(), base_url.clone())),
            _ => None,
        }
    }

    /// Stores `current`, found by a search of `mode`: an alternative route
    /// only while the setting is on, and nothing once the blocked state
    /// changed since the search began. Both are read under the state lock,
    /// so that [`Self::set_enabled`] and [`Self::set_blocked`] always win.
    /// Whether it was stored.
    fn set_current(&self, current: Current, mode: Mode) -> bool {
        let mut state = write(&self.state);
        if matches!(current, Current::Alternative { .. }) && !self.enabled() {
            return false;
        }
        if self.blocked_epoch.load(Ordering::SeqCst) != mode.epoch {
            return false;
        }
        state.current = current;
        state.generation += 1;
        true
    }

    /// Runs a search that ends by `started` plus [`SEARCH_LIMIT`], or shares
    /// the outcome of the one that finished while this call waited.
    async fn search(&self, started: Instant) -> Result<(), Error> {
        let seen = self.searches_finished.load(Ordering::SeqCst);
        let mut log = self.search.lock().await;
        if self.searches_finished.load(Ordering::SeqCst) != seen {
            return log.failure.clone().map_or(Ok(()), Err);
        }
        let refusal = Refusal::new(None);
        let deadline = started + SEARCH_LIMIT;
        // Registered before the state is read, so that no change is missed.
        let changed = self.blocked_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let epoch = self.blocked_epoch.load(Ordering::SeqCst);
        let mode = Mode {
            blocked: self.blocked(),
            epoch,
        };
        let search = self.run_search(started, deadline, mode, &refusal);
        let outcome = tokio::select! {
            outcome = tokio::time::timeout_at(deadline.into(), search) => match outcome {
                Ok(Ok(true)) => Ok(()),
                Ok(Err(err)) => Err(err),
                Ok(Ok(false)) | Err(_) => Err(refusal
                    .into_inner()
                    .unwrap_or_else(PoisonError::into_inner)
                    .unwrap_or_else(not_reachable)),
            },
            () = &mut changed => Err(blocked_state_changed()),
        };
        let outcome = if self.blocked_epoch.load(Ordering::SeqCst) == epoch {
            outcome
        } else {
            Err(blocked_state_changed())
        };
        if let Err(err) = &outcome {
            tracing::warn!(error = %err, "alternative route search failed");
        }
        log.failure = outcome.clone().err();
        self.searches_finished.fetch_add(1, Ordering::SeqCst);
        outcome
    }

    /// The direct ping and, from `started` plus [`DIRECT_WAIT`] or as soon as
    /// that ping fails, the alternative route, at the same time: as
    /// python-proton-core starts its transports at 0 and 5 s and keeps the
    /// first that answers (`auto.py` lines 44-47 and 84-94). A request that
    /// spent its connection timeout towards the API has already given it
    /// [`DIRECT_WAIT`]. Whether a route was found.
    async fn run_search(
        &self,
        started: Instant,
        deadline: Instant,
        mode: Mode,
        refusal: &Refusal,
    ) -> Result<bool, Error> {
        let direct_failed = Notify::new();
        let direct_http = self.direct_http(mode.blocked)?;
        let direct = async {
            match self.ping(&direct_http, &self.direct_base).await {
                Ok(()) => true,
                Err(err) => {
                    note_refusal(refusal, err);
                    direct_failed.notify_one();
                    false
                }
            }
        };
        let alternative = async {
            tokio::select! {
                () = tokio::time::sleep_until((started + DIRECT_WAIT).into()) => {}
                () = direct_failed.notified() => {}
            }
            if !self.enabled() {
                return Ok(false);
            }
            self.find_alternative(deadline, mode, refusal).await
        };
        tokio::pin!(direct, alternative);
        let (mut direct_open, mut alternative_open) = (true, true);
        while direct_open || alternative_open {
            tokio::select! {
                answered = &mut direct, if direct_open => {
                    direct_open = false;
                    if answered {
                        return Ok(self.set_current(Current::Direct, mode));
                    }
                }
                found = &mut alternative, if alternative_open => {
                    alternative_open = false;
                    if found? {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// An alternative route from the DoH answers. When none answers and the
    /// stored alternative route expired, its host is pinged as a last resort,
    /// as python-proton-core keeps its old routes when no new one resolves
    /// (`alternativerouting.py` lines 153-156); the DoH answers then get until
    /// [`DIRECT_WAIT`] before `deadline`, so that this ping fits. A route kept
    /// that way stays for [`LAST_RESORT_LIFETIME`], then the next request
    /// searches again. Nothing is asked once the setting is off.
    async fn find_alternative(
        &self,
        deadline: Instant,
        mode: Mode,
        refusal: &Refusal,
    ) -> Result<bool, Error> {
        let expired = self.expired_alternative();
        let mut tried = HashSet::new();
        let answers = self.ask_doh(&mut tried, mode, refusal);
        let found = match &expired {
            Some(_) => {
                let doh_deadline = deadline.checked_sub(DIRECT_WAIT).unwrap_or(deadline);
                tokio::time::timeout_at(doh_deadline.into(), answers)
                    .await
                    .unwrap_or(Ok(false))?
            }
            None => answers.await?,
        };
        let Some((host, base_url)) = expired.filter(|_| !found) else {
            return Ok(found);
        };
        if tried.contains(&host)
            || !self.enabled()
            || self.host_refusal(&base_url, mode.blocked).is_some()
        {
            return Ok(false);
        }
        match self
            .ping(&self.alternative_http(mode.blocked)?, &base_url)
            .await
        {
            Ok(()) => {
                let lifetime = LAST_RESORT_LIFETIME.min(MAX_ROUTE_LIFETIME);
                let kept = self.set_current(
                    Current::Alternative {
                        host: host.clone(),
                        base_url,
                        expires: Instant::now() + lifetime,
                    },
                    mode,
                );
                if kept {
                    tracing::info!(host = %host, "expired alternative route kept");
                }
                Ok(kept)
            }
            Err(err) => {
                note_refusal(refusal, err);
                Ok(false)
            }
        }
    }

    /// Asks the DoH providers on their schedule and pings each new host they
    /// name; the first that answers becomes the route, until its TTL. The
    /// hosts pinged go to `tried`. Once the setting is off no provider is
    /// asked and no host pinged any more.
    async fn ask_doh(
        &self,
        tried: &mut HashSet<String>,
        mode: Mode,
        refusal: &Refusal,
    ) -> Result<bool, Error> {
        let endpoints = self.doh.endpoints();
        if endpoints.is_empty() {
            return Ok(false);
        }
        let query = match doh::build_txt_query(&alternative_domain(&self.api_host), 0) {
            Ok(query) => query,
            Err(err) => {
                tracing::debug!(error = %err, "no DNS-over-HTTPS query for this API host");
                return Ok(false);
            }
        };
        let doh_http = self.doh.http()?;
        let schedule = doh_schedule(&endpoints, &mut rand::rng());

        let mut queries = JoinSet::new();
        for (delay, url) in schedule {
            let (doh_http, query) = (doh_http.clone(), query.clone());
            let enabled = Arc::clone(&self.enabled);
            queries.spawn(async move {
                tokio::time::sleep(delay).await;
                if !enabled.load(Ordering::SeqCst) {
                    return None;
                }
                let answers = doh::query_txt(&doh_http, &url, query).await;
                Some((url, answers))
            });
        }
        while let Some(done) = queries.join_next().await {
            if !self.enabled() {
                return Ok(false);
            }
            let Ok(Some((url, answers))) = done else {
                continue;
            };
            let mut answers = match answers {
                Ok(answers) => answers,
                Err(err) => {
                    tracing::debug!(error = %err, "DNS-over-HTTPS query failed");
                    continue;
                }
            };
            answers.sort_by_key(|(ttl, _)| Reverse(*ttl));
            let scheme = self.alternative_scheme(&url);
            for (ttl, text) in answers {
                let allow_port = cfg!(feature = "insecure-test-transport");
                let Some(host) = alternative_host(&text, allow_port) else {
                    tracing::debug!("DNS-over-HTTPS answer is not a host name");
                    continue;
                };
                let base_url = format!("{scheme}://{host}");
                if let Some(range) = self.host_refusal(&base_url, mode.blocked) {
                    tracing::debug!("DNS-over-HTTPS answer names a {range} address: skipped");
                    continue;
                }
                if !tried.insert(host.clone()) {
                    continue;
                }
                if !self.enabled() {
                    return Ok(false);
                }
                let alternative_http = self.alternative_http(mode.blocked)?;
                match tokio::time::timeout(DIRECT_WAIT, self.ping(&alternative_http, &base_url))
                    .await
                {
                    Ok(Ok(())) => {
                        let lifetime = Duration::from_secs(u64::from(ttl)).min(MAX_ROUTE_LIFETIME);
                        let stored = self.set_current(
                            Current::Alternative {
                                host: host.clone(),
                                base_url,
                                expires: Instant::now() + lifetime,
                            },
                            mode,
                        );
                        if stored {
                            tracing::info!(host = %host, "alternative route selected");
                        }
                        return Ok(stored);
                    }
                    Ok(Err(err)) => note_refusal(refusal, err),
                    Err(_) => {}
                }
            }
        }
        Ok(false)
    }

    /// `https`, or `http` for a test client whose DoH endpoint is `http://`.
    fn alternative_scheme(&self, doh_url: &str) -> &'static str {
        if cfg!(feature = "insecure-test-transport")
            && self.allow_http
            && doh_url.starts_with("http://")
        {
            "http"
        } else {
            "https"
        }
    }

    /// `GET <base_url>/tests/ping` with the identity headers: `Ok` when it
    /// answers `{"Code": 1000}`.
    async fn ping(&self, http: &reqwest::Client, base_url: &str) -> Result<(), Error> {
        let response = http
            .get(format!("{base_url}/tests/ping"))
            .headers(identity_headers(&self.identity)?)
            .send()
            .await
            .map_err(transport_error)?;
        let status = response.status();
        let body = response.bytes().await.map_err(transport_error)?;
        let code = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|reply| reply.get("Code").and_then(Value::as_u64));
        if status.is_success() && code == Some(1000) {
            Ok(())
        } else {
            Err(Error::Protocol(format!(
                "unexpected /tests/ping reply: HTTP {}",
                status.as_u16()
            )))
        }
    }

    /// The client of the direct API: while `blocked`, the one that resolves
    /// with DoH only, and an IP-literal API host must pass the policy.
    fn direct_http(&self, blocked: bool) -> Result<reqwest::Client, Error> {
        if !blocked {
            return Ok(read(&self.direct_http).clone());
        }
        let literal = self.api_host.trim_start_matches('[').trim_end_matches(']');
        if let Some(range) = literal
            .parse::<std::net::IpAddr>()
            .ok()
            .and_then(|ip| self.doh.policy().refusal(ip))
        {
            return Err(Error::Network(format!(
                "refused {range} address as an API host"
            )));
        }
        built_once(&self.blocked_direct_http, || {
            client_builder(self.direct_tls.clone())
                .https_only(!self.allow_http)
                .dns_resolver(BlockedResolver(Arc::clone(&self.doh)))
                .build()
                .map_err(|e| Error::Tls(format!("cannot build the HTTP client: {e}")))
        })
    }

    /// The client of the alternative hosts: while `blocked`, the one that
    /// resolves with DoH only.
    fn alternative_http(&self, blocked: bool) -> Result<reqwest::Client, Error> {
        let slot = if blocked {
            &self.blocked_alternative_http
        } else {
            &self.alternative_http
        };
        built_once(slot, || {
            let tls = pins::alternative_client_config(read(&self.alternative_pins).clone())?;
            let builder = client_builder(tls).https_only(!self.allow_http);
            let builder = if blocked {
                builder.dns_resolver(BlockedResolver(Arc::clone(&self.doh)))
            } else {
                self.with_system_resolver(builder)
            };
            builder
                .build()
                .map_err(|e| Error::Tls(format!("cannot build the alternative route client: {e}")))
        })
    }
}

/// The blocked state a search began with, and its count of changes.
#[derive(Clone, Copy)]
struct Mode {
    blocked: bool,
    epoch: u64,
}

/// Why `base_url` is refused as a route of the API, from the host the client
/// will really connect to: the URL parser reads `127.1`, `2130706433` or
/// `0x7f.1` as IPv4 addresses, which then go through
/// [`AddressPolicy::literal_refusal`]. A name is not refused here (DoH
/// resolves it while blocked, with the policy); a URL that does not parse
/// is.
fn url_host_refusal(base_url: &str, policy: AddressPolicy, blocked: bool) -> Option<&'static str> {
    let Ok(url) = Url::parse(base_url) else {
        return Some("unparsable");
    };
    // The parsed URL serializes an IP host canonically: `127.0.0.1`,
    // `[::1]`, so the strict parse below sees every IP host and nothing else.
    let host = url.host_str()?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    let ip = host.parse::<std::net::IpAddr>().ok()?;
    policy.literal_refusal(ip, blocked)
}

/// The host of `base_url`.
fn host_of(base_url: &str) -> Option<String> {
    Url::parse(base_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
}

/// The text of [`blocked_state_changed`].
const BLOCKED_STATE_CHANGED: &str =
    "the kill switch state changed during the route search: try again";

/// The error of a search that a change of the blocked state ended: the
/// caller tries again with the new state.
fn blocked_state_changed() -> Error {
    Error::Network(BLOCKED_STATE_CHANGED.into())
}

/// Whether `error` is that of a search a change of the blocked state ended
/// before the request left: the request may go again as it is.
pub(crate) fn is_blocked_state_change(error: &Error) -> bool {
    matches!(error, Error::Network(text) if text == BLOCKED_STATE_CHANGED)
}

fn resolver_name(blocked: bool) -> &'static str {
    if blocked {
        "DNS-over-HTTPS only"
    } else {
        "the system resolver"
    }
}

/// The client in `slot`, built by `build` the first time.
pub(crate) fn built_once(
    slot: &RwLock<Option<reqwest::Client>>,
    build: impl FnOnce() -> Result<reqwest::Client, Error>,
) -> Result<reqwest::Client, Error> {
    if let Some(client) = read(slot).as_ref() {
        return Ok(client.clone());
    }
    let mut slot = write(slot);
    if let Some(client) = slot.as_ref() {
        return Ok(client.clone());
    }
    let client = build()?;
    *slot = Some(client.clone());
    Ok(client)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn router() -> Router {
        let tls = pins::pinned_client_config(pins::proton_pins(), Vec::new()).unwrap();
        Router::new(
            tls,
            crate::PROTON_VPN_API.to_string(),
            ClientIdentity::new("0.1.0", "fedora", "45"),
            false,
        )
        .unwrap()
    }

    #[test]
    fn the_url_host_is_checked_as_the_client_reads_it() {
        let public = AddressPolicy::Public;
        // Forms of loopback, private and LAN addresses the URL parser turns
        // into IPv4 hosts. Nothing connects here.
        for url in [
            "https://127.1",
            "https://2130706433",
            "https://0x7f.1",
            "https://0x7f000001",
            "https://017700000001",
            "https://10.1",
            "https://0300.0250.1.1",
            "https://0xc0.0xa8.1.1",
            "https://192.168.257",
            "https://[::1]",
            "https://[::ffff:7f00:1]",
            "http://127.0.0.1:8080",
        ] {
            assert!(url_host_refusal(url, public, true).is_some(), "{url}");
        }
        // Not blocked: the loopback forms still, a private address not.
        for url in [
            "https://127.1",
            "https://2130706433",
            "https://0x7f.1",
            "https://0.0.0.0",
        ] {
            assert!(url_host_refusal(url, public, false).is_some(), "{url}");
        }
        assert_eq!(url_host_refusal("https://10.1", public, false), None);
        // Names and public addresses pass; an unparsable URL does not.
        for url in [
            "https://vpn-api.proton.me",
            "https://185.159.159.1",
            "https://3104677633",
        ] {
            assert_eq!(url_host_refusal(url, public, true), None, "{url}");
        }
        assert!(url_host_refusal("https://[::1", public, true).is_some());
    }

    #[test]
    fn a_numeric_last_label_is_not_a_host_name() {
        for name in [
            "127.1",
            "2130706433",
            "0x7f.1",
            "0300.0250.1.1",
            "10.1",
            "a.0x10",
            "a.0X1",
            "a.123",
        ] {
            assert_eq!(alternative_host(name, false), None, "{name}");
            assert_eq!(
                alternative_host(&format!("{name}:443"), true),
                None,
                "{name}"
            );
        }
        // A dotted quad stays a literal, which the policy then checks.
        assert_eq!(
            alternative_host("185.159.159.1", false).as_deref(),
            Some("185.159.159.1")
        );
        for name in ["a.example", "0x.example", "x0x.example1", "a1.b-2.xyz"] {
            assert!(alternative_host(name, false).is_some(), "{name}");
        }
    }

    #[test]
    fn a_route_is_not_stored_across_a_change_of_the_blocked_state() {
        let router = router();
        let before = Mode {
            blocked: false,
            epoch: router.blocked_epoch.load(Ordering::SeqCst),
        };
        router.set_blocked(true);
        let found = Current::Alternative {
            host: "185.159.159.1".into(),
            base_url: "https://185.159.159.1".into(),
            expires: Instant::now() + Duration::from_secs(60),
        };
        assert!(!router.set_current(found, before));
        assert_eq!(router.route(), Route::Direct);
        let now = Mode {
            blocked: true,
            epoch: router.blocked_epoch.load(Ordering::SeqCst),
        };
        assert!(router.set_current(Current::Direct, now));
    }

    #[test]
    fn a_refused_literal_route_is_left_while_blocked() {
        // As if a search had stored it just before the block: the target
        // is the direct API, never the private address.
        let router = router();
        write(&router.state).current = Current::Alternative {
            host: "10.0.0.1".into(),
            base_url: "https://10.0.0.1".into(),
            expires: Instant::now() + Duration::from_secs(60),
        };
        router.blocked.store(true, Ordering::SeqCst);
        let target = router.current_target().unwrap();
        assert_eq!(target.base_url, crate::PROTON_VPN_API);
        assert!(target.blocked);
        assert_eq!(router.route(), Route::Direct);

        // Not blocked, a private literal stays.
        let router = super::tests::router();
        write(&router.state).current = Current::Alternative {
            host: "10.0.0.1".into(),
            base_url: "https://10.0.0.1".into(),
            expires: Instant::now() + Duration::from_secs(60),
        };
        assert_eq!(
            router.current_target().unwrap().base_url,
            "https://10.0.0.1"
        );
    }

    #[test]
    fn shipped_addresses_pass_the_production_policy() {
        for address in DOH_PROVIDERS {
            let ip: std::net::IpAddr = address.parse().unwrap();
            assert_eq!(AddressPolicy::Public.refusal(ip), None, "{address}");
            assert_eq!(
                AddressPolicy::Public.literal_refusal(ip, true),
                None,
                "{address}"
            );
        }
        for url in default_doh_endpoints() {
            assert_eq!(
                url_host_refusal(&url, AddressPolicy::Public, true),
                None,
                "{url}"
            );
        }
    }

    #[test]
    fn alternative_domain_matches_python() {
        // tools/build-env.sh python3 -c "import base64;print('d'+base64.b32encode(b'vpn-api.proton.me').decode().strip('=')+'.protonpro.xyz')"
        assert_eq!(
            alternative_domain("vpn-api.proton.me"),
            "dOZYG4LLBOBUS44DSN52G63RONVSQ.protonpro.xyz"
        );
    }

    #[test]
    fn txt_names_are_checked() {
        for name in ["vpn-api.proton.me", "a1.b-2.example", "abc.protonpro.xyz."] {
            assert_eq!(
                alternative_host(name, false).as_deref(),
                Some(name.trim_end_matches('.'))
            );
        }
        for name in [
            "",
            ".",
            "a..b",
            "-a.example",
            "a-.example",
            "a.example/path",
            "a.example?x",
            "user@a.example",
            "a example",
            "a.example:443",
            "[::1]",
            "é.example",
            &format!("{}.example", "a".repeat(64)),
            &format!("{}a", "a.".repeat(127)),
        ] {
            assert_eq!(alternative_host(name, false), None, "{name}");
        }
        assert_eq!(
            alternative_host("127.0.0.1:8080", true).as_deref(),
            Some("127.0.0.1:8080")
        );
        for name in ["127.0.0.1:", "127.0.0.1:x", "127.0.0.1:65536", "a:1:2"] {
            assert_eq!(alternative_host(name, true), None, "{name}");
        }
    }

    #[test]
    fn doh_queries_pair_ipv4_and_ipv6_every_two_seconds() {
        let endpoints = default_doh_endpoints();
        assert_eq!(endpoints.len(), DOH_PROVIDERS.len());
        assert!(endpoints.contains(&"https://8.8.8.8/dns-query".to_string()));
        assert!(endpoints.contains(&"https://[2620:fe::fe:11]/dns-query".to_string()));

        let mut rng = StdRng::seed_from_u64(9);
        let mut orders = std::collections::HashSet::new();
        for _ in 0..50 {
            let schedule = doh_schedule(&endpoints, &mut rng);
            let mut urls: Vec<&String> = schedule.iter().map(|(_, url)| url).collect();
            orders.insert(urls.iter().map(|u| u.to_string()).collect::<Vec<_>>());
            urls.sort();
            let mut all: Vec<&String> = endpoints.iter().collect();
            all.sort();
            assert_eq!(urls, all);
            for (pair, step) in schedule.chunks(2).zip(0u64..) {
                let delays: Vec<Duration> = pair.iter().map(|(delay, _)| *delay).collect();
                assert_eq!(delays, [Duration::from_secs(2 * step); 2]);
                let ipv6 = pair.iter().filter(|(_, url)| url.contains('[')).count();
                assert_eq!(ipv6, 1, "{pair:?}");
            }
        }
        assert!(orders.len() > 1, "the order is random");

        let one = vec!["http://127.0.0.1:1/dns-query".to_string()];
        assert_eq!(
            doh_schedule(&one, &mut rng),
            [(Duration::ZERO, one[0].clone())]
        );
    }
}
