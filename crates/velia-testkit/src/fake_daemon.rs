//! A scriptable fake of `velia-daemon` ([`FakeDaemon`]): the `Daemon1`
//! interface of `velia_dbus::CONTRACT_XML`, with its properties set by a
//! [`Scenario`] or one by one, and simple behaviour for every method, for the
//! tests of the graphical app, its gallery and the preview (also the
//! `velia-fake-daemon` binary). It never talks to Proton, NetworkManager or
//! `velia-helper`.
//!
//! Behaviour: `Connect` goes `connecting`, then 300 ms later `connected`
//! with a full `Connection`; with `Switch` from `connected` or
//! `reconnecting` it goes `reconnecting`, then `connected` on the new
//! server, and without `Switch` from there it gives `InvalidState`.
//! `Disconnect` goes `disconnected`. `Login` with the password `good` gives
//! `logged-in`, with `totp` `two-factor-required` (`Methods` `["totp"]`),
//! `human` or `captcha` `human-verification-required` (`Token`
//! `hv-token`, `Methods` `["captcha"]`), and `captcha` again with the option
//! `HumanVerificationToken` `solved` `logged-in`; `fido` and `fido2`
//! `two-factor-required` with `Methods` `["fido2"]`, `both` with
//! `["totp", "fido2"]`, any other `WrongCredentials`;
//! `SubmitTotp("123456")` gives `logged-in`. [`FakeDaemon::delay`] and
//! [`FakeDaemon::fail_next`] change only the next call of their method.
//!
//! The fake follows the rules of the real daemon wherever a
//! page depends on them, and `velia-daemon`'s `tests/fake_parity.rs` runs
//! the same scripts against both (see [`crate::parity`]):
//!
//! - `KillSwitchActive` in every `ConnectionState`: with `ProtectionApplied`
//!   `standard`, true from `Connect` to `Disconnect`, also `connecting` and
//!   `reconnecting`; with `advanced`, always. In the transitions it follows
//!   the service as the daemon's does: `Connect` signals `connecting` first,
//!   then the kill switch once the service took the policy; `Disconnect`
//!   and `Logout` signal `disconnected` first, then the kill switch let go.
//! - `ProtectionApplied` follows `Settings` once the service answers
//!   ([`FakeHelperMode`]): at once with `Ready`, after the delay with
//!   `Slow`, never with `Refuse` and `Missing`, which set `HelperState` and
//!   `LastError` (`not-authorized` or `helper`) as the real daemon does,
//!   whenever the settings need the service (the kill switch, split
//!   tunneling or the IPv6 block of a tunnel to a server without IPv6). A
//!   connection that needs a refusing service ends `disconnected`.
//! - `PendingSettings`, the `pending` of `SetSettings` and
//!   `ResetSettings`, `DisableKillSwitch` (its delay, then the service's
//!   mode), the `Default` and `State` of a target, the recents in canonical
//!   form with the last connection, and `Wifi`'s `Trusted` following
//!   `TrustedNetworks`.
//!
//! Where the fake is NOT the daemon: `Connect` with a `Profile` uses the
//! fastest server (the fake has no profile targets); `Random` picks the
//! first usable server; `Logout` and `Login` take no time; NetShield,
//! port forwarding and the local agent are fixed values.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use velia_core::{DAEMON_BUS_NAME, DAEMON_ERROR_PREFIX, DAEMON_OBJECT_PATH};
use velia_dbus::{DaemonError, connection_state, keys, last_error, login_result, session_state};
use zbus::object_server::{Interface, SignalEmitter};
use zbus::{OwnedVariant, Variant};

/// One `a{sv}` row, as `ListServers` and `ListProfiles` give them.
pub type Row = HashMap<String, OwnedVariant>;

/// How long `Connect`, `Reconnect`, `ChangeServer` and a switch take.
const STEP: Duration = Duration::from_millis(300);
/// The longest password `Login` reads from its pipe.
const MAX_PASSWORD: u64 = 16 * 1024;
/// The most servers a `Query` without `Country` gives, as the daemon.
const MAX_QUERY_RESULTS: usize = 200;
/// The countries of the logged-in scenarios.
const COUNTRIES: [&str; 5] = ["CH", "IT", "SE", "US", "IS"];
/// The account of the logged-in scenarios.
const ACCOUNT: &str = "velia-test";

// The properties of `Daemon1`, in the order of the contract.
const VERSION: &str = "Version";
const SESSION_STATE: &str = "SessionState";
const ACCOUNT_NAME: &str = "AccountName";
const SESSION_PERSISTENT: &str = "SessionPersistent";
const CONNECTION_STATE: &str = "ConnectionState";
const CONNECTION: &str = "Connection";
const LAST_ERROR: &str = "LastError";
const SETTINGS: &str = "Settings";
const STEALTH_AVAILABLE: &str = "StealthAvailable";
const MAX_TIER: &str = "MaxTier";
const CHANGE_SERVER_AT: &str = "ChangeServerAt";
const KILL_SWITCH_ACTIVE: &str = "KillSwitchActive";
const HELPER_STATE: &str = "HelperState";
const LOCATION: &str = "Location";
const RECENTS: &str = "Recents";
const PROTECTION_APPLIED: &str = "ProtectionApplied";
const PENDING_SETTINGS: &str = "PendingSettings";
const WIFI: &str = "Wifi";
const PROPERTIES: [&str; 18] = [
    VERSION,
    SESSION_STATE,
    ACCOUNT_NAME,
    SESSION_PERSISTENT,
    CONNECTION_STATE,
    CONNECTION,
    LAST_ERROR,
    SETTINGS,
    STEALTH_AVAILABLE,
    MAX_TIER,
    CHANGE_SERVER_AT,
    KILL_SWITCH_ACTIVE,
    HELPER_STATE,
    LOCATION,
    RECENTS,
    PROTECTION_APPLIED,
    PENDING_SETTINGS,
    WIFI,
];

/// The keys of `Settings` that `velia-helper` applies, in `ProtectionApplied`.
const PROTECTION_KEYS: [&str; 7] = [
    keys::KILL_SWITCH,
    keys::ALLOW_LAN,
    keys::SPLIT_TUNNELING,
    keys::SPLIT_EXCLUDE_APPS,
    keys::SPLIT_EXCLUDE_IPS,
    keys::SPLIT_INCLUDE_APPS,
    keys::SPLIT_INCLUDE_IPS,
];

/// The keys that apply from the next connection, in the order of their
/// names, as the daemon's `pending`.
const NEXT_CONNECTION_KEYS: [&str; 3] = [keys::CUSTOM_DNS, keys::IPV6, keys::PROTOCOL];

/// How long `SetSettings` waits for the service at most, as the daemon.
const SETTLE: Duration = Duration::from_secs(1);

/// What the fake `velia-helper` does with the daemon's calls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FakeHelperMode {
    /// It takes every policy at once.
    #[default]
    Ready,
    /// It takes every policy after this delay: `SetSettings`,
    /// `DisableKillSwitch`, and the kill switch of `Connect` (still
    /// `connecting`) and of `Disconnect` and `Logout` (already
    /// `disconnected`) wait for it.
    Slow(Duration),
    /// polkit or the service refuses: `"not-authorized"` or `"failed"`.
    Refuse(&'static str),
    /// It is not installed.
    Missing,
}

/// The states the fake starts in, or goes to with
/// [`FakeDaemon::set_scenario`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    LoggedOut,
    /// Logged out with the kill switch `advanced` blocking.
    LoggedOutBlocking,
    TwoFactor,
    Disconnected,
    /// Logged in, disconnected, with the kill switch `advanced` blocking.
    DisconnectedAdvanced,
    Connecting,
    /// `CH#1` in Zurich with WireGuard, up for 1 h 2 min 3 s.
    Connected,
    /// As `Connected` on the free plan, with "Cambia server" waiting.
    ConnectedFree,
    /// Connected with the `standard` kill switch on: the rules stay in the
    /// kernel while the tunnel is up, so `KillSwitchActive` is true.
    ConnectedKillSwitch,
    Reconnecting,
    /// `LastError` `helper`, `HelperState` `unavailable`.
    ErrorHelper,
    /// `LastError` `settings`, the notice of a hand edit kept aside.
    NoticeSettings,
    /// Logged in, with no servers.
    Empty,
    /// `US#5` in New York, `State` `New York`.
    ConnectedUs,
    /// Connected, with `Ipv6` changed since: `PendingSettings` `["Ipv6"]`.
    ConnectedPending,
    /// The kill switch `standard` saved, refused by polkit:
    /// `ProtectionApplied.KillSwitch` `off`, `HelperState` `not-authorized`.
    DisconnectedHelperRefused,
    /// On the open Wi-Fi network `Cafe`, not trusted.
    DisconnectedOpenWifi,
}

const SCENARIOS: [(Scenario, &str); 17] = [
    (Scenario::LoggedOut, "logged-out"),
    (Scenario::LoggedOutBlocking, "logged-out-blocking"),
    (Scenario::TwoFactor, "two-factor"),
    (Scenario::Disconnected, "disconnected"),
    (Scenario::DisconnectedAdvanced, "disconnected-advanced"),
    (Scenario::Connecting, "connecting"),
    (Scenario::Connected, "connected"),
    (Scenario::ConnectedFree, "connected-free"),
    (Scenario::ConnectedKillSwitch, "connected-kill-switch"),
    (Scenario::Reconnecting, "reconnecting"),
    (Scenario::ErrorHelper, "error-helper"),
    (Scenario::NoticeSettings, "notice-settings"),
    (Scenario::Empty, "empty"),
    (Scenario::ConnectedUs, "connected-us"),
    (Scenario::ConnectedPending, "connected-pending"),
    (
        Scenario::DisconnectedHelperRefused,
        "disconnected-helper-refused",
    ),
    (Scenario::DisconnectedOpenWifi, "disconnected-open-wifi"),
];

impl Scenario {
    /// Every scenario, in the order of their names.
    pub fn all() -> impl Iterator<Item = Scenario> {
        SCENARIOS.iter().map(|(scenario, _)| *scenario)
    }

    pub fn from_name(name: &str) -> Option<Scenario> {
        SCENARIOS
            .iter()
            .find(|(_, known)| *known == name)
            .map(|(scenario, _)| *scenario)
    }

    pub fn name(&self) -> &'static str {
        SCENARIOS
            .iter()
            .find(|(scenario, _)| scenario == self)
            .map(|(_, name)| *name)
            .expect("every scenario has a name")
    }

    fn logged_in(self) -> bool {
        !matches!(
            self,
            Scenario::LoggedOut | Scenario::LoggedOutBlocking | Scenario::TwoFactor
        )
    }
}

/// A call the fake received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeDaemonCall {
    pub method: String,
    /// The arguments in D-Bus text form, separated by `, `; the password's
    /// file descriptor shows as `<fd>`.
    pub args: String,
}

/// What the fake holds: every `Daemon1` property, the servers by country and
/// the profiles.
pub struct FakeState {
    properties: BTreeMap<&'static str, OwnedVariant>,
    servers: BTreeMap<String, Vec<Row>>,
    profiles: Vec<Row>,
    delays: HashMap<String, Duration>,
    failures: HashMap<String, (String, String)>,
    calls: Vec<FakeDaemonCall>,
    /// Changes at every connection, switch and disconnection: a step whose
    /// generation is over changes nothing.
    generation: u64,
    next_profile: u64,
    /// What the fake service does.
    helper: FakeHelperMode,
    /// The settings the tunnel came up with, while one is up.
    tunnel: Option<TunnelSettings>,
    /// The Wi-Fi network: its name and whether it asks for a key.
    wifi: Option<(String, bool)>,
    /// The target of the last connection, for `{Last: true}`.
    last: Option<Row>,
}

/// What `PendingSettings` compares with: the settings a tunnel came up with.
#[derive(Clone, Debug)]
struct TunnelSettings {
    /// `Protocol`, `Ipv6` and `CustomDns` as `Settings` held them, the
    /// custom DNS in effect (none on the free plan).
    values: Row,
    /// The target set `Protocol`: a change of the setting is never pending.
    fixed_protocol: bool,
}

/// An `OwnedVariant` of `value`, which holds no file descriptor.
fn owned<'a>(value: impl Into<Variant<'a>>) -> OwnedVariant {
    value
        .into()
        .try_into_owned()
        .expect("a value without a file descriptor")
}

fn text(value: &str) -> OwnedVariant {
    owned(value)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn row(pairs: Vec<(&str, OwnedVariant)>) -> Row {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

fn row_text(row: &Row, key: &str) -> Option<String> {
    row.get(key).and_then(|v| String::try_from(v.clone()).ok())
}

fn row_u32(row: &Row, key: &str) -> Option<u32> {
    row.get(key).and_then(|v| u32::try_from(v.clone()).ok())
}

fn row_bool(row: &Row, key: &str) -> Option<bool> {
    row.get(key).and_then(|v| bool::try_from(v.clone()).ok())
}

fn row_dict(row: &Row, key: &str) -> Row {
    row.get(key)
        .and_then(|v| Row::try_from(v.clone()).ok())
        .unwrap_or_default()
}

/// `target` in the canonical form of the recents: `Country` in upper case,
/// `Feature` in lower case.
fn canonical(target: &Row) -> Row {
    target
        .iter()
        .map(|(key, value)| {
            let changed =
                String::try_from(value.clone())
                    .ok()
                    .and_then(|text| match key.as_str() {
                        keys::COUNTRY => Some(text.to_ascii_uppercase()),
                        keys::FEATURE => Some(text.to_ascii_lowercase()),
                        _ => None,
                    });
            let value = changed.map_or_else(|| value.clone(), owned);
            (key.clone(), value)
        })
        .collect()
}

/// `LastError` messages of the fake service, as the daemon's.
const REFUSED: &str = "the system did not allow Velia to change the firewall for the kill switch, \
                       split tunneling or the IPv6 protection";
const FAILED: &str = "velia-helper failed: the fake service refused";
const MISSING: &str = "the privileged service velia-helper is not installed (or cannot be \
                       reached): it is needed for the kill switch and split tunneling";

/// The `Target` of a row of `Recents`.
fn target_of(recent: &Row) -> Option<Row> {
    recent
        .get(keys::TARGET)
        .and_then(|v| Row::try_from(v.clone()).ok())
}

/// The defaults of `Settings`, as the daemon has them.
fn default_settings() -> Row {
    let none: Vec<String> = Vec::new();
    row(vec![
        (keys::PROTOCOL, text("smart")),
        (keys::NET_SHIELD, owned(2_u32)),
        (keys::VPN_ACCELERATOR, owned(true)),
        (keys::MODERATE_NAT, owned(false)),
        (keys::PORT_FORWARDING, owned(false)),
        (keys::IPV6, owned(true)),
        (keys::CUSTOM_DNS, owned(none.clone())),
        (keys::ALTERNATIVE_ROUTING, owned(true)),
        (keys::EXCLUDED_LOCATIONS, owned(none.clone())),
        (keys::KILL_SWITCH, text("off")),
        (keys::ALLOW_LAN, owned(true)),
        (keys::SPLIT_TUNNELING, text("off")),
        (keys::SPLIT_EXCLUDE_APPS, owned(none.clone())),
        (keys::SPLIT_EXCLUDE_IPS, owned(none.clone())),
        (keys::SPLIT_INCLUDE_APPS, owned(none.clone())),
        (keys::SPLIT_INCLUDE_IPS, owned(none.clone())),
        (keys::DEFAULT_CONNECTION, owned(Row::new())),
        (keys::AUTO_CONNECT, owned(false)),
        (keys::OPEN_WINDOW_AT_LOGIN, owned(false)),
        (keys::NOTIFICATIONS, owned(true)),
        (keys::PORT_NOTIFICATIONS, owned(true)),
        (keys::OPEN_WIFI_WARNING, owned(true)),
        (keys::CONNECT_ON_UNTRUSTED_WIFI, owned(false)),
        (keys::TRUSTED_NETWORKS, owned(none)),
    ])
}

/// The keys of the protection of `settings`, as `ProtectionApplied`.
fn protection_of(settings: &Row) -> Row {
    settings
        .iter()
        .filter(|(key, _)| PROTECTION_KEYS.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// One server of the logged-in scenarios: name, exit and entry country,
/// city, state, tier, features, load and score.
pub(crate) type ServerEntry = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    u32,
    u32,
    u32,
    f64,
);

/// The servers of the logged-in scenarios: a free server and paid ones in
/// each country, Secure Core, Tor and P2P among them, and states in the
/// United States. `crate::parity` gives the real daemon the same list.
pub(crate) const SERVERS: [ServerEntry; 12] = [
    ("CH#1", "CH", "CH", Some("Zurich"), None, 0, 0, 23, 1.1),
    ("CH#2", "CH", "CH", Some("Zurich"), None, 2, 4, 41, 1.3),
    ("CH#3", "CH", "CH", Some("Geneva"), None, 2, 8, 67, 1.6),
    ("IS-CH#1", "CH", "IS", None, None, 2, 1, 12, 2.0),
    ("IT#1", "IT", "IT", Some("Milan"), None, 0, 0, 35, 1.2),
    ("IT#2", "IT", "IT", Some("Rome"), None, 2, 2, 58, 1.8),
    ("SE#1", "SE", "SE", Some("Stockholm"), None, 0, 0, 18, 1.0),
    ("SE#2", "SE", "SE", Some("Gothenburg"), None, 2, 4, 76, 1.9),
    (
        "US-NY#1",
        "US",
        "US",
        Some("New York"),
        Some("New York"),
        0,
        0,
        52,
        1.4,
    ),
    (
        "US-CA#1",
        "US",
        "US",
        Some("Los Angeles"),
        Some("California"),
        2,
        8,
        88,
        2.2,
    ),
    (
        "US#5",
        "US",
        "US",
        Some("New York"),
        Some("New York"),
        2,
        0,
        44,
        2.4,
    ),
    ("IS#1", "IS", "IS", Some("Reykjavik"), None, 2, 0, 9, 1.5),
];

/// Coordinates of the fake countries.
fn coordinates(country: &str) -> Option<(f64, f64)> {
    match country {
        "CH" => Some((47.37, 8.54)),
        "IT" => Some((45.46, 9.19)),
        "SE" => Some((59.33, 18.07)),
        "US" => Some((40.71, -74.01)),
        "IS" => Some((64.15, -21.94)),
        _ => WORLD
            .iter()
            .find(|(code, ..)| *code == country)
            .map(|&(_, latitude, longitude, _)| (latitude, longitude)),
    }
}

/// One `ListServers` row.
#[expect(clippy::too_many_arguments, reason = "one row of the server table")]
fn server_row(
    name: &str,
    exit: &str,
    entry: &str,
    city: Option<&str>,
    tier: u32,
    features: u32,
    load: u32,
    score: f64,
) -> Row {
    let mut row = row(vec![
        (keys::NAME, text(name)),
        (keys::EXIT_COUNTRY, text(exit)),
        (keys::ENTRY_COUNTRY, text(entry)),
        (keys::TIER, owned(tier)),
        (keys::FEATURES, owned(features)),
        (keys::LOAD, owned(load)),
        (keys::SCORE, owned(score)),
        (keys::ENABLED, owned(true)),
        (keys::AVAILABLE, owned(true)),
    ]);
    if let Some(city) = city {
        row.insert(keys::CITY.to_string(), text(city));
    }
    row
}

/// The servers of the logged-in scenarios, by country: [`SERVERS`].
fn scenario_servers() -> BTreeMap<String, Vec<Row>> {
    let list = SERVERS.iter().map(
        |&(name, exit, entry, city, state, tier, features, load, score)| {
            let mut row = server_row(name, exit, entry, city, tier, features, load, score);
            if let Some(state) = state {
                row.insert(keys::STATE.to_string(), text(state));
            }
            row
        },
    );
    by_country(list.collect())
}

fn by_country(rows: Vec<Row>) -> BTreeMap<String, Vec<Row>> {
    let mut servers: BTreeMap<String, Vec<Row>> = BTreeMap::new();
    for row in rows {
        let country = row_text(&row, keys::EXIT_COUNTRY).unwrap_or_default();
        servers.entry(country).or_default().push(row);
    }
    servers
}

fn location() -> Row {
    row(vec![
        (keys::LOCATION_IP, text("203.0.113.7")),
        (keys::COUNTRY, text("IT")),
        (keys::ISP, text("Test ISP")),
        (keys::LATITUDE, owned(45.46)),
        (keys::LONGITUDE, owned(9.19)),
    ])
}

fn recents() -> Vec<Row> {
    let recent = |target: Row, pinned: bool| {
        row(vec![
            (keys::TARGET, owned(target)),
            (keys::PINNED, owned(pinned)),
        ])
    };
    vec![
        recent(row(vec![(keys::SERVER, text("CH#1"))]), true),
        recent(row(vec![(keys::COUNTRY, text("SE"))]), false),
    ]
}

impl FakeState {
    fn new(scenario: Scenario) -> FakeState {
        let mut state = FakeState {
            properties: BTreeMap::new(),
            servers: BTreeMap::new(),
            profiles: Vec::new(),
            delays: HashMap::new(),
            failures: HashMap::new(),
            calls: Vec::new(),
            generation: 0,
            next_profile: 0,
            helper: FakeHelperMode::Ready,
            tunnel: None,
            wifi: None,
            last: None,
        };
        state.set_scenario(scenario);
        state
    }

    fn set(&mut self, name: &'static str, value: OwnedVariant) {
        self.properties.insert(name, value);
    }

    fn get(&self, name: &str) -> OwnedVariant {
        self.properties
            .get(name)
            .cloned()
            .unwrap_or_else(|| owned(""))
    }

    fn string(&self, name: &str) -> String {
        String::try_from(self.get(name)).unwrap_or_default()
    }

    fn dict(&self, name: &str) -> Row {
        Row::try_from(self.get(name)).unwrap_or_default()
    }

    fn set_dict(&mut self, name: &'static str, value: Row) {
        self.set(name, owned(value));
    }

    fn max_tier(&self) -> i32 {
        i32::try_from(self.get(MAX_TIER)).unwrap_or(-1)
    }

    fn session(&self) -> String {
        self.string(SESSION_STATE)
    }

    fn connection_state(&self) -> String {
        self.string(CONNECTION_STATE)
    }

    /// Every property as the scenario has it; the servers too. The service
    /// is `Ready` again, unless the scenario says otherwise.
    fn set_scenario(&mut self, scenario: Scenario) {
        self.generation += 1;
        self.helper = FakeHelperMode::Ready;
        self.wifi = None;
        self.last = None;
        self.logged_out();
        self.set(VERSION, text(env!("CARGO_PKG_VERSION")));
        self.set_dict(SETTINGS, default_settings());
        self.set_dict(PROTECTION_APPLIED, protection_of(&default_settings()));
        self.set(STEALTH_AVAILABLE, owned(true));
        self.set(KILL_SWITCH_ACTIVE, owned(false));
        // The daemon reads the service's state at start: a service that
        // answers is `ready`.
        self.set(HELPER_STATE, text("ready"));
        self.set(LAST_ERROR, owned((String::new(), String::new())));
        if scenario.logged_in() {
            self.logged_in(ACCOUNT);
            self.set(RECENTS, owned(recents()));
        }
        match scenario {
            Scenario::LoggedOut | Scenario::Disconnected => {}
            Scenario::LoggedOutBlocking | Scenario::DisconnectedAdvanced => {
                self.save_settings(&[(keys::KILL_SWITCH, text("advanced"))]);
            }
            Scenario::TwoFactor => {
                self.set(SESSION_STATE, text(session_state::TWO_FACTOR_REQUIRED));
            }
            Scenario::Connecting => {
                self.set(CONNECTION_STATE, text(connection_state::CONNECTING));
            }
            Scenario::Connected => {
                self.connected_to("CH#1", now().saturating_sub(3723));
            }
            Scenario::ConnectedKillSwitch => {
                self.save_settings(&[(keys::KILL_SWITCH, text("standard"))]);
                self.connected_to("CH#1", now().saturating_sub(3723));
            }
            Scenario::ConnectedFree => {
                self.set(MAX_TIER, owned(0_i32));
                self.set(CHANGE_SERVER_AT, owned(now() + 75));
                self.connected_to("CH#1", now().saturating_sub(3723));
            }
            Scenario::Reconnecting => {
                self.connected_to("CH#1", now().saturating_sub(3723));
                self.reconnecting(1);
                self.set(
                    LAST_ERROR,
                    owned((
                        last_error::TUNNEL_LOST.to_string(),
                        "the tunnel went down without a Disconnect".to_string(),
                    )),
                );
            }
            Scenario::ErrorHelper => {
                self.set(HELPER_STATE, text("unavailable"));
                self.set(
                    LAST_ERROR,
                    owned((
                        last_error::HELPER.to_string(),
                        "velia-helper is not installed, and it is needed to block IPv6 outside \
                         the tunnel"
                            .to_string(),
                    )),
                );
            }
            Scenario::NoticeSettings => {
                self.set(
                    LAST_ERROR,
                    owned((
                        last_error::SETTINGS.to_string(),
                        "settings.toml is not valid: it was kept aside as settings.toml.bad, \
                         and the defaults apply"
                            .to_string(),
                    )),
                );
            }
            Scenario::Empty => self.servers.clear(),
            Scenario::ConnectedUs => {
                self.connected_to("US#5", now().saturating_sub(600));
            }
            Scenario::ConnectedPending => {
                self.connected_to("CH#1", now().saturating_sub(3723));
                self.save_settings(&[(keys::IPV6, owned(false))]);
            }
            Scenario::DisconnectedHelperRefused => {
                self.helper = FakeHelperMode::Refuse("not-authorized");
                self.save_settings(&[(keys::KILL_SWITCH, text("standard"))]);
                self.set(
                    LAST_ERROR,
                    owned((last_error::NOT_AUTHORIZED.to_string(), REFUSED.to_string())),
                );
            }
            Scenario::DisconnectedOpenWifi => {
                self.wifi = Some(("Cafe".to_string(), false));
            }
        }
        self.follow_kill_switch();
        self.show_wifi();
        self.show_pending();
    }

    /// Logged out: no session, no tunnel, no location, no recents and no
    /// last connection.
    fn logged_out(&mut self) {
        self.last = None;
        self.tunnel = None;
        self.set(SESSION_STATE, text(session_state::LOGGED_OUT));
        self.set(ACCOUNT_NAME, text(""));
        self.set(SESSION_PERSISTENT, owned(false));
        self.set(CONNECTION_STATE, text(connection_state::DISCONNECTED));
        self.set_dict(CONNECTION, Row::new());
        self.set(MAX_TIER, owned(-1_i32));
        self.set(CHANGE_SERVER_AT, owned(0_u64));
        self.set_dict(LOCATION, Row::new());
        self.set(RECENTS, owned(Vec::<Row>::new()));
        self.servers.clear();
    }

    /// A login that did not end logged in: from `two-factor-required` the
    /// session goes back to `logged-out`.
    fn login_dropped(&mut self) {
        self.set(SESSION_STATE, text(session_state::LOGGED_OUT));
    }

    /// Logged in to `account`: the plan, the location and the servers. The
    /// recents stay as they are, empty after a logout, as the daemon's.
    fn logged_in(&mut self, account: &str) {
        self.set(SESSION_STATE, text(session_state::LOGGED_IN));
        self.set(ACCOUNT_NAME, text(account));
        self.set(SESSION_PERSISTENT, owned(true));
        self.set(MAX_TIER, owned(2_i32));
        self.set_dict(LOCATION, location());
        self.servers = scenario_servers();
    }

    fn find_server(&self, name: &str) -> Option<&Row> {
        self.servers
            .values()
            .flatten()
            .find(|row| row_text(row, keys::NAME).is_some_and(|n| n.eq_ignore_ascii_case(name)))
    }

    /// `connected` to `server`, up since `since`.
    fn connected_to(&mut self, server: &str, since: u64) {
        let found = self.find_server(server).cloned().unwrap_or_default();
        let exit = row_text(&found, keys::EXIT_COUNTRY).unwrap_or_default();
        let entry = row_text(&found, keys::ENTRY_COUNTRY).unwrap_or_default();
        let mut connection = row(vec![
            (keys::SERVER, text(server)),
            (keys::COUNTRY, text(&exit)),
            (keys::ENTRY_IP, text("198.18.77.2")),
            (keys::EXIT_IP, text("198.51.100.2")),
            (keys::INTERFACE, text("velia0")),
            (keys::PROTOCOL, text("wireguard")),
            (keys::SINCE, owned(since)),
            (keys::CERTIFICATE_EXPIRES, owned(now() + 86_400)),
            (keys::SMART, owned(true)),
            (keys::AGENT_STATE, text("connected")),
            (keys::NET_SHIELD, owned(2_u32)),
            (keys::IPV6_BLOCKED, owned(true)),
            (
                keys::FEATURES,
                owned(row_u32(&found, keys::FEATURES).unwrap_or(0)),
            ),
            (keys::LOAD, owned(row_u32(&found, keys::LOAD).unwrap_or(0))),
        ]);
        if let Some(city) = row_text(&found, keys::CITY) {
            connection.insert(keys::CITY.to_string(), text(&city));
        }
        if let Some(state) = row_text(&found, keys::STATE) {
            connection.insert(keys::STATE.to_string(), text(&state));
        }
        if !entry.is_empty() && entry != exit {
            connection.insert(keys::ENTRY_COUNTRY.to_string(), text(&entry));
        }
        self.set_dict(CONNECTION, connection);
        self.set(CONNECTION_STATE, text(connection_state::CONNECTED));
        if self.tunnel.is_none() {
            self.tunnel = Some(self.tunnel_now(false));
        }
        self.follow_kill_switch();
        self.show_pending();
    }

    /// `reconnecting`: the tunnel's keys without what only a running tunnel
    /// has, with `NextAttempt` and `Attempt`.
    fn reconnecting(&mut self, attempt: u32) {
        let mut connection = self.dict(CONNECTION);
        for key in [
            keys::SINCE,
            keys::CERTIFICATE_EXPIRES,
            keys::AGENT_STATE,
            keys::FORWARDED_PORT,
            keys::NET_SHIELD,
        ] {
            connection.remove(key);
        }
        connection.insert(keys::NEXT_ATTEMPT.to_string(), owned(now() + 4));
        connection.insert(keys::ATTEMPT.to_string(), owned(attempt));
        self.set_dict(CONNECTION, connection);
        self.set(CONNECTION_STATE, text(connection_state::RECONNECTING));
        // Every attempt uses the saved settings.
        self.tunnel = None;
        self.follow_kill_switch();
        self.show_pending();
    }

    fn disconnected(&mut self) {
        self.disconnected_phase();
        self.release();
    }

    /// `disconnected`, before the service has the policy without the
    /// engagement: the kill switch shows what is still in place.
    fn disconnected_phase(&mut self) {
        self.generation += 1;
        self.tunnel = None;
        self.set(CONNECTION_STATE, text(connection_state::DISCONNECTED));
        self.set_dict(CONNECTION, Row::new());
        self.show_pending();
    }

    /// The engagement ends: the service gets the policy without it.
    fn release(&mut self) {
        self.protect(false);
        self.follow_kill_switch();
    }

    /// The tunnel is `connecting`, `connected` or `reconnecting`.
    fn engaged(&self) -> bool {
        [
            connection_state::CONNECTING,
            connection_state::CONNECTED,
            connection_state::RECONNECTING,
        ]
        .contains(&self.connection_state().as_str())
    }

    /// `KillSwitchActive` as the real daemon has it, from what the service
    /// holds: `standard` blocks while engaged (connecting, connected,
    /// reconnecting) and lets go after a user `Disconnect`; `advanced`
    /// blocks always.
    fn follow_kill_switch(&mut self) {
        let mode = row_text(&self.dict(PROTECTION_APPLIED), keys::KILL_SWITCH).unwrap_or_default();
        let active = match mode.as_str() {
            "advanced" => true,
            // Released only once the teardown is over.
            "standard" => {
                self.engaged() || self.connection_state() == connection_state::DISCONNECTING
            }
            _ => false,
        };
        self.set(KILL_SWITCH_ACTIVE, owned(active));
    }

    /// Whether the settings need the service, as the daemon's
    /// `needs_helper`: the kill switch on (saved or still in place), or a
    /// tunnel with split tunneling on a paid plan or to a server without
    /// IPv6 (or with IPv6 off), whose IPv6 the service blocks.
    fn helper_needed(&self) -> bool {
        let settings = self.dict(SETTINGS);
        let applied = self.dict(PROTECTION_APPLIED);
        let on = |row: &Row, key: &str| row_text(row, key).is_some_and(|mode| mode != "off");
        let tunnel_ipv6 = row_u32(&self.dict(CONNECTION), keys::FEATURES)
            .is_some_and(|features| features & 16 != 0)
            && row_bool(&settings, keys::IPV6).unwrap_or(true);
        let split = on(&settings, keys::SPLIT_TUNNELING) && self.max_tier() > 0;
        on(&settings, keys::KILL_SWITCH)
            || on(&applied, keys::KILL_SWITCH)
            || on(&applied, keys::SPLIT_TUNNELING)
            || (self.engaged() && (split || !tunnel_ipv6))
    }

    /// Sends the policy to the fake service: `ProtectionApplied` follows
    /// `Settings` when the service takes it or is not needed; a refusal
    /// sets `HelperState`, and `LastError` when `report`. Whether the
    /// policy is in place.
    fn protect(&mut self, report: bool) -> bool {
        if !self.helper_needed() {
            self.set_dict(PROTECTION_APPLIED, protection_of(&self.dict(SETTINGS)));
            return true;
        }
        let (state, code, message) = match self.helper {
            FakeHelperMode::Ready | FakeHelperMode::Slow(_) => {
                self.set_dict(PROTECTION_APPLIED, protection_of(&self.dict(SETTINGS)));
                self.set(HELPER_STATE, text("ready"));
                return true;
            }
            FakeHelperMode::Refuse("failed") => ("failed", last_error::HELPER, FAILED),
            FakeHelperMode::Refuse(_) => ("not-authorized", last_error::NOT_AUTHORIZED, REFUSED),
            FakeHelperMode::Missing => ("unavailable", last_error::HELPER, MISSING),
        };
        self.set(HELPER_STATE, text(state));
        if report {
            self.set(LAST_ERROR, owned((code.to_string(), message.to_string())));
        }
        false
    }

    /// Writes `pairs` into `Settings`, then the service gets them, and
    /// `PendingSettings`, `KillSwitchActive` and `Wifi` follow.
    fn save_settings(&mut self, pairs: &[(&str, OwnedVariant)]) {
        let mut settings = self.dict(SETTINGS);
        for (key, value) in pairs {
            settings.insert((*key).to_string(), value.clone());
        }
        self.set_dict(SETTINGS, settings);
        self.protect(true);
        self.follow_kill_switch();
        self.show_pending();
        self.show_wifi();
    }

    /// The settings of a tunnel that comes up now: `fixed_protocol` when
    /// the target sets `Protocol`.
    fn tunnel_now(&self, fixed_protocol: bool) -> TunnelSettings {
        let settings = self.dict(SETTINGS);
        let mut values: Row = settings
            .iter()
            .filter(|(key, _)| NEXT_CONNECTION_KEYS.contains(&key.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        if self.max_tier() == 0 {
            values.insert(keys::CUSTOM_DNS.to_string(), owned(Vec::<String>::new()));
        }
        TunnelSettings {
            values,
            fixed_protocol,
        }
    }

    /// `PendingSettings`: the keys whose saved value differs from the
    /// tunnel's, while `connected`.
    fn show_pending(&mut self) {
        let mut pending: Vec<String> = Vec::new();
        if self.connection_state() == connection_state::CONNECTED
            && let Some(tunnel) = &self.tunnel
        {
            let now = self.tunnel_now(tunnel.fixed_protocol);
            for key in NEXT_CONNECTION_KEYS {
                if key == keys::PROTOCOL && tunnel.fixed_protocol {
                    continue;
                }
                if tunnel.values.get(key) != now.values.get(key) {
                    pending.push(key.to_string());
                }
            }
        }
        self.set(PENDING_SETTINGS, owned(pending));
    }

    /// `Wifi`, with `Trusted` from `TrustedNetworks`.
    fn show_wifi(&mut self) {
        let wifi = match &self.wifi {
            None => Row::new(),
            Some((ssid, secure)) => {
                let trusted = Vec::<String>::try_from(
                    self.dict(SETTINGS)
                        .get(keys::TRUSTED_NETWORKS)
                        .cloned()
                        .unwrap_or_else(|| owned(Vec::<String>::new())),
                )
                .unwrap_or_default()
                .contains(ssid);
                row(vec![
                    (keys::SSID, text(ssid)),
                    (keys::SECURE, owned(*secure)),
                    (keys::TRUSTED, owned(trusted)),
                ])
            }
        };
        self.set_dict(WIFI, wifi);
    }

    /// A target with `Default` `true`: the target of `DefaultConnection`,
    /// `{}` on the free plan; `Default` alone, `Switch` taken out before.
    fn resolve_default(&self, mut target: Row) -> Result<Row, DaemonError> {
        let Some(wanted) = target.remove(keys::DEFAULT) else {
            return Ok(target);
        };
        if !bool::try_from(wanted).unwrap_or(false) {
            return Ok(target);
        }
        if !target.is_empty() {
            return Err(DaemonError::InvalidArguments(
                "target: Default goes alone, or with Switch only".into(),
            ));
        }
        if self.max_tier() == 0 {
            return Ok(Row::new());
        }
        let default = row_dict(&self.dict(SETTINGS), keys::DEFAULT_CONNECTION);
        if row_bool(&default, keys::LAST) == Some(true) {
            return Ok(self.last.clone().unwrap_or_default());
        }
        Ok(default)
    }

    /// The server a `Connect` target asks for, by the daemon's rules: the
    /// lowest score among the usable servers of the place and the feature,
    /// never Secure Core or Tor unless asked by feature or name.
    fn choose(&self, target: &Row) -> Result<String, DaemonError> {
        let max_tier = u32::try_from(self.max_tier().max(0)).unwrap_or(0);
        let name = |row: &Row| row_text(row, keys::NAME).unwrap_or_default();
        let placed = [
            keys::COUNTRY,
            keys::CITY,
            keys::STATE,
            keys::SERVER,
            keys::PROFILE,
        ];
        if max_tier == 0 && placed.iter().any(|key| target.contains_key(*key)) {
            return Err(DaemonError::InvalidArguments(
                "the free plan only connects to the fastest server".into(),
            ));
        }
        if let Some(server) = row_text(target, keys::SERVER) {
            return self
                .find_server(&server)
                .map(name)
                .ok_or_else(|| DaemonError::NoServer(format!("no server is named {server}")));
        }
        let wanted = |key: &str| row_text(target, key);
        let same = |row: &Row, key: &str| match wanted(key) {
            None => true,
            Some(value) => row_text(row, key).is_some_and(|v| v.eq_ignore_ascii_case(&value)),
        };
        let feature = wanted(keys::FEATURE).map(|f| match f.to_ascii_lowercase().as_str() {
            "secure-core" => 1,
            "tor" => 2,
            _ => 4,
        });
        let fits_feature = |row: &Row| {
            let features = row_u32(row, keys::FEATURES).unwrap_or(0);
            match feature {
                None | Some(4) if features & 3 != 0 => false,
                None => true,
                Some(bit) => features & bit != 0,
            }
        };
        let usable = |row: &Row| {
            row_bool(row, keys::ENABLED).unwrap_or(false)
                && row_u32(row, keys::TIER).unwrap_or(0) <= max_tier
                && fits_feature(row)
                && row_text(row, keys::EXIT_COUNTRY).is_some_and(|c| {
                    wanted(keys::COUNTRY).is_none_or(|w| c.eq_ignore_ascii_case(&w))
                })
                && same(row, keys::CITY)
                && same(row, keys::STATE)
        };
        let score = |row: &Row| {
            row.get(keys::SCORE)
                .and_then(|v| f64::try_from(v.clone()).ok())
                .unwrap_or(f64::INFINITY)
        };
        self.servers
            .values()
            .flatten()
            .filter(|row| usable(row))
            .min_by(|a, b| {
                score(a)
                    .total_cmp(&score(b))
                    .then_with(|| name(a).cmp(&name(b)))
            })
            .map(name)
            .ok_or_else(|| DaemonError::NoServer("no server fits the target".into()))
    }

    /// `target` as the last connection, and first among the recents,
    /// without `Protocol` and `Switch`, in canonical form; the fastest
    /// server and `Random` only as the last connection.
    fn record(&mut self, target: &Row) {
        let mut target = canonical(target);
        target.remove(keys::PROTOCOL);
        target.remove(keys::SWITCH);
        self.last = Some(target.clone());
        let random = row_bool(&target, keys::RANDOM).unwrap_or(false);
        if target.is_empty() || random {
            return;
        }
        let mut list = Vec::<Row>::try_from(self.get(RECENTS)).unwrap_or_default();
        let same = |row: &Row| target_of(row).as_ref() == Some(&target);
        let pinned = list
            .iter()
            .find(|row| same(row))
            .and_then(|row| row_bool(row, keys::PINNED))
            .unwrap_or(false);
        list.retain(|row| !same(row));
        let at = if pinned {
            0
        } else {
            list.iter()
                .take_while(|row| row_bool(row, keys::PINNED).unwrap_or(false))
                .count()
        };
        list.insert(
            at,
            row(vec![
                (keys::TARGET, owned(target)),
                (keys::PINNED, owned(pinned)),
            ]),
        );
        self.set(RECENTS, owned(list));
    }

    /// `ListCountries`, from the servers.
    fn countries(&self) -> Vec<Row> {
        let max_tier = u32::try_from(self.max_tier().max(0)).unwrap_or(0);
        self.servers
            .iter()
            .filter_map(|(code, rows)| {
                let counted: Vec<&Row> = rows
                    .iter()
                    .filter(|row| row_u32(row, keys::FEATURES).unwrap_or(0) & 3 == 0)
                    .collect();
                if counted.is_empty() {
                    return None;
                }
                let available = counted
                    .iter()
                    .filter(|row| {
                        row_bool(row, keys::ENABLED).unwrap_or(false)
                            && row_u32(row, keys::TIER).unwrap_or(0) <= max_tier
                    })
                    .count();
                let features = rows.iter().fold(0, |all, row| {
                    all | row_u32(row, keys::FEATURES).unwrap_or(0)
                });
                let mut country = row(vec![
                    (keys::CODE, text(code)),
                    (
                        keys::SERVERS,
                        owned(u32::try_from(counted.len()).unwrap_or(u32::MAX)),
                    ),
                    (
                        keys::AVAILABLE,
                        owned(u32::try_from(available).unwrap_or(u32::MAX)),
                    ),
                    (keys::FEATURES, owned(features)),
                ]);
                if let Some((latitude, longitude)) = coordinates(code) {
                    country.insert(keys::LATITUDE.to_string(), owned(latitude));
                    country.insert(keys::LONGITUDE.to_string(), owned(longitude));
                }
                Some(country)
            })
            .collect()
    }

    /// `ListServers` with `filter`, by the rules of the contract.
    fn list_servers(&self, filter: &Row) -> Result<Vec<Row>, DaemonError> {
        let invalid = |why: &str| DaemonError::InvalidArguments(why.to_string());
        let country = match filter.get(keys::COUNTRY) {
            Some(value) => Some(
                String::try_from(value.clone())
                    .map_err(|_| invalid("Country must be a string"))?
                    .to_uppercase(),
            ),
            None => None,
        };
        let query = match filter.get(keys::QUERY) {
            Some(value) => {
                let query = String::try_from(value.clone())
                    .map_err(|_| invalid("Query must be a string"))?;
                let length = query.chars().count();
                if length == 0 || length > 64 {
                    return Err(invalid("Query must hold 1 to 64 characters"));
                }
                Some(query.to_lowercase())
            }
            None => None,
        };
        if country.is_none() && query.is_none() {
            return Err(invalid("the filter needs Country or Query"));
        }
        let max_tier = u32::try_from(self.max_tier().max(0)).unwrap_or(0);
        let holds = |row: &Row| match &query {
            None => true,
            Some(query) => [keys::NAME, keys::CITY, keys::STATE, keys::CITY_NAME]
                .into_iter()
                .any(|key| {
                    row_text(row, key).is_some_and(|field| field.to_lowercase().contains(query))
                }),
        };
        let rows = self
            .servers
            .iter()
            .filter(|(code, _)| country.as_ref().is_none_or(|wanted| wanted == *code))
            .flat_map(|(_, rows)| rows)
            .filter(|row| holds(row))
            .map(|row| {
                let mut row = row.clone();
                let available = row_bool(&row, keys::ENABLED).unwrap_or(false)
                    && row_u32(&row, keys::TIER).unwrap_or(0) <= max_tier;
                row.insert(keys::AVAILABLE.to_string(), owned(available));
                row
            });
        let limit = if country.is_none() {
            MAX_QUERY_RESULTS
        } else {
            usize::MAX
        };
        Ok(rows.take(limit).collect())
    }
}

/// What the object and [`FakeDaemon`] share.
struct Shared {
    state: Mutex<FakeState>,
    /// Held from a change until its signal is out.
    emitting: tokio::sync::Mutex<()>,
    emitter: SignalEmitter<'static>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `change`, then emits one `PropertiesChanged` with the properties
    /// whose value changed, if any.
    async fn apply<T>(&self, change: impl FnOnce(&mut FakeState) -> T) -> zbus::Result<T> {
        let _in_order = self.emitting.lock().await;
        let (result, changed) = {
            let mut state = self.lock();
            let before = state.properties.clone();
            let result = change(&mut state);
            let changed: HashMap<&str, Variant<'static>> = state
                .properties
                .iter()
                .filter(|(name, value)| before.get(*name) != Some(*value))
                .map(|(name, value)| (*name, Variant::from(value.clone())))
                .collect();
            (result, changed)
        };
        if !changed.is_empty() {
            zbus::fdo::Properties::properties_changed(
                &self.emitter,
                FakeInterface::name(),
                changed,
                Cow::Borrowed(&[]),
            )
            .await?;
        }
        Ok(result)
    }

    /// Records the call of `method`, waits for its delay, and fails it if
    /// asked.
    async fn enter(&self, method: &str, args: String) -> Result<(), DaemonError> {
        let (delay, failure) = {
            let mut state = self.lock();
            state.calls.push(FakeDaemonCall {
                method: method.to_string(),
                args,
            });
            (state.delays.remove(method), state.failures.remove(method))
        };
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        match failure {
            Some((name, message)) => Err(error_named(&name, message)),
            None => Ok(()),
        }
    }

    /// After `STEP`, unless the generation changed: `then`.
    fn later(
        self: &Arc<Self>,
        generation: u64,
        then: impl FnOnce(&mut FakeState) + Send + 'static,
    ) {
        let shared = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(STEP).await;
            let applied = shared
                .apply(|state| {
                    if state.generation == generation {
                        then(state);
                    }
                })
                .await;
            if let Err(e) = applied {
                eprintln!("velia-fake-daemon: cannot emit PropertiesChanged: {e}");
            }
        });
    }
}

/// The error `name` (the short name, such as `WrongCredentials`) with
/// `message`; a name `DaemonError` does not know goes out as it is.
fn error_named(name: &str, message: String) -> DaemonError {
    match name {
        "InvalidArguments" => DaemonError::InvalidArguments(message),
        "InvalidState" => DaemonError::InvalidState(message),
        "WrongCredentials" => DaemonError::WrongCredentials(message),
        "WrongTwoFactorCode" => DaemonError::WrongTwoFactorCode(message),
        "ClientRejected" => DaemonError::ClientRejected(message),
        "Network" => DaemonError::Network(message),
        "Api" => DaemonError::Api(message),
        "Protocol" => DaemonError::Protocol(message),
        "NoServer" => DaemonError::NoServer(message),
        "NetworkManager" => DaemonError::NetworkManager(message),
        "Internal" => DaemonError::Internal(message),
        "NotSupported" => DaemonError::NotSupported(message),
        "NotAuthorized" => DaemonError::NotAuthorized(message),
        other => {
            let full = format!("{DAEMON_ERROR_PREFIX}.{other}");
            match (
                zbus::names::OwnedErrorName::try_from(full),
                zbus::message::Message::method_call(DAEMON_OBJECT_PATH, "Fake").build(&()),
            ) {
                (Ok(name), Ok(call)) => {
                    DaemonError::ZBus(zbus::Error::MethodError(name, Some(message), call))
                }
                _ => DaemonError::Internal(message),
            }
        }
    }
}

/// The text form of a D-Bus value.
fn shown<'a>(value: impl Into<Variant<'a>>) -> String {
    value.into().to_string()
}

fn invalid_state(why: &str) -> DaemonError {
    DaemonError::InvalidState(why.to_string())
}

struct FakeInterface {
    shared: Arc<Shared>,
}

impl FakeInterface {
    fn property(&self, name: &str) -> OwnedVariant {
        self.shared.lock().get(name)
    }

    fn require_logged_in(&self) -> Result<(), DaemonError> {
        if self.shared.lock().session() == session_state::LOGGED_IN {
            Ok(())
        } else {
            Err(invalid_state("not logged in"))
        }
    }

    async fn apply<T>(&self, change: impl FnOnce(&mut FakeState) -> T) -> Result<T, DaemonError> {
        self.shared.apply(change).await.map_err(DaemonError::ZBus)
    }

    /// `SetSettings` of checked `changes`: saved at once; the service gets
    /// the keys of the protection at once, or after its delay (the reply
    /// waits at most 1 s for it, as the daemon's); the keys of the next
    /// connection that changed while a tunnel runs are `pending`.
    async fn change_settings(&self, changes: Row) -> Result<Vec<String>, DaemonError> {
        let slow = match self.shared.lock().helper {
            FakeHelperMode::Slow(delay) => Some(delay),
            _ => None,
        };
        let (pending, protection_changed) = self
            .apply(|state| {
                let before = state.dict(SETTINGS);
                let differs = |key: &str| before.get(key) != changes.get(key);
                let mut pending: Vec<String> = NEXT_CONNECTION_KEYS
                    .iter()
                    .filter(|key| changes.contains_key(**key) && differs(key))
                    .map(|key| (*key).to_string())
                    .collect();
                if !state.engaged() {
                    pending.clear();
                }
                let protection_changed = PROTECTION_KEYS
                    .iter()
                    .any(|key| changes.contains_key(*key) && differs(key));
                let mut settings = before.clone();
                settings.extend(changes.clone());
                state.set_dict(SETTINGS, settings);
                // As the daemon's follower: only a change of the keys of
                // the protection goes to the service.
                if protection_changed && slow.is_none() {
                    state.protect(true);
                }
                state.follow_kill_switch();
                state.show_pending();
                state.show_wifi();
                (pending, protection_changed)
            })
            .await?;
        if let (Some(delay), true) = (slow, protection_changed) {
            let shared = Arc::clone(&self.shared);
            let applied = tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = shared
                    .apply(|state| {
                        state.protect(true);
                        state.follow_kill_switch();
                    })
                    .await;
            });
            let _ = tokio::time::timeout(SETTLE, applied).await;
        }
        Ok(pending)
    }
}

/// `changes` of a `SetSettings`, by the rules of the daemon: known keys,
/// each of the type of its default, `TrustedNetworks` and
/// `DefaultConnection` by their rules (`TrustedNetworks` without repeats,
/// `DefaultConnection` in canonical form). The rules of the values of the
/// other keys are left to the daemon.
fn checked_settings(changes: Row) -> Result<Row, DaemonError> {
    let defaults = default_settings();
    let invalid = |why: String| DaemonError::InvalidArguments(why);
    let mut checked = Row::new();
    for (key, value) in changes {
        let default = defaults
            .get(&key)
            .ok_or_else(|| invalid(format!("unknown key {key}")))?;
        if value.value_signature() != default.value_signature() {
            return Err(invalid(format!(
                "{key} must be of type {}",
                default.value_signature()
            )));
        }
        let value = match key.as_str() {
            keys::TRUSTED_NETWORKS => {
                let names = Vec::<String>::try_from(value).unwrap_or_default();
                if names.len() > 100 {
                    return Err(invalid("TrustedNetworks holds at most 100 networks".into()));
                }
                let mut kept: Vec<String> = Vec::new();
                for name in names {
                    if name.is_empty() || name.len() > 32 || name.chars().any(char::is_control) {
                        return Err(invalid(
                            "TrustedNetworks: 1 to 32 bytes without control characters".into(),
                        ));
                    }
                    if !kept.contains(&name) {
                        kept.push(name);
                    }
                }
                owned(kept)
            }
            keys::DEFAULT_CONNECTION => {
                let target = Row::try_from(value).unwrap_or_default();
                let refused = [keys::PROTOCOL, keys::SWITCH, keys::DEFAULT];
                if refused.iter().any(|key| target.contains_key(*key))
                    || (target.contains_key(keys::LAST) && target.len() != 1)
                    || (target.contains_key(keys::CITY) && !target.contains_key(keys::COUNTRY))
                    || (target.contains_key(keys::STATE) && !target.contains_key(keys::COUNTRY))
                {
                    return Err(invalid("DefaultConnection is not a valid target".into()));
                }
                owned(canonical(&target))
            }
            _ => value,
        };
        checked.insert(key, value);
    }
    Ok(checked)
}

#[zbus::interface(name = "io.github.paol0b.Velia.Daemon1")]
impl FakeInterface {
    #[zbus(out_args("result", "details"))]
    async fn login(
        &self,
        username: String,
        password: zbus::OwnedFd,
        options: HashMap<String, OwnedVariant>,
    ) -> Result<(String, Row), DaemonError> {
        let args = format!(
            "{}, <fd>, {}",
            shown(username.as_str()),
            shown(options.clone())
        );
        self.shared.enter("Login", args).await?;
        let session = self.shared.lock().session();
        if session != session_state::LOGGED_OUT && session != session_state::TWO_FACTOR_REQUIRED {
            return Err(invalid_state("already logged in"));
        }
        let fd = std::os::fd::OwnedFd::from(password);
        let read = tokio::task::spawn_blocking(move || {
            let mut text = String::new();
            std::fs::File::from(fd)
                .take(MAX_PASSWORD)
                .read_to_string(&mut text)
                .map(|_| text)
        })
        .await;
        let password = match read {
            Ok(Ok(password)) => password,
            _ => return Err(DaemonError::InvalidArguments("unreadable password".into())),
        };
        let token = row_text(&options, keys::HUMAN_VERIFICATION_TOKEN);
        let two_factor = |methods: &[&str]| {
            let methods: Vec<String> = methods.iter().map(|m| (*m).to_string()).collect();
            (
                login_result::TWO_FACTOR_REQUIRED.to_string(),
                row(vec![(keys::METHODS, owned(methods))]),
            )
        };
        let human = || {
            (
                login_result::HUMAN_VERIFICATION_REQUIRED.to_string(),
                row(vec![
                    (keys::TOKEN, text("hv-token")),
                    (keys::METHODS, owned(vec!["captcha".to_string()])),
                ]),
            )
        };
        match password.as_str() {
            "good" => {
                self.apply(|state| state.logged_in(&username)).await?;
                Ok((session_state::LOGGED_IN.to_string(), Row::new()))
            }
            "captcha" if token.as_deref() == Some("solved") => {
                self.apply(|state| state.logged_in(&username)).await?;
                Ok((session_state::LOGGED_IN.to_string(), Row::new()))
            }
            "captcha" => {
                // A login that asks for the verification ends the pending
                // second factor, as the daemon's.
                self.apply(FakeState::login_dropped).await?;
                Ok(human())
            }
            "fido2" | "both" => {
                self.apply(|state| {
                    state.set(SESSION_STATE, text(session_state::TWO_FACTOR_REQUIRED));
                })
                .await?;
                Ok(if password == "both" {
                    two_factor(&["totp", "fido2"])
                } else {
                    two_factor(&["fido2"])
                })
            }
            "totp" => {
                self.apply(|state| {
                    state.set(SESSION_STATE, text(session_state::TWO_FACTOR_REQUIRED));
                })
                .await?;
                let methods = vec!["totp".to_string()];
                Ok((
                    session_state::TWO_FACTOR_REQUIRED.to_string(),
                    row(vec![(keys::METHODS, owned(methods))]),
                ))
            }
            "human" => {
                self.apply(FakeState::login_dropped).await?;
                Ok(human())
            }
            "fido" => {
                self.apply(|state| {
                    state.set(SESSION_STATE, text(session_state::TWO_FACTOR_REQUIRED));
                })
                .await?;
                let methods = vec!["fido2".to_string()];
                Ok((
                    session_state::TWO_FACTOR_REQUIRED.to_string(),
                    row(vec![(keys::METHODS, owned(methods))]),
                ))
            }
            _ => Err(DaemonError::WrongCredentials(
                "the username or the password is wrong".into(),
            )),
        }
    }

    #[zbus(out_args("result", "details"))]
    async fn submit_totp(&self, code: String) -> Result<(String, Row), DaemonError> {
        self.shared
            .enter("SubmitTotp", shown(code.as_str()))
            .await?;
        if self.shared.lock().session() != session_state::TWO_FACTOR_REQUIRED {
            return Err(invalid_state("no second factor is due"));
        }
        if code == "123456" {
            self.apply(|state| state.logged_in(ACCOUNT)).await?;
            Ok((session_state::LOGGED_IN.to_string(), Row::new()))
        } else {
            self.apply(FakeState::logged_out).await?;
            Err(DaemonError::WrongTwoFactorCode(
                "the code is wrong".to_string(),
            ))
        }
    }

    async fn logout(&self) -> Result<(), DaemonError> {
        self.shared.enter("Logout", String::new()).await?;
        // The tunnel goes down first, as with `Disconnect`.
        self.apply(|state| {
            if state.connection_state() != connection_state::DISCONNECTED {
                state.generation += 1;
                state.tunnel = None;
                state.set(CONNECTION_STATE, text(connection_state::DISCONNECTING));
                state.follow_kill_switch();
                state.show_pending();
            }
        })
        .await?;
        let slow = self
            .apply(|state| {
                state.generation += 1;
                state.logged_out();
                state.show_pending();
                match state.helper {
                    FakeHelperMode::Slow(delay) => Some(delay),
                    _ => None,
                }
            })
            .await?;
        if let Some(delay) = slow {
            tokio::time::sleep(delay).await;
        }
        // The engagement ends with the tunnel, once the service answers.
        self.apply(FakeState::release).await
    }

    #[zbus(out_args("countries"))]
    async fn list_countries(&self) -> Result<Vec<Row>, DaemonError> {
        self.shared.enter("ListCountries", String::new()).await?;
        self.require_logged_in()?;
        Ok(self.shared.lock().countries())
    }

    #[zbus(out_args("servers"))]
    async fn list_servers(&self, filter: Row) -> Result<Vec<Row>, DaemonError> {
        self.shared
            .enter("ListServers", shown(filter.clone()))
            .await?;
        self.require_logged_in()?;
        self.shared.lock().list_servers(&filter)
    }

    #[zbus(out_args("server"))]
    async fn connect(&self, target: Row) -> Result<String, DaemonError> {
        self.shared.enter("Connect", shown(target.clone())).await?;
        self.require_logged_in()?;
        let mut target = target;
        let switch = target
            .remove(keys::SWITCH)
            .and_then(|v| bool::try_from(v).ok())
            .unwrap_or(false);
        let (server, generation, target) = {
            let state = self.shared.lock();
            let target = state.resolve_default(target)?;
            if target.contains_key(keys::STATE) && !target.contains_key(keys::COUNTRY) {
                return Err(DaemonError::InvalidArguments(
                    "target: State needs Country".into(),
                ));
            }
            let current = state.connection_state();
            let switching =
                current == connection_state::CONNECTED || current == connection_state::RECONNECTING;
            if current != connection_state::DISCONNECTED && !(switch && switching) {
                return Err(invalid_state(&format!("cannot connect while {current}")));
            }
            (state.choose(&target)?, state.generation + 1, target)
        };
        let fixed_protocol = target.contains_key(keys::PROTOCOL);
        let slow = self
            .apply(|state| {
                state.generation = generation;
                state.set(LAST_ERROR, owned((String::new(), String::new())));
                if state.connection_state() == connection_state::DISCONNECTED {
                    state.set(CONNECTION_STATE, text(connection_state::CONNECTING));
                } else {
                    state.reconnecting(0);
                }
                match state.helper {
                    FakeHelperMode::Slow(delay) => Some(delay),
                    _ => None,
                }
            })
            .await?;
        if let Some(delay) = slow {
            // As the daemon, `connecting` until the service answered.
            tokio::time::sleep(delay).await;
        }
        // The policy goes in before the tunnel, and the kill switch
        // shows once the service took it, still `connecting`.
        let accepted = self
            .apply(|state| {
                if state.generation != generation {
                    return true;
                }
                let accepted = state.protect(true);
                state.follow_kill_switch();
                accepted
            })
            .await?;
        if !accepted {
            // No tunnel comes up without the protection it needs.
            self.shared.later(generation, FakeState::disconnected);
            return Ok(server);
        }
        let chosen = server.clone();
        self.shared.later(generation, move |state| {
            state.tunnel = Some(state.tunnel_now(fixed_protocol));
            state.connected_to(&chosen, now());
            state.record(&target);
        });
        Ok(server)
    }

    /// As the daemon's: `disconnecting` with the tunnel's details, then
    /// `disconnected`, both before the reply. From `disconnected` nothing
    /// changes.
    async fn disconnect(&self) -> Result<(), DaemonError> {
        self.shared.enter("Disconnect", String::new()).await?;
        self.apply(|state| {
            if state.connection_state() != connection_state::DISCONNECTED {
                state.generation += 1;
                state.tunnel = None;
                state.set(CONNECTION_STATE, text(connection_state::DISCONNECTING));
                state.follow_kill_switch();
                state.show_pending();
            }
        })
        .await?;
        // As the daemon: `disconnected`, then the service lets go, after
        // its delay when slow.
        let slow = self
            .apply(|state| {
                state.disconnected_phase();
                match state.helper {
                    FakeHelperMode::Slow(delay) => Some(delay),
                    _ => None,
                }
            })
            .await?;
        if let Some(delay) = slow {
            tokio::time::sleep(delay).await;
        }
        self.apply(FakeState::release).await
    }

    #[zbus(out_args("pending"))]
    async fn set_settings(&self, changes: Row) -> Result<Vec<String>, DaemonError> {
        self.shared
            .enter("SetSettings", shown(changes.clone()))
            .await?;
        let changes = checked_settings(changes)?;
        self.change_settings(changes).await
    }

    /// Every key of `Settings` back to its default, as `SetSettings` with
    /// every key.
    #[zbus(out_args("pending"))]
    async fn reset_settings(&self) -> Result<Vec<String>, DaemonError> {
        self.shared.enter("ResetSettings", String::new()).await?;
        self.change_settings(default_settings()).await
    }

    #[zbus(out_args("profiles"))]
    async fn list_profiles(&self) -> Result<Vec<Row>, DaemonError> {
        self.shared.enter("ListProfiles", String::new()).await?;
        Ok(self.shared.lock().profiles.clone())
    }

    #[zbus(out_args("id"))]
    async fn save_profile(
        &self,
        profile: Row,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<String, DaemonError> {
        self.shared
            .enter("SaveProfile", shown(profile.clone()))
            .await?;
        let id = {
            let mut state = self.shared.lock();
            let mut profile = profile;
            match row_text(&profile, keys::ID) {
                Some(id) => {
                    let slot = state
                        .profiles
                        .iter_mut()
                        .find(|p| row_text(p, keys::ID).as_deref() == Some(id.as_str()))
                        .ok_or_else(|| {
                            DaemonError::InvalidArguments(format!("no profile has the id {id:?}"))
                        })?;
                    *slot = profile;
                    id
                }
                None => {
                    state.next_profile += 1;
                    let id = format!("p-{:016x}", state.next_profile);
                    profile.insert(keys::ID.to_string(), text(&id));
                    state.profiles.push(profile);
                    id
                }
            }
        };
        Self::profiles_changed(&emitter)
            .await
            .map_err(DaemonError::ZBus)?;
        Ok(id)
    }

    async fn delete_profile(
        &self,
        id: String,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), DaemonError> {
        self.shared
            .enter("DeleteProfile", shown(id.as_str()))
            .await?;
        {
            let mut state = self.shared.lock();
            let before = state.profiles.len();
            state
                .profiles
                .retain(|p| row_text(p, keys::ID).as_deref() != Some(id.as_str()));
            if state.profiles.len() == before {
                return Err(DaemonError::InvalidArguments(format!(
                    "no profile has the id {id:?}"
                )));
            }
        }
        Self::profiles_changed(&emitter)
            .await
            .map_err(DaemonError::ZBus)
    }

    async fn reconnect(&self) -> Result<(), DaemonError> {
        self.shared.enter("Reconnect", String::new()).await?;
        let (server, generation) = {
            let state = self.shared.lock();
            let current = state.connection_state();
            if current != connection_state::CONNECTED && current != connection_state::RECONNECTING {
                return Err(invalid_state("not connected: connect first"));
            }
            let server = row_text(&state.dict(CONNECTION), keys::SERVER).unwrap_or_default();
            (server, state.generation + 1)
        };
        self.apply(|state| {
            state.generation = generation;
            state.set(LAST_ERROR, owned((String::new(), String::new())));
            state.reconnecting(0);
        })
        .await?;
        self.shared
            .later(generation, move |state| state.connected_to(&server, now()));
        Ok(())
    }

    #[zbus(out_args("server"))]
    async fn change_server(&self) -> Result<String, DaemonError> {
        self.shared.enter("ChangeServer", String::new()).await?;
        let (server, generation) = {
            let state = self.shared.lock();
            if state.connection_state() != connection_state::CONNECTED {
                return Err(invalid_state("not connected: connect first"));
            }
            if state.max_tier() != 0 {
                return Err(invalid_state("change server is only for the free plan"));
            }
            let at = u64::try_from(state.get(CHANGE_SERVER_AT)).unwrap_or(0);
            if at > now() {
                return Err(invalid_state(&format!(
                    "change server available in {} s",
                    at - now()
                )));
            }
            let current = row_text(&state.dict(CONNECTION), keys::SERVER).unwrap_or_default();
            let other = state
                .servers
                .values()
                .flatten()
                .filter(|row| row_u32(row, keys::TIER) == Some(0))
                .filter_map(|row| row_text(row, keys::NAME))
                .find(|name| *name != current)
                .ok_or_else(|| DaemonError::NoServer("no other free server".into()))?;
            (other, state.generation + 1)
        };
        self.apply(|state| {
            state.generation = generation;
            state.reconnecting(0);
            state.set(CHANGE_SERVER_AT, owned(now() + 90));
        })
        .await?;
        let chosen = server.clone();
        self.shared
            .later(generation, move |state| state.connected_to(&chosen, now()));
        Ok(server)
    }

    #[zbus(out_args("stats"))]
    async fn net_shield_stats(&self) -> Result<HashMap<String, u32>, DaemonError> {
        self.shared.enter("NetShieldStats", String::new()).await?;
        if self.shared.lock().connection_state() != connection_state::CONNECTED {
            return Err(invalid_state("the local agent is not connected"));
        }
        Ok(HashMap::from([
            (keys::MALWARE.to_string(), 3),
            (keys::ADS.to_string(), 120),
            (keys::TRACKERS.to_string(), 45),
        ]))
    }

    async fn disable_kill_switch(&self) -> Result<(), DaemonError> {
        self.shared
            .enter("DisableKillSwitch", String::new())
            .await?;
        let mode = self.shared.lock().helper;
        match mode {
            FakeHelperMode::Slow(delay) => tokio::time::sleep(delay).await,
            FakeHelperMode::Ready => {}
            FakeHelperMode::Refuse("failed") => {
                self.apply(|state| state.set(HELPER_STATE, text("failed")))
                    .await?;
                return Err(DaemonError::Internal(FAILED.into()));
            }
            FakeHelperMode::Refuse(_) => {
                return Err(DaemonError::NotAuthorized(
                    "the kill switch was not disabled: the system did not allow it".into(),
                ));
            }
            FakeHelperMode::Missing => {
                self.apply(|state| state.set(HELPER_STATE, text("unavailable")))
                    .await?;
                return Err(DaemonError::Internal(MISSING.into()));
            }
        }
        self.apply(|state| {
            state.save_settings(&[(keys::KILL_SWITCH, text("off"))]);
            // The whole policy goes again: the service answered.
            state.set(HELPER_STATE, text("ready"));
            state.set_dict(PROTECTION_APPLIED, protection_of(&state.dict(SETTINGS)));
            state.follow_kill_switch();
        })
        .await
    }

    async fn pin_recent(&self, target: Row, pinned: bool) -> Result<(), DaemonError> {
        let args = format!("{}, {}", shown(target.clone()), shown(pinned));
        self.shared.enter("PinRecent", args).await?;
        self.apply(|state| {
            let mut list = Vec::<Row>::try_from(state.get(RECENTS)).unwrap_or_default();
            let wanted = Some(target);
            let index = list
                .iter()
                .position(|row| target_of(row) == wanted)
                .ok_or_else(|| DaemonError::InvalidArguments("no recent has this target".into()))?;
            let mut recent = list.remove(index);
            recent.insert(keys::PINNED.to_string(), owned(pinned));
            let at = if pinned {
                0
            } else {
                list.iter()
                    .take_while(|row| row_bool(row, keys::PINNED).unwrap_or(false))
                    .count()
            };
            list.insert(at, recent);
            state.set(RECENTS, owned(list));
            Ok(())
        })
        .await?
    }

    async fn remove_recent(&self, target: Row) -> Result<(), DaemonError> {
        self.shared
            .enter("RemoveRecent", shown(target.clone()))
            .await?;
        self.apply(|state| {
            let mut list = Vec::<Row>::try_from(state.get(RECENTS)).unwrap_or_default();
            let wanted = Some(target);
            let before = list.len();
            list.retain(|row| target_of(row) != wanted);
            if list.len() == before {
                return Err(DaemonError::InvalidArguments(
                    "no recent has this target".into(),
                ));
            }
            state.set(RECENTS, owned(list));
            Ok(())
        })
        .await?
    }

    #[zbus(signal)]
    async fn profiles_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn servers_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(property)]
    fn version(&self) -> String {
        String::try_from(self.property(VERSION)).unwrap_or_default()
    }

    #[zbus(property)]
    fn session_state(&self) -> String {
        String::try_from(self.property(SESSION_STATE)).unwrap_or_default()
    }

    #[zbus(property)]
    fn account_name(&self) -> String {
        String::try_from(self.property(ACCOUNT_NAME)).unwrap_or_default()
    }

    #[zbus(property)]
    fn session_persistent(&self) -> bool {
        bool::try_from(self.property(SESSION_PERSISTENT)).unwrap_or_default()
    }

    #[zbus(property)]
    fn connection_state(&self) -> String {
        String::try_from(self.property(CONNECTION_STATE)).unwrap_or_default()
    }

    #[zbus(property)]
    fn connection(&self) -> Row {
        Row::try_from(self.property(CONNECTION)).unwrap_or_default()
    }

    #[zbus(property)]
    fn last_error(&self) -> (String, String) {
        <(String, String)>::try_from(self.property(LAST_ERROR)).unwrap_or_default()
    }

    #[zbus(property)]
    fn settings(&self) -> Row {
        Row::try_from(self.property(SETTINGS)).unwrap_or_default()
    }

    #[zbus(property)]
    fn stealth_available(&self) -> bool {
        bool::try_from(self.property(STEALTH_AVAILABLE)).unwrap_or_default()
    }

    #[zbus(property)]
    fn max_tier(&self) -> i32 {
        i32::try_from(self.property(MAX_TIER)).unwrap_or(-1)
    }

    #[zbus(property)]
    fn change_server_at(&self) -> u64 {
        u64::try_from(self.property(CHANGE_SERVER_AT)).unwrap_or_default()
    }

    #[zbus(property)]
    fn kill_switch_active(&self) -> bool {
        bool::try_from(self.property(KILL_SWITCH_ACTIVE)).unwrap_or_default()
    }

    #[zbus(property)]
    fn helper_state(&self) -> String {
        String::try_from(self.property(HELPER_STATE)).unwrap_or_default()
    }

    #[zbus(property)]
    fn location(&self) -> Row {
        Row::try_from(self.property(LOCATION)).unwrap_or_default()
    }

    #[zbus(property)]
    fn recents(&self) -> Vec<Row> {
        Vec::<Row>::try_from(self.property(RECENTS)).unwrap_or_default()
    }

    #[zbus(property)]
    fn protection_applied(&self) -> Row {
        Row::try_from(self.property(PROTECTION_APPLIED)).unwrap_or_default()
    }

    #[zbus(property)]
    fn pending_settings(&self) -> Vec<String> {
        Vec::<String>::try_from(self.property(PENDING_SETTINGS)).unwrap_or_default()
    }

    #[zbus(property)]
    fn wifi(&self) -> Row {
        Row::try_from(self.property(WIFI)).unwrap_or_default()
    }
}

/// A served fake of `velia-daemon`. It owns `io.github.paol0b.Velia.Daemon1`
/// until [`FakeDaemon::stop`].
pub struct FakeDaemon {
    shared: Arc<Shared>,
    conn: zbus::Connection,
}

impl FakeDaemon {
    /// Serves the object on `conn` in the state of `scenario`, then takes
    /// the name once the object answers.
    pub async fn serve(conn: &zbus::Connection, scenario: Scenario) -> zbus::Result<FakeDaemon> {
        let emitter = SignalEmitter::new(conn, DAEMON_OBJECT_PATH)?.into_owned();
        let shared = Arc::new(Shared {
            state: Mutex::new(FakeState::new(scenario)),
            emitting: tokio::sync::Mutex::new(()),
            emitter,
        });
        let object = FakeInterface {
            shared: Arc::clone(&shared),
        };
        conn.object_server().at(DAEMON_OBJECT_PATH, object).await?;
        answering(conn).await?;
        conn.request_name(DAEMON_BUS_NAME).await?;
        Ok(FakeDaemon {
            shared,
            conn: conn.clone(),
        })
    }

    /// Every property as `scenario` has it, the servers too, in one
    /// `PropertiesChanged` with the properties that changed.
    pub async fn set_scenario(&self, scenario: Scenario) -> zbus::Result<()> {
        self.shared
            .apply(|state| state.set_scenario(scenario))
            .await
    }

    /// A `reconnecting` tunnel comes back `connected` to the same server;
    /// `LastError` stays as it is, as in the real daemon's contract.
    pub async fn finish_reconnect(&self) -> zbus::Result<()> {
        self.shared
            .apply(|state| {
                let server = row_text(&state.dict(CONNECTION), keys::SERVER).unwrap_or_default();
                state.connected_to(&server, now());
            })
            .await
    }

    /// Sets the property `name` of `Daemon1`, with one `PropertiesChanged`
    /// if it changed. An unknown name is an error.
    pub async fn set_property(&self, name: &str, value: OwnedVariant) -> zbus::Result<()> {
        let Some(name) = PROPERTIES.iter().find(|known| **known == name).copied() else {
            return Err(zbus::Error::Failure(format!(
                "Daemon1 has no property {name}"
            )));
        };
        self.shared.apply(|state| state.set(name, value)).await
    }

    /// The value of the property `name`.
    pub fn property(&self, name: &str) -> Option<OwnedVariant> {
        self.shared.lock().properties.get(name).cloned()
    }

    pub async fn emit_servers_changed(&self) -> zbus::Result<()> {
        let _in_order = self.shared.emitting.lock().await;
        FakeInterface::servers_changed(&self.shared.emitter).await
    }

    pub async fn emit_profiles_changed(&self) -> zbus::Result<()> {
        let _in_order = self.shared.emitting.lock().await;
        FakeInterface::profiles_changed(&self.shared.emitter).await
    }

    /// What the fake service does from now on.
    pub fn set_helper(&self, mode: FakeHelperMode) {
        self.shared.lock().helper = mode;
    }

    /// The tunnel goes down without a `Disconnect`: `reconnecting` with
    /// `LastError` `tunnel-lost`, then `connected` again after a step, as
    /// the daemon's reconnection; `LastError` stays.
    pub async fn lose_tunnel(&self) -> zbus::Result<()> {
        let (server, generation) = {
            let state = self.shared.lock();
            if state.connection_state() != connection_state::CONNECTED {
                return Ok(());
            }
            let server = row_text(&state.dict(CONNECTION), keys::SERVER).unwrap_or_default();
            (server, state.generation + 1)
        };
        self.shared
            .apply(|state| {
                state.generation = generation;
                state.reconnecting(0);
                state.set(
                    LAST_ERROR,
                    owned((
                        last_error::TUNNEL_LOST.to_string(),
                        "the tunnel went down without a Disconnect".to_string(),
                    )),
                );
            })
            .await?;
        self.shared
            .later(generation, move |state| state.connected_to(&server, now()));
        Ok(())
    }

    /// An administrator ran `velia-helper --recover`, which removes every
    /// rule of Velia: as the daemon after its read of the service's state,
    /// `ProtectionApplied` has the kill switch and split tunneling `off`,
    /// `KillSwitchActive` is false and `HelperState` says whether the
    /// service answers. Nothing is sent again until the next change.
    pub async fn recover(&self) -> zbus::Result<()> {
        self.shared
            .apply(|state| {
                let mut applied = state.dict(PROTECTION_APPLIED);
                for key in [keys::KILL_SWITCH, keys::SPLIT_TUNNELING] {
                    applied.insert(key.to_string(), text("off"));
                }
                state.set_dict(PROTECTION_APPLIED, applied);
                let answers = state.helper != FakeHelperMode::Missing;
                state.set(
                    HELPER_STATE,
                    text(if answers { "ready" } else { "unavailable" }),
                );
                state.follow_kill_switch();
            })
            .await
    }

    /// The Wi-Fi network of the primary connection: its name and whether it
    /// asks for a key; `None` when it is not Wi-Fi.
    pub async fn set_wifi(&self, wifi: Option<(&str, bool)>) -> zbus::Result<()> {
        self.shared
            .apply(|state| {
                state.wifi = wifi.map(|(ssid, secure)| (ssid.to_string(), secure));
                state.show_wifi();
            })
            .await
    }

    /// The rows of `ListServers`; `ListCountries` follows them.
    pub fn set_servers(&self, servers: Vec<Row>) {
        self.shared.lock().servers = by_country(servers);
    }

    /// The rows of `ListProfiles`.
    pub fn set_profiles(&self, profiles: Vec<Row>) {
        self.shared.lock().profiles = profiles;
    }

    /// The next call of `method` (such as `Login`) waits `by` first.
    pub fn delay(&self, method: &str, by: Duration) {
        self.shared.lock().delays.insert(method.to_string(), by);
    }

    /// The next call of `method` fails with the error `error`, its short
    /// name such as `WrongCredentials`, and `message`.
    pub fn fail_next(&self, method: &str, error: &str, message: &str) {
        self.shared
            .lock()
            .failures
            .insert(method.to_string(), (error.to_string(), message.to_string()));
    }

    /// Every call so far, in order.
    pub fn calls(&self) -> Vec<FakeDaemonCall> {
        self.shared.lock().calls.clone()
    }

    /// Releases the name and removes the object.
    pub async fn stop(self) -> zbus::Result<()> {
        self.conn.release_name(DAEMON_BUS_NAME).await?;
        self.conn
            .object_server()
            .remove::<FakeInterface, _>(DAEMON_OBJECT_PATH)
            .await?;
        Ok(())
    }
}

/// Returns once the object server of `conn` answers: a call that reaches the
/// connection before its task listens is lost (see `velia_daemon::serve`).
async fn answering(conn: &zbus::Connection) -> zbus::Result<()> {
    let Some(me) = conn.unique_name().cloned() else {
        return Ok(());
    };
    for _ in 0..50 {
        let ping = conn.call_method(
            Some(me.as_str()),
            DAEMON_OBJECT_PATH,
            Some("org.freedesktop.DBus.Peer"),
            "Ping",
            &(),
        );
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(100), ping).await {
            return Ok(());
        }
    }
    Err(zbus::Error::Failure(
        "the object server did not answer".into(),
    ))
}

/// `countries` × `per_country` rows of `ListServers`, the same for the same
/// `seed`: countries `AA`, `AB`, …, cities, tiers, features, loads and
/// scores spread over their ranges, unique names.
pub fn fake_servers(countries: usize, per_country: usize, seed: u64) -> Vec<Row> {
    const CITIES: [&str; 6] = ["North", "South", "East", "West", "Harbour", "Hill"];
    let mut random = seed;
    let mut next = move || {
        // SplitMix64.
        random = random.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = random;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut rows = Vec::with_capacity(countries * per_country);
    for c in 0..countries {
        let letters = [b'A' + (c / 26 % 26) as u8, b'A' + (c % 26) as u8];
        let code = String::from_utf8_lossy(&letters).into_owned();
        for n in 1..=per_country {
            let roll = next();
            let secure_core = n % 10 == 0;
            let (name, entry, features) = if secure_core {
                (format!("IS-{code}#{n}"), "IS".to_string(), 1)
            } else {
                let features = [0, 0, 4, 8, 16, 2][(roll % 6) as usize];
                (format!("{code}#{n}"), code.clone(), features)
            };
            let city = CITIES[(roll >> 8) as usize % CITIES.len()];
            let tier = if n % 5 == 1 { 0 } else { 2 };
            let load = u32::try_from((roll >> 16) % 101).unwrap_or(0);
            let score = ((roll >> 24) % 1000) as f64 / 100.0;
            let mut row = server_row(
                &name,
                &code,
                &entry,
                (!secure_core).then_some(city),
                tier,
                features,
                load,
                score,
            );
            let enabled = (roll >> 40) % 37 != 0;
            row.insert(keys::ENABLED.to_string(), owned(enabled));
            row.insert(keys::AVAILABLE.to_string(), owned(enabled));
            rows.push(row);
        }
    }
    rows
}

/// Code, coordinates and cities of the countries of [`world_servers`].
#[rustfmt::skip]
const WORLD: [(&str, f64, f64, &[&str]); 63] = [
    ("AL", 41.33, 19.82, &["Tirana"]),
    ("AR", -34.60, -58.38, &["Buenos Aires"]),
    ("AT", 48.21, 16.37, &["Vienna"]),
    ("AU", -33.87, 151.21, &["Adelaide", "Brisbane", "Melbourne", "Perth", "Sydney"]),
    ("BE", 50.85, 4.35, &["Brussels"]),
    ("BG", 42.70, 23.32, &["Sofia"]),
    ("BR", -23.55, -46.63, &["São Paulo"]),
    ("CA", 45.50, -73.57, &["Montreal", "Toronto", "Vancouver"]),
    ("CH", 47.37, 8.54, &["Zurich"]),
    ("CL", -33.45, -70.67, &["Santiago"]),
    ("CO", 4.71, -74.07, &["Bogotá"]),
    ("CY", 34.68, 33.04, &["Limassol"]),
    ("CZ", 50.08, 14.44, &["Prague"]),
    ("DE", 50.11, 8.68, &["Berlin", "Frankfurt"]),
    ("DK", 55.68, 12.57, &["Copenhagen"]),
    ("EE", 59.44, 24.75, &["Tallinn"]),
    ("EG", 30.04, 31.24, &["Cairo"]),
    ("ES", 40.42, -3.70, &["Barcelona", "Madrid", "Valencia"]),
    ("FI", 60.17, 24.94, &["Helsinki"]),
    ("FR", 48.85, 2.35, &["Bordeaux", "Marseille", "Paris"]),
    ("GR", 37.98, 23.73, &["Athens"]),
    ("HK", 22.32, 114.17, &["Hong Kong"]),
    ("HR", 45.81, 15.98, &["Zagreb"]),
    ("HU", 47.50, 19.04, &["Budapest"]),
    ("ID", -6.21, 106.85, &["Jakarta"]),
    ("IE", 53.35, -6.26, &["Dublin"]),
    ("IL", 32.09, 34.78, &["Tel Aviv"]),
    ("IN", 19.08, 72.88, &["Mumbai"]),
    ("IS", 64.15, -21.94, &["Reykjavik"]),
    ("IT", 45.46, 9.19, &["Milan", "Palermo", "Rome"]),
    ("JP", 35.68, 139.69, &["Osaka", "Tokyo"]),
    ("KR", 37.57, 126.98, &["Seoul"]),
    ("LT", 54.69, 25.28, &["Vilnius"]),
    ("LU", 49.61, 6.13, &["Luxembourg"]),
    ("LV", 56.95, 24.11, &["Riga"]),
    ("MA", 33.57, -7.59, &["Casablanca"]),
    ("MD", 47.01, 28.86, &["Chișinău"]),
    ("MK", 41.99, 21.43, &["Skopje"]),
    ("MT", 35.90, 14.51, &["Valletta"]),
    ("MX", 19.43, -99.13, &["Mexico City", "Querétaro"]),
    ("MY", 3.15, 101.69, &["Kuala Lumpur"]),
    ("NG", 6.52, 3.38, &["Lagos"]),
    ("NL", 52.37, 4.90, &["Amsterdam"]),
    ("NO", 59.91, 10.75, &["Oslo"]),
    ("NZ", -36.85, 174.76, &["Auckland"]),
    ("PE", -12.05, -77.04, &["Lima"]),
    ("PH", 14.60, 120.98, &["Manila"]),
    ("PL", 52.23, 21.01, &["Warsaw"]),
    ("PT", 38.72, -9.14, &["Lisbon"]),
    ("RO", 44.43, 26.10, &["Bucharest"]),
    ("RS", 44.79, 20.45, &["Belgrade"]),
    ("SE", 59.33, 18.07, &["Gothenburg", "Stockholm"]),
    ("SG", 1.35, 103.82, &["Singapore"]),
    ("SI", 46.06, 14.51, &["Ljubljana"]),
    ("SK", 48.15, 17.11, &["Bratislava"]),
    ("TH", 13.76, 100.50, &["Bangkok"]),
    ("TR", 41.01, 28.98, &["Istanbul"]),
    ("TW", 25.03, 121.57, &["Taipei"]),
    ("UA", 50.45, 30.52, &["Kyiv"]),
    ("UK", 51.51, -0.13, &["Edinburgh", "London", "Manchester"]),
    ("US", 40.71, -74.01, &["Ashburn", "Atlanta", "Boston", "Chicago", "Dallas", "Denver", "Houston", "Las Vegas", "Los Angeles", "Miami", "New York", "Phoenix", "Salt Lake City", "San Jose", "Seattle", "Washington"]),
    ("VN", 21.03, 105.85, &["Hanoi"]),
    ("ZA", -26.20, 28.05, &["Johannesburg"]),
];

/// The servers of a list the size of the real one, for `velia-fake-daemon
/// --world`: real countries and cities, made-up servers. A Secure Core
/// server for every country through Switzerland, Iceland and Sweden.
pub fn world_servers() -> Vec<Row> {
    let mut rows = Vec::new();
    for (index, &(code, _, _, cities)) in WORLD.iter().enumerate() {
        let mut n = 0;
        for (at, city) in cities.iter().enumerate() {
            for server in 0..12 + (index * 7 + at * 31) % 90 {
                n += 1;
                let roll = index * 131 + n * 37;
                let features = if roll % 23 == 0 {
                    2
                } else if roll % 3 == 0 {
                    4
                } else {
                    0
                };
                let mut row = server_row(
                    &format!("{code}#{n}"),
                    code,
                    code,
                    Some(city),
                    if server % 9 == 0 { 0 } else { 2 },
                    features,
                    u32::try_from(roll % 97).unwrap_or(0),
                    (roll % 700) as f64 / 100.0,
                );
                if roll % 41 == 0 {
                    row.insert(keys::ENABLED.to_string(), owned(false));
                    row.insert(keys::AVAILABLE.to_string(), owned(false));
                }
                rows.push(row);
            }
        }
        for (number, entry) in ["CH", "IS", "SE"].into_iter().enumerate() {
            if entry != code {
                let name = format!("{entry}-{code}#{}", number + 1);
                rows.push(server_row(&name, code, entry, None, 2, 1, 40, 5.0));
            }
        }
    }
    rows
}

/// `per_country` rows of `ListServers` for each country of the logged-in
/// scenarios, for `velia-fake-daemon --servers`.
pub fn scenario_country_servers(per_country: usize, seed: u64) -> Vec<Row> {
    let template = fake_servers(1, per_country, seed);
    COUNTRIES
        .iter()
        .flat_map(|code| {
            template.iter().map(move |row| {
                let mut row = row.clone();
                let rename = |field: String| field.replacen("AA", code, 1);
                if let Some(name) = row_text(&row, keys::NAME) {
                    row.insert(keys::NAME.to_string(), text(&rename(name)));
                }
                row.insert(keys::EXIT_COUNTRY.to_string(), text(code));
                if row_text(&row, keys::ENTRY_COUNTRY).as_deref() == Some("AA") {
                    row.insert(keys::ENTRY_COUNTRY.to_string(), text(code));
                }
                row
            })
        })
        .collect()
}
