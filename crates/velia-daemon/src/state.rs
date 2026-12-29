//! The daemon state behind the `Daemon1` properties, and its change signals.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use tokio::sync::broadcast;
use velia_core::recents::{Recents, TargetValue};
use velia_core::settings::{DefaultConnection, Settings};
use velia_dbus::{connection_state, helper_state, keys, session_state};
use zbus::Variant;
use zbus::object_server::{Interface, SignalEmitter};

use crate::interface::DaemonInterface;
use crate::settings::protection_differs;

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

/// How many changes a slow follower of the state may fall behind.
const CHANGES_KEPT: usize = 64;

/// The tunnel in the `Connection` property. `None` is unknown and leaves the
/// key out of the dictionary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionDetails {
    pub server: String,
    pub country: Option<String>,
    pub entry_ip: Option<String>,
    pub interface: String,
    pub protocol: String,
    pub since: Option<u64>,
    pub certificate_expires: Option<u64>,
    /// Whether Smart chose the protocol; `None` when not known, as for a
    /// tunnel taken over at start.
    pub smart: Option<bool>,
    /// Id and name of the profile the connection came from.
    pub profile: Option<(String, String)>,
    /// One of `velia_dbus::agent_state`.
    pub agent_state: Option<&'static str>,
    pub forwarded_port: Option<u16>,
    /// NetShield level in effect.
    pub netshield: Option<u8>,
    /// While reconnecting: Unix time in seconds of the next attempt.
    pub next_attempt: Option<u64>,
    /// While reconnecting: the attempts that failed so far.
    pub attempt: Option<u32>,
    /// IPv6 outside the tunnel is blocked, as the last `Apply` of
    /// `velia-helper` that worked says. Set it in the details of the
    /// connection's phase (`Live::details`, then the reconnecting and
    /// disconnecting phases keep it through `..details`): the `Connection`
    /// property is rebuilt from the phase, so a `StateHandle::update` alone
    /// is dropped by the next sync.
    pub ipv6_blocked: Option<bool>,
    /// The address the traffic leaves from: the physical server's.
    pub exit_ip: Option<String>,
    /// The entry country, only when it differs from the exit country.
    pub entry_country: Option<String>,
    pub city: Option<String>,
    /// The feature bits of the server.
    pub features: Option<u32>,
    /// The load of the server in percent, as the last refresh says.
    pub load: Option<u32>,
    /// The state of the server's city.
    pub state: Option<String>,
    /// The city's name in the daemon's language, when it differs.
    pub city_name: Option<String>,
}

/// Where the API sees the user, the `Location` property. `Debug` leaves the
/// address and the coordinates out, so that they never reach a log.
#[derive(Clone, PartialEq)]
pub struct UserLocation {
    pub ip: String,
    /// ISO 3166-1 alpha-2.
    pub country: String,
    pub isp: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

impl fmt::Debug for UserLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserLocation")
            .field("country", &self.country)
            .finish_non_exhaustive()
    }
}

/// The values of every `Daemon1` property but `Version`. The string fields
/// hold the constants of `velia_dbus`.
#[derive(Clone, PartialEq)]
pub struct DaemonState {
    pub session_state: &'static str,
    pub account_name: String,
    pub session_persistent: bool,
    pub connection_state: &'static str,
    pub connection: Option<ConnectionDetails>,
    pub last_error: (String, String),
    /// The settings as saved. Their profiles are not in the `Settings`
    /// property, and a change of the profiles alone signals nothing.
    pub settings: Arc<Settings>,
    pub stealth_available: bool,
    /// The plan's highest tier; `None` while no plan is read.
    pub max_tier: Option<u8>,
    /// Unix time in seconds; 0 when `ChangeServer` is allowed now.
    pub change_server_at: u64,
    /// `Blocking` of the last `Apply` of `velia-helper` that worked.
    pub kill_switch_active: bool,
    /// One of `velia_dbus::helper_state`.
    pub helper_state: &'static str,
    /// The last reading of the location; `None` while not known.
    pub location: Option<UserLocation>,
    /// The recent connections, as `recents.json` holds them.
    pub recents: Recents,
    /// The settings from which the last policy `velia-helper` accepted was
    /// worked out; only their keys of the protection show, in
    /// `ProtectionApplied`. The defaults until a policy is accepted, or the
    /// settings while nothing needs the service.
    pub protection_applied: Arc<Settings>,
    /// The keys of `PendingSettings`, among `Protocol`, `Ipv6` and
    /// `CustomDns`.
    pub pending_settings: Vec<&'static str>,
    /// The Wi-Fi network of the primary connection; `None` when it is not
    /// Wi-Fi or not known.
    pub wifi: Option<WifiShown>,
}

/// The Wi-Fi network of the `Wifi` property. `Debug` leaves the name out.
#[derive(Clone, PartialEq, Eq)]
pub struct WifiShown {
    /// The SSID as UTF-8, invalid bytes replaced.
    pub ssid: String,
    pub secure: bool,
}

impl fmt::Debug for WifiShown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WifiShown")
            .field("ssid", &"<hidden>")
            .field("secure", &self.secure)
            .finish()
    }
}

impl Default for DaemonState {
    fn default() -> Self {
        Self {
            session_state: session_state::LOGGED_OUT,
            account_name: String::new(),
            session_persistent: false,
            connection_state: connection_state::DISCONNECTED,
            connection: None,
            last_error: (String::new(), String::new()),
            settings: Arc::new(Settings::default()),
            stealth_available: false,
            max_tier: None,
            change_server_at: 0,
            kill_switch_active: false,
            helper_state: helper_state::UNKNOWN,
            location: None,
            recents: Recents::default(),
            protection_applied: Arc::new(Settings::default()),
            pending_settings: Vec::new(),
            wifi: None,
        }
    }
}

/// Leaves the account name and the split tunneling lists out, so that they
/// never reach a log: the lists show as their lengths.
impl fmt::Debug for DaemonState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonState")
            .field("session_state", &self.session_state)
            .field("session_persistent", &self.session_persistent)
            .field("connection_state", &self.connection_state)
            .field("connection", &self.connection)
            .field("last_error", &self.last_error)
            .field("settings", &WithoutSplitLists(&self.settings))
            .field("stealth_available", &self.stealth_available)
            .field("max_tier", &self.max_tier)
            .field("change_server_at", &self.change_server_at)
            .field("kill_switch_active", &self.kill_switch_active)
            .field("helper_state", &self.helper_state)
            .field("location", &self.location)
            .field("recents", &self.recents.as_slice().len())
            .field(
                "protection_applied",
                &WithoutSplitLists(&self.protection_applied),
            )
            .field("pending_settings", &self.pending_settings)
            .field("wifi", &self.wifi)
            .finish_non_exhaustive()
    }
}

/// The settings with the four split tunneling lists emptied, and their
/// lengths.
struct WithoutSplitLists<'a>(&'a Settings);

impl fmt::Debug for WithoutSplitLists<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0;
        let lengths = [
            s.split_exclude_apps.len(),
            s.split_exclude_ips.len(),
            s.split_include_apps.len(),
            s.split_include_ips.len(),
        ];
        let without = Settings {
            split_exclude_apps: Vec::new(),
            split_exclude_ips: Vec::new(),
            split_include_apps: Vec::new(),
            split_include_ips: Vec::new(),
            // Names of Wi-Fi networks say where the user goes.
            trusted_networks: Vec::new(),
            ..Settings::clone(s)
        };
        f.debug_struct("Settings")
            .field("settings", &without)
            .field("split_list_lengths", &lengths)
            .field("trusted_networks", &s.trusted_networks.len())
            .finish()
    }
}

/// The value of the `Connection` property: the known keys, none when there
/// is no tunnel.
pub(crate) fn connection_dict(
    connection: Option<&ConnectionDetails>,
) -> HashMap<&'static str, Variant<'static>> {
    let mut dict = HashMap::new();
    let Some(c) = connection else {
        return dict;
    };
    dict.insert(keys::SERVER, Variant::from(c.server.clone()));
    if let Some(country) = &c.country {
        dict.insert(keys::COUNTRY, Variant::from(country.clone()));
    }
    if let Some(entry_ip) = &c.entry_ip {
        dict.insert(keys::ENTRY_IP, Variant::from(entry_ip.clone()));
    }
    dict.insert(keys::INTERFACE, Variant::from(c.interface.clone()));
    dict.insert(keys::PROTOCOL, Variant::from(c.protocol.clone()));
    if let Some(since) = c.since {
        dict.insert(keys::SINCE, Variant::from(since));
    }
    if let Some(expires) = c.certificate_expires {
        dict.insert(keys::CERTIFICATE_EXPIRES, Variant::from(expires));
    }
    if let Some(smart) = c.smart {
        dict.insert(keys::SMART, Variant::from(smart));
    }
    if let Some((id, name)) = &c.profile {
        dict.insert(keys::PROFILE, Variant::from(id.clone()));
        dict.insert(keys::PROFILE_NAME, Variant::from(name.clone()));
    }
    if let Some(agent_state) = c.agent_state {
        dict.insert(keys::AGENT_STATE, Variant::from(agent_state));
    }
    if let Some(port) = c.forwarded_port {
        dict.insert(keys::FORWARDED_PORT, Variant::from(u32::from(port)));
    }
    if let Some(level) = c.netshield {
        dict.insert(keys::NET_SHIELD, Variant::from(u32::from(level)));
    }
    if let Some(at) = c.next_attempt {
        dict.insert(keys::NEXT_ATTEMPT, Variant::from(at));
    }
    if let Some(attempt) = c.attempt {
        dict.insert(keys::ATTEMPT, Variant::from(attempt));
    }
    if let Some(blocked) = c.ipv6_blocked {
        dict.insert(keys::IPV6_BLOCKED, Variant::from(blocked));
    }
    if let Some(exit_ip) = &c.exit_ip {
        dict.insert(keys::EXIT_IP, Variant::from(exit_ip.clone()));
    }
    if let Some(entry_country) = &c.entry_country {
        dict.insert(keys::ENTRY_COUNTRY, Variant::from(entry_country.clone()));
    }
    if let Some(city) = &c.city {
        dict.insert(keys::CITY, Variant::from(city.clone()));
    }
    if let Some(features) = c.features {
        dict.insert(keys::FEATURES, Variant::from(features));
    }
    if let Some(load) = c.load {
        dict.insert(keys::LOAD, Variant::from(load));
    }
    if let Some(state) = &c.state {
        dict.insert(keys::STATE, Variant::from(state.clone()));
    }
    if let Some(city_name) = &c.city_name {
        dict.insert(keys::CITY_NAME, Variant::from(city_name.clone()));
    }
    dict
}

/// The value of the `Location` property: the known keys, none while the
/// location is not known.
pub(crate) fn location_dict(
    location: Option<&UserLocation>,
) -> HashMap<&'static str, Variant<'static>> {
    let mut dict = HashMap::new();
    let Some(l) = location else {
        return dict;
    };
    dict.insert(keys::LOCATION_IP, Variant::from(l.ip.clone()));
    dict.insert(keys::COUNTRY, Variant::from(l.country.clone()));
    if let Some(isp) = &l.isp {
        dict.insert(keys::ISP, Variant::from(isp.clone()));
    }
    if let Some(latitude) = l.latitude {
        dict.insert(keys::LATITUDE, Variant::from(latitude));
    }
    if let Some(longitude) = l.longitude {
        dict.insert(keys::LONGITUDE, Variant::from(longitude));
    }
    dict
}

/// The value of the `Recents` property.
pub(crate) fn recents_value(recents: &Recents) -> Vec<HashMap<&'static str, Variant<'static>>> {
    recents
        .as_slice()
        .iter()
        .map(|recent| {
            let target: HashMap<String, Variant<'static>> = recent
                .target
                .iter()
                .map(|(key, value)| {
                    let value = match value {
                        TargetValue::Text(text) => Variant::from(text.clone()),
                        TargetValue::Flag(flag) => Variant::from(*flag),
                    };
                    (key.clone(), value)
                })
                .collect();
            HashMap::from([
                (keys::TARGET, Variant::from(target)),
                (keys::PINNED, Variant::from(recent.pinned)),
            ])
        })
        .collect()
}

/// The value of the `Settings` property: every key but the profiles.
pub(crate) fn settings_dict(s: &Settings) -> HashMap<&'static str, Variant<'static>> {
    let strings = |items: Vec<String>| Variant::from(items);
    HashMap::from([
        (keys::PROTOCOL, Variant::from(s.protocol.as_str())),
        (
            keys::NET_SHIELD,
            Variant::from(u32::from(s.netshield.as_u8())),
        ),
        (keys::VPN_ACCELERATOR, Variant::from(s.vpn_accelerator)),
        (keys::MODERATE_NAT, Variant::from(s.moderate_nat)),
        (keys::PORT_FORWARDING, Variant::from(s.port_forwarding)),
        (keys::IPV6, Variant::from(s.ipv6)),
        (
            keys::CUSTOM_DNS,
            strings(s.custom_dns.iter().map(ToString::to_string).collect()),
        ),
        (
            keys::ALTERNATIVE_ROUTING,
            Variant::from(s.alternative_routing),
        ),
        (
            keys::EXCLUDED_LOCATIONS,
            strings(
                s.excluded_locations
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ),
        (keys::KILL_SWITCH, Variant::from(s.kill_switch.as_str())),
        (keys::ALLOW_LAN, Variant::from(s.allow_lan)),
        (
            keys::SPLIT_TUNNELING,
            Variant::from(s.split_tunneling.as_str()),
        ),
        (
            keys::SPLIT_EXCLUDE_APPS,
            strings(
                s.split_exclude_apps
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ),
        (
            keys::SPLIT_EXCLUDE_IPS,
            strings(
                s.split_exclude_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ),
        (
            keys::SPLIT_INCLUDE_APPS,
            strings(
                s.split_include_apps
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ),
        (
            keys::SPLIT_INCLUDE_IPS,
            strings(
                s.split_include_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ),
        (
            keys::DEFAULT_CONNECTION,
            Variant::from(default_connection_dict(&s.default_connection)),
        ),
        (keys::AUTO_CONNECT, Variant::from(s.auto_connect)),
        (
            keys::OPEN_WINDOW_AT_LOGIN,
            Variant::from(s.open_window_at_login),
        ),
        (keys::NOTIFICATIONS, Variant::from(s.notifications)),
        (
            keys::PORT_NOTIFICATIONS,
            Variant::from(s.port_notifications),
        ),
        (keys::OPEN_WIFI_WARNING, Variant::from(s.open_wifi_warning)),
        (
            keys::CONNECT_ON_UNTRUSTED_WIFI,
            Variant::from(s.connect_on_untrusted_wifi),
        ),
        (
            keys::TRUSTED_NETWORKS,
            strings(
                s.trusted_networks
                    .iter()
                    .map(|n| n.as_str().to_string())
                    .collect(),
            ),
        ),
    ])
}

/// The value of `DefaultConnection` in `Settings`: `{}`, `{Random: true}`,
/// `{Last: true}` or the target.
pub(crate) fn default_connection_dict(
    value: &DefaultConnection,
) -> HashMap<String, Variant<'static>> {
    match value {
        DefaultConnection::Fastest => HashMap::new(),
        DefaultConnection::Random => {
            HashMap::from([(keys::RANDOM.to_string(), Variant::from(true))])
        }
        DefaultConnection::Last => HashMap::from([(keys::LAST.to_string(), Variant::from(true))]),
        DefaultConnection::Target(target) => target_dict(target),
    }
}

/// A target of the recents or of `DefaultConnection` as `a{sv}`.
pub(crate) fn target_dict(
    target: &std::collections::BTreeMap<String, TargetValue>,
) -> HashMap<String, Variant<'static>> {
    target
        .iter()
        .map(|(key, value)| {
            let value = match value {
                TargetValue::Text(text) => Variant::from(text.clone()),
                TargetValue::Flag(flag) => Variant::from(*flag),
            };
            (key.clone(), value)
        })
        .collect()
}

/// The value of `ProtectionApplied`: the keys of the protection of `s`.
pub(crate) fn protection_applied_dict(s: &Settings) -> HashMap<&'static str, Variant<'static>> {
    let strings = |items: Vec<String>| Variant::from(items);
    HashMap::from([
        (keys::KILL_SWITCH, Variant::from(s.kill_switch.as_str())),
        (keys::ALLOW_LAN, Variant::from(s.allow_lan)),
        (
            keys::SPLIT_TUNNELING,
            Variant::from(s.split_tunneling.as_str()),
        ),
        (
            keys::SPLIT_EXCLUDE_APPS,
            strings(
                s.split_exclude_apps
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ),
        (
            keys::SPLIT_EXCLUDE_IPS,
            strings(
                s.split_exclude_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ),
        (
            keys::SPLIT_INCLUDE_APPS,
            strings(
                s.split_include_apps
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ),
        (
            keys::SPLIT_INCLUDE_IPS,
            strings(
                s.split_include_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
        ),
    ])
}

/// Whether the network `ssid` is in `TrustedNetworks`.
pub(crate) fn trusted(settings: &Settings, ssid: &str) -> bool {
    settings
        .trusted_networks
        .iter()
        .any(|network| network.as_str() == ssid)
}

/// The value of `Wifi`: empty without a Wi-Fi network.
pub(crate) fn wifi_dict(
    wifi: Option<&WifiShown>,
    settings: &Settings,
) -> HashMap<&'static str, Variant<'static>> {
    let Some(wifi) = wifi else {
        return HashMap::new();
    };
    HashMap::from([
        (keys::SSID, Variant::from(wifi.ssid.clone())),
        (keys::SECURE, Variant::from(wifi.secure)),
        (keys::TRUSTED, Variant::from(trusted(settings, &wifi.ssid))),
    ])
}

/// What `Wifi` shows: the network and whether it is trusted.
fn wifi_shown(state: &DaemonState) -> Option<(&WifiShown, bool)> {
    let wifi = state.wifi.as_ref()?;
    Some((wifi, trusted(&state.settings, &wifi.ssid)))
}

/// The value of the `MaxTier` property: -1 while no plan is read.
pub(crate) fn max_tier_value(max_tier: Option<u8>) -> i32 {
    max_tier.map_or(-1, i32::from)
}

/// Whether the `Settings` property differs: the profiles do not count.
fn settings_differ(before: &Settings, after: &Settings) -> bool {
    let Settings {
        protocol,
        netshield,
        vpn_accelerator,
        moderate_nat,
        port_forwarding,
        ipv6,
        custom_dns,
        alternative_routing,
        excluded_locations,
        profiles: _,
        default_connection,
        auto_connect,
        open_window_at_login,
        notifications,
        port_notifications,
        open_wifi_warning,
        connect_on_untrusted_wifi,
        trusted_networks,
        // Compared by `protection_differs`.
        kill_switch: _,
        allow_lan: _,
        split_tunneling: _,
        split_exclude_apps: _,
        split_exclude_ips: _,
        split_include_apps: _,
        split_include_ips: _,
    } = after;
    before.protocol != *protocol
        || before.netshield != *netshield
        || before.vpn_accelerator != *vpn_accelerator
        || before.moderate_nat != *moderate_nat
        || before.port_forwarding != *port_forwarding
        || before.ipv6 != *ipv6
        || before.custom_dns != *custom_dns
        || before.alternative_routing != *alternative_routing
        || before.excluded_locations != *excluded_locations
        || before.default_connection != *default_connection
        || before.auto_connect != *auto_connect
        || before.open_window_at_login != *open_window_at_login
        || before.notifications != *notifications
        || before.port_notifications != *port_notifications
        || before.open_wifi_warning != *open_wifi_warning
        || before.connect_on_untrusted_wifi != *connect_on_untrusted_wifi
        || before.trusted_networks != *trusted_networks
        || protection_differs(before, after)
}

/// The properties whose value differs between `before` and `after`, with
/// their new value.
fn changed_properties(
    before: &DaemonState,
    after: &DaemonState,
) -> HashMap<&'static str, Variant<'static>> {
    let mut changed = HashMap::new();
    if before.session_state != after.session_state {
        changed.insert(SESSION_STATE, Variant::from(after.session_state));
    }
    if before.account_name != after.account_name {
        changed.insert(ACCOUNT_NAME, Variant::from(after.account_name.clone()));
    }
    if before.session_persistent != after.session_persistent {
        changed.insert(SESSION_PERSISTENT, Variant::from(after.session_persistent));
    }
    if before.connection_state != after.connection_state {
        changed.insert(CONNECTION_STATE, Variant::from(after.connection_state));
    }
    if before.connection != after.connection {
        let dict = connection_dict(after.connection.as_ref());
        changed.insert(CONNECTION, Variant::from(dict));
    }
    if before.last_error != after.last_error {
        changed.insert(LAST_ERROR, Variant::from(after.last_error.clone()));
    }
    if settings_differ(&before.settings, &after.settings) {
        changed.insert(SETTINGS, Variant::from(settings_dict(&after.settings)));
    }
    if before.stealth_available != after.stealth_available {
        changed.insert(STEALTH_AVAILABLE, Variant::from(after.stealth_available));
    }
    if before.max_tier != after.max_tier {
        changed.insert(MAX_TIER, Variant::from(max_tier_value(after.max_tier)));
    }
    if before.change_server_at != after.change_server_at {
        changed.insert(CHANGE_SERVER_AT, Variant::from(after.change_server_at));
    }
    if before.kill_switch_active != after.kill_switch_active {
        changed.insert(KILL_SWITCH_ACTIVE, Variant::from(after.kill_switch_active));
    }
    if before.helper_state != after.helper_state {
        changed.insert(HELPER_STATE, Variant::from(after.helper_state));
    }
    if before.location != after.location {
        let dict = location_dict(after.location.as_ref());
        changed.insert(LOCATION, Variant::from(dict));
    }
    // The last connection is not in the property.
    if before.recents.as_slice() != after.recents.as_slice() {
        changed.insert(RECENTS, Variant::from(recents_value(&after.recents)));
    }
    if protection_differs(&before.protection_applied, &after.protection_applied) {
        let dict = protection_applied_dict(&after.protection_applied);
        changed.insert(PROTECTION_APPLIED, Variant::from(dict));
    }
    if before.pending_settings != after.pending_settings {
        changed.insert(
            PENDING_SETTINGS,
            Variant::from(after.pending_settings.clone()),
        );
    }
    if wifi_shown(before) != wifi_shown(after) {
        let dict = wifi_dict(after.wifi.as_ref(), &after.settings);
        changed.insert(WIFI, Variant::from(dict));
    }
    changed
}

/// Whether `SessionState` went from or to `logged-in`: the servers a client
/// may list changed (`ServersChanged`).
fn session_turned(before: &DaemonState, after: &DaemonState) -> bool {
    let logged_in = |state: &DaemonState| state.session_state == session_state::LOGGED_IN;
    logged_in(before) != logged_in(after)
}

/// Shared access to the [`DaemonState`]. Every change goes through
/// [`StateHandle::update`], which signals it on the bus.
pub struct StateHandle {
    /// Never held across an `.await`.
    state: Mutex<DaemonState>,
    /// The state after each change of a property, for the tray and the
    /// notifications: they follow the same changes as `PropertiesChanged`,
    /// each one, and never read the state on a timer.
    changes: broadcast::Sender<Arc<DaemonState>>,
    /// Held from a change until its signal is out, so that the signals leave
    /// in the order of the changes.
    emitting: Arc<tokio::sync::Mutex<()>>,
    /// Set by `serve`. Until then changes are not signalled.
    emitter: OnceLock<SignalEmitter<'static>>,
}

impl StateHandle {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(DaemonState::default()),
            changes: broadcast::Sender::new(CHANGES_KEPT),
            emitting: Arc::new(tokio::sync::Mutex::new(())),
            emitter: OnceLock::new(),
        }
    }

    /// Starts signalling changes from the object `emitter` names. A daemon is
    /// served on one connection: later calls are ignored.
    pub(crate) fn attach(&self, emitter: SignalEmitter<'static>) {
        let _ = self.emitter.set(emitter);
    }

    pub fn snapshot(&self) -> DaemonState {
        self.lock().clone()
    }

    /// Each change of a property, with the state after it. A receiver that
    /// falls more than [`CHANGES_KEPT`] behind lags: it reads the state
    /// again with [`snapshot`](Self::snapshot). Take it before the first
    /// snapshot: a change in between is seen twice, never missed.
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Arc<DaemonState>> {
        self.changes.subscribe()
    }

    /// Applies `f`, then emits one PropertiesChanged with exactly the properties whose value changed.
    ///
    /// `f` runs under the state lock, which is not reentrant: it must not
    /// call back into this `StateHandle`.
    ///
    /// Once `f` has run, the signal goes out even if this future is dropped:
    /// it is emitted by a task of its own, which keeps the order of the
    /// signals. Must be called on the tokio runtime.
    pub async fn update(&self, f: impl FnOnce(&mut DaemonState)) {
        let in_order = Arc::clone(&self.emitting).lock_owned().await;
        // No `.await` from here to the spawn, so a drop cannot fall between
        // the change and its emission.
        let (changed, servers_changed) = {
            let mut state = self.lock();
            let before = state.clone();
            f(&mut state);
            let changed = changed_properties(&before, &state);
            if !changed.is_empty() {
                // Nobody listening is not an error.
                let _ = self.changes.send(Arc::new(state.clone()));
            }
            (changed, session_turned(&before, &state))
        };
        if changed.is_empty() {
            return;
        }
        let Some(emitter) = self.emitter.get().cloned() else {
            return;
        };
        let emission = tokio::spawn(async move {
            let _in_order = in_order;
            let emitted = zbus::fdo::Properties::properties_changed(
                &emitter,
                DaemonInterface::name(),
                changed,
                Cow::Borrowed(&[]),
            )
            .await;
            if let Err(e) = emitted {
                tracing::warn!("cannot emit PropertiesChanged: {e}");
            }
            if servers_changed && let Err(e) = DaemonInterface::servers_changed(&emitter).await {
                tracing::warn!("cannot emit ServersChanged: {e}");
            }
        });
        // Dropping the handle would not cancel the task.
        if let Err(e) = emission.await {
            tracing::warn!("the PropertiesChanged task failed: {e}");
        }
    }

    /// Emits `ProfilesChanged`, after the signals of the changes before it.
    /// Must be called on the tokio runtime.
    pub(crate) async fn profiles_changed(&self) {
        let in_order = Arc::clone(&self.emitting).lock_owned().await;
        let Some(emitter) = self.emitter.get().cloned() else {
            return;
        };
        // In a task of its own, as the property signals.
        let emission = tokio::spawn(async move {
            let _in_order = in_order;
            if let Err(e) = DaemonInterface::profiles_changed(&emitter).await {
                tracing::warn!("cannot emit ProfilesChanged: {e}");
            }
        });
        if let Err(e) = emission.await {
            tracing::warn!("the ProfilesChanged task failed: {e}");
        }
    }

    /// Emits `ServersChanged`, after the signals of the changes before it.
    /// Must be called on the tokio runtime.
    pub(crate) async fn servers_changed(&self) {
        let in_order = Arc::clone(&self.emitting).lock_owned().await;
        let Some(emitter) = self.emitter.get().cloned() else {
            return;
        };
        // In a task of its own, as the property signals.
        let emission = tokio::spawn(async move {
            let _in_order = in_order;
            if let Err(e) = DaemonInterface::servers_changed(&emitter).await {
                tracing::warn!("cannot emit ServersChanged: {e}");
            }
        });
        if let Err(e) = emission.await {
            tracing::warn!("the ServersChanged task failed: {e}");
        }
    }

    fn lock(&self) -> MutexGuard<'_, DaemonState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_field_changed() -> DaemonState {
        DaemonState {
            session_state: session_state::LOGGED_IN,
            account_name: "someone@example.org".to_string(),
            session_persistent: true,
            connection_state: connection_state::CONNECTED,
            connection: Some(ConnectionDetails {
                server: "CH#1".to_string(),
                country: None,
                entry_ip: None,
                interface: "velia0".to_string(),
                protocol: "wireguard".to_string(),
                since: None,
                certificate_expires: None,
                smart: None,
                profile: None,
                agent_state: None,
                forwarded_port: None,
                netshield: None,
                next_attempt: None,
                attempt: None,
                ipv6_blocked: None,
                exit_ip: None,
                entry_country: None,
                city: None,
                features: None,
                load: None,
                state: None,
                city_name: None,
            }),
            last_error: ("tunnel-lost".to_string(), "lost".to_string()),
            settings: Arc::new(Settings {
                port_forwarding: true,
                ..Settings::default()
            }),
            stealth_available: true,
            max_tier: Some(2),
            change_server_at: 1,
            kill_switch_active: true,
            helper_state: helper_state::READY,
            location: Some(UserLocation {
                ip: "203.0.113.7".to_string(),
                country: "IT".to_string(),
                isp: Some("Test ISP".to_string()),
                latitude: Some(45.46),
                longitude: Some(9.19),
            }),
            recents: {
                let mut recents = Recents::default();
                recents.record(std::collections::BTreeMap::from([(
                    keys::COUNTRY.to_string(),
                    TargetValue::Text("CH".to_string()),
                )]));
                recents
            },
            protection_applied: Arc::new(Settings {
                kill_switch: velia_core::settings::KillSwitchMode::Standard,
                ..Settings::default()
            }),
            pending_settings: vec![keys::IPV6],
            wifi: Some(WifiShown {
                ssid: "Casa".to_string(),
                secure: true,
            }),
        }
    }

    #[test]
    fn changed_names_are_the_contract_properties() {
        let mut changed: Vec<&str> =
            changed_properties(&DaemonState::default(), &every_field_changed())
                .into_keys()
                .collect();
        changed.sort_unstable();

        let mut contract: Vec<&str> = velia_dbus::CONTRACT_XML
            .split("<property name=\"")
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
            .filter(|name| *name != "Version")
            .collect();
        contract.sort_unstable();

        assert_eq!(changed, contract);
    }

    #[test]
    fn unknown_connection_values_are_left_out() {
        let state = every_field_changed();
        let mut keys: Vec<&str> = connection_dict(state.connection.as_ref())
            .into_keys()
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, [keys::INTERFACE, keys::PROTOCOL, keys::SERVER]);
        assert!(connection_dict(None).is_empty());
    }

    #[test]
    fn known_connection_values_are_shown() {
        let mut state = every_field_changed();
        let details = state.connection.as_mut().unwrap();
        details.smart = Some(true);
        details.profile = Some(("p2p".into(), "P2P".into()));
        details.agent_state = Some(velia_dbus::agent_state::CONNECTED);
        details.forwarded_port = Some(40000);
        details.netshield = Some(1);
        details.next_attempt = Some(7);
        details.attempt = Some(3);
        details.ipv6_blocked = Some(false);
        details.exit_ip = Some("198.51.100.2".into());
        details.entry_country = Some("IS".into());
        details.city = Some("Zurich".into());
        details.features = Some(5);
        details.load = Some(37);
        details.state = Some("New York".into());
        details.city_name = Some("Zurigo".into());
        let dict = connection_dict(state.connection.as_ref());
        assert_eq!(dict[keys::STATE], Variant::from("New York"));
        assert_eq!(dict[keys::CITY_NAME], Variant::from("Zurigo"));
        assert_eq!(dict[keys::SMART], Variant::from(true));
        assert_eq!(dict[keys::PROFILE], Variant::from("p2p"));
        assert_eq!(dict[keys::PROFILE_NAME], Variant::from("P2P"));
        assert_eq!(dict[keys::AGENT_STATE], Variant::from("connected"));
        assert_eq!(dict[keys::FORWARDED_PORT], Variant::from(40000_u32));
        assert_eq!(dict[keys::NET_SHIELD], Variant::from(1_u32));
        assert_eq!(dict[keys::NEXT_ATTEMPT], Variant::from(7_u64));
        assert_eq!(dict[keys::ATTEMPT], Variant::from(3_u32));
        assert_eq!(dict[keys::IPV6_BLOCKED], Variant::from(false));
        assert_eq!(dict[keys::EXIT_IP], Variant::from("198.51.100.2"));
        assert_eq!(dict[keys::ENTRY_COUNTRY], Variant::from("IS"));
        assert_eq!(dict[keys::CITY], Variant::from("Zurich"));
        assert_eq!(dict[keys::FEATURES], Variant::from(5_u32));
        assert_eq!(dict[keys::LOAD], Variant::from(37_u32));
    }

    #[test]
    fn debug_leaves_the_wifi_out() {
        let mut state = every_field_changed();
        state.settings = Arc::new(Settings {
            trusted_networks: vec![velia_core::settings::parse_trusted_network("Ufficio").unwrap()],
            ..Settings::default()
        });
        let text = format!("{state:?}");
        assert!(!text.contains("Casa"), "{text}");
        assert!(!text.contains("Ufficio"), "{text}");
    }

    #[test]
    fn wifi_trusted_follows_the_settings() {
        let mut state = every_field_changed();
        assert_eq!(
            wifi_dict(state.wifi.as_ref(), &state.settings)[keys::TRUSTED],
            Variant::from(false)
        );
        let before = state.clone();
        state.settings = Arc::new(Settings {
            trusted_networks: vec![velia_core::settings::parse_trusted_network("Casa").unwrap()],
            ..Settings::clone(&state.settings)
        });
        let changed = changed_properties(&before, &state);
        assert_eq!(changed[WIFI], {
            let dict = wifi_dict(state.wifi.as_ref(), &state.settings);
            Variant::from(dict)
        });
        assert!(changed.contains_key(SETTINGS));
    }

    #[test]
    fn location_keys_are_the_known_ones() {
        assert!(location_dict(None).is_empty());
        let state = every_field_changed();
        let dict = location_dict(state.location.as_ref());
        assert_eq!(dict[keys::LOCATION_IP], Variant::from("203.0.113.7"));
        assert_eq!(dict[keys::COUNTRY], Variant::from("IT"));
        assert_eq!(dict[keys::ISP], Variant::from("Test ISP"));
        assert_eq!(dict[keys::LATITUDE], Variant::from(45.46));
        assert_eq!(dict[keys::LONGITUDE], Variant::from(9.19));
        let unknown = UserLocation {
            isp: None,
            latitude: None,
            longitude: None,
            ..state.location.clone().unwrap()
        };
        let mut keys: Vec<&str> = location_dict(Some(&unknown)).into_keys().collect();
        keys.sort_unstable();
        assert_eq!(keys, [keys::COUNTRY, keys::LOCATION_IP]);
    }

    #[test]
    fn session_turns_only_from_or_to_logged_in() {
        let mut before = DaemonState::default();
        let mut after = before.clone();
        after.session_state = session_state::RESTORING;
        assert!(!session_turned(&before, &after));
        before.session_state = session_state::RESTORING;
        after.session_state = session_state::LOGGED_IN;
        assert!(session_turned(&before, &after));
        assert!(session_turned(&after, &before));
    }

    #[test]
    fn profiles_alone_change_no_property() {
        let before = DaemonState::default();
        let mut after = before.clone();
        after.settings = Arc::new(Settings {
            profiles: Some(Vec::new()),
            ..Settings::default()
        });
        assert!(changed_properties(&before, &after).is_empty());
        after.settings = Arc::new(Settings {
            ipv6: false,
            profiles: Some(Vec::new()),
            ..Settings::default()
        });
        let changed: Vec<_> = changed_properties(&before, &after).into_keys().collect();
        assert_eq!(changed, [SETTINGS]);
    }

    #[test]
    fn debug_leaves_the_account_name_out() {
        let shown = format!("{:?}", every_field_changed());
        assert!(!shown.contains("someone@example.org"), "{shown}");
        // Nor the user's address and coordinates.
        assert!(!shown.contains("203.0.113"), "{shown}");
        assert!(!shown.contains("45.46"), "{shown}");
    }

    #[test]
    fn debug_leaves_the_split_lists_out() {
        let mut state = every_field_changed();
        state.settings = Arc::new(Settings {
            split_exclude_apps: vec!["org.example.Secret".parse().unwrap()],
            split_include_ips: vec!["198.51.100.0/24".parse().unwrap()],
            ..Settings::default()
        });
        let shown = format!("{state:?}");
        assert!(!shown.contains("org.example.Secret"), "{shown}");
        assert!(!shown.contains("198.51.100"), "{shown}");
        assert!(
            shown.contains("split_list_lengths: [1, 0, 0, 1]"),
            "{shown}"
        );
    }

    #[test]
    fn every_protection_setting_changes_the_property() {
        let before = DaemonState::default();
        let changes: [fn(&mut Settings); 7] = [
            |s| s.kill_switch = velia_core::settings::KillSwitchMode::Standard,
            |s| s.allow_lan = false,
            |s| s.split_tunneling = velia_core::settings::SplitMode::Exclude,
            |s| s.split_exclude_apps = vec!["firefox".parse().unwrap()],
            |s| s.split_exclude_ips = vec!["10.0.0.0/8".parse().unwrap()],
            |s| s.split_include_apps = vec!["firefox".parse().unwrap()],
            |s| s.split_include_ips = vec!["10.0.0.0/8".parse().unwrap()],
        ];
        for change in changes {
            let mut settings = Settings::default();
            change(&mut settings);
            let mut after = before.clone();
            after.settings = Arc::new(settings);
            let changed: Vec<_> = changed_properties(&before, &after).into_keys().collect();
            assert_eq!(changed, [SETTINGS]);
        }
    }
}
