//! The client of the `Daemon1` interface.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use futures_util::StreamExt;
use secrecy::{ExposeSecret, SecretString};
use velia_core::recents::TargetValue;
use velia_core::{ConnectTarget, DAEMON_BUS_NAME, DAEMON_INTERFACE, DAEMON_OBJECT_PATH};
use velia_dbus::client::CONNECTION_METHOD_TIMEOUT;
pub use velia_dbus::client::{CallLimits, password_pipe};
use velia_dbus::{Daemon1Proxy, DaemonError, keys, login_result};

use crate::output::{on_off, profile_detail_text, target_text};

use zbus::names::InterfaceName;
use zbus::proxy::CacheProperties;
use zbus::{OwnedVariant, Variant};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A failure: the D-Bus short error name of the daemon (`InvalidState`), or
/// `timeout` or `unreachable`, and a message for people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub name: String,
    pub message: String,
}

impl CliError {
    pub fn new(name: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.name, self.message)
    }
}

impl std::error::Error for CliError {}

/// The answer of `Login` and `SubmitTotp`.
pub enum LoginReply {
    LoggedIn,
    TwoFactorRequired {
        methods: Vec<String>,
    },
    HumanVerificationRequired {
        token: SecretString,
        methods: Vec<String>,
    },
}

impl fmt::Debug for LoginReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LoggedIn => f.write_str("LoggedIn"),
            Self::TwoFactorRequired { methods } => f
                .debug_struct("TwoFactorRequired")
                .field("methods", methods)
                .finish(),
            Self::HumanVerificationRequired { methods, .. } => f
                .debug_struct("HumanVerificationRequired")
                .field("token", &"[REDACTED]")
                .field("methods", methods)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub session_state: String,
    pub account_name: String,
    pub session_persistent: bool,
    pub connection_state: String,
    pub server: Option<String>,
    pub country: Option<String>,
    pub since: Option<u64>,
    pub last_error: Option<(String, String)>,
    pub daemon_version: String,
    pub protocol: Option<String>,
    /// Smart chose the protocol.
    pub smart: bool,
    pub profile_name: Option<String>,
    pub agent_state: Option<String>,
    pub netshield: Option<u32>,
    pub forwarded_port: Option<u32>,
    /// While reconnecting: Unix time of the next attempt.
    pub next_attempt: Option<u64>,
    /// -1 while the plan is not read.
    pub max_tier: i32,
    /// Unix time; 0 when not known.
    pub change_server_at: u64,
    /// The `KillSwitch` setting: `off`, `standard` or `advanced`.
    pub kill_switch: String,
    /// `KillSwitchActive`: the firewall rules are in place.
    pub kill_switch_active: bool,
    /// The tunnel blocks IPv6 (`Ipv6Blocked` of the connection).
    pub ipv6_blocked: bool,
    /// `HelperState`.
    pub helper_state: String,
}

/// What `connect` asks for; every field is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectOptions {
    pub target: Option<ConnectTarget>,
    pub city: Option<String>,
    /// A state of the country.
    pub state: Option<String>,
    pub feature: Option<String>,
    pub random: bool,
    pub protocol: Option<String>,
    pub profile: Option<String>,
}

/// The `Settings` property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsView {
    pub protocol: String,
    pub netshield: u32,
    pub vpn_accelerator: bool,
    pub moderate_nat: bool,
    pub port_forwarding: bool,
    pub ipv6: bool,
    pub custom_dns: Vec<String>,
    pub alternative_routing: bool,
    pub excluded_locations: Vec<String>,
    pub kill_switch: String,
    pub allow_lan: bool,
    pub split_tunneling: String,
    pub split_exclude_apps: Vec<String>,
    pub split_exclude_ips: Vec<String>,
    pub split_include_apps: Vec<String>,
    pub split_include_ips: Vec<String>,
    /// `DefaultConnection` as `settings set default-connection` takes it,
    /// such as `fastest`, `last`, `CH`, `US/Miami` or `CH#1`; a state in
    /// parentheses, a feature in brackets.
    pub default_connection: String,
    pub auto_connect: bool,
    pub open_window_at_login: bool,
    pub notifications: bool,
    pub port_notifications: bool,
    pub open_wifi_warning: bool,
    pub connect_on_untrusted_wifi: bool,
    pub trusted_networks: Vec<String>,
}

/// Which split tunneling list a command changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitSide {
    Exclude,
    Include,
}

/// What a split tunneling entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitKind {
    App,
    Ip,
}

/// The key of `Settings` that holds the list.
pub fn split_key(side: SplitSide, kind: SplitKind) -> &'static str {
    match (side, kind) {
        (SplitSide::Exclude, SplitKind::App) => keys::SPLIT_EXCLUDE_APPS,
        (SplitSide::Exclude, SplitKind::Ip) => keys::SPLIT_EXCLUDE_IPS,
        (SplitSide::Include, SplitKind::App) => keys::SPLIT_INCLUDE_APPS,
        (SplitSide::Include, SplitKind::Ip) => keys::SPLIT_INCLUDE_IPS,
    }
}

/// An entry as the daemon keeps it, so that `firefox.desktop` finds
/// `firefox` and `10.0.0.0/08` finds `10.0.0.0/8`. What the CLI cannot parse
/// stays as typed: the daemon judges it.
fn split_entry_form(kind: SplitKind, entry: &str) -> String {
    match kind {
        SplitKind::App => entry
            .parse::<velia_core::settings::AppId>()
            .map_or_else(|_| entry.to_string(), |id| id.to_string()),
        SplitKind::Ip => canonical_cidr(entry).unwrap_or_else(|| entry.to_string()),
    }
}

/// The canonical form of a CIDR that `velia_core::settings::parse_split_ip`
/// accepts, the rule the daemon applies. That function takes only the
/// canonical text, so the entry is put in that form first.
fn canonical_cidr(entry: &str) -> Option<String> {
    let net: ipnet::IpNet = entry.parse().ok()?;
    velia_core::settings::parse_split_ip(&net.to_string()).map(|net| net.to_string())
}

/// A line of `profiles`: the target reads as `fastest`, `CH`, `US/Miami`,
/// `CH#1` or `random`, with ` [p2p]`, ` [secure-core]` or ` [tor]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileRow {
    pub id: String,
    pub name: String,
    pub target: String,
}

/// A profile to add, as `profile add` takes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileDraft {
    pub name: String,
    pub country: Option<String>,
    pub city: Option<String>,
    pub server: Option<String>,
    pub random: bool,
    pub feature: Option<String>,
    pub protocol: Option<String>,
    pub netshield: Option<u32>,
    pub port_forwarding: Option<bool>,
    pub moderate_nat: Option<bool>,
    pub vpn_accelerator: Option<bool>,
    pub open_url: Option<String>,
    pub open_app: Option<String>,
    pub category: String,
    pub color: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryRow {
    pub code: String,
    pub servers: u32,
    pub available: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRow {
    pub name: String,
    pub load: u32,
    pub tier: u32,
    pub features: u32,
    pub available: bool,
}

pub trait DaemonClient: Send + Sync {
    fn login<'a>(
        &'a self,
        username: &'a str,
        password: &'a SecretString,
        hv_token: Option<&'a SecretString>,
    ) -> BoxFuture<'a, Result<LoginReply, CliError>>;
    fn submit_totp<'a>(&'a self, code: &'a str) -> BoxFuture<'a, Result<LoginReply, CliError>>;
    fn logout(&self) -> BoxFuture<'_, Result<(), CliError>>;
    fn status(&self) -> BoxFuture<'_, Result<Status, CliError>>;
    fn list_countries(&self) -> BoxFuture<'_, Result<Vec<CountryRow>, CliError>>;
    fn list_servers<'a>(
        &'a self,
        country: &'a str,
    ) -> BoxFuture<'a, Result<Vec<ServerRow>, CliError>>;
    fn connect_with<'a>(
        &'a self,
        options: &'a ConnectOptions,
    ) -> BoxFuture<'a, Result<String, CliError>>;
    fn disconnect(&self) -> BoxFuture<'_, Result<(), CliError>>;
    /// Returns once the daemon is `reconnecting`.
    fn reconnect(&self) -> BoxFuture<'_, Result<(), CliError>>;
    /// Returns the new server once the daemon is `reconnecting`.
    fn change_server(&self) -> BoxFuture<'_, Result<String, CliError>>;
    fn settings(&self) -> BoxFuture<'_, Result<SettingsView, CliError>>;
    /// `changes` are keys of `Settings` and their values. Returns the names
    /// of the settings, as in `settings set`, that apply from the next
    /// connection.
    fn set_settings(
        &self,
        changes: Vec<(&'static str, SettingValue)>,
    ) -> BoxFuture<'_, Result<Vec<String>, CliError>>;
    fn exclude<'a>(&'a self, place: &'a str) -> BoxFuture<'a, Result<(), CliError>>;
    fn include<'a>(&'a self, place: &'a str) -> BoxFuture<'a, Result<(), CliError>>;
    /// Adds `entry` to a split tunneling list, or removes it. Reads the
    /// list, changes it and sends that one key. Adding what is there and
    /// removing what is not are not errors.
    fn split_change<'a>(
        &'a self,
        side: SplitSide,
        kind: SplitKind,
        entry: &'a str,
        add: bool,
    ) -> BoxFuture<'a, Result<(), CliError>>;
    /// Turns the kill switch off (`DisableKillSwitch`).
    fn disable_kill_switch(&self) -> BoxFuture<'_, Result<(), CliError>>;
    /// Every setting back to its default (`ResetSettings`). Returns the
    /// names of the settings that apply from the next connection.
    fn reset_settings(&self) -> BoxFuture<'_, Result<Vec<String>, CliError>>;
    /// Adds the Wi-Fi network `ssid` to `TrustedNetworks`, or removes it.
    /// Adding what is there and removing what is not are not errors.
    fn trust_change<'a>(&'a self, ssid: &'a str, add: bool) -> BoxFuture<'a, Result<(), CliError>> {
        Box::pin(async move {
            let mut list = self.settings().await?.trusted_networks;
            if add {
                if !list.iter().any(|name| name == ssid) {
                    list.push(ssid.to_string());
                }
            } else {
                list.retain(|name| name != ssid);
            }
            self.set_settings(vec![(keys::TRUSTED_NETWORKS, SettingValue::List(list))])
                .await
                .map(drop)
        })
    }
    fn profiles(&self) -> BoxFuture<'_, Result<Vec<ProfileRow>, CliError>>;
    /// The text `profile show` prints.
    fn profile<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<String, CliError>>;
    /// Returns the id.
    fn save_profile<'a>(
        &'a self,
        draft: &'a ProfileDraft,
    ) -> BoxFuture<'a, Result<String, CliError>>;
    fn delete_profile<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), CliError>>;
    /// Malware, ads and trackers blocked.
    fn netshield_stats(&self) -> BoxFuture<'_, Result<(u32, u32, u32), CliError>>;
    /// Waits until `accept` takes the status, and returns that status.
    /// Fails with `timeout` after `timeout`, however long a call takes.
    fn wait_status<'a>(
        &'a self,
        accept: &'a (dyn Fn(&Status) -> bool + Send + Sync),
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Status, CliError>>;
    /// Waits until `ConnectionState` is one of `states`, and returns the
    /// status then. Fails with `timeout` after `timeout`.
    fn wait_connection_state<'a>(
        &'a self,
        states: &'a [&'a str],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Status, CliError>> {
        Box::pin(async move {
            let accept = |status: &Status| states.contains(&status.connection_state.as_str());
            self.wait_status(&accept, timeout).await
        })
    }
}

fn unreachable(e: impl fmt::Display) -> CliError {
    CliError::new("unreachable", e.to_string())
}

fn zbus_error(e: zbus::Error) -> CliError {
    match &e {
        zbus::Error::MethodError(name, description, _)
            if name.as_str().starts_with(velia_core::DAEMON_ERROR_PREFIX) =>
        {
            let short = name.as_str().rsplit('.').next().unwrap_or("Error");
            CliError::new(short, description.clone().unwrap_or_default())
        }
        _ => unreachable(e),
    }
}

fn daemon_error(e: DaemonError) -> CliError {
    match e {
        DaemonError::ZBus(e) => zbus_error(e),
        DaemonError::InvalidArguments(m) => CliError::new("InvalidArguments", m),
        DaemonError::InvalidState(m) => CliError::new("InvalidState", m),
        DaemonError::WrongCredentials(m) => CliError::new("WrongCredentials", m),
        DaemonError::WrongTwoFactorCode(m) => CliError::new("WrongTwoFactorCode", m),
        DaemonError::ClientRejected(m) => CliError::new("ClientRejected", m),
        DaemonError::Network(m) => CliError::new("Network", m),
        DaemonError::Api(m) => CliError::new("Api", m),
        DaemonError::Protocol(m) => CliError::new("Protocol", m),
        DaemonError::NoServer(m) => CliError::new("NoServer", m),
        DaemonError::NetworkManager(m) => CliError::new("NetworkManager", m),
        DaemonError::Internal(m) => CliError::new("Internal", m),
        DaemonError::NotSupported(m) => CliError::new("NotSupported", m),
        DaemonError::NotAuthorized(m) => CliError::new("NotAuthorized", m),
    }
}

type Dict = HashMap<String, OwnedVariant>;

fn dict_string(dict: &Dict, key: &str) -> Option<String> {
    String::try_from(dict.get(key)?.clone()).ok()
}

fn dict_u32(dict: &Dict, key: &str) -> Option<u32> {
    u32::try_from(dict.get(key)?.clone()).ok()
}

fn dict_u64(dict: &Dict, key: &str) -> Option<u64> {
    u64::try_from(dict.get(key)?.clone()).ok()
}

fn dict_bool(dict: &Dict, key: &str) -> Option<bool> {
    bool::try_from(dict.get(key)?.clone()).ok()
}

fn dict_strings(dict: &Dict, key: &str) -> Option<Vec<String>> {
    Vec::<String>::try_from(dict.get(key)?.clone()).ok()
}

fn dict_dict(dict: &Dict, key: &str) -> Dict {
    dict.get(key)
        .and_then(|v| Dict::try_from(v.clone()).ok())
        .unwrap_or_default()
}

/// The settings by name: the key of `settings set` and the key of the
/// `Settings` property.
pub const SETTING_NAMES: [(&str, &str); 20] = [
    ("protocol", keys::PROTOCOL),
    ("netshield", keys::NET_SHIELD),
    ("vpn-accelerator", keys::VPN_ACCELERATOR),
    ("moderate-nat", keys::MODERATE_NAT),
    ("port-forwarding", keys::PORT_FORWARDING),
    ("ipv6", keys::IPV6),
    ("custom-dns", keys::CUSTOM_DNS),
    ("alternative-routing", keys::ALTERNATIVE_ROUTING),
    ("excluded-locations", keys::EXCLUDED_LOCATIONS),
    ("kill-switch", keys::KILL_SWITCH),
    ("allow-lan", keys::ALLOW_LAN),
    ("split-tunneling", keys::SPLIT_TUNNELING),
    ("default-connection", keys::DEFAULT_CONNECTION),
    ("auto-connect", keys::AUTO_CONNECT),
    ("open-window-at-login", keys::OPEN_WINDOW_AT_LOGIN),
    ("notifications", keys::NOTIFICATIONS),
    ("port-notifications", keys::PORT_NOTIFICATIONS),
    ("open-wifi-warning", keys::OPEN_WIFI_WARNING),
    ("connect-on-untrusted-wifi", keys::CONNECT_ON_UNTRUSTED_WIFI),
    ("trusted-networks", keys::TRUSTED_NETWORKS),
];

/// `custom-dns` as `CustomDns`.
pub fn setting_key(name: &str) -> Option<&'static str> {
    SETTING_NAMES
        .iter()
        .find_map(|(kebab, key)| (*kebab == name).then_some(*key))
}

/// `CustomDns` as `custom-dns`; a key not in the table in lower case.
pub fn setting_name(key: &str) -> String {
    SETTING_NAMES
        .iter()
        .find_map(|(kebab, k)| (*k == key).then(|| kebab.to_string()))
        .unwrap_or_else(|| key.to_ascii_lowercase())
}

/// The value of a setting, typed as the daemon takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingValue {
    Text(String),
    Level(u32),
    Flag(bool),
    List(Vec<String>),
    /// A target, as `DefaultConnection` holds it.
    Target(BTreeMap<String, TargetValue>),
}

/// Where a profile connects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileTarget {
    pub server: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub random: bool,
    pub feature: Option<String>,
}

/// A profile as `profile show` prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileView {
    pub id: String,
    pub name: String,
    pub category: String,
    pub color: String,
    pub target: ProfileTarget,
    /// The settings the profile replaces: name as in `settings set`, and
    /// the value as text.
    pub settings: Vec<(String, String)>,
    /// The website or the application it opens.
    pub open: Option<String>,
}

fn timeout_error(limit: Duration) -> CliError {
    CliError::new(
        "timeout",
        format!("velia-daemon did not answer within {limit:?}"),
    )
}

async fn within<T>(
    limit: Duration,
    call: impl Future<Output = Result<T, CliError>>,
) -> Result<T, CliError> {
    tokio::time::timeout(limit, call)
        .await
        .unwrap_or_else(|_| Err(timeout_error(limit)))
}

fn settings_view(dict: &Dict) -> SettingsView {
    SettingsView {
        protocol: dict_string(dict, keys::PROTOCOL).unwrap_or_default(),
        netshield: dict_u32(dict, keys::NET_SHIELD).unwrap_or(0),
        vpn_accelerator: dict_bool(dict, keys::VPN_ACCELERATOR).unwrap_or(false),
        moderate_nat: dict_bool(dict, keys::MODERATE_NAT).unwrap_or(false),
        port_forwarding: dict_bool(dict, keys::PORT_FORWARDING).unwrap_or(false),
        ipv6: dict_bool(dict, keys::IPV6).unwrap_or(false),
        custom_dns: dict_strings(dict, keys::CUSTOM_DNS).unwrap_or_default(),
        alternative_routing: dict_bool(dict, keys::ALTERNATIVE_ROUTING).unwrap_or(false),
        excluded_locations: dict_strings(dict, keys::EXCLUDED_LOCATIONS).unwrap_or_default(),
        kill_switch: dict_string(dict, keys::KILL_SWITCH).unwrap_or_else(|| "off".into()),
        allow_lan: dict_bool(dict, keys::ALLOW_LAN).unwrap_or(false),
        split_tunneling: dict_string(dict, keys::SPLIT_TUNNELING).unwrap_or_else(|| "off".into()),
        split_exclude_apps: dict_strings(dict, keys::SPLIT_EXCLUDE_APPS).unwrap_or_default(),
        split_exclude_ips: dict_strings(dict, keys::SPLIT_EXCLUDE_IPS).unwrap_or_default(),
        split_include_apps: dict_strings(dict, keys::SPLIT_INCLUDE_APPS).unwrap_or_default(),
        split_include_ips: dict_strings(dict, keys::SPLIT_INCLUDE_IPS).unwrap_or_default(),
        default_connection: default_connection_text(&dict_dict(dict, keys::DEFAULT_CONNECTION)),
        auto_connect: dict_bool(dict, keys::AUTO_CONNECT).unwrap_or(false),
        open_window_at_login: dict_bool(dict, keys::OPEN_WINDOW_AT_LOGIN).unwrap_or(false),
        notifications: dict_bool(dict, keys::NOTIFICATIONS).unwrap_or(false),
        port_notifications: dict_bool(dict, keys::PORT_NOTIFICATIONS).unwrap_or(false),
        open_wifi_warning: dict_bool(dict, keys::OPEN_WIFI_WARNING).unwrap_or(false),
        connect_on_untrusted_wifi: dict_bool(dict, keys::CONNECT_ON_UNTRUSTED_WIFI)
            .unwrap_or(false),
        trusted_networks: dict_strings(dict, keys::TRUSTED_NETWORKS).unwrap_or_default(),
    }
}

fn profile_target(target: &Dict) -> ProfileTarget {
    ProfileTarget {
        server: dict_string(target, keys::SERVER),
        country: dict_string(target, keys::COUNTRY),
        city: dict_string(target, keys::CITY),
        random: dict_bool(target, keys::RANDOM) == Some(true),
        feature: dict_string(target, keys::FEATURE),
    }
}

fn profile_row(row: &Dict) -> Option<ProfileRow> {
    Some(ProfileRow {
        id: dict_string(row, keys::ID)?,
        name: dict_string(row, keys::NAME)?,
        target: target_text(&profile_target(&dict_dict(row, keys::TARGET))),
    })
}

fn profile_view(row: &Dict) -> ProfileView {
    let get = |key| dict_string(row, key).unwrap_or_default();
    let settings = dict_dict(row, keys::SETTINGS);
    let mut shown = Vec::new();
    let mut add = |key: &str, value: Option<String>| {
        if let Some(value) = value {
            shown.push((setting_name(key), value));
        }
    };
    add(keys::PROTOCOL, dict_string(&settings, keys::PROTOCOL));
    add(
        keys::NET_SHIELD,
        dict_u32(&settings, keys::NET_SHIELD).map(|v| v.to_string()),
    );
    for key in [
        keys::VPN_ACCELERATOR,
        keys::MODERATE_NAT,
        keys::PORT_FORWARDING,
    ] {
        add(
            key,
            dict_bool(&settings, key).map(|v| on_off(v).to_string()),
        );
    }
    let go = dict_dict(row, keys::CONNECT_AND_GO);
    ProfileView {
        id: get(keys::ID),
        name: get(keys::NAME),
        category: get(keys::CATEGORY),
        color: get(keys::COLOR),
        target: profile_target(&dict_dict(row, keys::TARGET)),
        settings: shown,
        open: dict_string(&go, keys::WEBSITE).or_else(|| dict_string(&go, keys::APPLICATION)),
    }
}

fn variant_of(value: &SettingValue) -> Variant<'_> {
    match value {
        SettingValue::Text(v) => Variant::from(v.as_str()),
        SettingValue::Level(v) => Variant::from(*v),
        SettingValue::Flag(v) => Variant::from(*v),
        SettingValue::List(v) => Variant::from(v.clone()),
        SettingValue::Target(target) => {
            let dict: HashMap<String, Variant<'_>> = target
                .iter()
                .map(|(key, value)| {
                    let value = match value {
                        TargetValue::Text(text) => Variant::from(text.as_str()),
                        TargetValue::Flag(flag) => Variant::from(*flag),
                    };
                    (key.clone(), value)
                })
                .collect();
            Variant::from(dict)
        }
    }
}

/// `DefaultConnection` as text: `fastest`, `random`, `last`, a profile, or
/// the target as `profiles` shows one, with its state in parentheses.
fn default_connection_text(target: &Dict) -> String {
    if dict_bool(target, keys::LAST) == Some(true) {
        return "last".into();
    }
    if let Some(profile) = dict_string(target, keys::PROFILE) {
        return format!("profile {profile}");
    }
    let mut text = target_text(&profile_target(target));
    if let Some(state) = dict_string(target, keys::STATE) {
        text = match text.split_once(" [") {
            Some((place, feature)) => format!("{place} ({state}) [{feature}"),
            None => format!("{text} ({state})"),
        };
    }
    text
}

fn profile_dict(draft: &ProfileDraft) -> HashMap<&'static str, Variant<'_>> {
    let mut target: HashMap<&str, Variant<'_>> = HashMap::new();
    if let Some(v) = &draft.country {
        target.insert(keys::COUNTRY, Variant::from(v.as_str()));
    }
    if let Some(v) = &draft.city {
        target.insert(keys::CITY, Variant::from(v.as_str()));
    }
    if let Some(v) = &draft.server {
        target.insert(keys::SERVER, Variant::from(v.as_str()));
    }
    if draft.random {
        target.insert(keys::RANDOM, Variant::from(true));
    }
    if let Some(v) = &draft.feature {
        target.insert(keys::FEATURE, Variant::from(v.as_str()));
    }
    let mut settings: HashMap<&str, Variant<'_>> = HashMap::new();
    if let Some(v) = &draft.protocol {
        settings.insert(keys::PROTOCOL, Variant::from(v.as_str()));
    }
    if let Some(v) = draft.netshield {
        settings.insert(keys::NET_SHIELD, Variant::from(v));
    }
    for (key, value) in [
        (keys::PORT_FORWARDING, draft.port_forwarding),
        (keys::MODERATE_NAT, draft.moderate_nat),
        (keys::VPN_ACCELERATOR, draft.vpn_accelerator),
    ] {
        if let Some(v) = value {
            settings.insert(key, Variant::from(v));
        }
    }
    let mut go: HashMap<&str, Variant<'_>> = HashMap::new();
    if let Some(v) = &draft.open_url {
        go.insert(keys::WEBSITE, Variant::from(v.as_str()));
    }
    if let Some(v) = &draft.open_app {
        go.insert(keys::APPLICATION, Variant::from(v.as_str()));
    }
    let mut dict: HashMap<&'static str, Variant<'_>> = HashMap::new();
    dict.insert(keys::NAME, Variant::from(draft.name.as_str()));
    dict.insert(keys::CATEGORY, Variant::from(draft.category.as_str()));
    dict.insert(keys::COLOR, Variant::from(draft.color.as_str()));
    for (key, nested) in [
        (keys::TARGET, target),
        (keys::SETTINGS, settings),
        (keys::CONNECT_AND_GO, go),
    ] {
        if !nested.is_empty() {
            dict.insert(key, Variant::from(zbus::Dict::from(nested)));
        }
    }
    dict
}

fn login_reply((result, details): (String, Dict)) -> Result<LoginReply, CliError> {
    let methods = || {
        details
            .get(keys::METHODS)
            .and_then(|v| Vec::<String>::try_from(v.clone()).ok())
            .unwrap_or_default()
    };
    match result.as_str() {
        login_result::LOGGED_IN => Ok(LoginReply::LoggedIn),
        login_result::TWO_FACTOR_REQUIRED => {
            Ok(LoginReply::TwoFactorRequired { methods: methods() })
        }
        login_result::HUMAN_VERIFICATION_REQUIRED => {
            let token = dict_string(&details, keys::TOKEN)
                .ok_or_else(|| CliError::new("Protocol", "no token in the verification request"))?;
            Ok(LoginReply::HumanVerificationRequired {
                token: SecretString::from(token),
                methods: methods(),
            })
        }
        other => Err(CliError::new(
            "Protocol",
            format!("unknown login result {other:?}"),
        )),
    }
}

/// `DaemonClient` over `Daemon1Proxy`.
pub struct DbusDaemon {
    proxy: Daemon1Proxy<'static>,
    properties: zbus::fdo::PropertiesProxy<'static>,
    limits: CallLimits,
}

impl DbusDaemon {
    pub async fn session() -> Result<Self, CliError> {
        // The limits of `CallLimits` come first: the connection waits longer.
        let conn = zbus::connection::Builder::session()
            .method_timeout(CONNECTION_METHOD_TIMEOUT)
            .build()
            .await
            .map_err(unreachable)?;
        Self::with_connection(conn).await
    }

    /// Reads `Version` to find out that the daemon answers, and warns on
    /// stderr when it is not this program's version.
    pub async fn with_connection(conn: zbus::Connection) -> Result<Self, CliError> {
        Self::with_connection_and_limits(conn, CallLimits::default()).await
    }

    pub async fn with_connection_and_limits(
        conn: zbus::Connection,
        limits: CallLimits,
    ) -> Result<Self, CliError> {
        let proxy = Daemon1Proxy::builder(&conn)
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .map_err(zbus_error)?;
        let properties = zbus::fdo::PropertiesProxy::builder(&conn)
            .destination(DAEMON_BUS_NAME)
            .path(DAEMON_OBJECT_PATH)
            .build()
            .await
            .map_err(unreachable)?;
        let version = within(limits.call, async {
            proxy.version().await.map_err(zbus_error)
        })
        .await?;
        if version != env!("CARGO_PKG_VERSION") {
            eprintln!(
                "warning: velia-daemon {version} differs from velia-cli {}",
                env!("CARGO_PKG_VERSION")
            );
        }
        Ok(Self {
            proxy,
            properties,
            limits,
        })
    }

    /// Every property, in one `GetAll`.
    async fn read_status(&self) -> Result<Status, CliError> {
        let all = within(self.limits.call, async {
            let interface = InterfaceName::try_from(DAEMON_INTERFACE).map_err(unreachable)?;
            self.properties
                .get_all(interface)
                .await
                .map_err(unreachable)
        })
        .await?;
        let missing = |name: &str| CliError::new("Protocol", format!("no {name} property"));
        let text = |name: &str| dict_string(&all, name).ok_or_else(|| missing(name));
        let connection = dict_dict(&all, "Connection");
        let settings = dict_dict(&all, "Settings");
        let (code, message) = <(String, String)>::try_from(
            all.get("LastError")
                .cloned()
                .ok_or_else(|| missing("LastError"))?,
        )
        .map_err(|_| missing("LastError"))?;
        Ok(Status {
            session_state: text("SessionState")?,
            account_name: text("AccountName")?,
            session_persistent: dict_bool(&all, "SessionPersistent")
                .ok_or_else(|| missing("SessionPersistent"))?,
            connection_state: text("ConnectionState")?,
            server: dict_string(&connection, keys::SERVER),
            country: dict_string(&connection, keys::COUNTRY),
            since: dict_u64(&connection, keys::SINCE),
            last_error: (!code.is_empty()).then_some((code, message)),
            daemon_version: text("Version")?,
            protocol: dict_string(&connection, keys::PROTOCOL),
            smart: dict_bool(&connection, keys::SMART).unwrap_or(false),
            profile_name: dict_string(&connection, keys::PROFILE_NAME),
            agent_state: dict_string(&connection, keys::AGENT_STATE),
            netshield: dict_u32(&connection, keys::NET_SHIELD),
            forwarded_port: dict_u32(&connection, keys::FORWARDED_PORT),
            next_attempt: dict_u64(&connection, keys::NEXT_ATTEMPT),
            max_tier: all
                .get("MaxTier")
                .and_then(|v| i32::try_from(v.clone()).ok())
                .unwrap_or(-1),
            change_server_at: dict_u64(&all, "ChangeServerAt").unwrap_or(0),
            kill_switch: dict_string(&settings, keys::KILL_SWITCH).unwrap_or_else(|| "off".into()),
            kill_switch_active: dict_bool(&all, "KillSwitchActive").unwrap_or(false),
            ipv6_blocked: dict_bool(&connection, keys::IPV6_BLOCKED).unwrap_or(false),
            helper_state: dict_string(&all, "HelperState").unwrap_or_default(),
        })
    }

    /// `SetSettings`, with the pending keys in kebab-case.
    async fn apply_settings(
        &self,
        changes: HashMap<&str, Variant<'_>>,
    ) -> Result<Vec<String>, CliError> {
        let pending = within(self.limits.call, async {
            self.proxy.set_settings(changes).await.map_err(daemon_error)
        })
        .await?;
        Ok(pending.iter().map(|k| setting_name(k)).collect())
    }

    async fn read_settings(&self) -> Result<Dict, CliError> {
        within(self.limits.call, async {
            self.proxy.settings().await.map_err(zbus_error)
        })
        .await
    }

    async fn read_profiles(&self) -> Result<Vec<Dict>, CliError> {
        within(self.limits.call, async {
            self.proxy.list_profiles().await.map_err(daemon_error)
        })
        .await
    }

    async fn change_excluded(
        &self,
        place: &str,
        edit: impl FnOnce(&mut Vec<String>, &str) -> Result<(), CliError>,
    ) -> Result<(), CliError> {
        let mut places = dict_strings(&self.read_settings().await?, keys::EXCLUDED_LOCATIONS)
            .unwrap_or_default();
        edit(&mut places, place)?;
        let changes = HashMap::from([(keys::EXCLUDED_LOCATIONS, Variant::from(places))]);
        self.apply_settings(changes).await.map(|_| ())
    }
}

impl DaemonClient for DbusDaemon {
    fn login<'a>(
        &'a self,
        username: &'a str,
        password: &'a SecretString,
        hv_token: Option<&'a SecretString>,
    ) -> BoxFuture<'a, Result<LoginReply, CliError>> {
        Box::pin(within(self.limits.login, async move {
            let fd = password_pipe(password).map_err(|e| CliError::new("io", e.to_string()))?;
            let mut options: HashMap<&str, Variant<'_>> = HashMap::new();
            if let Some(token) = hv_token {
                options.insert(
                    keys::HUMAN_VERIFICATION_TOKEN,
                    Variant::from(token.expose_secret()),
                );
                options.insert(
                    keys::HUMAN_VERIFICATION_TYPE,
                    Variant::from(velia_captcha::TOKEN_TYPE),
                );
            }
            let reply = self
                .proxy
                .login(username, fd.into(), options)
                .await
                .map_err(daemon_error)?;
            login_reply(reply)
        }))
    }

    fn submit_totp<'a>(&'a self, code: &'a str) -> BoxFuture<'a, Result<LoginReply, CliError>> {
        Box::pin(within(self.limits.call, async move {
            let reply = self.proxy.submit_totp(code).await.map_err(daemon_error)?;
            login_reply(reply)
        }))
    }

    fn logout(&self) -> BoxFuture<'_, Result<(), CliError>> {
        Box::pin(within(self.limits.logout, async move {
            self.proxy.logout().await.map_err(daemon_error)
        }))
    }

    fn status(&self) -> BoxFuture<'_, Result<Status, CliError>> {
        Box::pin(self.read_status())
    }

    fn list_countries(&self) -> BoxFuture<'_, Result<Vec<CountryRow>, CliError>> {
        Box::pin(within(self.limits.call, async move {
            let rows = self.proxy.list_countries().await.map_err(daemon_error)?;
            Ok(rows
                .iter()
                .filter_map(|row| {
                    Some(CountryRow {
                        code: dict_string(row, keys::CODE)?,
                        servers: dict_u32(row, keys::SERVERS).unwrap_or(0),
                        available: dict_u32(row, keys::AVAILABLE).unwrap_or(0),
                    })
                })
                .collect())
        }))
    }

    fn list_servers<'a>(
        &'a self,
        country: &'a str,
    ) -> BoxFuture<'a, Result<Vec<ServerRow>, CliError>> {
        Box::pin(within(self.limits.call, async move {
            let filter = HashMap::from([(keys::COUNTRY, Variant::from(country))]);
            let rows = self
                .proxy
                .list_servers(filter)
                .await
                .map_err(daemon_error)?;
            Ok(rows
                .iter()
                .filter_map(|row| {
                    Some(ServerRow {
                        name: dict_string(row, keys::NAME)?,
                        load: dict_u32(row, keys::LOAD).unwrap_or(0),
                        tier: dict_u32(row, keys::TIER).unwrap_or(0),
                        features: dict_u32(row, keys::FEATURES).unwrap_or(0),
                        available: dict_bool(row, keys::AVAILABLE).unwrap_or(false),
                    })
                })
                .collect())
        }))
    }

    fn connect_with<'a>(
        &'a self,
        o: &'a ConnectOptions,
    ) -> BoxFuture<'a, Result<String, CliError>> {
        Box::pin(within(self.limits.connect, async move {
            let mut options: HashMap<&str, Variant<'_>> = HashMap::new();
            match &o.target {
                None | Some(ConnectTarget::Fastest) => {}
                Some(ConnectTarget::Country(code)) => {
                    options.insert(keys::COUNTRY, Variant::from(code.as_str()));
                }
                Some(ConnectTarget::Server(name)) => {
                    options.insert(keys::SERVER, Variant::from(name.as_str()));
                }
            }
            for (key, value) in [
                (keys::CITY, &o.city),
                (keys::STATE, &o.state),
                (keys::FEATURE, &o.feature),
                (keys::PROTOCOL, &o.protocol),
                (keys::PROFILE, &o.profile),
            ] {
                if let Some(value) = value {
                    options.insert(key, Variant::from(value.as_str()));
                }
            }
            if o.random {
                options.insert(keys::RANDOM, Variant::from(true));
            }
            self.proxy.connect(options).await.map_err(daemon_error)
        }))
    }

    fn disconnect(&self) -> BoxFuture<'_, Result<(), CliError>> {
        Box::pin(within(self.limits.disconnect, async move {
            self.proxy.disconnect().await.map_err(daemon_error)
        }))
    }

    fn reconnect(&self) -> BoxFuture<'_, Result<(), CliError>> {
        Box::pin(within(self.limits.call, async move {
            self.proxy.reconnect().await.map_err(daemon_error)
        }))
    }

    fn change_server(&self) -> BoxFuture<'_, Result<String, CliError>> {
        Box::pin(within(self.limits.call, async move {
            self.proxy.change_server().await.map_err(daemon_error)
        }))
    }

    fn settings(&self) -> BoxFuture<'_, Result<SettingsView, CliError>> {
        Box::pin(async move { Ok(settings_view(&self.read_settings().await?)) })
    }

    fn set_settings(
        &self,
        changes: Vec<(&'static str, SettingValue)>,
    ) -> BoxFuture<'_, Result<Vec<String>, CliError>> {
        Box::pin(async move {
            let changes: HashMap<&str, Variant<'_>> = changes
                .iter()
                .map(|(key, value)| (*key, variant_of(value)))
                .collect();
            self.apply_settings(changes).await
        })
    }

    fn exclude<'a>(&'a self, place: &'a str) -> BoxFuture<'a, Result<(), CliError>> {
        Box::pin(async move {
            // A country code is written in capitals; a city keeps its case.
            let place = if place.len() == 2 {
                place.to_ascii_uppercase()
            } else {
                place.to_string()
            };
            self.change_excluded(&place, |places, place| {
                if !places.iter().any(|p| p.eq_ignore_ascii_case(place)) {
                    places.push(place.to_string());
                }
                Ok(())
            })
            .await
        })
    }

    fn include<'a>(&'a self, place: &'a str) -> BoxFuture<'a, Result<(), CliError>> {
        Box::pin(self.change_excluded(place, |places, place| {
            let before = places.len();
            places.retain(|p| !p.eq_ignore_ascii_case(place));
            if places.len() == before {
                return Err(CliError::new(
                    "InvalidArguments",
                    format!("{place} is not excluded"),
                ));
            }
            Ok(())
        }))
    }

    fn split_change<'a>(
        &'a self,
        side: SplitSide,
        kind: SplitKind,
        entry: &'a str,
        add: bool,
    ) -> BoxFuture<'a, Result<(), CliError>> {
        Box::pin(async move {
            let key = split_key(side, kind);
            let mut list = dict_strings(&self.read_settings().await?, key).unwrap_or_default();
            let wanted = split_entry_form(kind, entry);
            let present = |item: &String| split_entry_form(kind, item) == wanted;
            if add {
                if !list.iter().any(present) {
                    list.push(entry.to_string());
                }
            } else {
                list.retain(|item| !present(item));
            }
            let changes = HashMap::from([(key, Variant::from(list))]);
            self.apply_settings(changes).await.map(|_| ())
        })
    }

    fn disable_kill_switch(&self) -> BoxFuture<'_, Result<(), CliError>> {
        Box::pin(within(self.limits.kill_switch_off, async move {
            self.proxy.disable_kill_switch().await.map_err(daemon_error)
        }))
    }

    fn reset_settings(&self) -> BoxFuture<'_, Result<Vec<String>, CliError>> {
        Box::pin(async move {
            let pending = within(self.limits.call, async {
                self.proxy.reset_settings().await.map_err(daemon_error)
            })
            .await?;
            Ok(pending.iter().map(|k| setting_name(k)).collect())
        })
    }

    fn profiles(&self) -> BoxFuture<'_, Result<Vec<ProfileRow>, CliError>> {
        Box::pin(async move {
            Ok(self
                .read_profiles()
                .await?
                .iter()
                .filter_map(profile_row)
                .collect())
        })
    }

    fn profile<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<String, CliError>> {
        Box::pin(async move {
            let rows = self.read_profiles().await?;
            rows.iter()
                .find(|row| dict_string(row, keys::ID).as_deref() == Some(id))
                .map(|row| profile_detail_text(&profile_view(row)))
                .ok_or_else(|| CliError::new("InvalidArguments", format!("no profile {id}")))
        })
    }

    fn save_profile<'a>(
        &'a self,
        draft: &'a ProfileDraft,
    ) -> BoxFuture<'a, Result<String, CliError>> {
        Box::pin(within(self.limits.call, async move {
            let profile = profile_dict(draft);
            self.proxy.save_profile(profile).await.map_err(daemon_error)
        }))
    }

    fn delete_profile<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<(), CliError>> {
        Box::pin(within(self.limits.call, async move {
            self.proxy.delete_profile(id).await.map_err(daemon_error)
        }))
    }

    fn netshield_stats(&self) -> BoxFuture<'_, Result<(u32, u32, u32), CliError>> {
        Box::pin(within(self.limits.net_shield_stats, async move {
            let stats = self.proxy.net_shield_stats().await.map_err(daemon_error)?;
            let count = |key: &str| stats.get(key).copied().unwrap_or(0);
            Ok((
                count(keys::MALWARE),
                count(keys::ADS),
                count(keys::TRACKERS),
            ))
        }))
    }

    fn wait_status<'a>(
        &'a self,
        accept: &'a (dyn Fn(&Status) -> bool + Send + Sync),
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Status, CliError>> {
        Box::pin(async move {
            // The deadline covers every call inside, too.
            let wait = async {
                // Subscribed before the first read, so no change falls in
                // between.
                let mut changes = self
                    .properties
                    .receive_properties_changed()
                    .await
                    .map_err(unreachable)?;
                loop {
                    let status = self.read_status().await?;
                    if accept(&status) {
                        return Ok(status);
                    }
                    if changes.next().await.is_none() {
                        return Err(unreachable("the connection to the bus closed"));
                    }
                }
            };
            tokio::time::timeout(timeout, wait)
                .await
                .unwrap_or_else(|_| {
                    Err(CliError::new(
                        "timeout",
                        "timed out waiting for the connection",
                    ))
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn login_reply_debug_is_redacted() {
        let reply = LoginReply::HumanVerificationRequired {
            token: SecretString::from("super-secret-token"),
            methods: vec!["captcha".into()],
        };
        let text = format!("{reply:?}");
        assert!(!text.contains("super-secret-token"), "{text}");
        assert!(text.contains("[REDACTED]"), "{text}");
    }

    #[test]
    fn password_pipe_round_trip() {
        let fd = password_pipe(&SecretString::from("pässword")).unwrap();
        let mut text = String::new();
        std::fs::File::from(fd).read_to_string(&mut text).unwrap();
        assert_eq!(text, "pässword");
    }
}
