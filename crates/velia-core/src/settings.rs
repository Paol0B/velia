//! `settings.toml`: the user's settings, read key by key so that a wrong
//! value only costs its own key.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use toml::{Table, Value};

use crate::profiles::{self, MAX_PROFILES, Profile};
use crate::recents::TargetValue;
use crate::servers::CountryCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Smart,
    WireGuard,
    Stealth,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Smart => "smart",
            Protocol::WireGuard => "wireguard",
            Protocol::Stealth => "stealth",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid protocol {0:?}: expected smart, wireguard or stealth")]
pub struct ProtocolParseError(pub String);

impl FromStr for Protocol {
    type Err = ProtocolParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "smart" => Ok(Protocol::Smart),
            "wireguard" => Ok(Protocol::WireGuard),
            "stealth" => Ok(Protocol::Stealth),
            _ => Err(ProtocolParseError(s.to_owned())),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetShieldLevel {
    Off,
    Malware,
    MalwareAdsTrackers,
}

impl NetShieldLevel {
    pub fn as_u8(self) -> u8 {
        match self {
            NetShieldLevel::Off => 0,
            NetShieldLevel::Malware => 1,
            NetShieldLevel::MalwareAdsTrackers => 2,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid NetShield level {0}: expected 0, 1 or 2")]
pub struct NetShieldLevelError(pub u8);

impl TryFrom<u8> for NetShieldLevel {
    type Error = NetShieldLevelError;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(NetShieldLevel::Off),
            1 => Ok(NetShieldLevel::Malware),
            2 => Ok(NetShieldLevel::MalwareAdsTrackers),
            _ => Err(NetShieldLevelError(v)),
        }
    }
}

/// A country, or a city of a country (`CH`, `US/Miami`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExcludedLocation {
    pub country: CountryCode,
    pub city: Option<Box<str>>,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid location {0:?}: expected a country code (CH) or country/city (US/Miami)")]
pub struct ExcludedLocationError(pub String);

impl FromStr for ExcludedLocation {
    type Err = ExcludedLocationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || ExcludedLocationError(s.to_owned());
        let (country, city) = match s.split_once('/') {
            Some((_, "")) => return Err(err()),
            Some((country, city)) => (country, Some(city)),
            None => (s, None),
        };
        Ok(ExcludedLocation {
            country: country.parse().map_err(|_| err())?,
            city: city.map(Box::from),
        })
    }
}

impl fmt::Display for ExcludedLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.city {
            Some(city) => write!(f, "{}/{}", self.country, city),
            None => write!(f, "{}", self.country),
        }
    }
}

/// When the kill switch blocks traffic outside the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KillSwitchMode {
    Off,
    /// While a connection is wanted, from `Connect` to `Disconnect`.
    Standard,
    /// Always, also without a connection and from boot.
    Advanced,
}

impl KillSwitchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            KillSwitchMode::Off => "off",
            KillSwitchMode::Standard => "standard",
            KillSwitchMode::Advanced => "advanced",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid kill switch mode: expected off, standard or advanced")]
pub struct KillSwitchModeError;

impl FromStr for KillSwitchMode {
    type Err = KillSwitchModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "off" => Ok(KillSwitchMode::Off),
            "standard" => Ok(KillSwitchMode::Standard),
            "advanced" => Ok(KillSwitchMode::Advanced),
            _ => Err(KillSwitchModeError),
        }
    }
}

/// Split tunneling: which apps and addresses bypass the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitMode {
    Off,
    /// The listed apps and addresses go outside the tunnel.
    Exclude,
    /// Only the listed apps and addresses go through the tunnel.
    Include,
}

impl SplitMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SplitMode::Off => "off",
            SplitMode::Exclude => "exclude",
            SplitMode::Include => "include",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid split tunneling mode: expected off, exclude or include")]
pub struct SplitModeError;

impl FromStr for SplitMode {
    type Err = SplitModeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "off" => Ok(SplitMode::Off),
            "exclude" => Ok(SplitMode::Exclude),
            "include" => Ok(SplitMode::Include),
            _ => Err(SplitModeError),
        }
    }
}

/// The desktop id of an app, without `.desktop`: `firefox`,
/// `org.kde.konsole`. The rule is the one of `velia_dbus::helper::AppId`,
/// which `velia-helper` applies to `Apply`: `^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`
/// without `..`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AppId(Box<str>);

impl AppId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid app id: expected a desktop id such as org.kde.konsole")]
pub struct AppIdError;

impl FromStr for AppId {
    type Err = AppIdError;

    /// Takes the desktop file name too: `firefox.desktop` is `firefox`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let id = s.strip_suffix(".desktop").unwrap_or(s);
        let mut bytes = id.bytes();
        let first_ok = bytes.next().is_some_and(|b| b.is_ascii_alphanumeric());
        let rest_ok = bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if first_ok && rest_ok && id.len() <= 255 && !id.contains("..") {
            Ok(AppId(id.into()))
        } else {
            Err(AppIdError)
        }
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A split tunneling address range, as `velia_dbus::helper::Cidr` asks: a
/// CIDR with the host bits at zero and a prefix of 1 or more, in canonical
/// form, and not an IPv4-mapped IPv6 network.
pub fn parse_split_ip(s: &str) -> Option<IpNet> {
    let net: IpNet = s.parse().ok()?;
    let ipv4_mapped = matches!(net, IpNet::V6(v6) if v6.addr().to_ipv4_mapped().is_some());
    (net.prefix_len() >= 1 && net.trunc() == net && !ipv4_mapped && net.to_string() == s)
        .then_some(net)
}

/// Settings a profile replaces for the connection it starts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overrides {
    pub protocol: Option<Protocol>,
    pub netshield: Option<NetShieldLevel>,
    pub vpn_accelerator: Option<bool>,
    pub moderate_nat: Option<bool>,
    pub port_forwarding: Option<bool>,
}

pub const MAX_CUSTOM_DNS: usize = 3;
pub const MAX_EXCLUDED_LOCATIONS: usize = 100;
/// The most entries in each of the four split tunneling lists.
pub const MAX_SPLIT_ENTRIES: usize = 100;
/// The most trusted Wi-Fi networks.
pub const MAX_TRUSTED_NETWORKS: usize = 100;
/// The longest SSID, in bytes (IEEE 802.11).
pub const MAX_SSID_BYTES: usize = 32;

/// The name (SSID) of a trusted Wi-Fi network: 1 to 32 bytes of UTF-8
/// without control characters.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TrustedNetwork(Box<str>);

/// Never the name: it says where the user is.
impl fmt::Debug for TrustedNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrustedNetwork(..)")
    }
}

impl TrustedNetwork {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `s` as a trusted network, when it follows the rules.
pub fn parse_trusted_network(s: &str) -> Option<TrustedNetwork> {
    let valid = !s.is_empty() && s.len() <= MAX_SSID_BYTES && !s.chars().any(char::is_control);
    valid.then(|| TrustedNetwork(s.into()))
}

/// Where `Connect` with `Default` goes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum DefaultConnection {
    #[default]
    Fastest,
    Random,
    /// The target of the last connection that reached `connected`.
    Last,
    /// A target with the keys of a `Connect` target (`Country`, `City`,
    /// `State`, `Server`, `Feature`, `Random`, `Profile`); the daemon checks
    /// it by the rules of `Connect`.
    Target(BTreeMap<String, TargetValue>),
}

/// The keys of a [`DefaultConnection::Target`] in `settings.toml`, and the
/// target's: the file writes them in lower case, as a profile's target.
const DEFAULT_TARGET_KEYS: [(&str, &str); 7] = [
    ("country", "Country"),
    ("city", "City"),
    ("state", "State"),
    ("server", "Server"),
    ("feature", "Feature"),
    ("random", "Random"),
    ("profile", "Profile"),
];

/// `default_connection`: `"fastest"`, `"random"`, `"last"` or a table.
fn get_default_connection(t: &Table, w: &mut Vec<String>) -> DefaultConnection {
    const KEY: &str = "default_connection";
    let wrong = |w: &mut Vec<String>| {
        w.push(format!(
            "{KEY}: expected fastest, random, last or a target table, using the default"
        ));
        DefaultConnection::Fastest
    };
    match t.get(KEY) {
        None => DefaultConnection::Fastest,
        Some(Value::String(s)) => match s.as_str() {
            "fastest" => DefaultConnection::Fastest,
            "random" => DefaultConnection::Random,
            "last" => DefaultConnection::Last,
            _ => wrong(w),
        },
        Some(Value::Table(table)) => {
            let mut target = BTreeMap::new();
            for (key, value) in table {
                let Some((_, name)) = DEFAULT_TARGET_KEYS.iter().find(|(k, _)| k == key) else {
                    return wrong(w);
                };
                let value = match value {
                    Value::String(s) => TargetValue::Text(s.clone()),
                    Value::Boolean(b) => TargetValue::Flag(*b),
                    _ => return wrong(w),
                };
                target.insert((*name).to_string(), value);
            }
            if target.is_empty() {
                DefaultConnection::Fastest
            } else {
                DefaultConnection::Target(target)
            }
        }
        Some(_) => wrong(w),
    }
}

fn default_connection_value(value: &DefaultConnection) -> Value {
    match value {
        DefaultConnection::Fastest => Value::String("fastest".into()),
        DefaultConnection::Random => Value::String("random".into()),
        DefaultConnection::Last => Value::String("last".into()),
        DefaultConnection::Target(target) => Value::Table(
            target
                .iter()
                .filter_map(|(key, value)| {
                    let (file_key, _) = DEFAULT_TARGET_KEYS.iter().find(|(_, k)| k == key)?;
                    let value = match value {
                        TargetValue::Text(s) => Value::String(s.clone()),
                        TargetValue::Flag(b) => Value::Boolean(*b),
                    };
                    Some(((*file_key).to_string(), value))
                })
                .collect(),
        ),
    }
}

/// `trusted_networks`: the valid names, each once, in order.
fn get_trusted_networks(t: &Table, w: &mut Vec<String>) -> Vec<TrustedNetwork> {
    const KEY: &str = "trusted_networks";
    let Some(items) = string_list(t, KEY, MAX_TRUSTED_NETWORKS, w) else {
        return Vec::new();
    };
    let mut list: Vec<TrustedNetwork> = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        // The position, never the name: it says where the user goes.
        match parse_trusted_network(item) {
            Some(network) if !list.contains(&network) => list.push(network),
            Some(_) => w.push(format!("{KEY}: ignoring entry {}, a repeat", i + 1)),
            None => w.push(format!(
                "{KEY}: ignoring entry {}, not 1 to {MAX_SSID_BYTES} bytes without control \
                 characters",
                i + 1
            )),
        }
    }
    list
}

#[derive(Clone, PartialEq, Eq)]
pub struct Settings {
    pub protocol: Protocol,
    pub netshield: NetShieldLevel,
    pub vpn_accelerator: bool,
    pub moderate_nat: bool,
    pub port_forwarding: bool,
    pub ipv6: bool,
    pub custom_dns: Vec<IpAddr>,
    pub alternative_routing: bool,
    pub excluded_locations: Vec<ExcludedLocation>,
    /// `None` means `default_profiles()`.
    pub profiles: Option<Vec<Profile>>,
    pub kill_switch: KillSwitchMode,
    pub allow_lan: bool,
    pub split_tunneling: SplitMode,
    pub split_exclude_apps: Vec<AppId>,
    pub split_exclude_ips: Vec<IpNet>,
    pub split_include_apps: Vec<AppId>,
    pub split_include_ips: Vec<IpNet>,
    pub default_connection: DefaultConnection,
    pub auto_connect: bool,
    pub open_window_at_login: bool,
    pub notifications: bool,
    pub port_notifications: bool,
    pub open_wifi_warning: bool,
    pub connect_on_untrusted_wifi: bool,
    pub trusted_networks: Vec<TrustedNetwork>,
}

/// Every field, but only the number of the trusted Wi-Fi networks: their
/// names say where the user is.
impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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
            profiles,
            kill_switch,
            allow_lan,
            split_tunneling,
            split_exclude_apps,
            split_exclude_ips,
            split_include_apps,
            split_include_ips,
            default_connection,
            auto_connect,
            open_window_at_login,
            notifications,
            port_notifications,
            open_wifi_warning,
            connect_on_untrusted_wifi,
            trusted_networks,
        } = self;
        f.debug_struct("Settings")
            .field("protocol", protocol)
            .field("netshield", netshield)
            .field("vpn_accelerator", vpn_accelerator)
            .field("moderate_nat", moderate_nat)
            .field("port_forwarding", port_forwarding)
            .field("ipv6", ipv6)
            .field("custom_dns", custom_dns)
            .field("alternative_routing", alternative_routing)
            .field("excluded_locations", excluded_locations)
            .field("profiles", profiles)
            .field("kill_switch", kill_switch)
            .field("allow_lan", allow_lan)
            .field("split_tunneling", split_tunneling)
            .field("split_exclude_apps", split_exclude_apps)
            .field("split_exclude_ips", split_exclude_ips)
            .field("split_include_apps", split_include_apps)
            .field("split_include_ips", split_include_ips)
            .field("default_connection", default_connection)
            .field("auto_connect", auto_connect)
            .field("open_window_at_login", open_window_at_login)
            .field("notifications", notifications)
            .field("port_notifications", port_notifications)
            .field("open_wifi_warning", open_wifi_warning)
            .field("connect_on_untrusted_wifi", connect_on_untrusted_wifi)
            .field("trusted_networks", &trusted_networks.len())
            .finish()
    }
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            protocol: Protocol::Smart,
            netshield: NetShieldLevel::MalwareAdsTrackers,
            vpn_accelerator: true,
            moderate_nat: false,
            port_forwarding: false,
            ipv6: true,
            custom_dns: Vec::new(),
            alternative_routing: true,
            excluded_locations: Vec::new(),
            profiles: None,
            kill_switch: KillSwitchMode::Off,
            allow_lan: true,
            split_tunneling: SplitMode::Off,
            split_exclude_apps: Vec::new(),
            split_exclude_ips: Vec::new(),
            split_include_apps: Vec::new(),
            split_include_ips: Vec::new(),
            default_connection: DefaultConnection::Fastest,
            auto_connect: false,
            open_window_at_login: false,
            notifications: true,
            port_notifications: true,
            open_wifi_warning: true,
            connect_on_untrusted_wifi: false,
            trusted_networks: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("settings file is not valid TOML: {0}")]
pub struct SettingsError(pub String);

/// Settings plus what is needed to write the file back unchanged: the
/// unknown keys are kept as read.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingsFile {
    pub settings: Settings,
    pub warnings: Vec<String>,
    unknown: Table,
    profile_extras: HashMap<String, Table>,
    rejected_profiles: Vec<Value>,
    raw_profiles: Option<Value>,
    version: i64,
}

const KNOWN_KEYS: [&str; 26] = [
    "version",
    "protocol",
    "netshield",
    "vpn_accelerator",
    "moderate_nat",
    "port_forwarding",
    "ipv6",
    "custom_dns",
    "alternative_routing",
    "excluded_locations",
    "profiles",
    "kill_switch",
    "allow_lan",
    "split_tunneling",
    "split_exclude_apps",
    "split_exclude_ips",
    "split_include_apps",
    "split_include_ips",
    "default_connection",
    "auto_connect",
    "open_window_at_login",
    "notifications",
    "port_notifications",
    "open_wifi_warning",
    "connect_on_untrusted_wifi",
    "trusted_networks",
];

const FILE_VERSION: i64 = 1;

pub(crate) fn get_bool(t: &Table, key: &str, default: bool, w: &mut Vec<String>) -> bool {
    match t.get(key) {
        None => default,
        Some(Value::Boolean(b)) => *b,
        Some(_) => {
            w.push(format!("{key}: expected true or false, using the default"));
            default
        }
    }
}

pub(crate) fn get_opt_bool(t: &Table, key: &str, w: &mut Vec<String>) -> Option<bool> {
    match t.get(key) {
        None => None,
        Some(Value::Boolean(b)) => Some(*b),
        Some(_) => {
            w.push(format!("{key}: expected true or false, ignored"));
            None
        }
    }
}

pub(crate) fn get_opt_protocol(t: &Table, key: &str, w: &mut Vec<String>) -> Option<Protocol> {
    match t.get(key)? {
        Value::String(s) => s.parse().map_or_else(
            |_| {
                w.push(format!("{key}: unknown protocol {s:?}, ignored"));
                None
            },
            Some,
        ),
        _ => {
            w.push(format!("{key}: expected a string, ignored"));
            None
        }
    }
}

pub(crate) fn get_opt_netshield(
    t: &Table,
    key: &str,
    w: &mut Vec<String>,
) -> Option<NetShieldLevel> {
    match t.get(key)? {
        Value::Integer(n) => u8::try_from(*n)
            .ok()
            .and_then(|n| NetShieldLevel::try_from(n).ok())
            .or_else(|| {
                w.push(format!("{key}: expected 0, 1 or 2, ignored"));
                None
            }),
        _ => {
            w.push(format!("{key}: expected 0, 1 or 2, ignored"));
            None
        }
    }
}

/// The strings of an array key: `None` when the key is missing, is not an
/// array or has more than `max` elements (a warning is added in the last two).
fn string_list<'a>(
    t: &'a Table,
    key: &str,
    max: usize,
    w: &mut Vec<String>,
) -> Option<Vec<&'a str>> {
    let Value::Array(items) = t.get(key)? else {
        w.push(format!(
            "{key}: expected an array of strings, using the default"
        ));
        return None;
    };
    if items.len() > max {
        w.push(format!("{key}: more than {max} entries, using the default"));
        return None;
    }
    Some(
        items
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.as_str()),
                _ => {
                    w.push(format!("{key}: ignoring an entry that is not a string"));
                    None
                }
            })
            .collect(),
    )
}

/// A string key that names one of the values of `T`.
fn get_mode<T: FromStr>(t: &Table, key: &str, default: T, values: &str, w: &mut Vec<String>) -> T {
    match t.get(key) {
        None => default,
        Some(Value::String(s)) => s.parse().unwrap_or_else(|_| {
            w.push(format!("{key}: expected {values}, using the default"));
            default
        }),
        Some(_) => {
            w.push(format!("{key}: expected {values}, using the default"));
            default
        }
    }
}

/// A split tunneling list. A wrong entry is dropped with a warning that
/// names its position, not its text: the lists say which apps and sites the
/// user has.
fn split_list<T>(
    t: &Table,
    key: &str,
    parse: impl Fn(&str) -> Option<T>,
    what: &str,
    w: &mut Vec<String>,
) -> Vec<T> {
    let Some(items) = string_list(t, key, MAX_SPLIT_ENTRIES, w) else {
        return Vec::new();
    };
    let mut list = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        match parse(item) {
            Some(v) => list.push(v),
            None => w.push(format!("{key}: ignoring entry {}, not {what}", i + 1)),
        }
    }
    list
}

impl SettingsFile {
    /// Err only when the text is not TOML. A known key of the wrong type or
    /// value takes its default and adds a warning naming the key; unknown
    /// keys are kept.
    pub fn parse(text: &str) -> Result<SettingsFile, SettingsError> {
        let mut table: Table = text
            .parse()
            .map_err(|e: toml::de::Error| SettingsError(e.to_string()))?;
        let mut w = Vec::new();
        let d = Settings::default();
        let mut s = Settings {
            vpn_accelerator: get_bool(&table, "vpn_accelerator", d.vpn_accelerator, &mut w),
            moderate_nat: get_bool(&table, "moderate_nat", d.moderate_nat, &mut w),
            port_forwarding: get_bool(&table, "port_forwarding", d.port_forwarding, &mut w),
            ipv6: get_bool(&table, "ipv6", d.ipv6, &mut w),
            alternative_routing: get_bool(
                &table,
                "alternative_routing",
                d.alternative_routing,
                &mut w,
            ),
            allow_lan: get_bool(&table, "allow_lan", d.allow_lan, &mut w),
            kill_switch: get_mode(
                &table,
                "kill_switch",
                d.kill_switch,
                "off, standard or advanced",
                &mut w,
            ),
            split_tunneling: get_mode(
                &table,
                "split_tunneling",
                d.split_tunneling,
                "off, exclude or include",
                &mut w,
            ),
            auto_connect: get_bool(&table, "auto_connect", d.auto_connect, &mut w),
            open_window_at_login: get_bool(
                &table,
                "open_window_at_login",
                d.open_window_at_login,
                &mut w,
            ),
            notifications: get_bool(&table, "notifications", d.notifications, &mut w),
            port_notifications: get_bool(
                &table,
                "port_notifications",
                d.port_notifications,
                &mut w,
            ),
            open_wifi_warning: get_bool(&table, "open_wifi_warning", d.open_wifi_warning, &mut w),
            connect_on_untrusted_wifi: get_bool(
                &table,
                "connect_on_untrusted_wifi",
                d.connect_on_untrusted_wifi,
                &mut w,
            ),
            ..d
        };
        s.default_connection = get_default_connection(&table, &mut w);
        s.trusted_networks = get_trusted_networks(&table, &mut w);
        let app = |s: &str| s.parse::<AppId>().ok();
        let app_id = "an app id";
        let cidr = "a network such as 10.0.0.0/8";
        s.split_exclude_apps = split_list(&table, "split_exclude_apps", app, app_id, &mut w);
        s.split_exclude_ips = split_list(&table, "split_exclude_ips", parse_split_ip, cidr, &mut w);
        s.split_include_apps = split_list(&table, "split_include_apps", app, app_id, &mut w);
        s.split_include_ips = split_list(&table, "split_include_ips", parse_split_ip, cidr, &mut w);
        if let Some(p) = get_opt_protocol(&table, "protocol", &mut w) {
            s.protocol = p;
        }
        if let Some(n) = get_opt_netshield(&table, "netshield", &mut w) {
            s.netshield = n;
        }
        if let Some(items) = string_list(&table, "custom_dns", MAX_CUSTOM_DNS, &mut w) {
            for item in items {
                match item.parse() {
                    Ok(ip) => s.custom_dns.push(ip),
                    Err(_) => w.push(format!("custom_dns: ignoring invalid address {item:?}")),
                }
            }
        }
        if let Some(items) =
            string_list(&table, "excluded_locations", MAX_EXCLUDED_LOCATIONS, &mut w)
        {
            for item in items {
                match item.parse() {
                    Ok(l) => s.excluded_locations.push(l),
                    Err(_) => w.push(format!(
                        "excluded_locations: ignoring invalid entry {item:?}"
                    )),
                }
            }
        }
        let mut profile_extras = HashMap::new();
        let mut rejected_profiles = Vec::new();
        let mut raw_profiles = None;
        let mut version = FILE_VERSION;
        if let Some(Value::Integer(v)) = table.get("version")
            && *v > FILE_VERSION
        {
            w.push(format!(
                "version: {v} is newer than {FILE_VERSION}, written back unchanged"
            ));
            version = *v;
        }
        if let Some(value) = table.get("profiles") {
            let parsed = profiles::parse_profiles(value, &mut w);
            s.profiles = parsed.list;
            profile_extras = parsed.extras;
            rejected_profiles = parsed.rejected;
            raw_profiles = parsed.raw;
        }
        for key in KNOWN_KEYS {
            table.remove(key);
        }
        Ok(SettingsFile {
            settings: s,
            warnings: w,
            unknown: table,
            profile_extras,
            rejected_profiles,
            raw_profiles,
            version,
        })
    }

    pub fn new(settings: Settings) -> SettingsFile {
        SettingsFile {
            settings,
            warnings: Vec::new(),
            unknown: Table::new(),
            profile_extras: HashMap::new(),
            rejected_profiles: Vec::new(),
            raw_profiles: None,
            version: FILE_VERSION,
        }
    }

    /// Whether the file's `profiles` value was not accepted as a whole: it is
    /// kept as written until [`Self::set_profiles`] replaces it.
    pub fn profiles_not_accepted(&self) -> bool {
        self.raw_profiles.is_some()
    }

    /// Replaces the profiles, as every edit of the daemon does; `list` holds
    /// at most [`MAX_PROFILES`] entries.
    ///
    /// The rejected entries of the file that carry the id of a profile in
    /// `list`, or of one that `list` drops, are dropped too, so that the next
    /// read brings no deleted profile back; so are the unknown keys of the
    /// dropped profiles. The other rejected entries stay while the file holds
    /// at most `MAX_PROFILES` entries in all, so that the next read accepts
    /// the list. Returns whether something read from the file is lost: a
    /// `profiles` value that was not accepted, or rejected entries. The
    /// caller keeps a copy of the file first.
    #[must_use = "a true result asks for a copy of the file first"]
    pub fn set_profiles(&mut self, list: Vec<Profile>) -> bool {
        let mut lost = self.raw_profiles.take().is_some();
        let touched: HashSet<&str> = self
            .settings
            .profiles
            .iter()
            .flatten()
            .chain(&list)
            .map(|p| p.id.as_str())
            .collect();
        let before = self.rejected_profiles.len();
        self.rejected_profiles.retain(|entry| {
            !entry
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| touched.contains(id))
        });
        self.rejected_profiles
            .truncate(MAX_PROFILES.saturating_sub(list.len()));
        lost |= self.rejected_profiles.len() < before;
        self.profile_extras
            .retain(|id, _| list.iter().any(|p| p.id == *id));
        self.settings.profiles = Some(list);
        lost
    }

    /// `version = 1`, the settings, then the unknown keys as read.
    pub fn to_toml(&self) -> String {
        let s = &self.settings;
        let mut t = Table::new();
        t.insert("protocol".into(), Value::String(s.protocol.as_str().into()));
        t.insert(
            "netshield".into(),
            Value::Integer(s.netshield.as_u8().into()),
        );
        t.insert("vpn_accelerator".into(), Value::Boolean(s.vpn_accelerator));
        t.insert("moderate_nat".into(), Value::Boolean(s.moderate_nat));
        t.insert("port_forwarding".into(), Value::Boolean(s.port_forwarding));
        t.insert("ipv6".into(), Value::Boolean(s.ipv6));
        t.insert(
            "custom_dns".into(),
            Value::Array(
                s.custom_dns
                    .iter()
                    .map(|ip| Value::String(ip.to_string()))
                    .collect(),
            ),
        );
        t.insert(
            "alternative_routing".into(),
            Value::Boolean(s.alternative_routing),
        );
        t.insert(
            "excluded_locations".into(),
            Value::Array(
                s.excluded_locations
                    .iter()
                    .map(|l| Value::String(l.to_string()))
                    .collect(),
            ),
        );
        t.insert(
            "kill_switch".into(),
            Value::String(s.kill_switch.as_str().into()),
        );
        t.insert("allow_lan".into(), Value::Boolean(s.allow_lan));
        t.insert(
            "split_tunneling".into(),
            Value::String(s.split_tunneling.as_str().into()),
        );
        let texts = |items: &mut dyn Iterator<Item = String>| {
            Value::Array(items.map(Value::String).collect())
        };
        t.insert(
            "split_exclude_apps".into(),
            texts(&mut s.split_exclude_apps.iter().map(AppId::to_string)),
        );
        t.insert(
            "split_exclude_ips".into(),
            texts(&mut s.split_exclude_ips.iter().map(IpNet::to_string)),
        );
        t.insert(
            "split_include_apps".into(),
            texts(&mut s.split_include_apps.iter().map(AppId::to_string)),
        );
        t.insert(
            "split_include_ips".into(),
            texts(&mut s.split_include_ips.iter().map(IpNet::to_string)),
        );
        t.insert(
            "default_connection".into(),
            default_connection_value(&s.default_connection),
        );
        t.insert("auto_connect".into(), Value::Boolean(s.auto_connect));
        t.insert(
            "open_window_at_login".into(),
            Value::Boolean(s.open_window_at_login),
        );
        t.insert("notifications".into(), Value::Boolean(s.notifications));
        t.insert(
            "port_notifications".into(),
            Value::Boolean(s.port_notifications),
        );
        t.insert(
            "open_wifi_warning".into(),
            Value::Boolean(s.open_wifi_warning),
        );
        t.insert(
            "connect_on_untrusted_wifi".into(),
            Value::Boolean(s.connect_on_untrusted_wifi),
        );
        t.insert(
            "trusted_networks".into(),
            texts(&mut s.trusted_networks.iter().map(|n| n.as_str().to_string())),
        );
        if let Some(list) = &s.profiles {
            let mut items: Vec<Value> = list
                .iter()
                .map(|p| p.to_value(self.profile_extras.get(&p.id)))
                .collect();
            items.extend(self.rejected_profiles.iter().cloned());
            t.insert("profiles".into(), Value::Array(items));
        } else if let Some(raw) = &self.raw_profiles {
            t.insert("profiles".into(), raw.clone());
        }
        for (k, v) in &self.unknown {
            t.insert(k.clone(), v.clone());
        }
        format!("version = {}\n{t}", self.version)
    }
}

/// What a connection really uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effective {
    pub protocol: Protocol,
    pub netshield: NetShieldLevel,
    pub vpn_accelerator: bool,
    pub moderate_nat: bool,
    pub port_forwarding: bool,
    pub ipv6: bool,
    pub custom_dns: Vec<IpAddr>,
    pub kill_switch: KillSwitchMode,
    pub allow_lan: bool,
    pub split: SplitMode,
    /// The apps of the `split` mode's list; empty when `split` is off.
    pub split_apps: Vec<AppId>,
    /// The networks of the `split` mode's list; empty when `split` is off.
    pub split_ips: Vec<IpNet>,
}

/// Paid features on the free plan (`max_tier` 0) take their default;
/// otherwise the profile's overrides come first, then the settings. A custom
/// DNS turns NetShield off. The kill switch and "Allow LAN" apply on
/// every plan; split tunneling is off on the free plan.
pub fn effective(settings: &Settings, overrides: &Overrides, max_tier: u8) -> Effective {
    let d = Settings::default();
    if max_tier == 0 {
        return Effective {
            protocol: settings.protocol,
            netshield: NetShieldLevel::Off,
            vpn_accelerator: d.vpn_accelerator,
            moderate_nat: d.moderate_nat,
            port_forwarding: d.port_forwarding,
            ipv6: settings.ipv6,
            custom_dns: Vec::new(),
            kill_switch: settings.kill_switch,
            allow_lan: settings.allow_lan,
            split: SplitMode::Off,
            split_apps: Vec::new(),
            split_ips: Vec::new(),
        };
    }
    let (split_apps, split_ips) = match settings.split_tunneling {
        SplitMode::Off => (Vec::new(), Vec::new()),
        SplitMode::Exclude => (
            settings.split_exclude_apps.clone(),
            settings.split_exclude_ips.clone(),
        ),
        SplitMode::Include => (
            settings.split_include_apps.clone(),
            settings.split_include_ips.clone(),
        ),
    };
    let custom_dns = settings.custom_dns.clone();
    let netshield = if custom_dns.is_empty() {
        overrides.netshield.unwrap_or(settings.netshield)
    } else {
        NetShieldLevel::Off
    };
    Effective {
        protocol: overrides.protocol.unwrap_or(settings.protocol),
        netshield,
        vpn_accelerator: overrides
            .vpn_accelerator
            .unwrap_or(settings.vpn_accelerator),
        moderate_nat: overrides.moderate_nat.unwrap_or(settings.moderate_nat),
        port_forwarding: overrides
            .port_forwarding
            .unwrap_or(settings.port_forwarding),
        ipv6: settings.ipv6,
        custom_dns,
        kill_switch: settings.kill_switch,
        allow_lan: settings.allow_lan,
        split: settings.split_tunneling,
        split_apps,
        split_ips,
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    const FIXTURE: &str = include_str!("../tests/fixtures/settings.toml");

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    // A Wi-Fi name says where the user is.
    #[test]
    fn debug_hides_wifi_names() {
        let network = parse_trusted_network("Home Sweet SSID").unwrap();
        assert!(!format!("{network:?}").contains("Sweet"));
        let settings = Settings {
            trusted_networks: vec![network],
            ..Settings::default()
        };
        let shown = format!("{settings:?}");
        assert!(!shown.contains("Sweet"), "{shown}");
        assert!(shown.contains("kill_switch: Off"), "{shown}");
        assert!(shown.contains("trusted_networks"), "{shown}");
        let file = SettingsFile::parse("trusted_networks = [\"Home Sweet SSID\"]\n").unwrap();
        assert!(!format!("{file:?}").contains("Sweet"));
    }

    #[test]
    fn default_settings_values() {
        let s = Settings::default();
        assert_eq!(s.protocol, Protocol::Smart);
        assert_eq!(s.netshield, NetShieldLevel::MalwareAdsTrackers);
        assert!(s.vpn_accelerator);
        assert!(!s.moderate_nat);
        assert!(!s.port_forwarding);
        assert!(s.ipv6);
        assert!(s.custom_dns.is_empty());
        assert!(s.alternative_routing);
        assert!(s.excluded_locations.is_empty());
        assert!(s.profiles.is_none());
        let file = SettingsFile::parse("").unwrap();
        assert_eq!(file.settings, s);
        assert!(file.warnings.is_empty());
    }

    #[test]
    fn settings_round_trip() {
        let file = SettingsFile::parse(FIXTURE).unwrap();
        assert!(file.warnings.is_empty(), "{:?}", file.warnings);
        let s = &file.settings;
        assert_eq!(s.protocol, Protocol::Stealth);
        assert_eq!(s.netshield, NetShieldLevel::Malware);
        assert!(!s.vpn_accelerator && s.moderate_nat && s.port_forwarding);
        assert!(!s.ipv6 && !s.alternative_routing);
        assert_eq!(s.custom_dns, vec![ip("9.9.9.9"), ip("2620:fe::fe")]);
        assert_eq!(s.excluded_locations.len(), 2);
        let profiles = s.profiles.as_ref().unwrap();
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].id, "home-nl");
        assert_eq!(profiles[1].id, "pick");

        let text = file.to_toml();
        assert!(text.starts_with("version = 1\n"), "{text}");
        let again = SettingsFile::parse(&text).unwrap();
        assert!(again.warnings.is_empty(), "{:?}", again.warnings);
        assert_eq!(again.settings, file.settings);
        assert_eq!(again.to_toml(), text);
    }

    #[test]
    fn wrong_typed_key_falls_back_with_warning() {
        let file =
            SettingsFile::parse("netshield = \"high\"\nipv6 = 3\nmoderate_nat = true\n").unwrap();
        assert_eq!(file.settings.netshield, NetShieldLevel::MalwareAdsTrackers);
        assert!(file.settings.ipv6);
        assert!(file.settings.moderate_nat);
        assert_eq!(file.warnings.len(), 2, "{:?}", file.warnings);
        assert!(file.warnings.iter().any(|w| w.contains("netshield")));
        assert!(file.warnings.iter().any(|w| w.contains("ipv6")));
    }

    #[test]
    fn unknown_keys_survive_round_trip() {
        let file =
            SettingsFile::parse("future_option = 3\n[future]\nname = \"x\"\nlevel = 2\n").unwrap();
        assert!(file.warnings.is_empty());
        let text = file.to_toml();
        assert!(text.contains("future_option = 3"), "{text}");
        assert!(text.contains("[future]"), "{text}");
        let again = SettingsFile::parse(&text).unwrap();
        assert_eq!(again.to_toml(), text);
        let new = SettingsFile::new(Settings::default());
        assert_eq!(new.to_toml().matches("future").count(), 0);
    }

    #[test]
    fn not_toml_is_error() {
        assert!(SettingsFile::parse("netshield = [").is_err());
    }

    #[test]
    fn trusted_network_rules() {
        assert!(parse_trusted_network("").is_none());
        assert!(parse_trusted_network(&"a".repeat(33)).is_none());
        assert!(parse_trusted_network("a\nb").is_none());
        assert_eq!(parse_trusted_network("Casa").unwrap().as_str(), "Casa");
        let longest = "é".repeat(16);
        assert_eq!(longest.len(), 32);
        assert_eq!(parse_trusted_network(&longest).unwrap().as_str(), longest);
    }

    #[test]
    fn default_connection_roundtrip() {
        use crate::recents::TargetValue;
        let target = DefaultConnection::Target(BTreeMap::from([
            ("City".to_string(), TargetValue::Text("Zurich".into())),
            ("Country".to_string(), TargetValue::Text("CH".into())),
        ]));
        for value in [
            DefaultConnection::Fastest,
            DefaultConnection::Random,
            DefaultConnection::Last,
            target,
        ] {
            let file = SettingsFile::new(Settings {
                default_connection: value.clone(),
                ..Settings::default()
            });
            let text = file.to_toml();
            let again = SettingsFile::parse(&text).unwrap();
            assert!(again.warnings.is_empty(), "{:?}", again.warnings);
            assert_eq!(again.settings.default_connection, value, "{text}");
            assert_eq!(again.to_toml(), text);
        }
        let file = SettingsFile::parse("default_connection = \"nowhere\"\n").unwrap();
        assert_eq!(file.settings.default_connection, DefaultConnection::Fastest);
        assert_eq!(file.warnings.len(), 1, "{:?}", file.warnings);
        let file = SettingsFile::parse("[default_connection]\nplanet = \"Mars\"\n").unwrap();
        assert_eq!(file.settings.default_connection, DefaultConnection::Fastest);
        assert_eq!(file.warnings.len(), 1, "{:?}", file.warnings);
    }

    #[test]
    fn new_keys_have_defaults() {
        // A settings.toml of an older version.
        let file = SettingsFile::parse(
            "version = 1\nprotocol = \"smart\"\nkill_switch = \"standard\"\nallow_lan = false\n",
        )
        .unwrap();
        assert!(file.warnings.is_empty(), "{:?}", file.warnings);
        let s = &file.settings;
        assert_eq!(s.default_connection, DefaultConnection::Fastest);
        assert!(!s.auto_connect);
        assert!(!s.open_window_at_login);
        assert!(s.notifications);
        assert!(s.port_notifications);
        assert!(s.open_wifi_warning);
        assert!(!s.connect_on_untrusted_wifi);
        assert!(s.trusted_networks.is_empty());
        assert_eq!(s.kill_switch, KillSwitchMode::Standard);
        let text =
            "trusted_networks = [\"Casa\", \"Casa\", \"\", \"Ufficio\"]\nauto_connect = true\n";
        let file = SettingsFile::parse(text).unwrap();
        let names: Vec<&str> = file
            .settings
            .trusted_networks
            .iter()
            .map(TrustedNetwork::as_str)
            .collect();
        assert_eq!(names, ["Casa", "Ufficio"]);
        assert!(file.settings.auto_connect);
        assert_eq!(file.warnings.len(), 2, "{:?}", file.warnings);
        let again = SettingsFile::parse(&file.to_toml()).unwrap();
        assert_eq!(again.settings, file.settings);
    }

    #[test]
    fn limits_are_enforced() {
        let file = SettingsFile::parse(
            "custom_dns = [\"1.1.1.1\", \"1.0.0.1\", \"8.8.8.8\", \"8.8.4.4\"]\n",
        )
        .unwrap();
        assert!(file.settings.custom_dns.is_empty());
        assert_eq!(file.warnings.len(), 1);
        assert!(file.warnings[0].contains("custom_dns"));

        let many: Vec<String> = (0..101)
            .map(|i| format!("\"{}\"", ["AA", "AB"][i % 2]))
            .collect();
        let file =
            SettingsFile::parse(&format!("excluded_locations = [{}]\n", many.join(","))).unwrap();
        assert!(file.settings.excluded_locations.is_empty());
        assert_eq!(file.warnings.len(), 1);
        assert!(file.warnings[0].contains("excluded_locations"));

        let file = SettingsFile::parse(
            "custom_dns = [\"1.1.1.1\", \"not-an-ip\"]\nexcluded_locations = [\"CH\", \"C\", \"US/Miami\"]\n",
        )
        .unwrap();
        assert_eq!(file.settings.custom_dns, vec![ip("1.1.1.1")]);
        assert_eq!(file.settings.excluded_locations.len(), 2);
        assert_eq!(file.warnings.len(), 2);
    }

    #[test]
    fn excluded_location_parsing() {
        let l: ExcludedLocation = "ch".parse().unwrap();
        assert_eq!(l.country.as_str(), "CH");
        assert_eq!(l.city, None);
        assert_eq!(l.to_string(), "CH");
        let l: ExcludedLocation = "US/Miami".parse().unwrap();
        assert_eq!(l.country.as_str(), "US");
        assert_eq!(l.city.as_deref(), Some("Miami"));
        assert_eq!(l.to_string(), "US/Miami");
        for bad in ["", "C", "US/", "/Miami"] {
            assert!(bad.parse::<ExcludedLocation>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn enums_parse_and_convert() {
        for p in [Protocol::Smart, Protocol::WireGuard, Protocol::Stealth] {
            assert_eq!(p.as_str().parse::<Protocol>().unwrap(), p);
        }
        assert!("tcp".parse::<Protocol>().is_err());
        for (n, l) in [
            (0u8, NetShieldLevel::Off),
            (1, NetShieldLevel::Malware),
            (2, NetShieldLevel::MalwareAdsTrackers),
        ] {
            assert_eq!(NetShieldLevel::try_from(n).unwrap(), l);
            assert_eq!(l.as_u8(), n);
        }
        assert!(NetShieldLevel::try_from(3).is_err());
    }

    fn reparsed(text: &str) -> toml::Table {
        text.parse().unwrap()
    }

    #[test]
    fn unknown_keys_in_profiles_survive() {
        let file = SettingsFile::parse(
            "[[profiles]]\nid = \"p1\"\nname = \"P\"\nfuture = 1\n\
             [profiles.target]\ncountry = \"CH\"\nfuture = 3\n\
             [profiles.settings]\nnetshield = 1\nfuture = 2\n\
             [profiles.connect_and_go]\nwebsite = \"https://example.org/\"\nfuture = 4\n\
             [profiles.extra_table]\nx = 1\n",
        )
        .unwrap();
        assert!(file.warnings.is_empty(), "{:?}", file.warnings);
        let text = file.to_toml();
        let t = reparsed(&text);
        let p = t["profiles"][0].as_table().unwrap();
        assert_eq!(p["future"].as_integer(), Some(1));
        assert_eq!(p["extra_table"]["x"].as_integer(), Some(1));
        assert_eq!(p["target"]["future"].as_integer(), Some(3));
        assert_eq!(p["target"]["country"].as_str(), Some("CH"));
        assert_eq!(p["settings"]["future"].as_integer(), Some(2));
        assert_eq!(p["settings"]["netshield"].as_integer(), Some(1));
        assert_eq!(p["connect_and_go"]["future"].as_integer(), Some(4));
        assert_eq!(SettingsFile::parse(&text).unwrap().to_toml(), text);
    }

    #[test]
    fn rejected_profiles_are_kept_raw() {
        let file = SettingsFile::parse(
            "profiles = [{id = \"a\", name = \"A\"}, 5, {id = \"b\", name = \"\"}, \
             {id = \"a\", name = \"dup\"}, {id = \"c\", name = \"C\"}]\n",
        )
        .unwrap();
        let ids: Vec<_> = file
            .settings
            .profiles
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| p.id.clone())
            .collect();
        assert_eq!(ids, ["a", "c"]);
        let t = reparsed(&file.to_toml());
        let arr = t["profiles"].as_array().unwrap();
        assert_eq!(arr.len(), 5);
        assert_eq!(arr[0]["id"].as_str(), Some("a"));
        assert_eq!(arr[1]["id"].as_str(), Some("c"));
        assert_eq!(arr[2].as_integer(), Some(5));
        assert_eq!(arr[3]["name"].as_str(), Some(""));
        assert_eq!(arr[4]["name"].as_str(), Some("dup"));
    }

    #[test]
    fn unaccepted_profiles_array_is_kept_raw() {
        let file = SettingsFile::parse("profiles = \"oops\"\n").unwrap();
        assert!(file.settings.profiles.is_none());
        assert!(!file.warnings.is_empty());
        assert_eq!(reparsed(&file.to_toml())["profiles"].as_str(), Some("oops"));

        let many: Vec<String> = (0..101)
            .map(|i| format!("{{id = \"p{i}\", name = \"P\"}}"))
            .collect();
        let mut file = SettingsFile::parse(&format!("profiles = [{}]\n", many.join(","))).unwrap();
        assert!(file.settings.profiles.is_none());
        assert_eq!(
            reparsed(&file.to_toml())["profiles"]
                .as_array()
                .unwrap()
                .len(),
            101
        );

        // The daemon's own edit replaces them.
        file.settings.profiles = Some(crate::profiles::default_profiles());
        assert_eq!(
            reparsed(&file.to_toml())["profiles"]
                .as_array()
                .unwrap()
                .len(),
            6
        );
    }

    fn ids(file: &SettingsFile) -> Vec<String> {
        file.settings
            .profiles
            .as_ref()
            .unwrap()
            .iter()
            .map(|p| p.id.clone())
            .collect()
    }

    fn written_profiles(file: &SettingsFile) -> Vec<toml::Value> {
        reparsed(&file.to_toml())["profiles"]
            .as_array()
            .unwrap()
            .clone()
    }

    #[test]
    fn set_profiles_replaces_a_raw_value() {
        let mut file = SettingsFile::parse("profiles = \"oops\"\n").unwrap();
        assert!(file.profiles_not_accepted());
        let mut list = crate::profiles::default_profiles();
        list.pop();
        assert!(file.set_profiles(list), "the raw value is lost");
        assert!(!file.profiles_not_accepted());
        assert_eq!(written_profiles(&file).len(), 5);
        assert!(!file.to_toml().contains("oops"));

        let mut plain = SettingsFile::parse("").unwrap();
        assert!(!plain.profiles_not_accepted());
        assert!(!plain.set_profiles(Vec::new()), "nothing read is lost");
        assert_eq!(
            reparsed(&plain.to_toml())["profiles"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }

    #[test]
    fn set_profiles_drops_rejected_entries_of_touched_ids() {
        let mut file = SettingsFile::parse(
            "profiles = [{id = \"a\", name = \"A\"}, {id = \"b\", name = \"B\", future = 1}, \
             {id = \"a\", name = \"dup\"}, {id = \"b\", name = \"\"}, \
             {id = \"c\", name = \"\"}, 5]\n",
        )
        .unwrap();
        assert_eq!(ids(&file), ["a", "b"]);
        let a = file.settings.profiles.as_ref().unwrap()[0].clone();
        // b is deleted: neither its rejected twin nor the duplicate of a, which
        // stays, may come back on the next read.
        assert!(file.set_profiles(vec![a.clone()]));
        let written = written_profiles(&file);
        assert_eq!(written.len(), 3, "{written:?}");
        assert_eq!(written[0]["id"].as_str(), Some("a"));
        assert_eq!(written[1]["id"].as_str(), Some("c"));
        assert_eq!(written[2].as_integer(), Some(5));
        let again = SettingsFile::parse(&file.to_toml()).unwrap();
        assert_eq!(ids(&again), ["a"]);

        // The unknown keys of a deleted profile go with it.
        let b = Profile {
            id: "b".into(),
            ..a
        };
        let mut file = again;
        assert!(!file.set_profiles(vec![b]));
        let written = written_profiles(&file);
        assert!(written[0].get("future").is_none(), "{written:?}");
    }

    #[test]
    fn set_profiles_never_writes_more_than_the_limit() {
        let rejected: Vec<String> = (0..10).map(|i| i.to_string()).collect();
        let mut file =
            SettingsFile::parse(&format!("profiles = [{}]\n", rejected.join(","))).unwrap();
        assert_eq!(ids(&file).len(), 0);
        let base = crate::profiles::default_profiles().remove(0);
        let list: Vec<Profile> = (0..95)
            .map(|i| Profile {
                id: format!("p{i}"),
                ..base.clone()
            })
            .collect();
        assert!(file.set_profiles(list), "five rejected entries are lost");
        let written = written_profiles(&file);
        assert_eq!(written.len(), crate::profiles::MAX_PROFILES);
        assert_eq!(written[95].as_integer(), Some(0));
        assert_eq!(written[99].as_integer(), Some(4));
        let again = SettingsFile::parse(&file.to_toml()).unwrap();
        assert_eq!(ids(&again).len(), 95);
    }

    #[test]
    fn newer_version_is_kept_with_warning() {
        let file = SettingsFile::parse("version = 5\n").unwrap();
        assert!(file.warnings.iter().any(|w| w.contains("version")));
        assert!(file.to_toml().starts_with("version = 5\n"));
        let file = SettingsFile::parse("version = 1\n").unwrap();
        assert!(file.warnings.is_empty());
        assert!(
            SettingsFile::parse("")
                .unwrap()
                .to_toml()
                .starts_with("version = 1\n")
        );
    }

    #[test]
    fn profile_setting_warnings_name_the_profile() {
        let file = SettingsFile::parse(
            "[[profiles]]\nid = \"p1\"\nname = \"P\"\n[profiles.settings]\nnetshield = \"x\"\n",
        )
        .unwrap();
        assert_eq!(file.warnings.len(), 1);
        assert!(
            file.warnings[0].contains("profiles[p1].settings.netshield"),
            "{:?}",
            file.warnings
        );
    }

    fn paid_settings() -> Settings {
        Settings {
            protocol: Protocol::Stealth,
            netshield: NetShieldLevel::Malware,
            vpn_accelerator: false,
            moderate_nat: true,
            port_forwarding: true,
            ipv6: false,
            custom_dns: vec![],
            ..Settings::default()
        }
    }

    #[test]
    fn effective_free_plan_uses_defaults() {
        let overrides = Overrides {
            netshield: Some(NetShieldLevel::Malware),
            port_forwarding: Some(true),
            ..Overrides::default()
        };
        let mut s = paid_settings();
        s.custom_dns = vec![ip("9.9.9.9")];
        let e = effective(&s, &overrides, 0);
        assert_eq!(e.protocol, Protocol::Stealth);
        assert!(!e.ipv6);
        assert_eq!(e.netshield, NetShieldLevel::Off);
        assert!(e.vpn_accelerator);
        assert!(!e.moderate_nat);
        assert!(!e.port_forwarding);
        assert!(e.custom_dns.is_empty());
    }

    #[test]
    fn effective_paid_overrides_win() {
        let s = paid_settings();
        let e = effective(&s, &Overrides::default(), 2);
        assert_eq!(e.protocol, Protocol::Stealth);
        assert_eq!(e.netshield, NetShieldLevel::Malware);
        assert!(!e.vpn_accelerator && e.moderate_nat && e.port_forwarding && !e.ipv6);
        let overrides = Overrides {
            protocol: Some(Protocol::WireGuard),
            netshield: Some(NetShieldLevel::MalwareAdsTrackers),
            vpn_accelerator: Some(true),
            moderate_nat: Some(false),
            port_forwarding: Some(false),
        };
        let e = effective(&s, &overrides, 2);
        assert_eq!(e.protocol, Protocol::WireGuard);
        assert_eq!(e.netshield, NetShieldLevel::MalwareAdsTrackers);
        assert!(e.vpn_accelerator && !e.moderate_nat && !e.port_forwarding);
        assert!(!e.ipv6);
    }

    #[test]
    fn custom_dns_turns_netshield_off() {
        let s = Settings {
            custom_dns: vec![ip("9.9.9.9")],
            ..Settings::default()
        };
        let e = effective(&s, &Overrides::default(), 2);
        assert_eq!(e.netshield, NetShieldLevel::Off);
        assert_eq!(e.custom_dns, vec![ip("9.9.9.9")]);
    }

    fn net(s: &str) -> ipnet::IpNet {
        s.parse().unwrap()
    }

    fn app(s: &str) -> AppId {
        s.parse().unwrap()
    }

    #[test]
    fn protection_defaults() {
        let s = Settings::default();
        assert_eq!(s.kill_switch, KillSwitchMode::Off);
        assert!(s.allow_lan);
        assert_eq!(s.split_tunneling, SplitMode::Off);
        assert!(s.split_exclude_apps.is_empty());
        assert!(s.split_exclude_ips.is_empty());
        assert!(s.split_include_apps.is_empty());
        assert!(s.split_include_ips.is_empty());
        assert_eq!(MAX_SPLIT_ENTRIES, 100);
        let text = SettingsFile::new(Settings::default()).to_toml();
        assert!(text.contains("kill_switch = \"off\""), "{text}");
        assert!(text.contains("allow_lan = true"), "{text}");
        assert!(text.contains("split_tunneling = \"off\""), "{text}");
    }

    #[test]
    fn protection_enums_parse_and_convert() {
        for (text, mode) in [
            ("off", KillSwitchMode::Off),
            ("standard", KillSwitchMode::Standard),
            ("advanced", KillSwitchMode::Advanced),
        ] {
            assert_eq!(text.parse::<KillSwitchMode>().unwrap(), mode);
            assert_eq!(mode.as_str(), text);
        }
        for (text, mode) in [
            ("off", SplitMode::Off),
            ("exclude", SplitMode::Exclude),
            ("include", SplitMode::Include),
        ] {
            assert_eq!(text.parse::<SplitMode>().unwrap(), mode);
            assert_eq!(mode.as_str(), text);
        }
        for bad in ["", "Off", "on", "strict"] {
            assert!(bad.parse::<KillSwitchMode>().is_err(), "{bad:?}");
            assert!(bad.parse::<SplitMode>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn app_id_strips_desktop() {
        assert_eq!(app("firefox.desktop").as_str(), "firefox");
        assert_eq!(app("org.kde.konsole").as_str(), "org.kde.konsole");
        assert_eq!(app("org.kde.konsole").to_string(), "org.kde.konsole");
        for bad in [".desktop", "", "../x", "a b", "-x"] {
            assert!(bad.parse::<AppId>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn protection_round_trip() {
        let file = SettingsFile::parse(
            "kill_switch = \"advanced\"\nallow_lan = false\nsplit_tunneling = \"include\"\n\
             split_exclude_apps = [\"firefox.desktop\", \"org.kde.konsole\"]\n\
             split_exclude_ips = [\"10.0.0.0/8\", \"2001:db8::/32\"]\n\
             split_include_apps = [\"org.mozilla.firefox\"]\n\
             split_include_ips = [\"192.0.2.0/24\"]\n",
        )
        .unwrap();
        assert!(file.warnings.is_empty(), "{:?}", file.warnings);
        let s = &file.settings;
        assert_eq!(s.kill_switch, KillSwitchMode::Advanced);
        assert!(!s.allow_lan);
        assert_eq!(s.split_tunneling, SplitMode::Include);
        assert_eq!(
            s.split_exclude_apps,
            vec![app("firefox"), app("org.kde.konsole")]
        );
        assert_eq!(
            s.split_exclude_ips,
            vec![net("10.0.0.0/8"), net("2001:db8::/32")]
        );
        assert_eq!(s.split_include_apps, vec![app("org.mozilla.firefox")]);
        assert_eq!(s.split_include_ips, vec![net("192.0.2.0/24")]);

        let text = file.to_toml();
        assert!(text.contains("\"firefox\""), "{text}");
        assert!(!text.contains("firefox.desktop"), "{text}");
        let again = SettingsFile::parse(&text).unwrap();
        assert!(again.warnings.is_empty(), "{:?}", again.warnings);
        assert_eq!(again.settings, file.settings);
        assert_eq!(again.to_toml(), text);
    }

    #[test]
    fn bad_split_entries_warn() {
        let file = SettingsFile::parse(
            "split_exclude_apps = [\"../x\", \"firefox\"]\n\
             split_exclude_ips = [\"0.0.0.0/0\", \"10.0.0.0/8\", \"10.0.0.1/8\"]\n\
             split_include_apps = [\"org.x/../y\", \"org.kde.dolphin\"]\n\
             split_include_ips = [\"::/0\", \"2001:db8::/32\"]\n\
             kill_switch = \"strict\"\nsplit_tunneling = 1\n",
        )
        .unwrap();
        let s = &file.settings;
        assert_eq!(s.split_exclude_apps, vec![app("firefox")]);
        assert_eq!(s.split_exclude_ips, vec![net("10.0.0.0/8")]);
        assert_eq!(s.split_include_apps, vec![app("org.kde.dolphin")]);
        assert_eq!(s.split_include_ips, vec![net("2001:db8::/32")]);
        assert_eq!(s.kill_switch, KillSwitchMode::Off);
        assert_eq!(s.split_tunneling, SplitMode::Off);
        let w = &file.warnings;
        assert_eq!(w.len(), 7, "{w:?}");
        for key in [
            "split_exclude_apps",
            "split_exclude_ips",
            "split_include_apps",
            "split_include_ips",
            "kill_switch",
            "split_tunneling",
        ] {
            assert!(w.iter().any(|w| w.starts_with(key)), "{key}: {w:?}");
        }
        // The warnings name the key and the position, never the entry.
        for bad in ["../x", "0.0.0.0/0", "10.0.0.1/8", "org.x/../y", "::/0"] {
            assert!(!w.iter().any(|w| w.contains(bad)), "{bad}: {w:?}");
        }
    }

    #[test]
    fn non_canonical_split_ips_warn() {
        let file = SettingsFile::parse(
            "split_exclude_ips = [\"010.0.0.0/8\", \"10.0.0.0/08\", \"2001:DB8::/32\", \
             \"2001:0db8::/32\", \"::ffff:10.0.0.0/104\", \"10.0.0.0/8\", \"2001:db8::/32\"]\n",
        )
        .unwrap();
        assert_eq!(
            file.settings.split_exclude_ips,
            vec![net("10.0.0.0/8"), net("2001:db8::/32")]
        );
        assert_eq!(file.warnings.len(), 5, "{:?}", file.warnings);
    }

    #[test]
    fn split_limit() {
        for key in [
            "split_exclude_apps",
            "split_include_apps",
            "split_exclude_ips",
            "split_include_ips",
        ] {
            let entry = |i: usize| {
                if key.ends_with("apps") {
                    format!("\"app{i}\"")
                } else {
                    format!("\"10.0.{i}.0/24\"")
                }
            };
            let many: Vec<String> = (0..101).map(entry).collect();
            let file = SettingsFile::parse(&format!("{key} = [{}]\n", many.join(","))).unwrap();
            assert_eq!(file.settings, Settings::default(), "{key}");
            assert_eq!(file.warnings.len(), 1, "{key}: {:?}", file.warnings);
            assert!(file.warnings[0].starts_with(key), "{:?}", file.warnings);

            let hundred: Vec<String> = (0..100).map(entry).collect();
            let file = SettingsFile::parse(&format!("{key} = [{}]\n", hundred.join(","))).unwrap();
            assert!(file.warnings.is_empty(), "{key}: {:?}", file.warnings);
            assert_ne!(file.settings, Settings::default(), "{key}");
        }
    }

    fn split_settings(mode: SplitMode) -> Settings {
        Settings {
            kill_switch: KillSwitchMode::Standard,
            allow_lan: false,
            split_tunneling: mode,
            split_exclude_apps: vec![app("firefox")],
            split_exclude_ips: vec![net("10.0.0.0/8")],
            split_include_apps: vec![app("org.kde.konsole")],
            split_include_ips: vec![net("2001:db8::/32")],
            ..Settings::default()
        }
    }

    #[test]
    fn effective_split_takes_the_lists_of_the_mode() {
        let e = effective(
            &split_settings(SplitMode::Exclude),
            &Overrides::default(),
            2,
        );
        assert_eq!(e.split, SplitMode::Exclude);
        assert_eq!(e.split_apps, vec![app("firefox")]);
        assert_eq!(e.split_ips, vec![net("10.0.0.0/8")]);
        let e = effective(
            &split_settings(SplitMode::Include),
            &Overrides::default(),
            2,
        );
        assert_eq!(e.split, SplitMode::Include);
        assert_eq!(e.split_apps, vec![app("org.kde.konsole")]);
        assert_eq!(e.split_ips, vec![net("2001:db8::/32")]);
        let e = effective(&split_settings(SplitMode::Off), &Overrides::default(), 2);
        assert_eq!(e.split, SplitMode::Off);
        assert!(e.split_apps.is_empty() && e.split_ips.is_empty());
        assert_eq!(e.kill_switch, KillSwitchMode::Standard);
        assert!(!e.allow_lan);
    }

    #[test]
    fn free_plan_turns_split_off() {
        let e = effective(
            &split_settings(SplitMode::Exclude),
            &Overrides::default(),
            0,
        );
        assert_eq!(e.split, SplitMode::Off);
        assert!(e.split_apps.is_empty() && e.split_ips.is_empty());
        assert_eq!(e.kill_switch, KillSwitchMode::Standard);
        assert!(!e.allow_lan);
    }
}
