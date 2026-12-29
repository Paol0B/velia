//! The `Daemon1` properties as one value. Unknown strings are kept as they
//! are; members an older daemon lacks take their default.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use velia_core::recents::{Recent, TargetValue};
use velia_dbus::keys;
use zbus::OwnedVariant;

use super::SettingValue;

/// An `a{sv}` of the daemon.
pub(crate) type Dict = HashMap<String, OwnedVariant>;

/// Every property of `Daemon1` the app shows.
#[derive(Clone, Default, PartialEq)]
pub struct Snapshot {
    pub version: String,
    pub session_state: String,
    pub account_name: String,
    pub connection_state: String,
    pub connection: ConnectionInfo,
    /// `LastError`: (code, message), both empty when there is none.
    pub last_error: (String, String),
    /// `Settings`: every key the daemon sends, with its value.
    pub settings: BTreeMap<String, SettingValue>,
    pub stealth_available: bool,
    /// -1 while the plan is not known.
    pub max_tier: i32,
    pub change_server_at: u64,
    pub kill_switch_active: bool,
    pub helper_state: String,
    /// `Location`: `None` while empty, and from an older daemon. The user's
    /// real address: while connected, show `connection.exit_ip` instead.
    pub location: Option<LocationInfo>,
    pub recents: Vec<Recent>,
    /// `ProtectionApplied`: what `velia-helper` holds.
    pub protection_applied: BTreeMap<String, SettingValue>,
    /// `PendingSettings`: the keys that apply from the next connection.
    pub pending_settings: Vec<String>,
    /// `Wifi`: `None` while the primary connection is not Wi-Fi.
    pub wifi: Option<WifiView>,
}

/// Never shows an IP address, a Wi-Fi network name or the trusted networks.
impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let settings: Vec<&str> = self.settings.keys().map(String::as_str).collect();
        f.debug_struct("Snapshot")
            .field("version", &self.version)
            .field("session_state", &self.session_state)
            .field("connection_state", &self.connection_state)
            .field("connection", &self.connection)
            .field("last_error", &self.last_error.0)
            .field("settings", &settings)
            .field("max_tier", &self.max_tier)
            .field("kill_switch_active", &self.kill_switch_active)
            .field("helper_state", &self.helper_state)
            .field("location", &self.location)
            .field("protection_applied", &self.protection_applied)
            .field("pending_settings", &self.pending_settings)
            .field("wifi", &self.wifi)
            .finish_non_exhaustive()
    }
}

/// `Wifi`: the network of the primary connection.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct WifiView {
    pub ssid: String,
    pub secure: bool,
    pub trusted: bool,
}

/// Never shows the network's name.
impl fmt::Debug for WifiView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WifiView")
            .field("secure", &self.secure)
            .field("trusted", &self.trusted)
            .finish_non_exhaustive()
    }
}

/// The keys of `Connection`; `None` while the daemon does not send one.
#[derive(Clone, Default, PartialEq)]
pub struct ConnectionInfo {
    pub server: Option<String>,
    pub country: Option<String>,
    pub entry_country: Option<String>,
    pub city: Option<String>,
    pub entry_ip: Option<String>,
    /// The address the traffic leaves from while connected.
    pub exit_ip: Option<String>,
    pub interface: Option<String>,
    pub protocol: Option<String>,
    pub smart: Option<bool>,
    pub since: Option<u64>,
    pub features: Option<u32>,
    pub load: Option<u32>,
    pub profile: Option<String>,
    pub profile_name: Option<String>,
    pub forwarded_port: Option<u32>,
    pub net_shield: Option<u32>,
    pub next_attempt: Option<u64>,
    pub attempt: Option<u32>,
    pub ipv6_blocked: Option<bool>,
}

/// Never shows an IP address.
impl fmt::Debug for ConnectionInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionInfo")
            .field("server", &self.server)
            .field("country", &self.country)
            .field("entry_country", &self.entry_country)
            .field("city", &self.city)
            .field("interface", &self.interface)
            .field("protocol", &self.protocol)
            .field("since", &self.since)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

/// `Location`: where the API sees the user.
#[derive(Clone, Default, PartialEq)]
pub struct LocationInfo {
    pub ip: String,
    pub country: String,
    pub isp: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
}

/// Never shows the address or the coordinates.
impl fmt::Debug for LocationInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocationInfo")
            .field("country", &self.country)
            .finish_non_exhaustive()
    }
}

/// The property names of `Daemon1` the snapshot follows, in the order of the
/// contract.
const PROPERTIES: [&str; 17] = [
    "Version",
    "SessionState",
    "AccountName",
    "ConnectionState",
    "Connection",
    "LastError",
    "Settings",
    "StealthAvailable",
    "MaxTier",
    "ChangeServerAt",
    "KillSwitchActive",
    "HelperState",
    "Location",
    "Recents",
    "ProtectionApplied",
    "PendingSettings",
    "Wifi",
];

pub(crate) fn text(value: &OwnedVariant) -> Option<String> {
    String::try_from(value.clone()).ok()
}

pub(crate) fn dict(value: &OwnedVariant) -> Option<Dict> {
    Dict::try_from(value.clone()).ok()
}

pub(crate) fn get_text(dict: &Dict, key: &str) -> Option<String> {
    dict.get(key).and_then(text)
}

pub(crate) fn get_u32(dict: &Dict, key: &str) -> Option<u32> {
    dict.get(key).and_then(|v| u32::try_from(v.clone()).ok())
}

pub(crate) fn get_u64(dict: &Dict, key: &str) -> Option<u64> {
    dict.get(key).and_then(|v| u64::try_from(v.clone()).ok())
}

pub(crate) fn get_bool(dict: &Dict, key: &str) -> Option<bool> {
    dict.get(key).and_then(|v| bool::try_from(v.clone()).ok())
}

pub(crate) fn get_f64(dict: &Dict, key: &str) -> Option<f64> {
    dict.get(key).and_then(|v| f64::try_from(v.clone()).ok())
}

pub(crate) fn get_strings(dict: &Dict, key: &str) -> Vec<String> {
    dict.get(key)
        .and_then(|v| Vec::<String>::try_from(v.clone()).ok())
        .unwrap_or_default()
}

/// A `Connect` target from an `a{sv}`: the `s` and `b` values; other types
/// are left out.
pub(crate) fn target(dict: &Dict) -> BTreeMap<String, TargetValue> {
    dict.iter()
        .filter_map(|(key, value)| {
            let value = match text(value) {
                Some(text) => TargetValue::Text(text),
                None => TargetValue::Flag(bool::try_from(value.clone()).ok()?),
            };
            Some((key.clone(), value))
        })
        .collect()
}

fn connection(dict: &Dict) -> ConnectionInfo {
    ConnectionInfo {
        server: get_text(dict, keys::SERVER),
        country: get_text(dict, keys::COUNTRY),
        entry_country: get_text(dict, keys::ENTRY_COUNTRY),
        city: get_text(dict, keys::CITY),
        entry_ip: get_text(dict, keys::ENTRY_IP),
        exit_ip: get_text(dict, keys::EXIT_IP),
        interface: get_text(dict, keys::INTERFACE),
        protocol: get_text(dict, keys::PROTOCOL),
        smart: get_bool(dict, keys::SMART),
        since: get_u64(dict, keys::SINCE),
        features: get_u32(dict, keys::FEATURES),
        load: get_u32(dict, keys::LOAD),
        profile: get_text(dict, keys::PROFILE),
        profile_name: get_text(dict, keys::PROFILE_NAME),
        forwarded_port: get_u32(dict, keys::FORWARDED_PORT),
        net_shield: get_u32(dict, keys::NET_SHIELD),
        next_attempt: get_u64(dict, keys::NEXT_ATTEMPT),
        attempt: get_u32(dict, keys::ATTEMPT),
        ipv6_blocked: get_bool(dict, keys::IPV6_BLOCKED),
    }
}

/// A value of `Settings` or `ProtectionApplied`: `b`, `u`, `s`, `as` or a
/// target `a{sv}`; other types are left out.
pub(crate) fn setting_value(value: &OwnedVariant) -> Option<SettingValue> {
    match value.value_signature().to_string().as_str() {
        "b" => bool::try_from(value.clone()).ok().map(SettingValue::Bool),
        "u" => u32::try_from(value.clone()).ok().map(SettingValue::Uint),
        "s" => text(value).map(SettingValue::Text),
        "as" => Vec::<String>::try_from(value.clone())
            .ok()
            .map(SettingValue::List),
        "a{sv}" => dict(value).map(|d| SettingValue::Dict(target(&d))),
        _ => None,
    }
}

pub(crate) fn settings(dict: &Dict) -> BTreeMap<String, SettingValue> {
    dict.iter()
        .filter_map(|(key, value)| Some((key.clone(), setting_value(value)?)))
        .collect()
}

fn wifi(dict: &Dict) -> Option<WifiView> {
    Some(WifiView {
        ssid: get_text(dict, keys::SSID)?,
        secure: get_bool(dict, keys::SECURE).unwrap_or(false),
        trusted: get_bool(dict, keys::TRUSTED).unwrap_or(false),
    })
}

fn location(dict: &Dict) -> Option<LocationInfo> {
    if dict.is_empty() {
        return None;
    }
    Some(LocationInfo {
        ip: get_text(dict, keys::LOCATION_IP).unwrap_or_default(),
        country: get_text(dict, keys::COUNTRY).unwrap_or_default(),
        isp: get_text(dict, keys::ISP),
        latitude: get_f64(dict, keys::LATITUDE),
        longitude: get_f64(dict, keys::LONGITUDE),
    })
}

fn recents(value: &OwnedVariant) -> Vec<Recent> {
    Vec::<Dict>::try_from(value.clone())
        .unwrap_or_default()
        .iter()
        .filter_map(|row| {
            let target = target(&row.get(keys::TARGET).and_then(dict)?);
            let pinned = get_bool(row, keys::PINNED).unwrap_or(false);
            Some(Recent { target, pinned })
        })
        .collect()
}

impl Snapshot {
    /// The snapshot of a `GetAll`: every missing property keeps its default.
    pub(crate) fn from_properties(properties: &Dict) -> Snapshot {
        let mut snapshot = Snapshot {
            max_tier: -1,
            ..Snapshot::default()
        };
        snapshot.apply(properties);
        snapshot
    }

    /// Takes the values of `changed` (from `PropertiesChanged`), and returns
    /// the names of the properties it follows among them, in the contract's
    /// order. A value of an unexpected type is ignored.
    pub(crate) fn apply(&mut self, changed: &Dict) -> Vec<&'static str> {
        let mut names = Vec::new();
        for name in PROPERTIES {
            let Some(value) = changed.get(name) else {
                continue;
            };
            if self.set(name, value) {
                names.push(name);
            }
        }
        names
    }

    fn set(&mut self, name: &str, value: &OwnedVariant) -> bool {
        let as_bool = || bool::try_from(value.clone()).ok();
        match name {
            "Version" => text(value).map(|v| self.version = v).is_some(),
            "SessionState" => text(value).map(|v| self.session_state = v).is_some(),
            "AccountName" => text(value).map(|v| self.account_name = v).is_some(),
            "ConnectionState" => text(value).map(|v| self.connection_state = v).is_some(),
            "Connection" => dict(value)
                .map(|d| self.connection = connection(&d))
                .is_some(),
            "LastError" => <(String, String)>::try_from(value.clone())
                .map(|v| self.last_error = v)
                .is_ok(),
            "Settings" => dict(value).map(|d| self.settings = settings(&d)).is_some(),
            "StealthAvailable" => as_bool().map(|v| self.stealth_available = v).is_some(),
            "MaxTier" => i32::try_from(value.clone())
                .map(|v| self.max_tier = v)
                .is_ok(),
            "ChangeServerAt" => u64::try_from(value.clone())
                .map(|v| self.change_server_at = v)
                .is_ok(),
            "KillSwitchActive" => as_bool().map(|v| self.kill_switch_active = v).is_some(),
            "HelperState" => text(value).map(|v| self.helper_state = v).is_some(),
            "Location" => dict(value).map(|d| self.location = location(&d)).is_some(),
            "Recents" => {
                self.recents = recents(value);
                true
            }
            "ProtectionApplied" => dict(value)
                .map(|d| self.protection_applied = settings(&d))
                .is_some(),
            "PendingSettings" => Vec::<String>::try_from(value.clone())
                .map(|v| self.pending_settings = v)
                .is_ok(),
            "Wifi" => dict(value).map(|d| self.wifi = wifi(&d)).is_some(),
            _ => false,
        }
    }
}
