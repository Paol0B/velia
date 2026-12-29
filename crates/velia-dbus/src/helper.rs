//! The `Helper1` D-Bus contract between `velia-daemon` and `velia-helper`,
//! the privileged service of the kill switch and split tunneling.
//!
//! `velia-helper` owns the name `io.github.paol0b.Velia.Helper1` on the
//! **system** bus and serves the object `/io/github/paol0b/Velia/Helper1` with
//! the interface `io.github.paol0b.Velia.Helper1` ([`BUS_NAME`], [`OBJECT_PATH`],
//! [`INTERFACE`]); the D-Bus system configuration lets every local user call
//! it, and polkit decides. [`CONTRACT_XML`] is the introspection data,
//! [`Helper1Proxy`] the client side, [`Policy`] the argument of `Apply` with
//! its validation, and [`HelperError`] the errors.
//!
//! # Compatibility rule
//!
//! As for `Daemon1`: inside `Helper1` changes only **add**. A new `Apply`
//! key is a breaking change for an older service, which refuses unknown
//! keys: the daemon reads `Version` first when it needs one.
//!
//! # Properties
//!
//! | Property | Type | Meaning |
//! | --- | --- | --- |
//! | `Version` | `s` | Version of `velia-helper`. Never changes while the service runs. |
//! | `State` | `a{sv}` | What is in the kernel now: the keys of the `Apply` reply, plus [`Owner`](keys::OWNER) `u`, the uid whose policy is in place, missing while no rules are in place. Emits `PropertiesChanged`. |
//!
//! # Methods
//!
//! ## `Apply(a{sv} policy) → (a{sv} applied)`
//!
//! Puts the whole wanted state in place, in one step: the kill switch
//! tables, the IPv6 table, the split tunneling rules and the API exception.
//! The service compares with what is in place and changes only the
//! difference, so a repeated call changes nothing. Interface (`velia0`),
//! fwmark ([`VELIA_FWMARK`]) and tunnel addresses are constants of the
//! service, never arguments.
//!
//! Every key is required, but `TunnelIndex`. An unknown key, a wrong type or a value outside the
//! rule is `InvalidArgs`, and nothing changes ([`Policy::from_dict`]):
//!
//! | Key | Type | Rule |
//! | --- | --- | --- |
//! | [`KillSwitch`](keys::KILL_SWITCH) | `s` | `off`, `standard`, `advanced` ([`KillSwitch`]) |
//! | [`Engaged`](keys::ENGAGED) | `b` | a connection is wanted, from `Connect` to `Disconnect` |
//! | [`AllowLan`](keys::ALLOW_LAN) | `b` | local networks stay reachable while blocking |
//! | [`TunnelIpv6`](keys::TUNNEL_IPV6) | `b` | the tunnel carries IPv6 |
//! | [`ServerIps`](keys::SERVER_IPS) | `as` | 0 to 4 address literals; unspecified, loopback, multicast, broadcast, link-local and IPv4-mapped IPv6 refused; empty unless `Engaged` |
//! | [`ServerUdpPorts`](keys::SERVER_UDP_PORTS), [`ServerTcpPorts`](keys::SERVER_TCP_PORTS) | `aq` | at most 16 each, never 0; at least one port in all when `ServerIps` is not empty |
//! | [`SplitMode`](keys::SPLIT_MODE) | `s` | `off`, `exclude`, `include` ([`Split`]) |
//! | [`SplitApps`](keys::SPLIT_APPS) | `as` | at most 100 desktop ids, each `^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$` without `..` ([`AppId`]) |
//! | [`TunnelIndex`](keys::TUNNEL_INDEX) | `u` | optional, the one optional key: the interface index of the engaged tunnel once it is up; never 0, only while `Engaged`, and it must name the device `velia0` now. Without it no device passes the kill switch |
//! | [`SplitIps`](keys::SPLIT_IPS) | `as` | at most 100 IPv4 or IPv6 CIDRs with the host bits at zero and a prefix of 1 or more ([`Cidr`]) |
//!
//! Every string is at most 255 bytes, and addresses and networks are
//! written in their canonical form (no leading zeros, no upper case). Error
//! texts name the key, never the value. A key sent twice is `InvalidArgs`
//! too: the service reads the argument as [`ApplyArg`], which refuses it
//! before the dictionary collapses to one entry per key. The bus's own
//! message size limit bounds what is read before a count limit applies.
//!
//! `applied` holds:
//!
//! | Key | Type | Meaning |
//! | --- | --- | --- |
//! | [`Blocking`](keys::BLOCKING) | `b` | The kill switch table `inet velia_ks` is in place: traffic outside the tunnel is blocked ([`Policy::wants_tables`]). |
//! | [`Ipv6Blocked`](keys::IPV6_BLOCKED) | `b` | The table `ip6 velia_ks_ipv6` is in place: IPv6 outside a tunnel without IPv6 is blocked ([`Policy::wants_ipv6_table`]). |
//! | [`Split`](keys::SPLIT) | `b` | Split tunneling is active ([`Policy::wants_split`]). |
//! | [`ApiException`](keys::API_EXCEPTION) | `b` | The caller is `velia-daemon.service` of its user, and its API traffic passes the kill switch. |
//! | [`BootFailed`](keys::BOOT_FAILED) | `b` | At this boot `velia-helper --boot` failed with an advanced kill switch saved, and a static block (all but loopback, DHCP and NDP) held the network until the next good write. True until the next boot or `velia-helper --recover`. A client of an older service reads it as false. |
//! | [`BootBlocked`](keys::BOOT_BLOCKED) | `b` | With `BootFailed`: the network stayed blocked, by the static block or by the rules of the service that was running. False with `BootFailed` true: nft failed too, and the network was open. |
//!
//! Authorization: every `Apply` needs the polkit action
//! [`action::KILL_SWITCH`], plus [`action::SPLIT_TUNNELING`] when the split is
//! wanted. While another uid owns rules in place the call is `NotOwner`.
//!
//! ## `DisableKillSwitch()`
//!
//! Removes everything of Velia: both tables, the `ip rule` entries, the eBPF
//! link and the saved state. From the owner it needs
//! [`action::KILL_SWITCH`]; from another user
//! [`action::DISABLE_KILL_SWITCH`], an administrator password.
//!
//! # Order of the checks
//!
//! Arguments, caller (uid and pidfd from the bus, control group), polkit,
//! owner, then the kernel. Identification and polkit come before the
//! queue; in the queue the caller is identified again and the owner is
//! decided on the state of that moment. At most 4 calls of one uid are in
//! progress at once (`Failed` for one more). First of all, a message with
//! file descriptors, an `Apply` body larger than 64 KiB and a
//! `DisableKillSwitch` with any body are `InvalidArgs`. A refused call
//! changes nothing.
//! The daemon gives every call 10 s, `DisableKillSwitch` 120 s (it may wait
//! for a password).
//!
//! # Errors
//!
//! See [`HelperError`]: `org.freedesktop.DBus.Error.InvalidArgs`, and
//! `io.github.paol0b.Velia.Helper1.Error.` `NotAuthorized`, `NotOwner`, `Failed`.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use zbus::{OwnedVariant, Variant};

pub const BUS_NAME: &str = "io.github.paol0b.Velia.Helper1";
pub const INTERFACE: &str = "io.github.paol0b.Velia.Helper1";
pub const OBJECT_PATH: &str = "/io/github/paol0b/Velia/Helper1";
pub const ERROR_PREFIX: &str = "io.github.paol0b.Velia.Helper1.Error";
/// The interface of the hint `velia-helper --recover` sends on the system
/// bus once it removed everything: a signal
/// [`RECOVERED`] on [`OBJECT_PATH`], without arguments and without a
/// destination. The bus policy lets only root and `velia-helper` send it.
/// A daemon only reads `State` again on it.
pub const RECOVERY_INTERFACE: &str = "io.github.paol0b.Velia.Helper1.Recovery";
pub const RECOVERED: &str = "Recovered";

/// Introspection data of the `Helper1` interface: the contract itself.
pub const CONTRACT_XML: &str = include_str!("../data/io.github.paol0b.Velia.Helper1.xml");

/// The fwmark WireGuard puts on its own packets, which the kill switch lets
/// out. A copy of `velia_net::VELIA_FWMARK`, since `velia-helper` does not
/// depend on `velia-net`; a test of `velia-net` keeps the two equal.
pub const VELIA_FWMARK: u32 = 0x5645_4C41;

pub const MAX_SERVER_IPS: usize = 4;
/// The most ports in each of `ServerUdpPorts` and `ServerTcpPorts`.
pub const MAX_SERVER_PORTS: usize = 16;
pub const MAX_SPLIT_APPS: usize = 100;
pub const MAX_SPLIT_IPS: usize = 100;
/// The longest string `Apply` takes, in bytes.
pub const MAX_STRING_LEN: usize = 255;

/// Keys of the `Apply` argument and reply, and of `State`.
pub mod keys {
    /// `s`: one of [`super::KillSwitch`]. In `Apply`.
    pub const KILL_SWITCH: &str = "KillSwitch";
    /// `b`: a connection is wanted. In `Apply`.
    pub const ENGAGED: &str = "Engaged";
    /// `b`: local networks stay reachable. In `Apply`.
    pub const ALLOW_LAN: &str = "AllowLan";
    /// `b`: the tunnel carries IPv6. In `Apply`.
    pub const TUNNEL_IPV6: &str = "TunnelIpv6";
    /// `as`: addresses of the VPN server. In `Apply`.
    pub const SERVER_IPS: &str = "ServerIps";
    /// `aq`: UDP ports of the VPN server. In `Apply`.
    pub const SERVER_UDP_PORTS: &str = "ServerUdpPorts";
    /// `aq`: TCP ports of the VPN server. In `Apply`.
    pub const SERVER_TCP_PORTS: &str = "ServerTcpPorts";
    /// `s`: one of [`super::Split`]. In `Apply`.
    pub const SPLIT_MODE: &str = "SplitMode";
    /// `as`: desktop ids of the split tunneling apps. In `Apply`.
    pub const SPLIT_APPS: &str = "SplitApps";
    /// `as`: CIDRs of the split tunneling networks. In `Apply`.
    pub const SPLIT_IPS: &str = "SplitIps";
    /// `u`, optional: the interface index of the engaged tunnel, once it is
    /// up. In `Apply`.
    pub const TUNNEL_INDEX: &str = "TunnelIndex";

    /// `b`: the kill switch table is in place. In the `Apply` reply and `State`.
    pub const BLOCKING: &str = "Blocking";
    /// `b`: the IPv6 table is in place. In the `Apply` reply and `State`.
    pub const IPV6_BLOCKED: &str = "Ipv6Blocked";
    /// `b`: split tunneling is active. In the `Apply` reply and `State`.
    pub const SPLIT: &str = "Split";
    /// `b`: the API exception of the daemon is in place. In the `Apply` reply
    /// and `State`.
    pub const API_EXCEPTION: &str = "ApiException";
    /// `u`: uid of the owner of the rules in place. In `State`.
    pub const OWNER: &str = "Owner";
    /// `b`: at this boot `velia-helper --boot` failed with an advanced kill
    /// switch saved, and the boot unit's static block held the network. In
    /// the `Apply` reply and `State`, until the next boot.
    pub const BOOT_FAILED: &str = "BootFailed";
    /// `b`: with [`BOOT_FAILED`], whether the network stayed blocked: the
    /// boot unit's static block went in, or the running service's rules
    /// stayed (`false`: nft failed too, and the network was open). In the
    /// `Apply` reply and `State`, until the next boot.
    pub const BOOT_BLOCKED: &str = "BootBlocked";
}

/// polkit actions of `velia-helper`.
pub mod action {
    /// Change the system firewall for the kill switch: `Apply`, and
    /// `DisableKillSwitch` from the owner. Active local sessions only.
    pub const KILL_SWITCH: &str = "io.github.paol0b.Velia.kill-switch";
    /// Split tunneling, on top of [`KILL_SWITCH`]. Active local sessions only.
    pub const SPLIT_TUNNELING: &str = "io.github.paol0b.Velia.split-tunneling";
    /// `DisableKillSwitch` on the rules of another user: an administrator
    /// password.
    pub const DISABLE_KILL_SWITCH: &str = "io.github.paol0b.Velia.disable-kill-switch";
}

/// Errors of the `Helper1` methods. The string is a message for people;
/// clients decide on the variant.
///
///
/// [`zbus::DBusError`] is written by hand: the derive gives every variant one
/// prefix, and `InvalidArgs` carries the standard name.
#[derive(Debug)]
pub enum HelperError {
    /// `org.freedesktop.DBus.Error.InvalidArgs`: a key is missing, unknown,
    /// of the wrong type or outside its rule. Nothing changed.
    InvalidArgs(String),
    /// `io.github.paol0b.Velia.Helper1.Error.NotAuthorized`: polkit said no, or
    /// the caller could not be identified.
    NotAuthorized(String),
    /// `io.github.paol0b.Velia.Helper1.Error.NotOwner`: another user owns the
    /// rules in place.
    NotOwner(String),
    /// `io.github.paol0b.Velia.Helper1.Error.Failed`: the kernel refused a
    /// change, or another failure inside the service. Also any error name
    /// this version does not know.
    Failed(String),
    /// The service cannot be reached: it is not installed
    /// (`ServiceUnknown`), or there is no system bus. Client side only: the
    /// service never sends it.
    Unavailable(String),
}

impl zbus::DBusError for HelperError {
    fn create_reply(&self, call: &zbus::message::Header<'_>) -> zbus::Result<zbus::Message> {
        zbus::Message::error(call, self.name()).build(&self.text())
    }

    fn name(&self) -> zbus::names::ErrorName<'_> {
        zbus::names::ErrorName::from_static_str_unchecked(match self {
            HelperError::InvalidArgs(_) => "org.freedesktop.DBus.Error.InvalidArgs",
            HelperError::NotAuthorized(_) => "io.github.paol0b.Velia.Helper1.Error.NotAuthorized",
            HelperError::NotOwner(_) => "io.github.paol0b.Velia.Helper1.Error.NotOwner",
            HelperError::Failed(_) => "io.github.paol0b.Velia.Helper1.Error.Failed",
            HelperError::Unavailable(_) => "io.github.paol0b.Velia.Helper1.Error.Unavailable",
        })
    }

    fn description(&self) -> Option<&str> {
        Some(self.text())
    }
}

impl HelperError {
    fn text(&self) -> &str {
        match self {
            HelperError::InvalidArgs(text)
            | HelperError::NotAuthorized(text)
            | HelperError::NotOwner(text)
            | HelperError::Failed(text)
            | HelperError::Unavailable(text) => text,
        }
    }
}

impl std::fmt::Display for HelperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", zbus::DBusError::name(self), self.text())
    }
}

impl std::error::Error for HelperError {}

impl From<zbus::Error> for HelperError {
    /// The error of a `Helper1Proxy` call.
    fn from(error: zbus::Error) -> HelperError {
        match error {
            zbus::Error::MethodError(name, text, _) => {
                let text = text.unwrap_or_default();
                match name.as_str().strip_prefix(ERROR_PREFIX) {
                    Some(".NotAuthorized") => HelperError::NotAuthorized(text),
                    Some(".NotOwner") => HelperError::NotOwner(text),
                    Some(".Failed") => HelperError::Failed(text),
                    _ if name.as_str() == "org.freedesktop.DBus.Error.InvalidArgs" => {
                        HelperError::InvalidArgs(text)
                    }
                    _ => HelperError::Failed(format!("{name}: {text}")),
                }
            }
            zbus::Error::FDO(fdo) => match *fdo {
                zbus::fdo::Error::InvalidArgs(text) => HelperError::InvalidArgs(text),
                zbus::fdo::Error::ServiceUnknown(text) | zbus::fdo::Error::NameHasNoOwner(text) => {
                    HelperError::Unavailable(text)
                }
                other => HelperError::Failed(other.to_string()),
            },
            e @ (zbus::Error::InputOutput(_)
            | zbus::Error::Connection(..)
            | zbus::Error::Address(_)
            | zbus::Error::Handshake(_)) => HelperError::Unavailable(e.to_string()),
            other => HelperError::Failed(other.to_string()),
        }
    }
}

impl From<PolicyError> for HelperError {
    fn from(error: PolicyError) -> HelperError {
        HelperError::InvalidArgs(error.0)
    }
}

/// `Apply` refused its argument. The text names the key, never the value.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct PolicyError(pub String);

fn refuse(key: &str, why: &str) -> PolicyError {
    PolicyError(format!("{key}: {why}"))
}

/// The kill switch mode, as `velia_core::settings::KillSwitchMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KillSwitch {
    Off,
    Standard,
    Advanced,
}

impl KillSwitch {
    pub fn as_str(self) -> &'static str {
        match self {
            KillSwitch::Off => "off",
            KillSwitch::Standard => "standard",
            KillSwitch::Advanced => "advanced",
        }
    }
}

impl FromStr for KillSwitch {
    type Err = PolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "off" => Ok(KillSwitch::Off),
            "standard" => Ok(KillSwitch::Standard),
            "advanced" => Ok(KillSwitch::Advanced),
            _ => Err(refuse(keys::KILL_SWITCH, "not off, standard or advanced")),
        }
    }
}

/// The split tunneling mode, as `velia_core::settings::SplitMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Split {
    Off,
    Exclude,
    Include,
}

impl Split {
    pub fn as_str(self) -> &'static str {
        match self {
            Split::Off => "off",
            Split::Exclude => "exclude",
            Split::Include => "include",
        }
    }
}

impl FromStr for Split {
    type Err = PolicyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "off" => Ok(Split::Off),
            "exclude" => Ok(Split::Exclude),
            "include" => Ok(Split::Include),
            _ => Err(refuse(keys::SPLIT_MODE, "not off, exclude or include")),
        }
    }
}

/// A desktop id: `^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$` without `..`. The same
/// rule as `velia_core::settings::AppId`, which also strips `.desktop`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AppId(Box<str>);

/// Not a valid app id. Carries no text: the value is the user's.
#[derive(Debug, thiserror::Error)]
#[error("not a valid app id")]
pub struct InvalidAppId;

impl AppId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for AppId {
    type Err = InvalidAppId;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut bytes = s.bytes();
        let first_ok = bytes.next().is_some_and(|b| b.is_ascii_alphanumeric());
        let rest_ok = bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if first_ok && rest_ok && s.len() <= MAX_STRING_LEN && !s.contains("..") {
            Ok(AppId(s.into()))
        } else {
            Err(InvalidAppId)
        }
    }
}

impl TryFrom<String> for AppId {
    type Error = InvalidAppId;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<AppId> for String {
    fn from(id: AppId) -> String {
        id.0.into()
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An IPv4 or IPv6 network with the host bits at zero and a prefix of 1 or
/// more, written in its canonical form (`10.0.0.0/8`, `2001:db8::/32`: what
/// `Display` gives back). IPv4-mapped IPv6 networks are refused: IPv4 goes in
/// IPv4 form.
///
/// Refusing `/0` guards against mistakes, it is no guarantee: `0.0.0.0/1`
/// with `128.0.0.0/1` covers all of IPv4, and excluded networks pass the kill
/// switch. Only the owner, with the polkit actions of the kill switch
/// and split tunneling, can ask for that, and the same caller may turn the
/// kill switch off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr(IpNet);

/// Not a valid CIDR. Carries no text: the value is the user's.
#[derive(Debug, thiserror::Error)]
#[error("not a CIDR with the host bits at zero and a prefix of 1 or more")]
pub struct InvalidCidr;

impl Cidr {
    pub fn net(self) -> IpNet {
        self.0
    }
}

impl FromStr for Cidr {
    type Err = InvalidCidr;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() > MAX_STRING_LEN {
            return Err(InvalidCidr);
        }
        let net: IpNet = s.parse().map_err(|_| InvalidCidr)?;
        let ipv4_mapped = matches!(net, IpNet::V6(v6) if v6.addr().to_ipv4_mapped().is_some());
        // The text must be the network's own form: no leading zeros, no
        // upper case, no zero runs written out.
        if net.prefix_len() >= 1 && net.trunc() == net && !ipv4_mapped && net.to_string() == s {
            Ok(Cidr(net))
        } else {
            Err(InvalidCidr)
        }
    }
}

impl TryFrom<String> for Cidr {
    type Error = InvalidCidr;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Cidr> for String {
    fn from(cidr: Cidr) -> String {
        cidr.0.to_string()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Where the tunnel goes: the kill switch lets traffic out to these
/// addresses only on these ports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerEndpoint {
    pub ips: Vec<IpAddr>,
    pub udp_ports: Vec<u16>,
    pub tcp_ports: Vec<u16>,
}

/// Whether `ip` may be a VPN server address: a unicast address that leaves
/// the computer. Unspecified (and the rest of `0.0.0.0/8`), loopback,
/// multicast, broadcast, link-local, IPv4-mapped and IPv4-compatible IPv6
/// addresses are refused.
fn is_server_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.octets()[0] != 0
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            // `::/96` holds `::`, `::1` and the IPv4-compatible addresses.
            v6.segments()[..6] != [0; 6]
                && v6.to_ipv4_mapped().is_none()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
        }
    }
}

/// The argument of `Apply`: the whole wanted state.
///
/// What comes from outside the code is always checked: [`Policy::from_dict`]
/// for the bus, and `Deserialize` (for the state file) runs
/// [`Policy::validate`] and refuses unknown fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PolicyFields")]
pub struct Policy {
    pub kill_switch: KillSwitch,
    pub engaged: bool,
    pub allow_lan: bool,
    pub tunnel_ipv6: bool,
    pub server: ServerEndpoint,
    pub split_mode: Split,
    pub split_apps: Vec<AppId>,
    pub split_ips: Vec<Cidr>,
    /// The interface index of the engaged tunnel (`velia0`), once it is up.
    /// The tunnel's accept rules match this index only: `None`, no
    /// device is accepted, and a device made again later (a new index), or
    /// another user's `velia0`, matches nothing.
    pub tunnel_index: Option<u32>,
}

/// The fields of [`Policy`] as read, before [`Policy::validate`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFields {
    kill_switch: KillSwitch,
    engaged: bool,
    allow_lan: bool,
    tunnel_ipv6: bool,
    server: ServerEndpoint,
    split_mode: Split,
    split_apps: Vec<AppId>,
    split_ips: Vec<Cidr>,
    // State files of an earlier version have none.
    #[serde(default)]
    tunnel_index: Option<u32>,
}

impl TryFrom<PolicyFields> for Policy {
    type Error = PolicyError;

    fn try_from(f: PolicyFields) -> Result<Policy, PolicyError> {
        let policy = Policy {
            kill_switch: f.kill_switch,
            engaged: f.engaged,
            allow_lan: f.allow_lan,
            tunnel_ipv6: f.tunnel_ipv6,
            server: f.server,
            split_mode: f.split_mode,
            split_apps: f.split_apps,
            split_ips: f.split_ips,
            tunnel_index: f.tunnel_index,
        };
        policy.validate()?;
        Ok(policy)
    }
}

const POLICY_KEYS: [&str; 11] = [
    keys::KILL_SWITCH,
    keys::ENGAGED,
    keys::ALLOW_LAN,
    keys::TUNNEL_IPV6,
    keys::SERVER_IPS,
    keys::SERVER_UDP_PORTS,
    keys::SERVER_TCP_PORTS,
    keys::SPLIT_MODE,
    keys::SPLIT_APPS,
    keys::SPLIT_IPS,
    keys::TUNNEL_INDEX,
];

type Dict = HashMap<String, OwnedVariant>;

fn value<'d>(dict: &'d Dict, key: &str) -> Result<&'d Variant<'static>, PolicyError> {
    dict.get(key)
        .map(|v| &**v)
        .ok_or_else(|| refuse(key, "missing"))
}

fn string<'d>(dict: &'d Dict, key: &str) -> Result<&'d str, PolicyError> {
    match value(dict, key)? {
        Variant::Str(s) if s.len() <= MAX_STRING_LEN => Ok(s.as_str()),
        Variant::Str(_) => Err(refuse(key, "longer than 255 bytes")),
        _ => Err(refuse(key, "expected type s")),
    }
}

fn boolean(dict: &Dict, key: &str) -> Result<bool, PolicyError> {
    match value(dict, key)? {
        Variant::Bool(b) => Ok(*b),
        _ => Err(refuse(key, "expected type b")),
    }
}

fn strings<'d>(dict: &'d Dict, key: &str, max: usize) -> Result<Vec<&'d str>, PolicyError> {
    let wrong_type = || refuse(key, "expected type as");
    let Variant::Array(array) = value(dict, key)? else {
        return Err(wrong_type());
    };
    if *array.element_signature() != "s" {
        return Err(wrong_type());
    }
    if array.len() > max {
        return Err(refuse(key, &format!("more than {max} entries")));
    }
    array
        .inner()
        .iter()
        .map(|item| match item {
            Variant::Str(s) if s.len() <= MAX_STRING_LEN => Ok(s.as_str()),
            Variant::Str(_) => Err(refuse(key, "an entry is longer than 255 bytes")),
            _ => Err(wrong_type()),
        })
        .collect()
}

fn ports(dict: &Dict, key: &str) -> Result<Vec<u16>, PolicyError> {
    let wrong_type = || refuse(key, "expected type aq");
    let Variant::Array(array) = value(dict, key)? else {
        return Err(wrong_type());
    };
    if *array.element_signature() != "q" {
        return Err(wrong_type());
    }
    if array.len() > MAX_SERVER_PORTS {
        return Err(refuse(
            key,
            &format!("more than {MAX_SERVER_PORTS} entries"),
        ));
    }
    array
        .inner()
        .iter()
        .map(|item| match item {
            Variant::U16(port) => Ok(*port),
            _ => Err(wrong_type()),
        })
        .collect()
}

impl Policy {
    /// The argument of `Apply`, checked against every rule of the contract.
    pub fn from_dict(dict: &HashMap<String, OwnedVariant>) -> Result<Policy, PolicyError> {
        if dict.keys().any(|k| !POLICY_KEYS.contains(&k.as_str())) {
            // The key is the caller's text: it is not repeated.
            return Err(PolicyError("unknown key".to_string()));
        }
        let ips = strings(dict, keys::SERVER_IPS, MAX_SERVER_IPS)?
            .into_iter()
            .map(|s| match s.parse::<IpAddr>() {
                // The text must be the address's own form, as for `Cidr`.
                Ok(ip) if ip.to_string() == s => Ok(ip),
                _ => Err(refuse(
                    keys::SERVER_IPS,
                    "not an IP address in canonical form",
                )),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let split_apps = strings(dict, keys::SPLIT_APPS, MAX_SPLIT_APPS)?
            .into_iter()
            .map(|s| {
                s.parse()
                    .map_err(|e: InvalidAppId| refuse(keys::SPLIT_APPS, &e.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let split_ips = strings(dict, keys::SPLIT_IPS, MAX_SPLIT_IPS)?
            .into_iter()
            .map(|s| {
                s.parse()
                    .map_err(|e: InvalidCidr| refuse(keys::SPLIT_IPS, &e.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let policy = Policy {
            kill_switch: string(dict, keys::KILL_SWITCH)?.parse()?,
            engaged: boolean(dict, keys::ENGAGED)?,
            allow_lan: boolean(dict, keys::ALLOW_LAN)?,
            tunnel_ipv6: boolean(dict, keys::TUNNEL_IPV6)?,
            server: ServerEndpoint {
                ips,
                udp_ports: ports(dict, keys::SERVER_UDP_PORTS)?,
                tcp_ports: ports(dict, keys::SERVER_TCP_PORTS)?,
            },
            split_mode: string(dict, keys::SPLIT_MODE)?.parse()?,
            split_apps,
            split_ips,
            tunnel_index: match dict.get(keys::TUNNEL_INDEX).map(|v| &**v) {
                None => None,
                Some(Variant::U32(index)) => Some(*index),
                Some(_) => return Err(refuse(keys::TUNNEL_INDEX, "expected type u")),
            },
        };
        policy.validate()?;
        Ok(policy)
    }

    /// The rules that span fields or limit the lists. [`Self::from_dict`]
    /// applies them; a `Policy` read from elsewhere, such as a state file,
    /// goes through them too.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let server = &self.server;
        if server.ips.len() > MAX_SERVER_IPS {
            return Err(refuse(
                keys::SERVER_IPS,
                &format!("more than {MAX_SERVER_IPS} entries"),
            ));
        }
        if !server.ips.iter().all(|ip| is_server_address(*ip)) {
            return Err(refuse(keys::SERVER_IPS, "not a unicast address"));
        }
        if !self.engaged && !server.ips.is_empty() {
            return Err(refuse(keys::SERVER_IPS, "not empty while not engaged"));
        }
        for (key, list) in [
            (keys::SERVER_UDP_PORTS, &server.udp_ports),
            (keys::SERVER_TCP_PORTS, &server.tcp_ports),
        ] {
            if list.len() > MAX_SERVER_PORTS {
                return Err(refuse(
                    key,
                    &format!("more than {MAX_SERVER_PORTS} entries"),
                ));
            }
            if list.contains(&0) {
                return Err(refuse(key, "port 0"));
            }
        }
        if !server.ips.is_empty() && server.udp_ports.is_empty() && server.tcp_ports.is_empty() {
            return Err(refuse(
                keys::SERVER_IPS,
                "no port in ServerUdpPorts or ServerTcpPorts",
            ));
        }
        if self.split_apps.len() > MAX_SPLIT_APPS {
            return Err(refuse(
                keys::SPLIT_APPS,
                &format!("more than {MAX_SPLIT_APPS} entries"),
            ));
        }
        if self.split_ips.len() > MAX_SPLIT_IPS {
            return Err(refuse(
                keys::SPLIT_IPS,
                &format!("more than {MAX_SPLIT_IPS} entries"),
            ));
        }
        match self.tunnel_index {
            Some(0) => return Err(refuse(keys::TUNNEL_INDEX, "0 is no interface")),
            Some(_) if !self.engaged => {
                return Err(refuse(keys::TUNNEL_INDEX, "present while not engaged"));
            }
            _ => {}
        }
        Ok(())
    }

    /// The argument of `Apply` for [`Helper1Proxy::apply`].
    pub fn to_dict(&self) -> HashMap<&'static str, Variant<'static>> {
        let texts = |items: Vec<String>| Variant::from(items);
        let mut dict = HashMap::from([
            (keys::KILL_SWITCH, Variant::from(self.kill_switch.as_str())),
            (keys::ENGAGED, Variant::from(self.engaged)),
            (keys::ALLOW_LAN, Variant::from(self.allow_lan)),
            (keys::TUNNEL_IPV6, Variant::from(self.tunnel_ipv6)),
            (
                keys::SERVER_IPS,
                texts(self.server.ips.iter().map(IpAddr::to_string).collect()),
            ),
            (
                keys::SERVER_UDP_PORTS,
                Variant::from(self.server.udp_ports.clone()),
            ),
            (
                keys::SERVER_TCP_PORTS,
                Variant::from(self.server.tcp_ports.clone()),
            ),
            (keys::SPLIT_MODE, Variant::from(self.split_mode.as_str())),
            (
                keys::SPLIT_APPS,
                texts(self.split_apps.iter().map(AppId::to_string).collect()),
            ),
            (
                keys::SPLIT_IPS,
                texts(self.split_ips.iter().map(Cidr::to_string).collect()),
            ),
        ]);
        if let Some(index) = self.tunnel_index {
            dict.insert(keys::TUNNEL_INDEX, Variant::from(index));
        }
        dict
    }

    /// Nothing of Velia in the kernel.
    pub fn off() -> Policy {
        Policy {
            kill_switch: KillSwitch::Off,
            engaged: false,
            allow_lan: true,
            tunnel_ipv6: false,
            server: ServerEndpoint::default(),
            split_mode: Split::Off,
            split_apps: Vec::new(),
            split_ips: Vec::new(),
            tunnel_index: None,
        }
    }

    /// The kill switch table blocks: always with `advanced`, while engaged
    /// with `standard`.
    pub fn wants_tables(&self) -> bool {
        match self.kill_switch {
            KillSwitch::Advanced => true,
            KillSwitch::Standard => self.engaged,
            KillSwitch::Off => false,
        }
    }

    /// Without the kill switch, IPv6 outside a tunnel that does not carry it
    /// is blocked by its own table.
    pub fn wants_ipv6_table(&self) -> bool {
        !self.wants_tables() && self.engaged && !self.tunnel_ipv6
    }

    /// Split tunneling applies only while engaged.
    pub fn wants_split(&self) -> bool {
        self.engaged && self.split_mode != Split::Off
    }
}

/// The argument of `Apply` as the service reads it off the bus. Reading
/// refuses a key that comes twice, which a map would silently collapse, and
/// a key this version does not know, before its value is read. The service
/// method takes this type, then [`ApplyArg::into_policy`] checks the rest.
#[derive(Debug)]
pub struct ApplyArg(HashMap<String, OwnedVariant>);

impl ApplyArg {
    /// The entries as read: each known key at most once.
    pub fn dict(&self) -> &HashMap<String, OwnedVariant> {
        &self.0
    }

    pub fn into_policy(self) -> Result<Policy, PolicyError> {
        Policy::from_dict(&self.0)
    }
}

impl zbus::Type for ApplyArg {
    const SIGNATURE: &'static zbus::Signature = <Dict as zbus::Type>::SIGNATURE;
}

impl<'de> Deserialize<'de> for ApplyArg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries;

        impl<'de> serde::de::Visitor<'de> for Entries {
            type Value = ApplyArg;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an a{sv} dictionary")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<ApplyArg, A::Error> {
                use serde::de::Error;

                let mut dict = Dict::with_capacity(POLICY_KEYS.len());
                // Borrowed from the message: an unknown key is refused
                // without a copy.
                while let Some(key) = map.next_key::<&str>()? {
                    // The key is the caller's text: it is not repeated.
                    if !POLICY_KEYS.contains(&key) {
                        return Err(A::Error::custom("unknown key"));
                    }
                    if dict.contains_key(key) {
                        return Err(A::Error::custom(format!("{key}: duplicate key")));
                    }
                    let value = map.next_value_seed(ValueSeed {
                        key,
                        wire: Wire::of(key),
                    })?;
                    dict.insert(key.to_owned(), value);
                }
                Ok(ApplyArg(dict))
            }
        }

        deserializer.deserialize_map(Entries)
    }
}

/// What the value of a known `Apply` key must be on the wire. Each value is
/// read as this type and within its limit, never as a generic variant: a
/// generic read builds one variant per element, so that every caller could
/// make the service hold many times the bus's message size before polkit
/// is asked.
#[derive(Clone, Copy)]
enum Wire {
    /// `s`, at most [`MAX_STRING_LEN`] bytes.
    Str,
    /// `b`.
    Bool,
    /// `as`, at most this many entries of at most [`MAX_STRING_LEN`] bytes.
    Strings(usize),
    /// `aq`, at most [`MAX_SERVER_PORTS`] entries.
    Ports,
    /// `u`.
    U32,
}

impl Wire {
    /// The wire type of `key`, one of [`POLICY_KEYS`].
    fn of(key: &str) -> Wire {
        match key {
            keys::ENGAGED | keys::ALLOW_LAN | keys::TUNNEL_IPV6 => Wire::Bool,
            keys::SERVER_IPS => Wire::Strings(MAX_SERVER_IPS),
            keys::SPLIT_APPS => Wire::Strings(MAX_SPLIT_APPS),
            keys::SPLIT_IPS => Wire::Strings(MAX_SPLIT_IPS),
            keys::SERVER_UDP_PORTS | keys::SERVER_TCP_PORTS => Wire::Ports,
            keys::TUNNEL_INDEX => Wire::U32,
            _ => Wire::Str,
        }
    }

    fn signature(self) -> &'static str {
        match self {
            Wire::Str => "s",
            Wire::Bool => "b",
            Wire::Strings(_) => "as",
            Wire::Ports => "aq",
            Wire::U32 => "u",
        }
    }
}

/// The variant of one `Apply` key: its signature first, then its value.
struct ValueSeed<'k> {
    key: &'k str,
    wire: Wire,
}

impl<'de> serde::de::DeserializeSeed<'de> for ValueSeed<'_> {
    type Value = OwnedVariant;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<OwnedVariant, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> serde::de::Visitor<'de> for ValueSeed<'_> {
    type Value = OwnedVariant;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a variant of type {}", self.wire.signature())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<OwnedVariant, A::Error> {
        use serde::de::Error;

        let key = self.key;
        let wrong_type =
            || A::Error::custom(format!("{key}: expected type {}", self.wire.signature()));
        let signature: &str = seq.next_element()?.ok_or_else(wrong_type)?;
        if signature != self.wire.signature() {
            return Err(wrong_type());
        }
        let variant = seq
            .next_element_seed(TypedSeed {
                key,
                wire: self.wire,
            })?
            .ok_or_else(wrong_type)?;
        variant.try_into_owned().map_err(A::Error::custom)
    }
}

/// The value of one `Apply` key, of the type its signature named.
struct TypedSeed<'k> {
    key: &'k str,
    wire: Wire,
}

impl<'de> serde::de::DeserializeSeed<'de> for TypedSeed<'_> {
    type Value = Variant<'static>;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Variant<'static>, D::Error> {
        use serde::de::Error;

        let key = self.key;
        let long = |what: &str| D::Error::custom(format!("{key}: {what} longer than 255 bytes"));
        match self.wire {
            Wire::Bool => bool::deserialize(d).map(Variant::from),
            Wire::U32 => u32::deserialize(d).map(Variant::from),
            Wire::Str => {
                let s = <&str>::deserialize(d)?;
                if s.len() > MAX_STRING_LEN {
                    return Err(long("a string"));
                }
                Ok(Variant::from(s.to_owned()))
            }
            Wire::Strings(max) => d
                .deserialize_seq(Bounded::<&str> {
                    key,
                    max,
                    _item: std::marker::PhantomData,
                })
                .and_then(|items| {
                    if items.iter().any(|s| s.len() > MAX_STRING_LEN) {
                        return Err(long("an entry is"));
                    }
                    Ok(Variant::from(
                        items.into_iter().map(str::to_owned).collect::<Vec<_>>(),
                    ))
                }),
            Wire::Ports => d
                .deserialize_seq(Bounded::<u16> {
                    key,
                    max: MAX_SERVER_PORTS,
                    _item: std::marker::PhantomData,
                })
                .map(Variant::from),
        }
    }
}

/// An array of at most `max` items, refused at the first one past it.
struct Bounded<'k, T> {
    key: &'k str,
    max: usize,
    _item: std::marker::PhantomData<T>,
}

impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Bounded<'_, T> {
    type Value = Vec<T>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "an array of at most {} entries", self.max)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            if items.len() == self.max {
                return Err(serde::de::Error::custom(format!(
                    "{}: more than {} entries",
                    self.key, self.max
                )));
            }
            items.push(item);
        }
        Ok(items)
    }
}

/// Client side of `Helper1`. The meaning of every member is in the module
/// documentation; [`HelperError::from`] reads the error of a call.
#[zbus::proxy(
    interface = "io.github.paol0b.Velia.Helper1",
    default_service = "io.github.paol0b.Velia.Helper1",
    default_path = "/io/github/paol0b/Velia/Helper1"
)]
pub trait Helper1 {
    /// `policy` is [`Policy::to_dict`]; the reply holds the keys of
    /// [`keys::BLOCKING`], [`keys::IPV6_BLOCKED`], [`keys::SPLIT`] and
    /// [`keys::API_EXCEPTION`].
    fn apply(
        &self,
        policy: HashMap<&str, Variant<'_>>,
    ) -> zbus::Result<HashMap<String, OwnedVariant>>;

    fn disable_kill_switch(&self) -> zbus::Result<()>;

    #[zbus(property)]
    fn version(&self) -> zbus::Result<String>;

    /// The keys of the `Apply` reply, plus [`keys::OWNER`].
    #[zbus(property)]
    fn state(&self) -> zbus::Result<HashMap<String, OwnedVariant>>;
}
