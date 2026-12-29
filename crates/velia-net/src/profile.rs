use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddrV4};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zbus::{OwnedVariant, Variant};
use zeroize::Zeroizing;

use crate::stealth::StealthProfile;

pub const TUNNEL_INTERFACE: &str = "velia0";
pub const CONNECTION_ID_PREFIX: &str = "Velia ";
pub const VELIA_FWMARK: u32 = 0x5645_4C41;
pub const DNS_PRIORITY: i32 = -1500;
/// The `user.data` key that holds `WireGuardProfile::certificate_expires`, as
/// decimal text. NetworkManager takes keys of ASCII letters, digits, `-`, `_`
/// and `.`, with a dot inside.
pub(crate) const CERTIFICATE_EXPIRES_KEY: &str = "velia.certificate-expires";

/// The service name of Proton's `protun` NetworkManager VPN plugin.
pub const PROTUN_SERVICE: &str = "org.freedesktop.NetworkManager.protun";

pub const IPV4_ADDRESS: &str = "10.2.0.2";
const IPV4_DNS: [u8; 4] = [10, 2, 0, 1];
pub const IPV6_ADDRESS: &str = "2a07:b944::2:2";
const IPV6_DNS: &str = "2a07:b944::2:1";
/// Velia's routing table for IPv6 packets from the tunnel's address: one
/// route, `::/0 dev velia0`, set up and removed by NetworkManager with the
/// profile.
const IPV6_SOURCE_TABLE: u32 = 0x5645_4C36;
/// Priority of the rule `from 2a07:b944::2:2 lookup IPV6_SOURCE_TABLE`. It
/// must sort before the `suppress_prefixlength 0` rule on main that both
/// NetworkManager's WireGuard and the `protun` plugin add (observed from
/// 30766 up), and before the split rules of `velia-helper` (30500).
/// A workaround for what was seen on kernel 7.2 (Fedora 45), not a promise
/// of the kernel: firewalld's reverse path check (`IPv6_rpfilter=strict`,
/// `fib saddr . mark . iif check missing drop`) found main's default route
/// on the physical interface for the reply's source, so every IPv6 reply on
/// `velia0` was dropped; the `suppress_prefixlength` rule did not apply on
/// that lookup (our reading of the source: `fib6_rule_suppress` reads
/// `res->rt6`, which that path does not set). The lookup carries the
/// tunnel's address as source, so this rule answers it with `velia0` first.
const IPV6_SOURCE_RULE_PRIORITY: u32 = 30499;
/// `AF_INET6`, the `family` of a NetworkManager routing rule.
const AF_INET6: i32 = 10;

pub struct WireGuardProfile {
    pub server_name: String,
    /// Base64 X25519 private key.
    pub private_key: Zeroizing<String>,
    pub peer_public_key: [u8; 32],
    pub endpoint: SocketAddrV4,
    pub ipv6: bool,
    /// Custom DNS servers. Empty means the Proton DNS: `10.2.0.1`, and
    /// `2a07:b944::2:1` with IPv6.
    pub dns: Vec<IpAddr>,
    /// Login name for `connection.permissions`.
    pub owner: String,
    /// When the certificate of the key expires, Unix time in seconds. Kept
    /// in the connection, so that a restarted daemon learns it again.
    pub certificate_expires: u64,
}

impl WireGuardProfile {
    pub fn connection_id(&self) -> String {
        format!("{CONNECTION_ID_PREFIX}{}", self.server_name)
    }
}

impl fmt::Debug for WireGuardProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardProfile")
            .field("server_name", &self.server_name)
            .field("private_key", &"[REDACTED]")
            .field("peer_public_key", &self.peer_public_key)
            .field("endpoint", &self.endpoint)
            .field("ipv6", &self.ipv6)
            .field("dns", &self.dns)
            .field("owner", &self.owner)
            .field("certificate_expires", &self.certificate_expires)
            .finish()
    }
}

/// What `up` takes: a profile for either transport.
#[derive(Debug)]
pub enum TunnelProfile {
    WireGuard(WireGuardProfile),
    Stealth(StealthProfile),
}

impl TunnelProfile {
    pub fn connection_id(&self) -> String {
        match self {
            Self::WireGuard(p) => p.connection_id(),
            Self::Stealth(p) => p.connection_id(),
        }
    }

    /// `wireguard` or `stealth`.
    pub fn protocol(&self) -> &'static str {
        match self {
            Self::WireGuard(_) => "wireguard",
            Self::Stealth(_) => "stealth",
        }
    }
}

pub(crate) type Section = HashMap<String, OwnedVariant>;

/// NetworkManager connection settings (`a{sa{sv}}`). Holds the private key.
pub struct ConnectionSettings(pub(crate) HashMap<String, Section>);

impl ConnectionSettings {
    pub fn as_dict(&self) -> &HashMap<String, HashMap<String, OwnedVariant>> {
        &self.0
    }
}

impl fmt::Debug for ConnectionSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

pub(crate) fn owned<'a>(value: impl Into<Variant<'a>>) -> OwnedVariant {
    OwnedVariant::try_from(value.into()).expect("settings values carry no file descriptors")
}

pub(crate) fn section<const N: usize>(entries: [(&str, OwnedVariant); N]) -> Section {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

pub(crate) fn address_data(address: &str, prefix: u32) -> OwnedVariant {
    let entry: HashMap<String, Variant<'_>> = HashMap::from([
        ("address".to_owned(), Variant::from(address)),
        ("prefix".to_owned(), Variant::from(prefix)),
    ]);
    owned(vec![entry])
}

/// The `ipv4` and `ipv6` sections of a tunnel. DNS is decided per address
/// family, as Python does (`protun.py:_configure_dns`): custom IPv4 servers
/// replace only Proton's IPv4 resolver, and with IPv6 on and no custom IPv6
/// server Proton's IPv6 resolver stays. Custom IPv6 servers with IPv6 off
/// are dropped, with a warning in the log. With `ext_gw`, both sections
/// carry `auto-route-ext-gw` false, as the `protun` plugin wants.
pub(crate) fn ip_sections(dns: &[IpAddr], ipv6: bool, ext_gw: bool) -> (Section, Section) {
    let mut v4: Vec<u32> = dns
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(ip) => Some(u32::from_ne_bytes(ip.octets())),
            IpAddr::V6(_) => None,
        })
        .collect();
    if v4.is_empty() {
        v4.push(u32::from_ne_bytes(IPV4_DNS));
    }
    let mut ipv4 = section([
        ("method", owned("manual")),
        ("address-data", address_data(IPV4_ADDRESS, 32)),
        ("dns", owned(v4)),
        ("dns-search", owned(vec!["~".to_owned()])),
        ("dns-priority", owned(DNS_PRIORITY)),
        ("ignore-auto-dns", owned(true)),
    ]);
    if ext_gw {
        ipv4.insert("auto-route-ext-gw".to_owned(), owned(0i32));
    }

    if !ipv6 && dns.iter().any(IpAddr::is_ipv6) {
        tracing::warn!("custom IPv6 DNS servers are ignored: the tunnel has no IPv6");
    }
    let ipv6 = if ipv6 {
        let mut v6: Vec<Vec<u8>> = dns
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V6(ip) => Some(ip.octets().to_vec()),
                IpAddr::V4(_) => None,
            })
            .collect();
        if v6.is_empty() {
            let default: Ipv6Addr = IPV6_DNS.parse().expect("constant address");
            v6.push(default.octets().to_vec());
        }
        let mut section = section([
            ("method", owned("manual")),
            ("address-data", address_data(IPV6_ADDRESS, 128)),
            ("dns", owned(v6)),
            ("dns-search", owned(vec!["~".to_owned()])),
            ("dns-priority", owned(DNS_PRIORITY)),
            ("ignore-auto-dns", owned(true)),
            ("route-data", ipv6_source_route()),
            ("routing-rules", ipv6_source_rule()),
        ]);
        if ext_gw {
            section.insert("auto-route-ext-gw".to_owned(), owned(0i32));
        }
        section
    } else {
        section([("method", owned("disabled"))])
    };
    (ipv4, ipv6)
}

/// `::/0` on the tunnel's interface, in `IPV6_SOURCE_TABLE`.
fn ipv6_source_route() -> OwnedVariant {
    let route: HashMap<String, Variant<'_>> = HashMap::from([
        ("dest".to_owned(), Variant::from("::")),
        ("prefix".to_owned(), Variant::from(0u32)),
        ("table".to_owned(), Variant::from(IPV6_SOURCE_TABLE)),
    ]);
    owned(vec![route])
}

/// `priority IPV6_SOURCE_RULE_PRIORITY from 2a07:b944::2:2 lookup
/// IPV6_SOURCE_TABLE`.
fn ipv6_source_rule() -> OwnedVariant {
    let rule: HashMap<String, Variant<'_>> = HashMap::from([
        ("family".to_owned(), Variant::from(AF_INET6)),
        (
            "priority".to_owned(),
            Variant::from(IPV6_SOURCE_RULE_PRIORITY),
        ),
        ("from".to_owned(), Variant::from(IPV6_ADDRESS)),
        ("from-len".to_owned(), Variant::from(128u8)),
        ("table".to_owned(), Variant::from(IPV6_SOURCE_TABLE)),
    ]);
    owned(vec![rule])
}

/// Not a secret: it lets a restarted daemon take the tunnel down when the
/// certificate expires.
pub(crate) fn user_section(certificate_expires: u64) -> Section {
    section([(
        "data",
        owned(HashMap::from([(
            CERTIFICATE_EXPIRES_KEY.to_owned(),
            certificate_expires.to_string(),
        )])),
    )])
}

pub fn connection_settings(profile: &WireGuardProfile) -> ConnectionSettings {
    let connection = section([
        ("type", owned("wireguard")),
        ("id", owned(profile.connection_id())),
        ("interface-name", owned(TUNNEL_INTERFACE)),
        ("autoconnect", owned(false)),
        (
            "permissions",
            owned(vec![format!("user:{}", profile.owner)]),
        ),
    ]);

    let (ipv4, ipv6) = ip_sections(&profile.dns, profile.ipv6, false);

    let mut allowed_ips = vec!["0.0.0.0/0".to_owned()];
    if profile.ipv6 {
        allowed_ips.push("::/0".to_owned());
    }
    let peer: HashMap<String, Variant<'_>> = HashMap::from([
        (
            "public-key".to_owned(),
            Variant::from(STANDARD.encode(profile.peer_public_key)),
        ),
        (
            "endpoint".to_owned(),
            Variant::from(profile.endpoint.to_string()),
        ),
        ("allowed-ips".to_owned(), Variant::from(allowed_ips)),
    ]);
    let wireguard = section([
        ("private-key", owned(profile.private_key.as_str())),
        ("private-key-flags", owned(0u32)),
        ("fwmark", owned(VELIA_FWMARK)),
        ("peers", owned(vec![peer])),
    ]);

    let user = user_section(profile.certificate_expires);

    ConnectionSettings(HashMap::from([
        ("connection".to_owned(), connection),
        ("ipv4".to_owned(), ipv4),
        ("ipv6".to_owned(), ipv6),
        ("wireguard".to_owned(), wireguard),
        ("user".to_owned(), user),
    ]))
}

/// True only for a connection Velia owns: id with the Velia prefix, interface
/// `velia0`, and type `wireguard` without a VPN service, or type `vpn` with
/// the `protun` service.
pub fn is_velia_connection(
    id: &str,
    conn_type: &str,
    interface: Option<&str>,
    vpn_service: Option<&str>,
) -> bool {
    id.starts_with(CONNECTION_ID_PREFIX)
        && interface == Some(TUNNEL_INTERFACE)
        && match (conn_type, vpn_service) {
            ("wireguard", None) => true,
            ("vpn", Some(service)) => service == PROTUN_SERVICE,
            _ => false,
        }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const KEY: &str = "cHJpdmF0ZS1rZXktZm9yLXRlc3RzLW9ubHktMzItYnl0ZQ==";

    fn profile(ipv6: bool) -> WireGuardProfile {
        WireGuardProfile {
            server_name: "CH#1".into(),
            private_key: Zeroizing::new(KEY.into()),
            peer_public_key: [7; 32],
            endpoint: "198.18.77.2:51820".parse().unwrap(),
            ipv6,
            dns: vec![],
            owner: "velia".into(),
            certificate_expires: 1_800_000_000,
        }
    }

    pub(crate) fn get(s: &ConnectionSettings, sec: &str, key: &str) -> Option<OwnedVariant> {
        s.as_dict()
            .get(sec)?
            .get(key)
            .map(|v| v.try_clone().unwrap())
    }
    pub(crate) fn strings(v: OwnedVariant) -> Vec<String> {
        Vec::<String>::try_from(v).unwrap()
    }
    pub(crate) fn string(v: OwnedVariant) -> String {
        String::try_from(v).unwrap()
    }
    pub(crate) fn dicts(v: OwnedVariant) -> Vec<HashMap<String, OwnedVariant>> {
        Vec::<HashMap<String, OwnedVariant>>::try_from(v).unwrap()
    }
    pub(crate) fn s(s: &ConnectionSettings, sec: &str, key: &str) -> String {
        string(get(s, sec, key).unwrap())
    }

    #[test]
    fn settings_follow_spec_4_5() {
        let st = connection_settings(&profile(false));
        assert_eq!(s(&st, "connection", "type"), "wireguard");
        assert_eq!(s(&st, "connection", "id"), "Velia CH#1");
        assert_eq!(s(&st, "connection", "interface-name"), "velia0");
        assert!(!bool::try_from(get(&st, "connection", "autoconnect").unwrap()).unwrap());
        assert_eq!(
            strings(get(&st, "connection", "permissions").unwrap()),
            ["user:velia"]
        );

        assert_eq!(s(&st, "ipv4", "method"), "manual");
        let addr = dicts(get(&st, "ipv4", "address-data").unwrap());
        assert_eq!(addr.len(), 1);
        assert_eq!(string(addr[0]["address"].try_clone().unwrap()), "10.2.0.2");
        assert_eq!(
            u32::try_from(addr[0]["prefix"].try_clone().unwrap()).unwrap(),
            32
        );
        assert_eq!(
            Vec::<u32>::try_from(get(&st, "ipv4", "dns").unwrap()).unwrap(),
            [u32::from_ne_bytes([10, 2, 0, 1])]
        );
        assert_eq!(strings(get(&st, "ipv4", "dns-search").unwrap()), ["~"]);
        assert_eq!(
            i32::try_from(get(&st, "ipv4", "dns-priority").unwrap()).unwrap(),
            -1500
        );
        assert!(bool::try_from(get(&st, "ipv4", "ignore-auto-dns").unwrap()).unwrap());

        assert_eq!(s(&st, "ipv6", "method"), "disabled");

        assert_eq!(s(&st, "wireguard", "private-key"), KEY);
        assert_eq!(
            u32::try_from(get(&st, "wireguard", "private-key-flags").unwrap()).unwrap(),
            0
        );
        assert_eq!(
            u32::try_from(get(&st, "wireguard", "fwmark").unwrap()).unwrap(),
            VELIA_FWMARK
        );
        let peers = dicts(get(&st, "wireguard", "peers").unwrap());
        assert_eq!(peers.len(), 1);
        assert_eq!(
            string(peers[0]["public-key"].try_clone().unwrap()),
            STANDARD.encode([7u8; 32])
        );
        assert_eq!(
            string(peers[0]["endpoint"].try_clone().unwrap()),
            "198.18.77.2:51820"
        );
        assert_eq!(
            strings(peers[0]["allowed-ips"].try_clone().unwrap()),
            ["0.0.0.0/0"]
        );
        assert!(get(&st, "wireguard", "mtu").is_none());
        assert!(!peers[0].contains_key("persistent-keepalive"));
        assert!(get(&st, "wireguard", "persistent-keepalive").is_none());

        assert_eq!(
            HashMap::<String, String>::try_from(get(&st, "user", "data").unwrap()).unwrap(),
            HashMap::from([(
                "velia.certificate-expires".to_owned(),
                "1800000000".to_owned()
            )])
        );
    }

    #[test]
    fn ipv6_server_gets_spec_ipv6_values() {
        let st = connection_settings(&profile(true));
        assert_eq!(s(&st, "ipv6", "method"), "manual");
        let addr = dicts(get(&st, "ipv6", "address-data").unwrap());
        assert_eq!(
            string(addr[0]["address"].try_clone().unwrap()),
            "2a07:b944::2:2"
        );
        assert_eq!(
            u32::try_from(addr[0]["prefix"].try_clone().unwrap()).unwrap(),
            128
        );
        let dns: std::net::Ipv6Addr = "2a07:b944::2:1".parse().unwrap();
        assert_eq!(
            Vec::<Vec<u8>>::try_from(get(&st, "ipv6", "dns").unwrap()).unwrap(),
            [dns.octets().to_vec()]
        );
        assert_eq!(strings(get(&st, "ipv6", "dns-search").unwrap()), ["~"]);
        assert_eq!(
            i32::try_from(get(&st, "ipv6", "dns-priority").unwrap()).unwrap(),
            -1500
        );
        assert!(bool::try_from(get(&st, "ipv6", "ignore-auto-dns").unwrap()).unwrap());
        let peers = dicts(get(&st, "wireguard", "peers").unwrap());
        assert_eq!(
            strings(peers[0]["allowed-ips"].try_clone().unwrap()),
            ["0.0.0.0/0", "::/0"]
        );
    }

    #[test]
    fn ipv6_tunnel_source_has_its_own_table_for_both_transports() {
        for st in [
            connection_settings(&profile(true)),
            crate::stealth::stealth_settings(&crate::stealth::tests::profile(true)),
        ] {
            let routes = dicts(get(&st, "ipv6", "route-data").unwrap());
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0].len(), 3);
            assert_eq!(string(routes[0]["dest"].try_clone().unwrap()), "::");
            assert_eq!(
                u32::try_from(routes[0]["prefix"].try_clone().unwrap()).unwrap(),
                0
            );
            assert_eq!(
                u32::try_from(routes[0]["table"].try_clone().unwrap()).unwrap(),
                0x5645_4C36
            );

            let rules = dicts(get(&st, "ipv6", "routing-rules").unwrap());
            assert_eq!(rules.len(), 1);
            let rule = &rules[0];
            assert_eq!(rule.len(), 5);
            assert_eq!(
                i32::try_from(rule["family"].try_clone().unwrap()).unwrap(),
                10
            );
            assert_eq!(
                u32::try_from(rule["priority"].try_clone().unwrap()).unwrap(),
                30499
            );
            assert_eq!(string(rule["from"].try_clone().unwrap()), "2a07:b944::2:2");
            assert_eq!(
                u8::try_from(rule["from-len"].try_clone().unwrap()).unwrap(),
                128
            );
            assert_eq!(
                u32::try_from(rule["table"].try_clone().unwrap()).unwrap(),
                0x5645_4C36
            );
            // IPv4 replies are not touched by the workaround.
            assert!(get(&st, "ipv4", "route-data").is_none());
            assert!(get(&st, "ipv4", "routing-rules").is_none());
        }
        // Sorts before velia-helper's split rules and NetworkManager's tunnel rules.
        const { assert!(IPV6_SOURCE_RULE_PRIORITY < 30500) };
        // Not the tunnel table NetworkManager names after the fwmark.
        const { assert!(IPV6_SOURCE_TABLE != VELIA_FWMARK) };
    }

    #[test]
    fn ipv6_off_has_no_source_rule() {
        for st in [
            connection_settings(&profile(false)),
            crate::stealth::stealth_settings(&crate::stealth::tests::profile(false)),
        ] {
            assert!(get(&st, "ipv6", "route-data").is_none());
            assert!(get(&st, "ipv6", "routing-rules").is_none());
        }
    }

    #[test]
    fn debug_hides_private_key() {
        let p = profile(false);
        assert!(!format!("{p:?}").contains(KEY));
        assert!(!format!("{:?}", connection_settings(&p)).contains(KEY));
    }

    #[test]
    fn only_velia_connections_match() {
        assert!(is_velia_connection(
            "Velia CH#1",
            "wireguard",
            Some("velia0"),
            None
        ));
        assert!(is_velia_connection(
            "Velia CH#1",
            "vpn",
            Some("velia0"),
            Some(PROTUN_SERVICE)
        ));
        assert!(!is_velia_connection(
            "Velia CH#1",
            "vpn",
            Some("velia0"),
            Some("org.freedesktop.NetworkManager.openvpn")
        ));
        assert!(!is_velia_connection(
            "Velia CH#1",
            "vpn",
            Some("velia0"),
            None
        ));
        assert!(!is_velia_connection(
            "Velia CH#1",
            "wireguard",
            Some("velia0"),
            Some(PROTUN_SERVICE)
        ));
        assert!(!is_velia_connection(
            "ProtonVPN",
            "wireguard",
            Some("ProtonVPN"),
            None
        ));
        assert!(!is_velia_connection(
            "Velia home",
            "wireguard",
            Some("wg0"),
            None
        ));
        assert!(!is_velia_connection("Velia CH#1", "wireguard", None, None));
    }

    #[test]
    fn custom_dns_replaces_proton_dns() {
        use std::net::{IpAddr, Ipv6Addr};
        let v4: IpAddr = "1.1.1.1".parse().unwrap();
        let v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let v6_octets = v6
            .to_string()
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets()
            .to_vec();
        for ipv6 in [false, true] {
            let mut wg = profile(ipv6);
            wg.dns = vec![v4, v6];
            let mut stealth = crate::stealth::tests::profile(ipv6);
            stealth.dns = vec![v4, v6];
            for st in [connection_settings(&wg), crate::stealth_settings(&stealth)] {
                assert_eq!(
                    Vec::<u32>::try_from(get(&st, "ipv4", "dns").unwrap()).unwrap(),
                    [u32::from_ne_bytes([1, 1, 1, 1])]
                );
                if ipv6 {
                    assert_eq!(
                        Vec::<Vec<u8>>::try_from(get(&st, "ipv6", "dns").unwrap()).unwrap(),
                        std::slice::from_ref(&v6_octets)
                    );
                } else {
                    assert_eq!(s(&st, "ipv6", "method"), "disabled");
                    assert!(get(&st, "ipv6", "dns").is_none());
                }
            }
        }
    }

    #[test]
    fn custom_dns_falls_back_per_family() {
        let v4: IpAddr = "1.1.1.1".parse().unwrap();
        let v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let proton_v6 = "2a07:b944::2:1"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets()
            .to_vec();
        let proton_v4 = u32::from_ne_bytes([10, 2, 0, 1]);
        let v6_octets = match v6 {
            IpAddr::V6(ip) => ip.octets().to_vec(),
            IpAddr::V4(_) => unreachable!(),
        };
        let dns4 = |st: &ConnectionSettings| {
            Vec::<u32>::try_from(get(st, "ipv4", "dns").unwrap()).unwrap()
        };
        let dns6 = |st: &ConnectionSettings| {
            Vec::<Vec<u8>>::try_from(get(st, "ipv6", "dns").unwrap()).unwrap()
        };

        // Custom IPv4 only, IPv6 on: Proton's IPv6 resolver stays.
        let mut wg = profile(true);
        wg.dns = vec![v4];
        let st = connection_settings(&wg);
        assert_eq!(dns4(&st), [u32::from_ne_bytes([1, 1, 1, 1])]);
        assert_eq!(dns6(&st), [proton_v6]);

        // Custom IPv6 only, IPv6 on: Proton's IPv4 resolver stays.
        wg.dns = vec![v6];
        let st = connection_settings(&wg);
        assert_eq!(dns4(&st), [proton_v4]);
        assert_eq!(dns6(&st), [v6_octets]);

        // Custom IPv6 only, IPv6 off: dropped.
        let mut wg = profile(false);
        wg.dns = vec![v6];
        let st = connection_settings(&wg);
        assert_eq!(dns4(&st), [proton_v4]);
        assert_eq!(s(&st, "ipv6", "method"), "disabled");
        assert!(get(&st, "ipv6", "dns").is_none());
    }

    #[test]
    fn tunnel_profile_names_the_protocol() {
        let wg = TunnelProfile::WireGuard(profile(false));
        let stealth = TunnelProfile::Stealth(crate::stealth::tests::profile(false));
        assert_eq!(
            (wg.protocol(), wg.connection_id().as_str()),
            ("wireguard", "Velia CH#1")
        );
        assert_eq!(
            (stealth.protocol(), stealth.connection_id().as_str()),
            ("stealth", "Velia CH#1")
        );
    }
}
