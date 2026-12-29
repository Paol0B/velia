use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::profile::{
    CONNECTION_ID_PREFIX, ConnectionSettings, PROTUN_SERVICE, TUNNEL_INTERFACE, ip_sections, owned,
    section, user_section,
};

/// The ports of a server for each transport of the `protun` plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProtunPorts {
    pub udp: Vec<u16>,
    pub tcp: Vec<u16>,
    pub tls: Vec<u16>,
}

/// A Stealth tunnel: Proton's `protun` plugin, over TLS.
pub struct StealthProfile {
    pub server_name: String,
    /// Base64 X25519 private key.
    pub private_key: Zeroizing<String>,
    pub peer_public_key: [u8; 32],
    pub endpoint: Ipv4Addr,
    pub ports: ProtunPorts,
    pub ipv6: bool,
    /// Custom DNS servers. Empty means the Proton DNS.
    pub dns: Vec<IpAddr>,
    /// Login name for `connection.permissions`.
    pub owner: String,
    /// When the certificate of the key expires, Unix time in seconds.
    pub certificate_expires: u64,
}

impl StealthProfile {
    pub fn connection_id(&self) -> String {
        format!("{CONNECTION_ID_PREFIX}{}", self.server_name)
    }
}

impl fmt::Debug for StealthProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StealthProfile")
            .field("server_name", &self.server_name)
            .field("private_key", &"[REDACTED]")
            .field("peer_public_key", &self.peer_public_key)
            .field("endpoint", &self.endpoint)
            .field("ports", &self.ports)
            .field("ipv6", &self.ipv6)
            .field("dns", &self.dns)
            .field("owner", &self.owner)
            .field("certificate_expires", &self.certificate_expires)
            .finish()
    }
}

fn ports_json(ports: &[u16]) -> String {
    serde_json::to_string(ports).expect("ports serialize")
}

/// The `settings` JSON of the plugin (`protun.py:_set_vpn_settings`), with
/// every comma escaped for NetworkManager.
fn plugin_settings(profile: &StealthProfile) -> String {
    let text = |s: &str| serde_json::to_string(s).expect("text serializes");
    let json = format!(
        concat!(
            r#"{{"version":1,"peers":[{{"id":{},"endpoint":{},"public-key":{},"#,
            r#""udp-ports":{},"tcp-ports":{},"tls-ports":{},"priority":0}}],"pcap-file":null}}"#
        ),
        text(&profile.server_name),
        text(&profile.endpoint.to_string()),
        text(&STANDARD.encode(profile.peer_public_key)),
        ports_json(&profile.ports.udp),
        ports_json(&profile.ports.tcp),
        ports_json(&profile.ports.tls),
    );
    json.replace(',', "\\,")
}

/// NetworkManager settings of a Stealth profile.
pub fn stealth_settings(profile: &StealthProfile) -> ConnectionSettings {
    let connection = section([
        ("type", owned("vpn")),
        ("id", owned(profile.connection_id())),
        ("interface-name", owned(TUNNEL_INTERFACE)),
        ("autoconnect", owned(false)),
        (
            "permissions",
            owned(vec![format!("user:{}", profile.owner)]),
        ),
    ]);

    let vpn = section([
        ("service-type", owned(PROTUN_SERVICE)),
        (
            "data",
            owned(HashMap::from([
                ("settings".to_owned(), plugin_settings(profile)),
                ("private-key-flags".to_owned(), "0".to_owned()),
            ])),
        ),
        (
            "secrets",
            owned(HashMap::from([(
                "private-key".to_owned(),
                profile.private_key.to_string(),
            )])),
        ),
    ]);

    let (ipv4, ipv6) = ip_sections(&profile.dns, profile.ipv6, true);
    let user = user_section(profile.certificate_expires);

    ConnectionSettings(HashMap::from([
        ("connection".to_owned(), connection),
        ("vpn".to_owned(), vpn),
        ("ipv4".to_owned(), ipv4),
        ("ipv6".to_owned(), ipv6),
        ("user".to_owned(), user),
    ]))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use zeroize::Zeroizing;

    use super::*;
    use crate::profile::tests::{dicts, get, s, string, strings};

    const KEY: &str = "cHJpdmF0ZS1rZXktZm9yLXRlc3RzLW9ubHktMzItYnl0ZQ==";

    pub(crate) fn profile(ipv6: bool) -> StealthProfile {
        StealthProfile {
            server_name: "CH#1".into(),
            private_key: Zeroizing::new(KEY.into()),
            peer_public_key: [7; 32],
            endpoint: "198.18.77.2".parse().unwrap(),
            ports: ProtunPorts {
                udp: vec![],
                tcp: vec![],
                tls: vec![443],
            },
            ipv6,
            dns: vec![],
            owner: "velia".into(),
            certificate_expires: 1_800_000_000,
        }
    }

    #[test]
    fn stealth_settings_for_protun() {
        let st = stealth_settings(&profile(false));
        assert_eq!(s(&st, "connection", "type"), "vpn");
        assert_eq!(s(&st, "connection", "id"), "Velia CH#1");
        assert_eq!(s(&st, "connection", "interface-name"), "velia0");
        assert!(!bool::try_from(get(&st, "connection", "autoconnect").unwrap()).unwrap());
        assert_eq!(
            strings(get(&st, "connection", "permissions").unwrap()),
            ["user:velia"]
        );

        assert_eq!(
            s(&st, "vpn", "service-type"),
            "org.freedesktop.NetworkManager.protun"
        );
        let data = HashMap::<String, String>::try_from(get(&st, "vpn", "data").unwrap()).unwrap();
        // The exact sections, and the exact keys of each.
        let keys = |section: &str| {
            let mut keys: Vec<&str> = st.as_dict()[section].keys().map(String::as_str).collect();
            keys.sort_unstable();
            keys
        };
        let mut sections: Vec<&str> = st.as_dict().keys().map(String::as_str).collect();
        sections.sort_unstable();
        assert_eq!(sections, ["connection", "ipv4", "ipv6", "user", "vpn"]);
        assert_eq!(
            keys("connection"),
            ["autoconnect", "id", "interface-name", "permissions", "type"]
        );
        assert_eq!(keys("vpn"), ["data", "secrets", "service-type"]);
        assert_eq!(
            keys("ipv4"),
            [
                "address-data",
                "auto-route-ext-gw",
                "dns",
                "dns-priority",
                "dns-search",
                "ignore-auto-dns",
                "method"
            ]
        );
        assert_eq!(keys("ipv6"), ["method"]);
        assert_eq!(keys("user"), ["data"]);
        assert_eq!(data.len(), 2);
        assert_eq!(data["private-key-flags"], "0");
        let secrets =
            HashMap::<String, String>::try_from(get(&st, "vpn", "secrets").unwrap()).unwrap();
        assert_eq!(
            secrets,
            HashMap::from([("private-key".to_owned(), KEY.to_owned())])
        );
        // Every comma is escaped, as Python does for NetworkManager.
        let json = &data["settings"];
        assert_eq!(json.matches(',').count(), json.matches("\\,").count());
        let parsed: serde_json::Value = serde_json::from_str(&json.replace('\\', "")).unwrap();
        let public = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 32]);
        assert_eq!(
            parsed,
            serde_json::json!({
                "version": 1,
                "peers": [{
                    "id": "CH#1",
                    "endpoint": "198.18.77.2",
                    "public-key": public,
                    "udp-ports": [],
                    "tcp-ports": [],
                    "tls-ports": [443],
                    "priority": 0,
                }],
                "pcap-file": null,
            })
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
            i32::try_from(get(&st, "ipv4", "auto-route-ext-gw").unwrap()).unwrap(),
            0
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

        assert_eq!(
            HashMap::<String, String>::try_from(get(&st, "user", "data").unwrap()).unwrap(),
            HashMap::from([(
                "velia.certificate-expires".to_owned(),
                "1800000000".to_owned()
            )])
        );

        let st = stealth_settings(&profile(true));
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
        assert_eq!(
            i32::try_from(get(&st, "ipv6", "auto-route-ext-gw").unwrap()).unwrap(),
            0
        );
        let dns: std::net::Ipv6Addr = "2a07:b944::2:1".parse().unwrap();
        assert_eq!(
            Vec::<Vec<u8>>::try_from(get(&st, "ipv6", "dns").unwrap()).unwrap(),
            [dns.octets().to_vec()]
        );
    }

    #[test]
    fn stealth_debug_hides_private_key() {
        let p = profile(false);
        assert!(!format!("{p:?}").contains(KEY));
        assert!(!format!("{:?}", stealth_settings(&p)).contains(KEY));
    }
}
