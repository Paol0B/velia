//! The policy the daemon gives `velia-helper`: built from the settings in
//! effect and the facts of the connection, only with the types of
//! `velia_dbus::helper`, so that the service never refuses it as
//! `InvalidArgs`.

use std::collections::HashMap;
use std::net::IpAddr;

use velia_core::settings::{Effective, KillSwitchMode, Protocol, SplitMode};
use velia_dbus::helper::{
    AppId, Cidr, HelperError, KillSwitch, MAX_SERVER_PORTS, Policy, ServerEndpoint, Split, keys,
};
use zbus::{OwnedVariant, Variant};

use crate::protocol::{Peer, stealth_ports};

/// The argument of `Apply`: the `a{sv}` of the security table, as a
/// [`Policy`] that [`Policy::to_dict`] writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperPolicy(Policy);

impl HelperPolicy {
    #[cfg(test)]
    pub(crate) fn wrap(policy: Policy) -> Self {
        HelperPolicy(policy)
    }

    pub fn policy(&self) -> &Policy {
        &self.0
    }

    pub fn into_policy(self) -> Policy {
        self.0
    }

    /// The argument of `Helper1Proxy::apply`.
    pub fn to_dict(&self) -> HashMap<&'static str, Variant<'static>> {
        self.0.to_dict()
    }
}

/// The reply of `Apply`, and the `State` property without `Owner`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// The kill switch table is in place.
    pub blocking: bool,
    /// The IPv6 table is in place.
    pub ipv6_blocked: bool,
    /// Split tunneling is active.
    pub split: bool,
    /// The daemon's API exception is in place.
    pub api_exception: bool,
    /// `BootFailed`: at this boot the advanced kill switch
    /// could not be put in place, and a static block held the network.
    /// Missing in the reply of an older service: false.
    pub boot_failed: bool,
    /// With `boot_failed`: the static block went in (`BootBlocked`).
    pub boot_blocked: bool,
}

impl Applied {
    /// Reads the reply of `Apply` or the `State` property. A missing or
    /// mistyped key is a `Failed`: the service and the daemon disagree.
    pub fn from_dict(dict: &HashMap<String, OwnedVariant>) -> Result<Applied, HelperError> {
        let flag = |key: &str| match dict.get(key).map(|v| &**v) {
            Some(Variant::Bool(b)) => Ok(*b),
            _ => Err(HelperError::Failed(format!(
                "the reply of velia-helper has no boolean {key}"
            ))),
        };
        Ok(Applied {
            blocking: flag(keys::BLOCKING)?,
            ipv6_blocked: flag(keys::IPV6_BLOCKED)?,
            split: flag(keys::SPLIT)?,
            api_exception: flag(keys::API_EXCEPTION)?,
            boot_failed: dict
                .get(keys::BOOT_FAILED)
                .is_some_and(|v| matches!(&**v, Variant::Bool(true))),
            boot_blocked: dict
                .get(keys::BOOT_BLOCKED)
                .is_some_and(|v| matches!(&**v, Variant::Bool(true))),
        })
    }

    /// Something of Velia's is in the kernel.
    pub(crate) fn anything(self) -> bool {
        self.blocking || self.ipv6_blocked || self.split
    }
}

/// What the connection adds to the settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Facts {
    /// A connection is wanted: from `Connect` to its end.
    pub engaged: bool,
    /// The tunnel carries IPv6.
    pub tunnel_ipv6: bool,
    /// Where the tunnel goes, once known.
    pub server: Option<ServerEndpoint>,
    /// The interface index of the engaged tunnel once it is up: the kill switch
    /// accepts that device, and no other.
    pub tunnel_index: Option<u32>,
}

/// The addresses and ports the tunnel to `peer` uses with `protocol`:
/// WireGuard its UDP port, Stealth the TLS ports of `clientconfig`, Smart
/// both. Port 0 is dropped, and at most 16 of each are kept: fewer ports
/// only let less out.
pub(crate) fn endpoint(peer: &Peer, protocol: Protocol) -> ServerEndpoint {
    let udp = match protocol {
        Protocol::Stealth => Vec::new(),
        Protocol::WireGuard | Protocol::Smart => vec![peer.wireguard_port],
    };
    let tcp = match protocol {
        Protocol::WireGuard => Vec::new(),
        Protocol::Stealth | Protocol::Smart => stealth_ports(&peer.stealth_ports).tls,
    };
    ServerEndpoint {
        ips: vec![IpAddr::V4(peer.entry_ip)],
        udp_ports: ports(udp),
        tcp_ports: ports(tcp),
    }
}

fn ports(mut list: Vec<u16>) -> Vec<u16> {
    list.retain(|port| *port != 0);
    let mut seen = Vec::with_capacity(list.len());
    for port in list {
        if !seen.contains(&port) {
            seen.push(port);
        }
    }
    seen.truncate(MAX_SERVER_PORTS);
    seen
}

/// Whether `ip` passes the service's rule for `ServerIps`, checked with the
/// service's own validation.
fn server_address(ip: IpAddr) -> bool {
    let probe = Policy {
        engaged: true,
        server: ServerEndpoint {
            ips: vec![ip],
            udp_ports: vec![1],
            tcp_ports: Vec::new(),
        },
        ..Policy::off()
    };
    probe.validate().is_ok()
}

/// The policy for `effective` and `facts`. Pure. Split tunneling and the
/// server go in only while engaged; an address the service would refuse
/// is left out, and so are all addresses when no port is known. The
/// tunnel's own traffic passes only by the server rule: a
/// server address left out means no handshake with it, never a leak.
pub(crate) fn policy(effective: &Effective, facts: &Facts) -> HelperPolicy {
    let kill_switch = match effective.kill_switch {
        KillSwitchMode::Off => KillSwitch::Off,
        KillSwitchMode::Standard => KillSwitch::Standard,
        KillSwitchMode::Advanced => KillSwitch::Advanced,
    };
    let server = match (&facts.server, facts.engaged) {
        (Some(given), true) => {
            let mut server = ServerEndpoint {
                ips: Vec::new(),
                udp_ports: ports(given.udp_ports.clone()),
                tcp_ports: ports(given.tcp_ports.clone()),
            };
            if !server.udp_ports.is_empty() || !server.tcp_ports.is_empty() {
                for ip in given.ips.iter().copied().filter(|ip| server_address(*ip)) {
                    if !server.ips.contains(&ip) {
                        server.ips.push(ip);
                    }
                }
                server.ips.truncate(velia_dbus::helper::MAX_SERVER_IPS);
            }
            server
        }
        _ => ServerEndpoint::default(),
    };
    let (split_mode, split_apps, split_ips) = match (facts.engaged, effective.split) {
        (false, _) | (_, SplitMode::Off) => (Split::Off, Vec::new(), Vec::new()),
        (true, mode) => {
            let mode = match mode {
                SplitMode::Exclude => Split::Exclude,
                _ => Split::Include,
            };
            // The two rules are one (tests/protection.rs, velia-dbus
            // tests/app_id.rs): nothing is dropped here in practice.
            let apps: Vec<AppId> = effective
                .split_apps
                .iter()
                .filter_map(|app| app.as_str().parse().ok())
                .take(velia_dbus::helper::MAX_SPLIT_APPS)
                .collect();
            let ips: Vec<Cidr> = effective
                .split_ips
                .iter()
                .filter_map(|net| net.to_string().parse().ok())
                .take(velia_dbus::helper::MAX_SPLIT_IPS)
                .collect();
            (mode, apps, ips)
        }
    };
    HelperPolicy(Policy {
        kill_switch,
        engaged: facts.engaged,
        allow_lan: effective.allow_lan,
        tunnel_ipv6: facts.tunnel_ipv6,
        server,
        split_mode,
        split_apps,
        split_ips,
        tunnel_index: if facts.engaged {
            facts.tunnel_index
        } else {
            None
        },
    })
}

/// The daemon needs `velia-helper` when the kill switch is on, or,
/// while engaged, when split tunneling is on or the tunnel lacks IPv6.
pub(crate) fn needs_helper(effective: &Effective, facts: &Facts) -> bool {
    effective.kill_switch != KillSwitchMode::Off
        || (facts.engaged && (effective.split != SplitMode::Off || !facts.tunnel_ipv6))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use velia_core::settings::{AppId as CoreAppId, Overrides, Settings, effective};

    use super::*;

    /// splitmix64.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }

        fn flag(&mut self) -> bool {
            self.next() & 1 == 1
        }
    }

    /// Networks in canonical form; `parse_split_ip` keeps the valid ones.
    fn nets(rng: &mut Rng, count: usize) -> Vec<String> {
        (0..count)
            .map(|_| {
                if rng.flag() {
                    let prefix = 1 + rng.below(32) as u32;
                    let raw = rng.next() as u32;
                    let mask = if prefix == 32 {
                        u32::MAX
                    } else {
                        !(u32::MAX >> prefix)
                    };
                    format!("{}/{prefix}", Ipv4Addr::from(raw & mask))
                } else {
                    let prefix = 1 + rng.below(128) as u32;
                    let raw = (u128::from(rng.next()) << 64) | u128::from(rng.next());
                    let mask = if prefix == 128 {
                        u128::MAX
                    } else {
                        !(u128::MAX >> prefix)
                    };
                    format!("{}/{prefix}", Ipv6Addr::from(raw & mask))
                }
            })
            .collect()
    }

    fn app(rng: &mut Rng) -> String {
        const FIRST: &[u8] = b"abcXYZ019";
        const REST: &[u8] = b"abcXYZ019._-";
        let len = rng.below(40) as usize;
        let mut id = String::new();
        id.push(FIRST[rng.below(FIRST.len() as u64) as usize] as char);
        for _ in 0..len {
            id.push(REST[rng.below(REST.len() as u64) as usize] as char);
        }
        id
    }

    fn random_ip(rng: &mut Rng) -> IpAddr {
        match rng.below(4) {
            0 => IpAddr::V4(Ipv4Addr::from(rng.next() as u32)),
            1 => IpAddr::V6(Ipv6Addr::from(
                (u128::from(rng.next()) << 64) | u128::from(rng.next()),
            )),
            2 => IpAddr::V4(Ipv4Addr::new(198, 18, 77, rng.below(256) as u8)),
            _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
        }
    }

    /// The `a{sv}` as the service reads it off the bus.
    fn through_the_wire(policy: &HelperPolicy) -> Result<Policy, String> {
        use zbus::wire::{LE, serialized::Context, to_bytes};
        let ctxt = Context::new(LE, 0);
        let bytes = to_bytes(ctxt, &policy.to_dict()).map_err(|e| e.to_string())?;
        let (arg, _): (velia_dbus::helper::ApplyArg, _) =
            bytes.deserialize().map_err(|e| e.to_string())?;
        arg.into_policy().map_err(|e| e.0)
    }

    // Whatever valid settings and facts, the service takes the policy.
    #[test]
    fn policy_always_passes_the_service_rules() {
        let mut rng = Rng(0x5645_4C41);
        for round in 0..1000 {
            let kill_switch = match rng.below(3) {
                0 => KillSwitchMode::Off,
                1 => KillSwitchMode::Standard,
                _ => KillSwitchMode::Advanced,
            };
            let allow_lan = rng.flag();
            let split_tunneling = match rng.below(3) {
                0 => SplitMode::Off,
                1 => SplitMode::Exclude,
                _ => SplitMode::Include,
            };
            let count = |rng: &mut Rng| rng.below(101) as usize;
            let apps = |rng: &mut Rng| -> Vec<CoreAppId> {
                let n = count(rng);
                (0..n).filter_map(|_| app(rng).parse().ok()).collect()
            };
            let ips = |rng: &mut Rng| -> Vec<_> {
                let n = count(rng);
                nets(rng, n)
                    .iter()
                    .filter_map(|s| velia_core::settings::parse_split_ip(s))
                    .collect()
            };
            let settings = Settings {
                kill_switch,
                allow_lan,
                split_tunneling,
                split_exclude_apps: apps(&mut rng),
                split_exclude_ips: ips(&mut rng),
                split_include_apps: apps(&mut rng),
                split_include_ips: ips(&mut rng),
                ..Settings::default()
            };
            let max_tier = rng.below(3) as u8;
            let effective = effective(&settings, &Overrides::default(), max_tier);
            let server = rng.flag().then(|| ServerEndpoint {
                ips: (0..rng.below(4)).map(|_| random_ip(&mut rng)).collect(),
                udp_ports: (0..rng.below(20))
                    .map(|_| rng.below(65536) as u16)
                    .collect(),
                tcp_ports: (0..rng.below(20))
                    .map(|_| rng.below(65536) as u16)
                    .collect(),
            });
            let facts = Facts {
                engaged: rng.flag(),
                tunnel_ipv6: rng.flag(),
                server,
                tunnel_index: rng.flag().then_some(7),
            };
            let built = policy(&effective, &facts);
            let read = through_the_wire(&built)
                .unwrap_or_else(|e| panic!("round {round}: refused ({e}): {built:?}"));
            assert_eq!(&read, built.policy(), "round {round}");
            // Nothing of a valid list is dropped on the way.
            if facts.engaged && effective.split != SplitMode::Off {
                assert_eq!(read.split_apps.len(), effective.split_apps.len());
                assert_eq!(read.split_ips.len(), effective.split_ips.len());
            }
        }
    }

    fn settings(kill_switch: KillSwitchMode, split: SplitMode) -> Effective {
        let settings = Settings {
            kill_switch,
            split_tunneling: split,
            split_exclude_apps: vec!["firefox".parse().unwrap()],
            ..Settings::default()
        };
        effective(&settings, &Overrides::default(), 2)
    }

    #[test]
    fn helper_is_needed_by_t3_11() {
        let engaged = |tunnel_ipv6| Facts {
            engaged: true,
            tunnel_ipv6,
            server: None,
            tunnel_index: None,
        };
        let off = settings(KillSwitchMode::Off, SplitMode::Off);
        assert!(!needs_helper(&off, &Facts::default()));
        assert!(!needs_helper(&off, &engaged(true)));
        assert!(needs_helper(&off, &engaged(false)));
        let split = settings(KillSwitchMode::Off, SplitMode::Exclude);
        assert!(needs_helper(&split, &engaged(true)));
        assert!(!needs_helper(&split, &Facts::default()));
        for mode in [KillSwitchMode::Standard, KillSwitchMode::Advanced] {
            assert!(needs_helper(
                &settings(mode, SplitMode::Off),
                &Facts::default()
            ));
        }
    }

    #[test]
    fn server_and_split_only_while_engaged() {
        let effective = settings(KillSwitchMode::Standard, SplitMode::Exclude);
        let server = ServerEndpoint {
            ips: vec![IpAddr::V4(Ipv4Addr::new(198, 18, 77, 2))],
            udp_ports: vec![51820],
            tcp_ports: Vec::new(),
        };
        let mut facts = Facts {
            engaged: false,
            tunnel_ipv6: true,
            server: Some(server.clone()),
            tunnel_index: None,
        };
        let idle = policy(&effective, &facts).into_policy();
        assert!(idle.server.ips.is_empty() && idle.split_mode == Split::Off);
        facts.engaged = true;
        let engaged = policy(&effective, &facts).into_policy();
        assert_eq!(engaged.server, server);
        assert_eq!(engaged.split_mode, Split::Exclude);
        assert_eq!(engaged.split_apps[0].as_str(), "firefox");
    }

    #[test]
    fn ports_of_each_protocol() {
        let peer = Peer {
            server: "CH#1".into(),
            entry_ip: Ipv4Addr::new(198, 18, 77, 2),
            public_key: [0; 32],
            wireguard_port: 51820,
            stealth_ports: vec![443, 0, 443, 8443],
            ipv6: false,
            dns: Vec::new(),
        };
        let wg = endpoint(&peer, Protocol::WireGuard);
        assert_eq!((wg.udp_ports, wg.tcp_ports), (vec![51820], vec![]));
        let stealth = endpoint(&peer, Protocol::Stealth);
        assert_eq!(
            (stealth.udp_ports, stealth.tcp_ports),
            (vec![], vec![443, 8443])
        );
        let smart = endpoint(&peer, Protocol::Smart);
        assert_eq!(
            (smart.udp_ports, smart.tcp_ports),
            (vec![51820], vec![443, 8443])
        );
        assert_eq!(smart.ips, [IpAddr::V4(peer.entry_ip)]);
    }
}
