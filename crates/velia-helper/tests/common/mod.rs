//! The policies behind the golden documents, shared by the pure tests
//! (`tests/rules.rs`) and the VM tests (`tests/kernel_nft.rs`).
#![allow(dead_code)]

use std::net::IpAddr;

use velia_helper::policy::{AppId, Cidr, KillSwitch, Policy, ServerEndpoint, Split};

/// The cgroup of `velia-daemon` for the VM's user, uid 1000.
pub const DAEMON_CGROUP: &str =
    "user.slice/user-1000.slice/user@1000.service/app.slice/velia-daemon.service";

/// One golden case: its file name, the policy and the daemon's cgroup.
pub struct Case {
    pub name: &'static str,
    pub policy: Policy,
    pub daemon_cgroup: Option<&'static str>,
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn cidr(s: &str) -> Cidr {
    s.parse().unwrap()
}

/// The peer of `vm/guest/peer.sh` (198.18.77.2:51820) and an IPv6 server
/// address, as the daemon sends them while engaged.
pub fn server() -> ServerEndpoint {
    ServerEndpoint {
        ips: vec![ip("198.18.77.2"), ip("2001:db8:5645:77::2")],
        udp_ports: vec![51820],
        tcp_ports: vec![443],
    }
}

pub fn standard_engaged() -> Policy {
    Policy {
        kill_switch: KillSwitch::Standard,
        engaged: true,
        allow_lan: false,
        tunnel_ipv6: true,
        server: server(),
        ..Policy::off()
    }
}

pub fn advanced_idle() -> Policy {
    Policy {
        kill_switch: KillSwitch::Advanced,
        allow_lan: true,
        ..Policy::off()
    }
}

fn split(mode: Split) -> Policy {
    Policy {
        allow_lan: true,
        split_mode: mode,
        split_apps: vec!["org.mozilla.firefox".parse::<AppId>().unwrap()],
        // The /25 lies inside the /24: the set gets the /24 only.
        split_ips: vec![
            cidr("192.0.2.0/24"),
            cidr("192.0.2.128/25"),
            cidr("198.51.100.0/24"),
            cidr("2001:db8:5645:aa::/64"),
        ],
        ..standard_engaged()
    }
}

pub fn cases() -> Vec<Case> {
    let case = |name, policy, daemon_cgroup| Case {
        name,
        policy,
        daemon_cgroup,
    };
    vec![
        case("off", Policy::off(), None),
        case("standard_engaged", standard_engaged(), None),
        case(
            "standard_engaged_lan",
            Policy {
                allow_lan: true,
                ..standard_engaged()
            },
            None,
        ),
        case(
            "standard_idle",
            Policy {
                kill_switch: KillSwitch::Standard,
                ..Policy::off()
            },
            None,
        ),
        case("advanced_idle", advanced_idle(), None),
        case(
            "advanced_api_exception",
            advanced_idle(),
            Some(DAEMON_CGROUP),
        ),
        case(
            "ipv6_only",
            Policy {
                kill_switch: KillSwitch::Off,
                tunnel_ipv6: false,
                ..standard_engaged()
            },
            None,
        ),
        case("split_exclude", split(Split::Exclude), None),
        case("split_include", split(Split::Include), None),
    ]
}

/// The expected document of a case, as committed.
pub fn golden(name: &str) -> &'static str {
    match name {
        "off" => include_str!("../golden/off.json"),
        "standard_engaged" => include_str!("../golden/standard_engaged.json"),
        "standard_engaged_lan" => include_str!("../golden/standard_engaged_lan.json"),
        "standard_idle" => include_str!("../golden/standard_idle.json"),
        "advanced_idle" => include_str!("../golden/advanced_idle.json"),
        "advanced_api_exception" => include_str!("../golden/advanced_api_exception.json"),
        "ipv6_only" => include_str!("../golden/ipv6_only.json"),
        "split_exclude" => include_str!("../golden/split_exclude.json"),
        "split_include" => include_str!("../golden/split_include.json"),
        _ => panic!("no golden file for {name}"),
    }
}

/// `policy` as the daemon sends it once its tunnel is up: engaged,
/// with the interface index of `velia0` when there is one now. For the VM
/// tests, which bring up a test `velia0` and expect traffic through it.
pub fn with_tunnel_index(policy: &Policy) -> Policy {
    let index = std::fs::read_to_string("/sys/class/net/velia0/ifindex")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok());
    Policy {
        tunnel_index: if policy.engaged { index } else { None },
        ..policy.clone()
    }
}
