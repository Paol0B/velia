//! The kill switch and the IPv6 block as one nftables transaction: a JSON
//! document (`libnftables-json(5)`) for `nft -j -f -`.
//!
//! The rules follow ProtonVPN/python-proton-vpn-api-core, commit
//! 147ef7a2dce81158b6ae660ee4cdd9820401c7a4,
//! `src/kill_switch/firewall_kill_switch/rules.rs` (loopback, established
//! connections, NDP, DHCP, DHCPv6, LAN networks, tunnel interface, fwmark, the
//! final TCP reset and ICMP no-route) and
//! `src/kill_switch/firewall_kill_switch/tables.rs` (the two tables, each
//! added and deleted before it is built again in the same batch, and the
//! three chains). Copyright (c) 2026 Proton AG. License: GPL-3.0-or-later.
//!
//! Velia's additions: DNS (53 and 853, TCP and UDP) refused outside
//! `velia0` before the LAN rules; inbound packets for the tunnel's addresses
//! dropped unless they come from `velia0` (CVE-2019-14899); the server's
//! addresses open only towards the ports of the protocol in use; DHCPv4
//! renewal by unicast; everything inbound from `velia0` accepted; the API
//! exception of `velia-daemon`; the split tunneling networks.
//! Proton's rule that lets every packet with the fwmark out is narrowed:
//! the mark is a public constant that another user's
//! WireGuard tunnel can carry too. WireGuard's own packets pass only by
//! the server rule, and a marked packet passes otherwise only from a socket
//! of the owner while split tunneling is on (`meta skuid`); the forward
//! chains no longer accept the mark at all. Proton's rules that accept the
//! interface `velia0` by name are pinned to the interface index of the
//! engaged tunnel instead: another user can make a
//! `velia0` of their own. Without an index no device is accepted.
//!
//! Every string in a document is a constant of this file or an address or
//! network printed by `std` or `ipnet`. Nothing else from the caller reaches
//! `nft`.
//!
//! The API exception is the one rule JSON cannot carry: nft 1.1.6 refuses
//! `{"socket": {"key": "cgroupv2"}}` ("Invalid socket key value") and prints
//! the rule without its level. The document holds an empty regular chain
//! `api_exception` and a jump to it at the exception's place; a second, text
//! transaction ([`ApiException`]) fills the chain with the one rule, whose
//! only variable part is a path that passed [`is_daemon_cgroup`]. Between the
//! two the daemon is blocked for a moment, and when the second fails (the
//! cgroup is gone) the rules stay without the exception: both are
//! the safe direction.

use std::collections::BTreeSet;
use std::net::IpAddr;

use ipnet::IpNet;
use serde_json::{Value, json};

use crate::policy::{KillSwitch, Policy, PolicyError, Split};
use crate::{TUNNEL_IPV4, TUNNEL_IPV6};

/// The kill switch table, family `inet`.
pub const TABLE: &str = "velia_ks";
/// The IPv6 block without kill switch, family `ip6`.
pub const IPV6_TABLE: &str = "velia_ks_ipv6";
/// Fixed path: `nft` is never looked up in `PATH`.
pub const NFT: &str = "/usr/sbin/nft";
/// WireGuard's fwmark, as `velia_net::VELIA_FWMARK`.
pub const FWMARK: u32 = velia_dbus::helper::VELIA_FWMARK;

const INET: &str = "inet";
const IP6: &str = "ip6";
const LOOPBACK: &str = "lo";

// `rules.rs`: LAN_NETS_V4 and LAN_NETS_V6.
const LAN_NETS_V4: [&str; 5] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "224.0.0.0/4",
];
const LAN_NETS_V6: [&str; 3] = ["fc00::/7", "fe80::/10", "ff00::/8"];

// `rules.rs`: NDP and DHCPv6 addresses.
const NDP_ALL_ROUTERS: &str = "ff02::2";
const NDP_SOLICITED_NODE: &str = "ff02::1:ff00:0/104";
const LINK_LOCAL: &str = "fe80::/10";
const DHCPV6_SERVERS: [&str; 2] = ["ff02::1:2", "ff05::1:3"];

const DHCPV4_CLIENT_PORT: u16 = 68;
const DHCPV4_SERVER_PORT: u16 = 67;
const DHCPV6_CLIENT_PORT: u16 = 546;
const DHCPV6_SERVER_PORT: u16 = 547;
const DNS_PORTS: [u16; 2] = [53, 853];
/// The API exception: HTTPS only.
const API_PORT: u16 = 443;
/// `user.slice` (1) / `user-<uid>.slice` (2) / `user@<uid>.service` (3) /
/// `app.slice` (4) / `velia-daemon.service` (5).
const DAEMON_CGROUP_LEVEL: u32 = 5;
/// The regular chain that holds the API exception.
pub const API_CHAIN: &str = "api_exception";

/// What one document is built from.
#[derive(Clone, Copy, Debug)]
pub struct RuleInput<'a> {
    pub policy: &'a Policy,
    /// The cgroup of the calling `velia-daemon`, relative to `/sys/fs/cgroup`.
    /// The caller passes it only when the directory exists: `nft` refuses a
    /// rule with a path that does not.
    pub daemon_cgroup: Option<&'a str>,
    /// The owner whose split tunneling sockets carry Velia's fwmark: the
    /// mark passes the kill switch only from sockets of this uid.
    /// `None`, or 0 (root): no marked socket passes.
    pub split_uid: Option<u32>,
}

/// The rule of the API exception, as a text transaction for
/// `nft -f -`. Only [`api_exception`] makes one, from a checked policy and a
/// path that passed [`is_daemon_cgroup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiException(String);

impl ApiException {
    /// The text for `nft -f -`: the chain emptied, then the one rule.
    pub fn script(&self) -> &str {
        &self.0
    }
}

/// The API exception that goes with [`document`]`(input)`, after it: `None`
/// when the policy is invalid, wants no kill switch table, or has no valid
/// daemon cgroup.
pub fn api_exception(input: &RuleInput<'_>) -> Option<ApiException> {
    let path = input.daemon_cgroup.filter(|p| is_daemon_cgroup(p))?;
    if input.policy.validate().is_err() || !input.policy.wants_tables() {
        return None;
    }
    Some(ApiException(format!(
        "flush chain {INET} {TABLE} {API_CHAIN}\n\
         add rule {INET} {TABLE} {API_CHAIN} socket cgroupv2 level {DAEMON_CGROUP_LEVEL} \"{path}\" \
         tcp dport {API_PORT} accept\n"
    )))
}

/// Whether `path` is the unit of `velia-daemon` in a user's manager:
/// `^user\.slice/user-[0-9]+\.slice/user@[0-9]+\.service/app\.slice/velia-daemon\.service$`,
/// with the same uid in both places, written as the canonical text of a
/// `u32` (no sign, no leading zero, no overflow).
pub fn is_daemon_cgroup(path: &str) -> bool {
    let uid = |t: &str| {
        t.bytes().all(|b| b.is_ascii_digit()) && t.parse::<u32>().is_ok_and(|n| n.to_string() == t)
    };
    let Some(rest) = path.strip_prefix("user.slice/user-") else {
        return false;
    };
    let Some((first, rest)) = rest.split_once(".slice/user@") else {
        return false;
    };
    let Some(second) = rest.strip_suffix(".service/app.slice/velia-daemon.service") else {
        return false;
    };
    uid(first) && first == second
}

/// The document for `input`, refusing an invalid policy or a daemon cgroup
/// that is not the daemon's unit. The service builds what it applies with
/// this function.
pub fn checked_document(input: &RuleInput<'_>) -> Result<Value, PolicyError> {
    input.policy.validate()?;
    if input.daemon_cgroup.is_some_and(|p| !is_daemon_cgroup(p)) {
        return Err(PolicyError(
            "daemon cgroup: not the unit of velia-daemon".into(),
        ));
    }
    Ok(document(input))
}

/// The document for `input`: the removal of both tables, then the tables the
/// policy wants, in one transaction. With a daemon cgroup, [`api_exception`]
/// goes in right after it.
///
/// It cannot fail, and it never writes what it has not checked: a policy
/// that does not pass [`Policy::validate`] gives the advanced kill switch
/// with the LAN blocked too (the invalid policy may have forbidden it), and a
/// daemon cgroup that does not pass [`is_daemon_cgroup`] is left out, so
/// there is no API exception (the safe direction). [`checked_document`]
/// reports both instead.
pub fn document(input: &RuleInput<'_>) -> Value {
    let fallback;
    let (policy, daemon_cgroup, split_uid) = if input.policy.validate().is_ok() {
        (
            input.policy,
            input.daemon_cgroup.filter(|p| is_daemon_cgroup(p)),
            // `meta skuid 0` would match kernel sockets too, another
            // user's marked WireGuard included: root gets none.
            input.split_uid.filter(|uid| *uid != 0),
        )
    } else {
        fallback = Policy {
            kill_switch: KillSwitch::Advanced,
            allow_lan: false,
            ..Policy::off()
        };
        (&fallback, None, None)
    };
    let mut commands = removal_commands();
    if policy.wants_tables() {
        kill_switch_table(&mut commands, policy, daemon_cgroup.is_some(), split_uid);
    } else if policy.wants_ipv6_table() {
        ipv6_table(&mut commands, policy, split_uid);
    }
    json!({ "nftables": commands })
}

/// Both tables removed, and nothing else.
pub fn removal_document() -> Value {
    json!({ "nftables": removal_commands() })
}

/// Add, then delete, each table: the add makes the delete safe when the
/// table is not there (`tables.rs`, `remove_table`).
fn removal_commands() -> Vec<Value> {
    let mut commands = Vec::new();
    for (family, name) in [(INET, TABLE), (IP6, IPV6_TABLE)] {
        let table = json!({ "table": { "family": family, "name": name } });
        commands.push(json!({ "add": table.clone() }));
        commands.push(json!({ "delete": table }));
    }
    commands
}

/// One table being built: every command names it.
struct Table<'a> {
    family: &'static str,
    name: &'static str,
    commands: &'a mut Vec<Value>,
}

const OUTPUT: &str = "output";
const INPUT: &str = "input";
const FORWARD: &str = "forward";

impl<'a> Table<'a> {
    /// A chain without a hook, reached only by a jump.
    fn regular_chain(&mut self, name: &str) {
        self.commands.push(json!({ "add": { "chain": {
            "family": self.family,
            "table": self.name,
            "name": name,
        } } }));
    }

    /// The table and its three chains, each dropping what no rule accepts.
    fn new(commands: &'a mut Vec<Value>, family: &'static str, name: &'static str) -> Self {
        commands.push(json!({ "add": { "table": { "family": family, "name": name } } }));
        for chain in [OUTPUT, INPUT, FORWARD] {
            commands.push(json!({ "add": { "chain": {
                "family": family,
                "table": name,
                "name": chain,
                "type": "filter",
                "hook": chain,
                "prio": 0,
                "policy": "drop",
            } } }));
        }
        Table {
            family,
            name,
            commands,
        }
    }

    /// An interval set of networks; `kind` is `ipv4_addr` or `ipv6_addr`.
    fn set(&mut self, name: &str, kind: &str, nets: &[IpNet]) {
        let mut set = json!({
            "family": self.family,
            "table": self.name,
            "name": name,
            "type": kind,
            "flags": ["interval"],
        });
        if !nets.is_empty() {
            set["elem"] = Value::Array(nets.iter().map(|n| prefix(*n)).collect());
        }
        self.commands.push(json!({ "add": { "set": set } }));
    }

    fn rule(&mut self, chain: &str, expr: Vec<Value>) {
        self.commands.push(json!({ "add": { "rule": {
            "family": self.family,
            "table": self.name,
            "chain": chain,
            "expr": expr,
        } } }));
    }

    fn loopback(&mut self, chain: &str) {
        let key = if chain == INPUT { "iifname" } else { "oifname" };
        self.rule(chain, vec![eq(meta(key), json!(LOOPBACK)), accept()]);
    }

    /// Inbound: established and related flows of either direction.
    /// Outbound: only their replies (`ct direction reply`), so that a flow
    /// opened before the table, and an ICMP error about it, must pass a rule
    /// of its own (velia0, fwmark, server, split, LAN) like a new one. This
    /// narrows Proton's rule.
    fn established(&mut self, chain: &str) {
        let mut expr = vec![ct_established()];
        if chain != INPUT {
            expr.push(ct_reply());
        }
        expr.push(accept());
        self.rule(chain, expr);
    }

    /// `rules.rs`, `add_ndp_rules`: router and neighbour solicitations and
    /// neighbour advertisements out.
    fn ndp_out(&mut self) {
        for (daddr, kind) in [
            (json!(NDP_ALL_ROUTERS), "nd-router-solicit"),
            (prefix(net(NDP_SOLICITED_NODE)), "nd-neighbor-solicit"),
            (prefix(net(LINK_LOCAL)), "nd-neighbor-solicit"),
            (prefix(net(LINK_LOCAL)), "nd-neighbor-advert"),
        ] {
            let mut expr = vec![eq(payload("ip6", "daddr"), daddr)];
            expr.extend(icmpv6(kind));
            expr.push(accept());
            self.rule(OUTPUT, expr);
        }
    }

    /// `rules.rs`, `add_ndp_rules`: router advertisements, redirects and
    /// neighbour messages in.
    fn ndp_in(&mut self) {
        for kind in ["nd-router-advert", "nd-redirect", "nd-neighbor-solicit"] {
            let mut expr = vec![eq(payload("ip6", "saddr"), prefix(net(LINK_LOCAL)))];
            expr.extend(icmpv6(kind));
            expr.push(accept());
            self.rule(INPUT, expr);
        }
        let mut expr = icmpv6("nd-neighbor-advert").to_vec();
        expr.push(accept());
        self.rule(INPUT, expr);
    }

    /// `rules.rs`, `add_dhcp_client_rules`, without the broadcast address on
    /// the way out so that a renewal by unicast passes too.
    fn dhcpv4(&mut self, chain: &str) {
        let (sport, dport) = if chain == INPUT {
            (DHCPV4_SERVER_PORT, DHCPV4_CLIENT_PORT)
        } else {
            (DHCPV4_CLIENT_PORT, DHCPV4_SERVER_PORT)
        };
        self.rule(
            chain,
            vec![
                eq(meta("nfproto"), json!("ipv4")),
                eq(payload("udp", "sport"), json!(sport)),
                eq(payload("udp", "dport"), json!(dport)),
                accept(),
            ],
        );
    }

    /// `rules.rs`, `add_dhcpv6_rules`.
    fn dhcpv6_out(&mut self) {
        for server in DHCPV6_SERVERS {
            self.rule(
                OUTPUT,
                vec![
                    eq(payload("ip6", "saddr"), prefix(net(LINK_LOCAL))),
                    eq(payload("udp", "sport"), json!(DHCPV6_CLIENT_PORT)),
                    eq(payload("ip6", "daddr"), json!(server)),
                    eq(payload("udp", "dport"), json!(DHCPV6_SERVER_PORT)),
                    accept(),
                ],
            );
        }
    }

    fn dhcpv6_in(&mut self) {
        self.rule(
            INPUT,
            vec![
                eq(payload("ip6", "saddr"), prefix(net(LINK_LOCAL))),
                eq(payload("udp", "sport"), json!(DHCPV6_SERVER_PORT)),
                eq(payload("ip6", "daddr"), prefix(net(LINK_LOCAL))),
                eq(payload("udp", "dport"), json!(DHCPV6_CLIENT_PORT)),
                accept(),
            ],
        );
    }

    /// Out through the engaged tunnel: its interface index, never its name.
    /// No index, no rule.
    fn tunnel_out(&mut self, chain: &str, index: Option<u32>) {
        if let Some(index) = index {
            self.rule(chain, vec![eq(meta("oif"), json!(index)), accept()]);
        }
    }

    /// Replies from the engaged tunnel, forwarded. No index, no rule.
    fn tunnel_forward_replies(&mut self, index: Option<u32>) {
        if let Some(index) = index {
            self.rule(
                FORWARD,
                vec![
                    eq(meta("iif"), json!(index)),
                    ct_established(),
                    ct_reply(),
                    accept(),
                ],
            );
        }
    }

    /// Velia's fwmark from sockets of `uid`, the owner: split tunneling's
    /// marked apps. The mark is a public constant, and another user's
    /// WireGuard tunnel can carry it too; WireGuard's own packets come from
    /// a kernel socket and pass only by [`Table::server`].
    fn split_fwmark(&mut self, chain: &str, uid: u32) {
        self.rule(
            chain,
            vec![
                eq(meta("mark"), json!(FWMARK)),
                eq(meta("skuid"), json!(uid)),
                accept(),
            ],
        );
    }

    /// The engaged server's addresses of this table's families, each only
    /// towards the ports of the protocol in use.
    fn server(&mut self, policy: &Policy) {
        for ip in unique(&policy.server.ips) {
            if self.family == IP6 && !ip.is_ipv6() {
                continue;
            }
            for (proto, ports) in [
                ("udp", &policy.server.udp_ports),
                ("tcp", &policy.server.tcp_ports),
            ] {
                if ports.is_empty() {
                    continue;
                }
                let ports: BTreeSet<u16> = ports.iter().copied().collect();
                self.rule(
                    OUTPUT,
                    vec![
                        eq(payload(ip_family(ip), "daddr"), json!(ip.to_string())),
                        eq(payload(proto, "dport"), json!({ "set": ports })),
                        accept(),
                    ],
                );
            }
        }
    }

    /// `ip daddr @split_v4 <verdict>` and the IPv6 one, as the table has them.
    fn split(&mut self, chain: &str, v4: bool, verdict: Value) {
        if v4 {
            self.rule(
                chain,
                vec![
                    eq(payload("ip", "daddr"), json!("@split_v4")),
                    verdict.clone(),
                ],
            );
        }
        self.rule(
            chain,
            vec![eq(payload("ip6", "daddr"), json!("@split_v6")), verdict],
        );
    }

    /// DNS outside the tunnel is refused, before the LAN accepts.
    fn dns_reject(&mut self, chain: &str) {
        self.rule(
            chain,
            vec![
                eq(meta("l4proto"), json!({ "set": ["tcp", "udp"] })),
                eq(payload("th", "dport"), json!({ "set": DNS_PORTS })),
                json!({ "reject": null }),
            ],
        );
    }

    /// The LAN networks; `field` is `daddr` going out, `saddr` coming in.
    fn lan(&mut self, chain: &str, field: &str, v4: bool) {
        if v4 {
            self.rule(
                chain,
                vec![eq(payload("ip", field), nets(&LAN_NETS_V4)), accept()],
            );
        }
        self.rule(
            chain,
            vec![eq(payload("ip6", field), nets(&LAN_NETS_V6)), accept()],
        );
    }

    /// `rules.rs`, `add_reject_rules`: TCP reset, then no-route.
    fn reject_rest(&mut self, chain: &str) {
        let no_route = if self.family == INET {
            json!({ "reject": { "type": "icmpx", "expr": "no-route" } })
        } else {
            json!({ "reject": { "type": "icmpv6", "expr": "no-route" } })
        };
        self.rule(
            chain,
            vec![
                eq(meta("l4proto"), json!("tcp")),
                json!({ "reject": { "type": "tcp reset" } }),
            ],
        );
        self.rule(chain, vec![no_route]);
    }
}

/// `inet velia_ks`.
/// `api`: the chain of the API exception and the jump to it.
/// `split_uid`: the owner whose marked sockets pass (only with split).
fn kill_switch_table(
    commands: &mut Vec<Value>,
    policy: &Policy,
    api: bool,
    split_uid: Option<u32>,
) {
    let mut t = Table::new(commands, INET, TABLE);
    let split = policy.wants_split().then_some(policy.split_mode);
    if split.is_some() {
        let (v4, v6) = split_nets(policy);
        t.set("split_v4", "ipv4_addr", &v4);
        t.set("split_v6", "ipv6_addr", &v6);
    }
    if api {
        t.regular_chain(API_CHAIN);
    }

    // output: 1-12.
    t.loopback(OUTPUT);
    t.established(OUTPUT);
    t.ndp_out();
    t.dhcpv4(OUTPUT);
    t.dhcpv6_out();
    t.tunnel_out(OUTPUT, policy.tunnel_index);
    if split == Some(Split::Include) {
        t.split(OUTPUT, true, json!({ "reject": null }));
    }
    if let (Some(_), Some(uid)) = (split, split_uid) {
        t.split_fwmark(OUTPUT, uid);
    }
    t.server(policy);
    if api {
        // Filled by [`ApiException`] right after this document.
        t.rule(OUTPUT, vec![json!({ "jump": { "target": API_CHAIN } })]);
    }
    if split == Some(Split::Exclude) {
        t.split(OUTPUT, true, accept());
    }
    t.dns_reject(OUTPUT);
    if policy.allow_lan {
        t.lan(OUTPUT, "daddr", true);
    }
    t.reject_rest(OUTPUT);

    // input. The drops for the tunnel's addresses come right after
    // loopback, before the established connections and DHCP: conntrack does
    // not look at the interface, so a packet injected into a tunnel
    // connection from the LAN would pass there (CVE-2019-14899).
    t.loopback(INPUT);
    for (family, address) in [
        ("ip", IpAddr::from(TUNNEL_IPV4)),
        ("ip6", IpAddr::from(TUNNEL_IPV6)),
    ] {
        // Only from the engaged tunnel's index; with none, from nowhere.
        let mut expr = Vec::new();
        if let Some(index) = policy.tunnel_index {
            expr.push(ne(meta("iif"), json!(index)));
        }
        expr.push(eq(payload(family, "daddr"), json!(address.to_string())));
        expr.push(json!({ "drop": null }));
        t.rule(INPUT, expr);
    }
    t.established(INPUT);
    t.ndp_in();
    t.dhcpv4(INPUT);
    t.dhcpv6_in();
    if let Some(index) = policy.tunnel_index {
        t.rule(INPUT, vec![eq(meta("iif"), json!(index)), accept()]);
    }
    if policy.allow_lan {
        t.lan(INPUT, "saddr", true);
    }

    // forward.
    t.tunnel_forward_replies(policy.tunnel_index);
    t.tunnel_out(FORWARD, policy.tunnel_index);
    t.dns_reject(FORWARD);
    if policy.allow_lan {
        t.lan(FORWARD, "daddr", true);
    }
    t.reject_rest(FORWARD);
}

/// `ip6 velia_ks_ipv6`: IPv6 outside a tunnel that does not carry it.
fn ipv6_table(commands: &mut Vec<Value>, policy: &Policy, split_uid: Option<u32>) {
    let mut t = Table::new(commands, IP6, IPV6_TABLE);
    let exclude = policy.wants_split() && policy.split_mode == Split::Exclude;
    if exclude {
        let (_, v6) = split_nets(policy);
        t.set("split_v6", "ipv6_addr", &v6);
    }

    t.loopback(OUTPUT);
    t.established(OUTPUT);
    t.ndp_out();
    t.dhcpv6_out();
    t.tunnel_out(OUTPUT, policy.tunnel_index);
    if let (true, Some(uid)) = (policy.wants_split(), split_uid) {
        t.split_fwmark(OUTPUT, uid);
    }
    t.server(policy);
    if exclude {
        t.split(OUTPUT, false, accept());
    }
    t.lan(OUTPUT, "daddr", false);
    t.reject_rest(OUTPUT);

    t.loopback(INPUT);
    t.established(INPUT);
    t.ndp_in();
    t.dhcpv6_in();
    t.lan(INPUT, "saddr", false);

    t.tunnel_forward_replies(policy.tunnel_index);
    t.tunnel_out(FORWARD, policy.tunnel_index);
    if exclude {
        t.split(FORWARD, false, accept());
    }
    t.lan(FORWARD, "daddr", false);
    t.reject_rest(FORWARD);
}

/// The split networks by family, overlaps merged: an interval set refuses
/// overlapping elements.
fn split_nets(policy: &Policy) -> (Vec<IpNet>, Vec<IpNet>) {
    let all: Vec<IpNet> = policy.split_ips.iter().map(|c| c.net()).collect();
    IpNet::aggregate(&all)
        .into_iter()
        .partition(|n| matches!(n, IpNet::V4(_)))
}

fn unique(ips: &[IpAddr]) -> Vec<IpAddr> {
    let mut seen = Vec::new();
    for ip in ips {
        if !seen.contains(ip) {
            seen.push(*ip);
        }
    }
    seen
}

fn ip_family(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "ip" } else { "ip6" }
}

/// A network of this file. They are constants, checked by the tests.
fn net(s: &str) -> IpNet {
    s.parse()
        .unwrap_or_else(|_| panic!("hard-coded network {s} does not parse"))
}

fn prefix(net: IpNet) -> Value {
    json!({ "prefix": { "addr": net.addr().to_string(), "len": net.prefix_len() } })
}

fn nets(list: &[&str]) -> Value {
    json!({ "set": list.iter().map(|s| prefix(net(s))).collect::<Vec<_>>() })
}

fn eq(left: Value, right: Value) -> Value {
    json!({ "match": { "op": "==", "left": left, "right": right } })
}

fn ne(left: Value, right: Value) -> Value {
    json!({ "match": { "op": "!=", "left": left, "right": right } })
}

fn meta(key: &str) -> Value {
    json!({ "meta": { "key": key } })
}

fn payload(protocol: &str, field: &str) -> Value {
    json!({ "payload": { "protocol": protocol, "field": field } })
}

fn icmpv6(kind: &str) -> [Value; 2] {
    [
        eq(payload("icmpv6", "type"), json!(kind)),
        eq(payload("icmpv6", "code"), json!(0)),
    ]
}

fn ct_established() -> Value {
    json!({ "match": {
        "op": "in",
        "left": { "ct": { "key": "state" } },
        "right": ["established", "related"],
    } })
}

fn ct_reply() -> Value {
    json!({ "match": {
        "op": "==",
        "left": { "ct": { "key": "direction" } },
        "right": "reply",
    } })
}

fn accept() -> Value {
    json!({ "accept": null })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_coded_networks_parse_by_family() {
        assert!(LAN_NETS_V4.iter().all(|s| net(s).addr().is_ipv4()));
        assert!(LAN_NETS_V6.iter().all(|s| net(s).addr().is_ipv6()));
        for s in [NDP_SOLICITED_NODE, LINK_LOCAL] {
            assert!(net(s).addr().is_ipv6());
        }
        for s in DHCPV6_SERVERS.iter().chain([&NDP_ALL_ROUTERS]) {
            assert!(s.parse::<std::net::Ipv6Addr>().is_ok());
        }
        // ipnet prints them back as written.
        for s in LAN_NETS_V4.iter().chain(&LAN_NETS_V6) {
            assert_eq!(net(s).to_string(), *s);
        }
    }
}
