//! The nftables documents of the kill switch, checked without a kernel:
//! golden files, the order of the rules, and what text may reach `nft`.

mod common;

use std::net::IpAddr;
use std::sync::Arc;

use serde_json::Value;
use velia_helper::nft::{
    API_CHAIN, IPV6_TABLE, RuleInput, TABLE, api_exception, checked_document, document,
    is_daemon_cgroup, removal_document,
};
use velia_helper::policy::{AppId, Cidr, KillSwitch, Policy, ServerEndpoint, Split};

use common::{Case, DAEMON_CGROUP, cases, golden};

/// The owner of every case: the VM's user.
const OWNER: u32 = 1000;

/// The interface index of the engaged tunnel in every engaged case, as
/// the daemon sends it once the tunnel is up.
const TUNNEL_INDEX: u32 = 7;

fn doc_of(case: &Case) -> Value {
    let policy = Policy {
        tunnel_index: case.policy.engaged.then_some(TUNNEL_INDEX),
        ..case.policy.clone()
    };
    let input = RuleInput {
        policy: &policy,
        daemon_cgroup: case.daemon_cgroup,
        // The VM's user, uid 1000, owns every case.
        split_uid: Some(OWNER),
    };
    let checked = checked_document(&input).expect("a valid case");
    assert_eq!(checked, document(&input), "{}", case.name);
    checked
}

fn commands(doc: &Value) -> &Vec<Value> {
    doc["nftables"].as_array().expect("an nftables array")
}

/// The rules of one chain, each serialized, in order.
fn chain(doc: &Value, family: &str, table: &str, name: &str) -> Vec<String> {
    commands(doc)
        .iter()
        .filter_map(|c| c.get("add")?.get("rule"))
        .filter(|r| r["family"] == family && r["table"] == table && r["chain"] == name)
        .map(|r| r["expr"].to_string())
        .collect()
}

fn index_of(rules: &[String], what: impl Fn(&str) -> bool) -> Option<usize> {
    rules.iter().position(|r| what(r))
}

fn is_dns_reject(rule: &str) -> bool {
    rule.contains("853") && rule.contains("\"reject\"")
}

/// A LAN accept: a set of prefixes, not NDP (icmpv6) and not DHCP (sport).
fn is_lan(rule: &str) -> bool {
    rule.contains("\"prefix\"")
        && rule.contains("\"set\"")
        && rule.contains("\"accept\"")
        && !rule.contains("icmpv6")
        && !rule.contains("sport")
}

#[test]
fn golden_documents_match() {
    let bless = std::env::var("VELIA_BLESS").as_deref() == Ok("1");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let mut differ = Vec::new();
    for case in cases() {
        let doc = doc_of(&case);
        if bless {
            let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
            std::fs::write(dir.join(format!("{}.json", case.name)), text).unwrap();
            continue;
        }
        let expected: Value = serde_json::from_str(golden(case.name))
            .unwrap_or_else(|e| panic!("golden {}: {e}", case.name));
        if doc != expected {
            differ.push(case.name);
        }
    }
    assert!(
        !bless,
        "VELIA_BLESS=1 rewrote the golden files: read each one, then run again without it"
    );
    assert!(
        differ.is_empty(),
        "documents differ from golden: {differ:?}"
    );
}

/// The categories of the output chain of `velia_ks`, numbered 1-12.
fn output_category(rule: &str) -> u8 {
    if rule.contains("\"jump\"") && rule.contains(API_CHAIN) {
        8
    } else if rule.contains("@split_v") && rule.contains("\"reject\"") {
        5
    } else if rule.contains("@split_v") && rule.contains("\"accept\"") {
        9
    } else if is_dns_reject(rule) {
        10
    } else if rule.contains("icmpv6") || rule.contains("\"sport\"") {
        3
    } else if rule.contains("\"ct\"") {
        2
    } else if rule.contains("\"mark\"") {
        6
    } else if rule.contains("\"oifname\"") && rule.contains("\"lo\"") {
        1
    } else if rule.contains("\"oif\"") {
        4
    } else if rule.contains("\"dport\"") {
        7
    } else if is_lan(rule) {
        11
    } else if rule.contains("\"reject\"") {
        12
    } else {
        panic!("unknown output rule {rule}")
    }
}

#[test]
fn output_rule_order() {
    let policy = Policy {
        allow_lan: true,
        split_mode: Split::Include,
        split_apps: vec!["org.mozilla.firefox".parse::<AppId>().unwrap()],
        split_ips: vec!["192.0.2.0/24".parse::<Cidr>().unwrap()],
        tunnel_index: Some(TUNNEL_INDEX),
        ..common::standard_engaged()
    };
    let doc = checked_document(&RuleInput {
        policy: &policy,
        daemon_cgroup: Some(DAEMON_CGROUP),
        split_uid: Some(OWNER),
    })
    .unwrap();
    let rules = chain(&doc, "inet", TABLE, "output");
    let categories: Vec<u8> = rules.iter().map(|r| output_category(r)).collect();
    assert!(
        categories.is_sorted(),
        "output rules out of order: {categories:?}"
    );
    for wanted in [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12] {
        assert!(
            categories.contains(&wanted),
            "rule {wanted} missing: {categories:?}"
        );
    }
    // The include mode never accepts its networks.
    assert!(!categories.contains(&9));
    // Rule 3: 4 NDP, 1 DHCPv4, 2 DHCPv6. Rule 7: two IPs, UDP and TCP each.
    assert_eq!(categories.iter().filter(|c| **c == 3).count(), 7);
    assert_eq!(categories.iter().filter(|c| **c == 7).count(), 4);
    // Rule 12 is the end: TCP reset, then no-route.
    let last = &rules[rules.len() - 2..];
    assert!(last[0].contains("tcp reset"), "{}", last[0]);
    assert!(last[1].contains("no-route"), "{}", last[1]);
}

#[test]
fn dns_reject_precedes_lan() {
    let mut seen = 0;
    for case in cases() {
        let doc = doc_of(&case);
        for name in ["output", "forward"] {
            let rules = chain(&doc, "inet", TABLE, name);
            let lan = index_of(&rules, is_lan);
            let dns = index_of(&rules, is_dns_reject);
            if let Some(lan) = lan {
                let dns =
                    dns.unwrap_or_else(|| panic!("{} {name}: LAN without DNS reject", case.name));
                assert!(dns < lan, "{} {name}: DNS reject after LAN", case.name);
                seen += 1;
            }
            if !rules.is_empty() {
                assert!(dns.is_some(), "{} {name}: no DNS reject", case.name);
            }
        }
    }
    assert!(seen >= 4, "too few chains with LAN rules: {seen}");
}

fn server_rules_carry_ports(doc: &Value, server: &ServerEndpoint) {
    for c in commands(doc) {
        let Some(rule) = c.get("add").and_then(|a| a.get("rule")) else {
            continue;
        };
        let text = rule["expr"].to_string();
        for ip in &server.ips {
            if text.contains(&format!("\"right\":\"{ip}\"")) {
                assert!(
                    text.contains("\"dport\""),
                    "server rule without ports: {text}"
                );
                assert!(text.contains("\"accept\""), "{text}");
            }
        }
    }
}

#[test]
fn server_rule_carries_ports() {
    let mut rules = 0;
    for case in cases() {
        let doc = doc_of(&case);
        server_rules_carry_ports(&doc, &case.policy.server);
        rules += chain(&doc, "inet", TABLE, "output")
            .iter()
            .filter(|r| r.contains("198.18.77.2"))
            .count();
    }
    assert!(rules > 0, "no server rule in any case");
}

#[test]
fn cve_2019_14899_drop_precedes_lan_input() {
    let mut seen = 0;
    for case in cases() {
        let doc = doc_of(&case);
        let rules = chain(&doc, "inet", TABLE, "input");
        if rules.is_empty() {
            continue;
        }
        seen += 1;
        let later = [
            index_of(&rules, is_lan),
            index_of(&rules, |r| r.contains("\"ct\"")),
            index_of(&rules, |r| {
                r.contains("\"iif\"") && r.contains("\"accept\"")
            }),
        ];
        for address in ["10.2.0.2", "2a07:b944::2:2"] {
            // From anywhere but the engaged tunnel's index; with no
            // index (not engaged), from anywhere.
            let drop = index_of(&rules, |r| {
                r.contains(&format!("\"right\":\"{address}\""))
                    && r.contains("\"drop\"")
                    && (!case.policy.engaged || (r.contains("\"iif\"") && r.contains("\"!=\"")))
            })
            .unwrap_or_else(|| panic!("{}: no drop for {address}", case.name));
            for index in later.into_iter().flatten() {
                assert!(drop < index, "{}: drop for {address} too late", case.name);
            }
        }
    }
    assert!(seen >= 6, "too few cases with an input chain: {seen}");
}

fn our_table(family: &Value, name: &Value) -> bool {
    (family == "inet" && name == TABLE) || (family == "ip6" && name == IPV6_TABLE)
}

#[test]
fn removal_touches_only_velia_tables() {
    let doc = removal_document();
    let cmds = commands(&doc);
    assert_eq!(cmds.len(), 4);
    for c in cmds {
        let (verb, body) = c.as_object().unwrap().iter().next().unwrap();
        assert!(verb == "add" || verb == "delete", "{c}");
        let table = &body["table"];
        assert!(our_table(&table["family"], &table["name"]), "{c}");
    }
    assert!(!doc.to_string().contains("flush"));
    assert!(!doc.to_string().contains("ruleset"));
    // Every policy document starts with the same removal and touches only
    // the two tables.
    for case in cases() {
        let doc = doc_of(&case);
        assert_eq!(commands(&doc)[..4], cmds[..], "{}", case.name);
        for c in commands(&doc) {
            let (verb, body) = c.as_object().unwrap().iter().next().unwrap();
            assert!(verb == "add" || verb == "delete", "{c}");
            let (kind, object) = body.as_object().unwrap().iter().next().unwrap();
            let name = if kind == "table" {
                &object["name"]
            } else {
                &object["table"]
            };
            assert!(our_table(&object["family"], name), "{}: {c}", case.name);
        }
        assert!(!doc.to_string().contains("flush"));
    }
}

#[test]
fn tables_follow_the_policy() {
    for case in cases() {
        let doc = doc_of(&case);
        let created: Vec<String> = commands(&doc)[4..]
            .iter()
            .filter_map(|c| c.get("add")?.get("table"))
            .map(|t| {
                format!(
                    "{} {}",
                    t["family"].as_str().unwrap(),
                    t["name"].as_str().unwrap()
                )
            })
            .collect();
        let mut wanted = Vec::new();
        if case.policy.wants_tables() {
            wanted.push(format!("inet {TABLE}"));
        }
        if case.policy.wants_ipv6_table() {
            wanted.push(format!("ip6 {IPV6_TABLE}"));
        }
        assert_eq!(created, wanted, "{}", case.name);
    }
    let names: Vec<_> = cases().iter().map(|c| c.name).collect();
    assert_eq!(names.len(), 9);
}

#[test]
fn split_sets_exist_only_with_split() {
    for case in cases() {
        let text = doc_of(&case).to_string();
        let sets = text.contains("\"split_v4\"");
        assert_eq!(
            sets,
            case.policy.wants_split() && case.policy.wants_tables(),
            "{}",
            case.name
        );
    }
}

#[test]
fn daemon_cgroup_rule_only_with_a_valid_path() {
    let policy = common::advanced_idle();
    let with = |cgroup| {
        document(&RuleInput {
            policy: &policy,
            daemon_cgroup: cgroup,
            split_uid: None,
        })
        .to_string()
    };
    let exception = |cgroup| {
        api_exception(&RuleInput {
            policy: &policy,
            daemon_cgroup: cgroup,
            split_uid: None,
        })
    };
    // The path never goes into the JSON document: only the jump does.
    let text = with(Some(DAEMON_CGROUP));
    assert!(text.contains("\"jump\"") && !text.contains("velia-daemon"));
    assert!(!with(None).contains("\"jump\""));
    assert!(!with(None).contains(API_CHAIN));
    assert_eq!(
        exception(Some(DAEMON_CGROUP)).unwrap().script(),
        "flush chain inet velia_ks api_exception\n\
         add rule inet velia_ks api_exception socket cgroupv2 level 5 \
         \"user.slice/user-1000.slice/user@1000.service/app.slice/velia-daemon.service\" \
         tcp dport 443 accept\n"
    );
    assert_eq!(exception(None), None);
    // No kill switch table, or an invalid policy: no exception either.
    for other in [Policy::off(), {
        let mut p = common::advanced_idle();
        p.server.tcp_ports = vec![0];
        p
    }] {
        let input = RuleInput {
            policy: &other,
            daemon_cgroup: Some(DAEMON_CGROUP),
            split_uid: None,
        };
        assert_eq!(api_exception(&input), None);
        assert!(!document(&input).to_string().contains("\"jump\""));
    }
    for hostile in HOSTILE_CGROUPS {
        let text = with(Some(hostile));
        assert!(!text.contains("\"jump\""), "{hostile:?}");
        assert_eq!(text, with(None), "{hostile:?}");
        assert_eq!(exception(Some(hostile)), None, "{hostile:?}");
        let refused = checked_document(&RuleInput {
            policy: &policy,
            daemon_cgroup: Some(hostile),
            split_uid: None,
        });
        assert!(refused.is_err(), "{hostile:?}");
        assert!(!is_daemon_cgroup(hostile), "{hostile:?}");
    }
    assert!(is_daemon_cgroup(DAEMON_CGROUP));
}

const HOSTILE_CGROUPS: [&str; 14] = [
    "",
    "velia0\"; flush ruleset",
    "/user.slice/user-1000.slice/user@1000.service/app.slice/velia-daemon.service",
    "user.slice/user-1000.slice/user@1000.service/app.slice/velia-daemon.service/",
    "user.slice/user-1000.slice/user@1001.service/app.slice/velia-daemon.service",
    "user.slice/user-.slice/user@.service/app.slice/velia-daemon.service",
    "user.slice/user-1000.slice/user@1000.service/app.slice/velia-daemon.service\n",
    "user.slice/user-1000.slice/user@1000.service/app.slice/../velia-daemon.service",
    "user.slice/user-1000.slice/user@1000.service/app.slice/evil.service",
    "user.slice/user-1x00.slice/user@1x00.service/app.slice/velia-daemon.service",
    "user.slice/user-１000.slice/user@１000.service/app.slice/velia-daemon.service",
    "user.slice/user-99999999999.slice/user@99999999999.service/app.slice/velia-daemon.service",
    // Not the canonical text of a u32: a leading zero, and one past u32::MAX.
    "user.slice/user-01000.slice/user@01000.service/app.slice/velia-daemon.service",
    "user.slice/user-4294967296.slice/user@4294967296.service/app.slice/velia-daemon.service",
];

#[test]
fn invalid_policy_is_refused_and_never_opens() {
    let mut policy = common::standard_engaged();
    policy.server.udp_ports = vec![0];
    let input = RuleInput {
        policy: &policy,
        daemon_cgroup: None,
        split_uid: None,
    };
    assert!(checked_document(&input).is_err());
    // `document` cannot fail: it blocks as the advanced kill switch with the
    // LAN blocked too, and lets nothing of the invalid policy through.
    let doc = document(&input);
    let fallback = Policy {
        kill_switch: KillSwitch::Advanced,
        allow_lan: false,
        ..Policy::off()
    };
    assert_eq!(
        doc,
        document(&RuleInput {
            policy: &fallback,
            daemon_cgroup: None,
            split_uid: None,
        })
    );
    assert!(!doc.to_string().contains("198.18.77.2"));
}

/// splitmix64: a fixed seed gives the same policies on every run.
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

    fn ip(&mut self) -> IpAddr {
        if self.flag() {
            IpAddr::from((self.next() as u32).to_be_bytes())
        } else {
            let hi = u128::from(self.next()) << 64;
            IpAddr::from((hi | u128::from(self.next())).to_be_bytes())
        }
    }

    fn ports(&mut self) -> Vec<u16> {
        (0..self.below(4))
            .map(|_| 1 + self.below(65535) as u16)
            .collect()
    }

    fn policy(&mut self) -> Policy {
        let modes = [KillSwitch::Off, KillSwitch::Standard, KillSwitch::Advanced];
        let splits = [Split::Off, Split::Exclude, Split::Include];
        let engaged = self.flag();
        let ips = if engaged {
            (0..self.below(5)).map(|_| self.ip()).collect()
        } else {
            Vec::new()
        };
        let split_ips = (0..self.below(6))
            .filter_map(|_| {
                let ip = self.ip();
                let max = if ip.is_ipv4() { 32 } else { 128 };
                let len = 1 + self.below(max) as u8;
                let net = ipnet::IpNet::new(ip, len).unwrap().trunc();
                net.to_string().parse::<Cidr>().ok()
            })
            .collect();
        Policy {
            kill_switch: modes[self.below(3) as usize],
            engaged,
            allow_lan: self.flag(),
            tunnel_ipv6: self.flag(),
            server: ServerEndpoint {
                ips,
                udp_ports: self.ports(),
                tcp_ports: self.ports(),
            },
            split_mode: splits[self.below(3) as usize],
            split_apps: vec!["org.example.App".parse().unwrap()],
            split_ips,
            tunnel_index: (engaged && self.flag()).then(|| 1 + self.below(64) as u32),
        }
    }
}

/// The text `document` writes on its own: names, keywords and operators.
const CONSTANTS: &[&str] = &[
    "inet",
    "ip6",
    "ip",
    "velia_ks",
    "velia_ks_ipv6",
    "output",
    "input",
    "forward",
    "filter",
    "drop",
    "==",
    "!=",
    "in",
    "oifname",
    "iifname",
    "oif",
    "iif",
    "l4proto",
    "mark",
    "nfproto",
    "ipv4",
    "daddr",
    "saddr",
    "tcp",
    "udp",
    "th",
    "dport",
    "sport",
    "icmpv6",
    "type",
    "code",
    "nd-router-solicit",
    "nd-neighbor-solicit",
    "nd-neighbor-advert",
    "nd-router-advert",
    "nd-redirect",
    "state",
    "established",
    "related",
    "lo",
    "velia0",
    "interval",
    "ipv4_addr",
    "ipv6_addr",
    "split_v4",
    "split_v6",
    "@split_v4",
    "@split_v6",
    "api_exception",
    "direction",
    "reply",
    "tcp reset",
    "icmpx",
    "no-route",
];

fn check_strings(value: &Value, path: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            // The daemon's path never goes into JSON: it is not allowed here.
            let ok = CONSTANTS.contains(&s.as_str())
                || s.parse::<IpAddr>().is_ok_and(|ip| ip.to_string() == *s);
            assert!(ok, "unchecked string {s:?} at {}", path.join("/"));
        }
        Value::Array(items) => {
            for item in items {
                check_strings(item, path);
            }
        }
        Value::Object(map) => {
            for (key, item) in map {
                path.push(key.clone());
                check_strings(item, path);
                path.pop();
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[test]
fn no_user_string_reaches_nft_unchecked() {
    let mut rng = Rng(0x5645_4C41_0003);
    let mut checked = 0;
    let mut with_tables = 0;
    let mut with_split = 0;
    let mut with_server = 0;
    while checked < 1000 {
        let policy = rng.policy();
        if policy.validate().is_err() {
            continue;
        }
        let uid = rng.below(70000);
        let good = format!(
            "user.slice/user-{uid}.slice/user@{uid}.service/app.slice/velia-daemon.service"
        );
        let pick = rng.below(3);
        let cgroup = match pick {
            0 => None,
            1 => Some(good.as_str()),
            _ => Some(HOSTILE_CGROUPS[rng.below(HOSTILE_CGROUPS.len() as u64) as usize]),
        };
        let doc = document(&RuleInput {
            policy: &policy,
            daemon_cgroup: cgroup,
            split_uid: None,
        });
        check_strings(&doc, &mut Vec::new());
        server_rules_carry_ports(&doc, &policy.server);
        let text = doc.to_string();
        assert!(!text.contains("velia-daemon") && !text.contains("user.slice"));
        if text.contains("\"split_v6\"") {
            with_split += 1;
        }
        if policy
            .server
            .ips
            .iter()
            .any(|ip| text.contains(&format!("\"right\":\"{ip}\"")))
        {
            with_server += 1;
        }
        let input = RuleInput {
            policy: &policy,
            daemon_cgroup: cgroup,
            split_uid: None,
        };
        let exception = api_exception(&input);
        if pick == 2 {
            assert!(!text.contains("\"jump\""), "{cgroup:?}");
            assert_eq!(exception, None, "{cgroup:?}");
        }
        if pick == 1 && policy.wants_tables() {
            assert!(text.contains("\"jump\""));
            // The text transaction holds constants and the checked path only.
            let script = exception.expect("an exception").script().to_owned();
            assert_eq!(
                script.replace(&good, "PATH"),
                "flush chain inet velia_ks api_exception\n\
                 add rule inet velia_ks api_exception socket cgroupv2 level 5 \"PATH\" \
                 tcp dport 443 accept\n"
            );
        } else {
            assert_eq!(exception, None);
        }
        if policy.wants_tables() {
            with_tables += 1;
        }
        checked += 1;
    }
    assert!(
        with_tables > 300,
        "too few policies with tables: {with_tables}"
    );
    assert!(
        with_split > 50,
        "too few policies with split sets: {with_split}"
    );
    assert!(
        with_server > 50,
        "too few policies with server rules: {with_server}"
    );
}

/// Going out, only replies of established flows pass without a rule of
/// their own; a flow opened before the table, and an ICMP error about it,
/// must match velia0, the fwmark, the server, the split or the LAN again.
#[test]
fn established_out_is_reply_only() {
    let mut seen = 0;
    for case in cases() {
        let doc = doc_of(&case);
        for (family, table) in [("inet", TABLE), ("ip6", IPV6_TABLE)] {
            for name in ["output", "forward"] {
                for rule in chain(&doc, family, table, name) {
                    if rule.contains("\"ct\"") {
                        assert!(
                            rule.contains("\"direction\"") && rule.contains("\"reply\""),
                            "{} {table} {name}: {rule}",
                            case.name
                        );
                        seen += 1;
                    }
                }
            }
            // Inbound stays as it was: established of either direction.
            for rule in chain(&doc, family, table, "input") {
                if rule.contains("\"ct\"") {
                    assert!(!rule.contains("\"direction\""), "{}: {rule}", case.name);
                }
            }
        }
    }
    // 12: a case that is not engaged has no tunnel index, and
    // so no forward rule for the tunnel's replies.
    assert!(seen >= 12, "too few established rules: {seen}");
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

#[test]
fn apply_policy_writes_the_document_then_the_exception() {
    use velia_helper::kernel::{
        ApplyError, Kernel, KernelCall, KernelError, RecordingKernel, apply_policy, apply_removal,
    };

    let policy = common::advanced_idle();
    let input = RuleInput {
        policy: &policy,
        daemon_cgroup: Some(DAEMON_CGROUP),
        split_uid: None,
    };
    let kernel = Arc::new(RecordingKernel::new());
    block_on(apply_policy(&kernel, &input)).unwrap();
    assert_eq!(
        kernel.calls(),
        [
            KernelCall::ApplyRules(checked_document(&input).unwrap()),
            KernelCall::ApplyApiException(api_exception(&input).unwrap()),
        ]
    );
    assert_eq!(
        block_on(kernel.list_velia_tables()).unwrap(),
        ["inet velia_ks"]
    );

    // Without a cgroup: the document only.
    let kernel = Arc::new(RecordingKernel::new());
    let none = RuleInput {
        policy: &policy,
        daemon_cgroup: None,
        split_uid: None,
    };
    block_on(apply_policy(&kernel, &none)).unwrap();
    assert_eq!(kernel.calls().len(), 1);

    // A refused policy or path reaches no kernel.
    let kernel = Arc::new(RecordingKernel::new());
    let mut bad = common::standard_engaged();
    bad.server.udp_ports = vec![0];
    let err = block_on(apply_policy(
        &kernel,
        &RuleInput {
            policy: &bad,
            daemon_cgroup: None,
            split_uid: None,
        },
    ))
    .unwrap_err();
    assert!(matches!(err, ApplyError::Policy(_)));
    let err = block_on(apply_policy(
        &kernel,
        &RuleInput {
            policy: &policy,
            daemon_cgroup: Some(HOSTILE_CGROUPS[1]),
            split_uid: None,
        },
    ))
    .unwrap_err();
    assert!(matches!(err, ApplyError::Policy(_)));
    assert!(kernel.calls().is_empty());

    // A failing kernel: the error comes back, the recorded tables stay.
    let kernel = Arc::new(RecordingKernel::new());
    kernel.fail_apply(Some("boom"));
    let err = block_on(apply_policy(&kernel, &input)).unwrap_err();
    assert!(matches!(err, ApplyError::Kernel(KernelError::Command(_))));
    assert!(kernel.tables().is_empty());
    kernel.fail_apply(None);
    block_on(apply_removal(&kernel)).unwrap();
    assert!(kernel.tables().is_empty());
}

#[test]
fn concurrent_applies_never_interleave() {
    use velia_helper::kernel::{KernelCall, RecordingKernel, apply_policy};

    let a = common::advanced_idle();
    let b = Policy {
        allow_lan: false,
        ..common::advanced_idle()
    };
    let other = "user.slice/user-1001.slice/user@1001.service/app.slice/velia-daemon.service";
    let input_a = RuleInput {
        policy: &a,
        daemon_cgroup: Some(DAEMON_CGROUP),
        split_uid: None,
    };
    let input_b = RuleInput {
        policy: &b,
        daemon_cgroup: Some(other),
        split_uid: None,
    };
    let kernel = Arc::new(RecordingKernel::new());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .build()
        .unwrap();
    runtime.block_on(async {
        for _ in 0..50 {
            let (ra, rb) = tokio::join!(
                apply_policy(&kernel, &input_a),
                apply_policy(&kernel, &input_b)
            );
            ra.unwrap();
            rb.unwrap();
        }
    });
    let doc_a = KernelCall::ApplyRules(checked_document(&input_a).unwrap());
    let doc_b = KernelCall::ApplyRules(checked_document(&input_b).unwrap());
    let exc_a = KernelCall::ApplyApiException(api_exception(&input_a).unwrap());
    let exc_b = KernelCall::ApplyApiException(api_exception(&input_b).unwrap());
    let calls = kernel.calls();
    assert_eq!(calls.len(), 200);
    // Every document is followed by its own exception, never by the other's.
    for pair in calls.chunks(2) {
        assert!(
            pair == [doc_a.clone(), exc_a.clone()] || pair == [doc_b.clone(), exc_b.clone()],
            "interleaved: {:?}",
            pair.iter()
                .map(|c| match c {
                    c if *c == doc_a => "doc A",
                    c if *c == doc_b => "doc B",
                    c if *c == exc_a => "exc A",
                    _ => "exc B",
                })
                .collect::<Vec<_>>()
        );
    }
}

// Velia's fwmark is a public constant, and any
// local user can give it to a WireGuard tunnel of their own (another
// `velia0`). A marked packet passes the kill switch only from a socket of
// the owner while split tunneling is on: WireGuard's own packets (a kernel
// socket) pass only by the rule of the server's addresses and ports, and
// nothing marked passes while nothing is engaged.
#[test]
fn the_fwmark_passes_only_for_the_owners_split_sockets() {
    let owner =
        format!(r#"{{"match":{{"left":{{"meta":{{"key":"skuid"}}}},"op":"==","right":{OWNER}}}}}"#);
    let mut seen = 0;
    for case in cases() {
        let doc = doc_of(&case);
        for (family, table) in [("inet", TABLE), ("ip6", IPV6_TABLE)] {
            for name in ["output", "input", "forward"] {
                for rule in chain(&doc, family, table, name) {
                    if !rule.contains("\"mark\"") {
                        continue;
                    }
                    seen += 1;
                    assert_eq!(name, "output", "{}: marked {name} rule {rule}", case.name);
                    assert!(case.policy.wants_split(), "{}: {rule}", case.name);
                    assert!(rule.contains(&owner), "{}: {rule}", case.name);
                }
            }
        }
    }
    assert!(seen > 0, "no case with split tunneling");

    // No owner given: no marked packet passes, split or not.
    for case in cases() {
        let input = RuleInput {
            policy: &case.policy,
            daemon_cgroup: case.daemon_cgroup,
            split_uid: None,
        };
        let doc = document(&input);
        for (family, table) in [("inet", TABLE), ("ip6", IPV6_TABLE)] {
            for name in ["output", "forward"] {
                assert!(
                    chain(&doc, family, table, name)
                        .iter()
                        .all(|r| !r.contains("\"mark\"")),
                    "{}: {family} {name}",
                    case.name
                );
            }
        }
    }
}

// WireGuard's own packets reach only the engaged server. An IPv6
// server address goes in the IPv6 table too, which no longer lets every
// marked packet out.
#[test]
fn ipv6_table_lets_out_only_the_ipv6_server() {
    let policy = Policy {
        kill_switch: KillSwitch::Off,
        tunnel_ipv6: false,
        ..common::standard_engaged()
    };
    let doc = document(&RuleInput {
        policy: &policy,
        daemon_cgroup: None,
        split_uid: Some(OWNER),
    });
    let out = chain(&doc, "ip6", IPV6_TABLE, "output");
    let server: Vec<&String> = out
        .iter()
        .filter(|r| r.contains("2001:db8:5645:77::2"))
        .collect();
    // One rule for the UDP ports, one for the TCP ports.
    assert_eq!(server.len(), 2, "{out:#?}");
    for rule in server {
        assert!(rule.contains("\"dport\""), "{rule}");
    }
    assert!(out.iter().all(|r| !r.contains("198.18.77.2")), "{out:#?}");
}

// `meta skuid 0` also matches kernel sockets,
// another user's WireGuard with the mark included. When root owns the
// rules, no marked packet passes by the owner rule (root has `--recover`).
#[test]
fn a_root_owner_gets_no_fwmark_rule() {
    for case in cases().into_iter().filter(|c| c.policy.wants_split()) {
        let doc = document(&RuleInput {
            policy: &case.policy,
            daemon_cgroup: None,
            split_uid: Some(0),
        });
        for (family, table) in [("inet", TABLE), ("ip6", IPV6_TABLE)] {
            assert!(
                chain(&doc, family, table, "output")
                    .iter()
                    .all(|r| !r.contains("\"mark\"")),
                "{}: {family}",
                case.name
            );
        }
    }
}

/// Whether `rule` names the interface by its name, `velia0`.
fn names_velia0(rule: &str) -> bool {
    rule.contains("\"velia0\"")
}

/// `meta <key> <op> <index>` as the document writes it.
fn index_match(key: &str, op: &str, index: u32) -> String {
    format!(r#"{{"match":{{"left":{{"meta":{{"key":"{key}"}}}},"op":"{op}","right":{index}}}}}"#)
}

// The name `velia0` proves nothing (another user
// with the active session can make a `velia0` of their own, also while the
// owner is engaged with the tunnel down). The tunnel's rules match the
// interface index the daemon reports once its tunnel is up, and only
// while engaged; without it no device passes, and nothing names `velia0`.
#[test]
fn the_tunnel_is_accepted_only_by_its_index() {
    for case in cases() {
        // As the daemon sends them before the tunnel is up: no index.
        let doc = document(&RuleInput {
            policy: &case.policy,
            daemon_cgroup: case.daemon_cgroup,
            split_uid: Some(OWNER),
        });
        for (family, table) in [("inet", TABLE), ("ip6", IPV6_TABLE)] {
            for name in ["output", "input", "forward"] {
                for rule in chain(&doc, family, table, name) {
                    assert!(
                        !names_velia0(&rule),
                        "{}: {family} {name}: {rule}",
                        case.name
                    );
                    assert!(
                        !rule.contains("\"oif\"") && !rule.contains("\"iif\""),
                        "{rule}"
                    );
                }
            }
        }
    }

    let index = 7;
    for policy in [
        common::standard_engaged(),
        Policy {
            kill_switch: KillSwitch::Off,
            tunnel_ipv6: false,
            ..common::standard_engaged()
        },
    ] {
        let policy = Policy {
            tunnel_index: Some(index),
            ..policy
        };
        let doc = document(&RuleInput {
            policy: &policy,
            daemon_cgroup: None,
            split_uid: Some(OWNER),
        });
        let (family, table) = if policy.wants_tables() {
            ("inet", TABLE)
        } else {
            ("ip6", IPV6_TABLE)
        };
        let output = chain(&doc, family, table, "output");
        assert!(
            output
                .iter()
                .any(|r| r.contains(&index_match("oif", "==", index))),
            "{output:#?}"
        );
        let forward = chain(&doc, family, table, "forward");
        assert!(
            forward
                .iter()
                .any(|r| r.contains(&index_match("oif", "==", index))),
            "{forward:#?}"
        );
        for name in ["output", "input", "forward"] {
            assert!(
                chain(&doc, family, table, name)
                    .iter()
                    .all(|r| !names_velia0(r))
            );
        }
        if policy.wants_tables() {
            let input = chain(&doc, family, table, "input");
            assert!(
                input
                    .iter()
                    .any(|r| r.contains(&index_match("iif", "==", index)))
            );
            // CVE-2019-14899: the tunnel's addresses only from that index.
            assert_eq!(
                input
                    .iter()
                    .filter(
                        |r| r.contains(&index_match("iif", "!=", index)) && r.contains("\"drop\"")
                    )
                    .count(),
                2,
                "{input:#?}"
            );
        }
    }
}
