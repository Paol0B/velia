//! `Policy::from_dict`: the trust boundary of `Apply`. Every rule of the
//! security table, hostile values, and random dictionaries that never panic.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use velia_dbus::helper::keys;
use velia_helper::policy::{AppId, Cidr, KillSwitch, Policy, ServerEndpoint, Split};
use zbus::{OwnedVariant, Variant};

type Dict = HashMap<String, OwnedVariant>;

const ALL_KEYS: [&str; 10] = [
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
];

fn owned(value: Variant<'_>) -> OwnedVariant {
    value.try_into_owned().expect("an owned value")
}

fn strings(items: &[&str]) -> OwnedVariant {
    owned(Variant::from(
        items.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
    ))
}

fn ports(items: &[u16]) -> OwnedVariant {
    owned(Variant::from(items.to_vec()))
}

fn valid() -> Dict {
    let mut d = Dict::new();
    d.insert(keys::KILL_SWITCH.into(), owned(Variant::from("advanced")));
    d.insert(keys::ENGAGED.into(), owned(Variant::from(true)));
    d.insert(keys::ALLOW_LAN.into(), owned(Variant::from(false)));
    d.insert(keys::TUNNEL_IPV6.into(), owned(Variant::from(true)));
    d.insert(
        keys::SERVER_IPS.into(),
        strings(&["203.0.113.5", "2001:db8:5645::5"]),
    );
    d.insert(keys::SERVER_UDP_PORTS.into(), ports(&[51820, 443]));
    d.insert(keys::SERVER_TCP_PORTS.into(), ports(&[443]));
    d.insert(keys::SPLIT_MODE.into(), owned(Variant::from("exclude")));
    d.insert(
        keys::SPLIT_APPS.into(),
        strings(&["firefox", "org.kde.konsole"]),
    );
    d.insert(
        keys::SPLIT_IPS.into(),
        strings(&["10.0.0.0/8", "2001:db8::/32"]),
    );
    d
}

fn with(key: &str, value: OwnedVariant) -> Dict {
    let mut d = valid();
    d.insert(key.to_string(), value);
    d
}

/// Asserts that `dict` is refused with an error that names `key`.
#[track_caller]
fn refused(dict: &Dict, key: &str) {
    match Policy::from_dict(dict) {
        Ok(policy) => panic!("{key}: accepted {policy:?}"),
        Err(e) => assert!(e.to_string().contains(key), "{key}: {e}"),
    }
}

#[track_caller]
fn accepted(dict: &Dict) -> Policy {
    Policy::from_dict(dict).unwrap_or_else(|e| panic!("refused: {e}"))
}

fn to_owned_dict(policy: &Policy) -> Dict {
    policy
        .to_dict()
        .into_iter()
        .map(|(k, v)| (k.to_string(), owned(v)))
        .collect()
}

#[test]
fn valid_policy_round_trips() {
    let policy = accepted(&valid());
    let expected = Policy {
        kill_switch: KillSwitch::Advanced,
        engaged: true,
        allow_lan: false,
        tunnel_ipv6: true,
        server: ServerEndpoint {
            ips: vec![
                "203.0.113.5".parse().unwrap(),
                "2001:db8:5645::5".parse().unwrap(),
            ],
            udp_ports: vec![51820, 443],
            tcp_ports: vec![443],
        },
        split_mode: Split::Exclude,
        split_apps: vec![
            "firefox".parse::<AppId>().unwrap(),
            "org.kde.konsole".parse::<AppId>().unwrap(),
        ],
        split_ips: vec![
            "10.0.0.0/8".parse::<Cidr>().unwrap(),
            "2001:db8::/32".parse::<Cidr>().unwrap(),
        ],
        tunnel_index: None,
    };
    assert_eq!(policy, expected);
    assert_eq!(accepted(&to_owned_dict(&policy)), policy);
    let dict = policy.to_dict();
    assert_eq!(dict.len(), ALL_KEYS.len());
    for key in ALL_KEYS {
        assert!(dict.contains_key(key), "{key}");
    }

    let off = Policy::off();
    assert_eq!(accepted(&to_owned_dict(&off)), off);
    assert_eq!(off.kill_switch, KillSwitch::Off);
    assert!(!off.engaged && !off.wants_tables() && !off.wants_ipv6_table() && !off.wants_split());
    assert!(off.server.ips.is_empty() && off.split_apps.is_empty() && off.split_ips.is_empty());

    for (text, mode) in [
        ("off", KillSwitch::Off),
        ("standard", KillSwitch::Standard),
        ("advanced", KillSwitch::Advanced),
    ] {
        assert_eq!(mode.as_str(), text);
        let p = accepted(&with(keys::KILL_SWITCH, owned(Variant::from(text))));
        assert_eq!(p.kill_switch, mode);
    }
    for (text, mode) in [
        ("off", Split::Off),
        ("exclude", Split::Exclude),
        ("include", Split::Include),
    ] {
        assert_eq!(mode.as_str(), text);
        let p = accepted(&with(keys::SPLIT_MODE, owned(Variant::from(text))));
        assert_eq!(p.split_mode, mode);
    }
}

#[test]
fn policy_serde_round_trips_and_validates() {
    let policy = accepted(&valid());
    let json = serde_json::to_string(&policy).unwrap();
    assert!(json.contains("\"advanced\""), "{json}");
    assert!(json.contains("\"10.0.0.0/8\""), "{json}");
    let back: Policy = serde_json::from_str(&json).unwrap();
    assert_eq!(back, policy);
    for (good, bad) in [
        ("\"firefox\"", "\"../x\""),
        ("\"10.0.0.0/8\"", "\"10.0.0.1/8\""),
        ("\"10.0.0.0/8\"", "\"0.0.0.0/0\""),
    ] {
        let hostile = json.replacen(good, bad, 1);
        assert_ne!(hostile, json);
        assert!(serde_json::from_str::<Policy>(&hostile).is_err(), "{bad}");
    }
}

#[test]
fn deserialized_policy_is_validated() {
    let json = serde_json::to_string(&accepted(&valid())).unwrap();
    // Rules that span fields or limit values hold for a state file too.
    for (good, bad) in [
        ("\"203.0.113.5\"", "\"127.0.0.1\""),
        ("\"engaged\":true", "\"engaged\":false"),
        ("\"tcp_ports\":[443]", "\"tcp_ports\":[0]"),
        ("\"udp_ports\":[51820,443]", "\"udp_ports\":[]"),
    ] {
        let hostile = json.replacen(good, bad, 1);
        assert_ne!(hostile, json, "{good}");
        let hostile = if bad.contains("udp_ports") {
            hostile.replacen("\"tcp_ports\":[443]", "\"tcp_ports\":[]", 1)
        } else {
            hostile
        };
        assert!(serde_json::from_str::<Policy>(&hostile).is_err(), "{bad}");
    }
    let ips: Vec<String> = (1..=5).map(|i| format!("\"203.0.113.{i}\"")).collect();
    let five = json.replacen("\"203.0.113.5\",\"2001:db8:5645::5\"", &ips.join(","), 1);
    assert_ne!(five, json);
    assert!(serde_json::from_str::<Policy>(&five).is_err());
    // A field this version does not know is refused, as an unknown key is.
    let extra = json.replacen("{", "{\"interface\":\"eth0\",", 1);
    assert!(serde_json::from_str::<Policy>(&extra).is_err());
    let extra = json.replacen("\"ips\"", "\"interface\":\"eth0\",\"ips\"", 1);
    assert!(serde_json::from_str::<Policy>(&extra).is_err());
}

#[test]
fn every_key_is_required() {
    for key in ALL_KEYS {
        let mut d = valid();
        d.remove(key);
        refused(&d, key);
    }
}

#[test]
fn unknown_key_is_refused() {
    let mut d = valid();
    d.insert("Interface".into(), owned(Variant::from("eth0")));
    let e = Policy::from_dict(&d).unwrap_err();
    assert!(e.to_string().contains("unknown key"), "{e}");
    assert!(!e.to_string().contains("eth0"), "{e}");

    let mut d = valid();
    d.insert("killswitch".into(), owned(Variant::from("off")));
    assert!(Policy::from_dict(&d).is_err());
}

#[test]
fn wrong_type_is_refused() {
    let nested = |v: Variant<'static>| owned(Variant::Variant(Box::new(v)));
    let empty_u32: Vec<u32> = Vec::new();
    let empty_strings: Vec<String> = Vec::new();
    let empty_ports: Vec<u16> = Vec::new();
    for key in [keys::KILL_SWITCH, keys::SPLIT_MODE] {
        for wrong in [
            owned(Variant::from(true)),
            owned(Variant::from(1u32)),
            strings(&["off"]),
            nested(Variant::from("off")),
        ] {
            refused(&with(key, wrong), key);
        }
    }
    for key in [keys::ENGAGED, keys::ALLOW_LAN, keys::TUNNEL_IPV6] {
        for wrong in [
            owned(Variant::from("true")),
            owned(Variant::from(1u32)),
            owned(Variant::from(1u8)),
            nested(Variant::from(true)),
        ] {
            refused(&with(key, wrong), key);
        }
    }
    for key in [keys::SERVER_IPS, keys::SPLIT_APPS, keys::SPLIT_IPS] {
        for wrong in [
            owned(Variant::from("10.0.0.0/8")),
            owned(Variant::from(empty_ports.clone())),
            owned(Variant::from(empty_u32.clone())),
            owned(Variant::from(vec![1u32])),
            nested(Variant::from(empty_strings.clone())),
        ] {
            refused(&with(key, wrong), key);
        }
    }
    for key in [keys::SERVER_UDP_PORTS, keys::SERVER_TCP_PORTS] {
        for wrong in [
            owned(Variant::from(443u16)),
            owned(Variant::from(empty_u32.clone())),
            owned(Variant::from(vec![443u32])),
            owned(Variant::from(empty_strings.clone())),
            owned(Variant::from(vec![443i16])),
            nested(Variant::from(vec![443u16])),
        ] {
            refused(&with(key, wrong), key);
        }
    }
}

fn numbered(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}{i}")).collect()
}

fn owned_strings(items: Vec<String>) -> OwnedVariant {
    owned(Variant::from(items))
}

#[test]
fn limits() {
    let ips = |n: usize| -> Vec<String> { (1..=n).map(|i| format!("203.0.113.{i}")).collect() };
    accepted(&with(keys::SERVER_IPS, owned_strings(ips(4))));
    refused(
        &with(keys::SERVER_IPS, owned_strings(ips(5))),
        keys::SERVER_IPS,
    );

    for key in [keys::SERVER_UDP_PORTS, keys::SERVER_TCP_PORTS] {
        let many: Vec<u16> = (1..=16).collect();
        accepted(&with(key, ports(&many)));
        let too_many: Vec<u16> = (1..=17).collect();
        refused(&with(key, ports(&too_many)), key);
        refused(&with(key, ports(&[443, 0])), key);
        accepted(&with(key, ports(&[65535])));
    }

    accepted(&with(keys::SPLIT_APPS, owned_strings(numbered("app", 100))));
    refused(
        &with(keys::SPLIT_APPS, owned_strings(numbered("app", 101))),
        keys::SPLIT_APPS,
    );
    accepted(&with(
        keys::SPLIT_APPS,
        owned_strings(vec!["a".repeat(255)]),
    ));

    let cidrs = |n: usize| -> Vec<String> { (0..n).map(|i| format!("10.{i}.0.0/16")).collect() };
    accepted(&with(keys::SPLIT_IPS, owned_strings(cidrs(100))));
    refused(
        &with(keys::SPLIT_IPS, owned_strings(cidrs(101))),
        keys::SPLIT_IPS,
    );
    accepted(&with(
        keys::SPLIT_IPS,
        strings(&["128.0.0.0/1", "8000::/1"]),
    ));
    accepted(&with(
        keys::SPLIT_IPS,
        strings(&["192.0.2.1/32", "2001:db8::1/128"]),
    ));
}

#[test]
fn hostile_values_are_refused() {
    let long = "a".repeat(256);
    let injection = "velia0\"; flush ruleset";
    let server_ips = [
        injection,
        "0.0.0.0/0",
        "::/0",
        "::ffff:192.0.2.1",
        "0.0.0.0",
        "::",
        "127.0.0.1",
        "::1",
        "224.0.0.1",
        "ff02::1",
        "fe80::1",
        "169.254.10.1",
        "255.255.255.255",
        "10.0.0.1/8",
        "203.0.113.5\n",
        " 203.0.113.5",
        "",
        &long,
        "::192.0.2.1",
        "0.1.2.3",
        "fe80::1%eth0",
        "2001:db8::5%1",
        "010.0.0.1",
        "203.0.113.05",
        "\u{ff11}.2.3.4",
        // Not the canonical text of the address.
        "2001:DB8::5",
        "2001:db8:0:0:0:0:0:5",
        "2001:0db8::5",
    ];
    for bad in server_ips {
        refused(&with(keys::SERVER_IPS, strings(&[bad])), keys::SERVER_IPS);
    }
    let split_ips = [
        injection,
        "0.0.0.0/0",
        "::/0",
        "10.0.0.1/8",
        "2001:db8::1/32",
        "10.0.0.0",
        "10.0.0.0/33",
        "10.0.0.0/8\n",
        "",
        &long,
        // Not the canonical text of the network.
        "010.0.0.0/8",
        "10.0.0.0/08",
        "010.000.000.000/08",
        "2001:DB8::/32",
        "2001:0db8::/32",
        "2001:db8:0:0::/64",
        "\u{ff11}0.0.0.0/8",
        // IPv4-mapped IPv6 networks: IPv4 goes in IPv4 form.
        "::ffff:10.0.0.0/104",
        "::ffff:0.0.0.0/96",
    ];
    for bad in split_ips {
        refused(&with(keys::SPLIT_IPS, strings(&[bad])), keys::SPLIT_IPS);
    }
    let apps = [
        injection,
        "org.x/../y",
        "a..b",
        "..",
        ".hidden",
        "-x",
        "_x",
        "a\nb",
        "firefox\n",
        "a b",
        "é",
        "",
        &long,
    ];
    for bad in apps {
        refused(&with(keys::SPLIT_APPS, strings(&[bad])), keys::SPLIT_APPS);
    }
    for key in [keys::KILL_SWITCH, keys::SPLIT_MODE] {
        for bad in [injection, "Advanced", "off\n", "", &long] {
            refused(&with(key, owned(Variant::from(bad))), key);
        }
    }
}

#[test]
fn server_rules() {
    let mut d = with(keys::ENGAGED, owned(Variant::from(false)));
    refused(&d, keys::SERVER_IPS);
    d.insert(keys::SERVER_IPS.into(), strings(&[]));
    let p = accepted(&d);
    assert!(!p.engaged && p.server.ips.is_empty());

    let mut d = valid();
    d.insert(keys::SERVER_UDP_PORTS.into(), ports(&[]));
    d.insert(keys::SERVER_TCP_PORTS.into(), ports(&[]));
    refused(&d, keys::SERVER_IPS);
    d.insert(keys::SERVER_TCP_PORTS.into(), ports(&[443]));
    accepted(&d);

    // Engaged while the server is not known yet: no IP, no port.
    let mut d = valid();
    d.insert(keys::SERVER_IPS.into(), strings(&[]));
    d.insert(keys::SERVER_UDP_PORTS.into(), ports(&[]));
    d.insert(keys::SERVER_TCP_PORTS.into(), ports(&[]));
    accepted(&d);
}

#[test]
fn derived_flags() {
    use KillSwitch::{Advanced, Off, Standard};
    // (kill switch, engaged, tunnel IPv6) → (tables, IPv6 table, split)
    let table = [
        (Off, false, false, (false, false, false)),
        (Off, false, true, (false, false, false)),
        (Off, true, false, (false, true, true)),
        (Off, true, true, (false, false, true)),
        (Standard, false, false, (false, false, false)),
        (Standard, false, true, (false, false, false)),
        (Standard, true, false, (true, false, true)),
        (Standard, true, true, (true, false, true)),
        (Advanced, false, false, (true, false, false)),
        (Advanced, false, true, (true, false, false)),
        (Advanced, true, false, (true, false, true)),
        (Advanced, true, true, (true, false, true)),
    ];
    for (kill_switch, engaged, tunnel_ipv6, expected) in table {
        let policy = Policy {
            kill_switch,
            engaged,
            tunnel_ipv6,
            split_mode: Split::Include,
            ..Policy::off()
        };
        assert_eq!(
            (
                policy.wants_tables(),
                policy.wants_ipv6_table(),
                policy.wants_split()
            ),
            expected,
            "{kill_switch:?} engaged {engaged} tunnel_ipv6 {tunnel_ipv6}"
        );
        let off = Policy {
            split_mode: Split::Off,
            ..policy
        };
        assert!(!off.wants_split());
    }
}

#[test]
fn error_text_names_the_key_only() {
    for (key, bad) in [
        (keys::SERVER_IPS, "127.0.0.1"),
        (keys::SERVER_IPS, "198.51.100.77/24"),
        (keys::SPLIT_IPS, "198.51.100.77/24"),
        (keys::SPLIT_APPS, "secret-app/.."),
    ] {
        let e = Policy::from_dict(&with(key, strings(&[bad]))).unwrap_err();
        let text = e.to_string();
        assert!(text.contains(key), "{text}");
        assert!(!text.contains(bad), "{text}");
        assert!(!text.contains("198.51"), "{text}");
    }
    let e =
        Policy::from_dict(&with(keys::KILL_SWITCH, owned(Variant::from("hunter2")))).unwrap_err();
    assert!(!e.to_string().contains("hunter2"), "{e}");
}

/// splitmix64: a fixed seed gives the same dictionaries on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// Mostly short, sometimes up to 300.
    fn length(&mut self) -> usize {
        if self.below(8) == 0 {
            self.below(301)
        } else {
            self.below(6)
        }
    }
}

const POOL: [&str; 24] = [
    "off",
    "standard",
    "advanced",
    "exclude",
    "include",
    "firefox",
    "org.kde.konsole",
    "203.0.113.5",
    "2001:db8:5645::5",
    "10.0.0.0/8",
    "2001:db8::/32",
    "0.0.0.0/0",
    "::/0",
    "::ffff:192.0.2.1",
    "127.0.0.1",
    "fe80::1",
    "255.255.255.255",
    "10.0.0.1/8",
    "org.x/../y",
    "velia0\"; flush ruleset",
    "a\nb",
    "",
    "é",
    "\u{0}",
];

fn random_string(rng: &mut Rng) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdefABCDEF.:/-_ \"\\;\n";
    match rng.below(3) {
        0 => POOL[rng.below(POOL.len())].to_string(),
        1 => (0..rng.length())
            .map(|_| ALPHABET[rng.below(ALPHABET.len())] as char)
            .collect(),
        _ => (0..rng.length())
            .map(|_| char::from_u32(rng.below(0x800) as u32).unwrap_or('x'))
            .collect(),
    }
}

fn random_value(rng: &mut Rng, depth: u8) -> Variant<'static> {
    match rng.below(11) {
        0 => Variant::from(rng.below(2) == 0),
        1 => Variant::from(rng.next() as u16),
        2 => Variant::from(rng.next() as u32),
        3 => Variant::from(rng.next() as i64),
        4 => Variant::from(random_string(rng)),
        5 => Variant::from(
            (0..rng.length())
                .map(|_| random_string(rng))
                .collect::<Vec<_>>(),
        ),
        6 => Variant::from(
            (0..rng.length())
                .map(|_| rng.next() as u16 % 8)
                .collect::<Vec<_>>(),
        ),
        7 => Variant::from(
            (0..rng.length())
                .map(|_| rng.next() as u32)
                .collect::<Vec<_>>(),
        ),
        8 => Variant::from(
            (0..rng.length())
                .map(|_| rng.next() as u16)
                .collect::<Vec<_>>(),
        ),
        9 if depth < 2 => Variant::Variant(Box::new(random_value(rng, depth + 1))),
        _ => Variant::from(rng.next() as u8),
    }
}

/// A value of the key's own type, with random content.
fn typed_value(rng: &mut Rng, key: &str) -> Variant<'static> {
    match key {
        keys::KILL_SWITCH | keys::SPLIT_MODE => Variant::from(random_string(rng)),
        keys::ENGAGED | keys::ALLOW_LAN | keys::TUNNEL_IPV6 => Variant::from(rng.below(2) == 0),
        keys::SERVER_UDP_PORTS | keys::SERVER_TCP_PORTS => Variant::from(
            (0..rng.length())
                .map(|_| rng.next() as u16 % 4)
                .collect::<Vec<_>>(),
        ),
        _ => Variant::from(
            (0..rng.length())
                .map(|_| random_string(rng))
                .collect::<Vec<_>>(),
        ),
    }
}

fn random_dict(rng: &mut Rng) -> Dict {
    let mut d = if rng.below(2) == 0 {
        valid()
    } else {
        Dict::new()
    };
    for _ in 0..rng.below(12) {
        let key = if rng.below(6) == 0 {
            random_string(rng)
        } else {
            ALL_KEYS[rng.below(ALL_KEYS.len())].to_string()
        };
        match rng.below(5) {
            0 => {
                d.remove(&key);
            }
            1 | 2 => {
                let value = typed_value(rng, &key);
                d.insert(key, owned(value));
            }
            _ => {
                let value = random_value(rng, 0);
                d.insert(key, owned(value));
            }
        }
    }
    d
}

#[test]
fn random_policies_never_panic() {
    let started = Instant::now();
    let mut rng = Rng(0x5645_4C41_0000_0003);
    let mut ok = 0usize;
    for i in 0..100_000 {
        let dict = random_dict(&mut rng);
        let result = catch_unwind(AssertUnwindSafe(|| Policy::from_dict(&dict)))
            .unwrap_or_else(|_| panic!("from_dict panicked on dictionary {i}"));
        if let Ok(policy) = result {
            ok += 1;
            // What is accepted goes back out and in unchanged.
            assert_eq!(accepted(&to_owned_dict(&policy)), policy, "dictionary {i}");
        }
    }
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(30), "{elapsed:?}");
    // Both sides are reached: some dictionaries pass, most do not.
    assert!(ok > 100 && ok < 90_000, "{ok} accepted");
}
