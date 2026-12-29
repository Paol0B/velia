//! The files installed with `velia-helper` (`data/`): the units, the bus
//! policy and activation, the polkit actions, the system user and the
//! bpffs mount. They are read as text; the VM install checks them live.

use std::collections::HashMap;

use velia_dbus::helper::{BUS_NAME, RECOVERED, RECOVERY_INTERFACE, action};

fn data(name: &str) -> String {
    let path = format!("{}/data/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The `Key=Value` lines of a unit, comments and sections dropped, in order.
fn lines(unit: &str) -> Vec<String> {
    unit.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('['))
        .map(str::to_owned)
        .collect()
}

/// The hardening lines both units carry, as they must be. A line
/// here that a unit lacks fails the test.
const HARDENING: &[&str] = &[
    "User=velia-helper",
    "Group=velia-helper",
    "AmbientCapabilities=CAP_NET_ADMIN CAP_BPF",
    "CapabilityBoundingSet=CAP_NET_ADMIN CAP_BPF",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
    "IPAddressDeny=any",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service bpf",
    "SystemCallErrorNumber=EPERM",
    "StateDirectory=velia",
    "StateDirectoryMode=0700",
    "UMask=0077",
    "RuntimeDirectory=velia-helper",
    "RuntimeDirectoryMode=0700",
    "RuntimeDirectoryPreserve=yes",
];

/// Lines that would break the caller checks or widen the service: never.
const FORBIDDEN: &[&str] = &[
    "ProtectProc=",
    "ProcSubset=",
    "PrivatePIDs=",
    "PrivateNetwork=",
    "DBUS_SYSTEM_BUS_ADDRESS",
    "Delegate=",
    "PrivateUsers=",
    "DynamicUser=",
];

/// The key of a `Key=Value` line, trimmed: systemd accepts `Key = value`.
fn key(line: &str) -> &str {
    line.split_once('=').map_or(line, |(k, _)| k).trim()
}

/// The keys an ordering may repeat; every other key appears once.
const REPEATABLE: &[&str] = &["After", "Before", "Wants", "Conflicts"];

/// Every key of `unit` is in `allowed` (the hardening keys besides), and
/// only an ordering key may come twice: an extra `BindPaths=`,
/// `SupplementaryGroups=` or a second `ReadWritePaths=` fails.
fn check_keys(name: &str, unit: &[String], allowed: &[&str]) {
    let hardening: Vec<&str> = HARDENING.iter().map(|l| key(l)).collect();
    for line in unit {
        let k = key(line);
        assert!(
            allowed.contains(&k) || hardening.contains(&k),
            "{name}: unexpected key {k}"
        );
        if !REPEATABLE.contains(&k) {
            assert_eq!(
                unit.iter().filter(|l| key(l) == k).count(),
                1,
                "{name}: {k} more than once"
            );
        }
    }
}

/// Every hardening key once, with its exact value (a second
/// `CapabilityBoundingSet=` or `SystemCallFilter=` line would widen the
/// unit), and no `Exec*` line but `exec`: nothing else runs, as root (`+`,
/// `!`) or otherwise.
fn check_hardening(name: &str, exec: &[&str]) -> Vec<String> {
    let unit = lines(&data(name));
    for want in HARDENING {
        let same_key: Vec<String> = unit
            .iter()
            .filter(|l| key(l) == key(want))
            .map(|l| {
                let (k, v) = l.split_once('=').unwrap();
                format!("{}={}", k.trim(), v.trim())
            })
            .collect();
        assert_eq!(same_key, vec![*want], "{name}: {} once, exactly", key(want));
    }
    let execs: Vec<&String> = unit.iter().filter(|l| l.starts_with("Exec")).collect();
    assert_eq!(execs, exec.to_vec(), "{name}: the Exec lines");
    for bad in FORBIDDEN {
        assert!(
            !unit.iter().any(|l| l.contains(bad)),
            "{name}: must not have {bad}"
        );
    }
    unit
}

#[test]
fn service_unit_has_every_limit() {
    let unit = check_hardening(
        "velia-helper.service",
        &[
            "ExecStartPre=+/usr/bin/chown velia-helper:velia-helper /run/velia/bpf",
            "ExecStart=@libexecdir@/velia-helper",
        ],
    );
    check_keys(
        "velia-helper.service",
        &unit,
        &[
            "Description",
            "After",
            "RequiresMountsFor",
            "Type",
            "BusName",
            "ExecStartPre",
            "ExecStart",
            "ReadWritePaths",
            "Restart",
            "RestartSec",
            "MemoryMax",
            "LimitNOFILE",
            "StartLimitIntervalSec",
            "RestartSteps",
            "RestartMaxDelaySec",
        ],
    );
    for want in [
        // Backstops: four messages of the bus's largest
        // size (128 MiB) and the service's own need fit; past that the
        // service is killed and started again (the rules stay in the
        // kernel), never the machine out of memory. fds are cheap. No
        // start limit: a kill under a flood must never leave D-Bus
        // activation refused (start-limit-hit).
        "MemoryMax=576M",
        "LimitNOFILE=4096",
        "StartLimitIntervalSec=0",
        // A failure at start restarts after 1 s, then up to 30 s
        // between tries, never giving up (and never stuck after a flood).
        "RestartSteps=5",
        "RestartMaxDelaySec=30s",
        "Type=dbus",
        &format!("BusName={BUS_NAME}"),
        "ReadWritePaths=/run/velia/bpf",
        "Restart=on-failure",
        "RestartSec=1",
        "RequiresMountsFor=/run/velia/bpf",
        "After=velia-helper-boot.service",
    ] {
        assert!(unit.iter().any(|l| l == want), "missing {want}");
    }
}

/// The static block, one nft transaction: the
/// advanced kill switch with nothing engaged and the LAN blocked (DHCP and
/// NDP pass), under Velia's own table name, so that the next good write
/// replaces it and `--recover` removes it.
const BOOT_FALLBACK: &str = "add table inet velia_ks; delete table inet velia_ks; \
add table inet velia_ks; \
add chain inet velia_ks output { type filter hook output priority 0; policy drop; }; \
add chain inet velia_ks input { type filter hook input priority 0; policy drop; }; \
add chain inet velia_ks forward { type filter hook forward priority 0; policy drop; }; \
add rule inet velia_ks output oifname \"lo\" accept; \
add rule inet velia_ks output ct state established,related ct direction reply accept; \
add rule inet velia_ks output meta nfproto ipv4 udp sport 68 udp dport 67 accept; \
add rule inet velia_ks output ip6 saddr fe80::/10 ip6 daddr { ff02::1:2, ff05::1:3 } udp sport 546 udp dport 547 accept; \
add rule inet velia_ks output icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept; \
add rule inet velia_ks input iifname \"lo\" accept; \
add rule inet velia_ks input ct state established,related accept; \
add rule inet velia_ks input meta nfproto ipv4 udp sport 67 udp dport 68 accept; \
add rule inet velia_ks input ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept; \
add rule inet velia_ks input icmpv6 type { nd-router-advert, nd-redirect, nd-neighbor-solicit, nd-neighbor-advert } accept";

/// When `--boot` failed (systemd runs `ExecStopPost=` before the
/// unit's start job ends, so `network-pre.target` waits for it) and an
/// advanced kill switch is saved (the marker), the static block goes in.
/// Never while the service holds the lock (a live owner's rules,
/// when the unit is started again by hand), but over any other table,
/// a stale `inet velia_ks` that `nftables.service` loaded at boot included.
/// The flag says what happened: `blocked` once nft took the block,
/// `open` when it did not; nothing when the service holds the lock (its own
/// rules stayed). A success, or no marker: nothing.
fn boot_fallback_line() -> String {
    format!(
        "ExecStopPost=/bin/sh -c 'test \"$$SERVICE_RESULT\" = success || \
         test ! -e /var/lib/velia/boot-advanced || \
         {{ /usr/bin/flock -n /run/velia-helper true || exit 0; \
         /usr/sbin/nft \"$$0\" && echo blocked >/run/velia-helper/boot-failed || \
         echo open >/run/velia-helper/boot-failed; }}' '{BOOT_FALLBACK}'"
    )
}

#[test]
fn boot_fallback_touches_only_velia_ks_and_blocks() {
    // Every command names Velia's table; the other pieces are the inside
    // of a chain's braces.
    for piece in BOOT_FALLBACK.split("; ") {
        assert!(
            piece.starts_with("add table inet velia_ks")
                || piece.starts_with("delete table inet velia_ks")
                || piece.starts_with("add chain inet velia_ks ")
                || piece.starts_with("add rule inet velia_ks ")
                || piece == "policy drop"
                || piece == "}",
            "{piece}"
        );
    }
    for hook in ["output", "input", "forward"] {
        assert!(BOOT_FALLBACK.contains(&format!(
            "add chain inet velia_ks {hook} {{ type filter hook {hook} priority 0; policy drop; }}"
        )));
    }
    for bad in ["flush", "$", "%", "'"] {
        assert!(!BOOT_FALLBACK.contains(bad), "{bad}");
    }
}

#[test]
fn boot_unit_runs_before_the_network() {
    let unit = check_hardening(
        "velia-helper-boot.service",
        &[
            "ExecStart=@libexecdir@/velia-helper --boot",
            &boot_fallback_line(),
        ],
    );
    check_keys(
        "velia-helper-boot.service",
        &unit,
        &[
            "Description",
            "DefaultDependencies",
            "After",
            "Before",
            "Wants",
            "Conflicts",
            "Type",
            "ExecStart",
            "ExecStopPost",
            "WantedBy",
        ],
    );
    for want in [
        "Type=oneshot",
        "After=nftables.service",
        "DefaultDependencies=no",
        "After=local-fs.target systemd-sysusers.service",
        "Before=network-pre.target",
        "Wants=network-pre.target",
        "WantedBy=sysinit.target",
    ] {
        assert!(unit.iter().any(|l| l == want), "missing {want}");
    }
    // It never runs alongside the service: ordered before it as well.
    assert!(
        unit.iter()
            .any(|l| l.starts_with("Before=") && l.contains("velia-helper.service")),
        "the boot unit is ordered before the service"
    );
}

#[test]
fn bpffs_mount_is_its_own_instance() {
    let unit = lines(&data("run-velia-bpf.mount"));
    for want in [
        "What=bpf",
        "Where=/run/velia/bpf",
        "Type=bpf",
        "Options=mode=0700,nosuid,nodev,noexec",
    ] {
        assert!(unit.iter().any(|l| l == want), "missing {want}");
    }
    // Every key once: a second `Options=` would add mount options.
    check_keys(
        "run-velia-bpf.mount",
        &unit,
        &["Description", "What", "Where", "Type", "Options"],
    );
}

#[test]
fn bus_policy_lets_only_velia_helper_own_the_name() {
    let conf = data("io.github.paol0b.Velia.Helper1.conf");
    let own = format!("own=\"{BUS_NAME}\"");
    // Every rule that names `own` of our name.
    let rules: Vec<&str> = conf.split('<').filter(|tag| tag.contains(&own)).collect();
    assert_eq!(rules.len(), 2, "one allow, one deny: {rules:?}");
    let allow: Vec<&&str> = rules.iter().filter(|r| r.starts_with("allow")).collect();
    let deny: Vec<&&str> = rules.iter().filter(|r| r.starts_with("deny")).collect();
    assert_eq!(allow.len(), 1);
    assert_eq!(deny.len(), 1);
    // The allow sits in the velia-helper user's policy, the deny in the
    // default one.
    let user_policy = conf
        .split("<policy user=\"velia-helper\">")
        .nth(1)
        .expect("a policy for user velia-helper")
        .split("</policy>")
        .next()
        .unwrap();
    assert!(user_policy.contains(&format!("<allow {own}/>")));
    let default_policy = conf
        .split("<policy context=\"default\">")
        .nth(1)
        .expect("a default policy")
        .split("</policy>")
        .next()
        .unwrap();
    assert!(default_policy.contains(&format!("<deny {own}/>")));
    for interface in [
        "io.github.paol0b.Velia.Helper1",
        "org.freedesktop.DBus.Introspectable",
        "org.freedesktop.DBus.Peer",
    ] {
        assert!(
            default_policy.contains(&format!(
                "<allow send_destination=\"{BUS_NAME}\" send_interface=\"{interface}\"/>"
            )),
            "send to {interface}"
        );
    }
    // Of Properties, Get and GetAll only: never Set, which decodes
    // its value before the service can refuse it.
    for member in ["Get", "GetAll"] {
        assert!(
            default_policy.contains(&format!(
                "<allow send_destination=\"{BUS_NAME}\" \
                 send_interface=\"org.freedesktop.DBus.Properties\" send_member=\"{member}\"/>"
            )),
            "Properties.{member}"
        );
    }
    // No other allow in the default policy.
    assert_eq!(default_policy.matches("<allow").count(), 5);
}

/// The body of `<policy {opening}>` in the bus policy.
fn policy_of<'a>(conf: &'a str, opening: &str) -> &'a str {
    conf.split(&format!("<policy {opening}>"))
        .nth(1)
        .unwrap_or_else(|| panic!("a policy {opening}"))
        .split("</policy>")
        .next()
        .unwrap()
}

// The hint of `--recover` may come only from root and
// velia-helper; nobody else sends a signal on its interface.
#[test]
fn bus_policy_lets_only_root_and_velia_helper_send_the_hint() {
    let conf = data("io.github.paol0b.Velia.Helper1.conf");
    let rule = format!(
        "send_type=\"signal\" send_interface=\"{RECOVERY_INTERFACE}\" send_member=\"{RECOVERED}\"/>"
    );
    for user in ["root", "velia-helper"] {
        let policy = policy_of(&conf, &format!("user=\"{user}\""));
        assert!(policy.contains(&format!("<allow {rule}")), "{user}");
    }
    let default_policy = policy_of(&conf, "context=\"default\"");
    assert!(default_policy.contains(&format!(
        "<deny send_type=\"signal\" send_interface=\"{RECOVERY_INTERFACE}\"/>"
    )));
    // No other rule names the interface.
    let rules = format!("send_interface=\"{RECOVERY_INTERFACE}\"");
    assert_eq!(conf.matches(&rules).count(), 3);
}

#[test]
fn bus_activation_goes_through_systemd() {
    let file = lines(&data("io.github.paol0b.Velia.Helper1.service"));
    for want in [
        &format!("Name={BUS_NAME}"),
        "Exec=/bin/false",
        "User=velia-helper",
        "SystemdService=velia-helper.service",
    ] {
        assert!(file.iter().any(|l| l == want), "missing {want}");
    }
}

#[test]
fn system_user_is_declared() {
    let sysusers = lines(&data("velia-helper.sysusers"));
    assert_eq!(sysusers.len(), 1, "{sysusers:?}");
    let fields: Vec<&str> = sysusers[0].split_whitespace().collect();
    assert_eq!(fields[..3], ["u", "velia-helper", "-"]);
}

/// One `<action>` of the polkit file: its defaults, messages and
/// annotations.
#[derive(Default, Debug)]
struct Action {
    defaults: HashMap<String, String>,
    messages: HashMap<String, String>,
    annotations: HashMap<String, String>,
}

fn element<'a>(text: &'a str, open: &str, close: &str) -> Vec<&'a str> {
    text.split(open)
        .skip(1)
        .map(|rest| rest.split(close).next().unwrap())
        .collect()
}

fn actions() -> HashMap<String, Action> {
    let policy = data("io.github.paol0b.Velia.policy");
    let mut out = HashMap::new();
    for block in element(&policy, "<action id=\"", "</action>") {
        let id = block.split('"').next().unwrap().to_owned();
        let mut action = Action::default();
        for name in ["allow_any", "allow_inactive", "allow_active"] {
            let value = element(block, &format!("<{name}>"), &format!("</{name}>"));
            assert_eq!(value.len(), 1, "{id}: {name}");
            action.defaults.insert(name.to_owned(), value[0].to_owned());
        }
        for tag in element(block, "<message", "</message>") {
            let (attrs, text) = tag.split_once('>').unwrap();
            let lang = attrs
                .split("xml:lang=\"")
                .nth(1)
                .map(|l| l.split('"').next().unwrap())
                .unwrap_or("")
                .to_owned();
            action.messages.insert(lang, text.trim().to_owned());
        }
        for tag in element(block, "<annotate key=\"", "</annotate>") {
            let (key, value) = tag.split_once("\">").unwrap();
            action
                .annotations
                .insert(key.to_owned(), value.trim().to_owned());
        }
        out.insert(id, action);
    }
    out
}

#[test]
fn polkit_actions_have_the_defaults_of_t3_7() {
    let actions = actions();
    assert_eq!(actions.len(), 3, "{:?}", actions.keys());
    let expect = [
        (action::KILL_SWITCH, ["no", "no", "yes"]),
        (action::SPLIT_TUNNELING, ["no", "no", "yes"]),
        (
            action::DISABLE_KILL_SWITCH,
            ["auth_admin", "auth_admin", "auth_admin_keep"],
        ),
    ];
    for (id, [any, inactive, active]) in expect {
        let a = actions.get(id).unwrap_or_else(|| panic!("no action {id}"));
        assert_eq!(a.defaults["allow_any"], any, "{id}");
        assert_eq!(a.defaults["allow_inactive"], inactive, "{id}");
        assert_eq!(a.defaults["allow_active"], active, "{id}");
        // English (no lang) and Italian messages, both non-empty.
        assert!(!a.messages.get("").is_none_or(String::is_empty), "{id}: en");
        assert!(
            !a.messages.get("it").is_none_or(String::is_empty),
            "{id}: it"
        );
        assert_ne!(a.messages[""], a.messages["it"], "{id}");
        // The system user may ask only as the action's owner.
        // No other annotation (`exec.path`, `imply`...).
        assert_eq!(
            a.annotations,
            HashMap::from([(
                "org.freedesktop.policykit.owner".to_owned(),
                "unix-user:velia-helper".to_owned()
            )]),
            "{id}"
        );
    }
}
