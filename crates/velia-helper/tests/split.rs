//! Split tunneling without a kernel: unit names, the cgroups to mark, the
//! `ip rule` batches, and the order of the kernel calls on `RecordingKernel`.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use velia_helper::kernel::{
    KernelCall, KernelError, MarksUpdate, RecordingKernel, SplitInput, SplitTicket,
    apply_policy_with_split, apply_split_marks, remove_split,
};
use velia_helper::nft::{RuleInput, checked_document};
use velia_helper::policy::{AppId, Cidr, Policy, Split};
use velia_helper::split::units::desktop_id_of_unit;
use velia_helper::split::{
    CgroupNode, IpRule, MAX_MARKED, MapOp, RuleTable, SPLIT_RULE_PRIORITY, SPLIT_RULE_PROTOCOL,
    TUNNEL_TABLE, VELIA_SPLIT_ID, check_marked, ip_rule_batch, ip_rule_update, map_changes,
    marked_cgroups,
};

fn app(s: &str) -> AppId {
    s.parse().unwrap()
}

fn cidr(s: &str) -> Cidr {
    s.parse().unwrap()
}

fn ids(list: &[u64]) -> BTreeSet<u64> {
    list.iter().copied().collect()
}

#[test]
fn unit_names_map_to_desktop_ids() {
    let good = [
        ("app-org.kde.konsole@a1b2c3.service", "org.kde.konsole"),
        ("app-firefox@0f1e.service", "firefox"),
        (
            "app-flatpak-org.mozilla.firefox-4242.scope",
            "org.mozilla.firefox",
        ),
        ("app-velia\\x2dsplit-00ff00ff00ff00ff.scope", "velia-split"),
        ("app-org.kde.dolphin-1234.scope", "org.kde.dolphin"),
        (
            "app-gnome\\x2dterminal\\x2dserver.service",
            "gnome-terminal-server",
        ),
        // Seen on Plasma.
        (
            "app-org.kde.dolphin@4d9e7cc2b7d846daa8f6af30de5c207b.service",
            "org.kde.dolphin",
        ),
        (
            "app-org.kde.konsole@08cef6a6d047477b81c9f64ca93c2c64.service",
            "org.kde.konsole",
        ),
        ("app-org.kde.konsole-117332.scope", "org.kde.konsole"),
        (
            "app-geoclue\\x2ddemo\\x2dagent@autostart.service",
            "geoclue-demo-agent",
        ),
        (
            "app-org.freedesktop.problems.applet@autostart.service",
            "org.freedesktop.problems.applet",
        ),
        (
            "app-org.kde.discover.notifier@autostart.service",
            "org.kde.discover.notifier",
        ),
        (
            "app-org.kde.kalendarac@autostart.service",
            "org.kde.kalendarac",
        ),
        (
            "app-org.kde.kdeconnect.daemon@autostart.service",
            "org.kde.kdeconnect.daemon",
        ),
        (
            "app-org.kde.xwaylandvideobridge@autostart.service",
            "org.kde.xwaylandvideobridge",
        ),
        // A Flatpak service, and the VM test's probe.
        (
            "app-flatpak-org.mozilla.firefox@12.service",
            "org.mozilla.firefox",
        ),
        (
            "app-org.example.leakprobe@1.service",
            "org.example.leakprobe",
        ),
    ];
    for (unit, id) in good {
        assert_eq!(
            desktop_id_of_unit(unit).as_ref().map(AppId::as_str),
            Some(id),
            "{unit}"
        );
    }
    let bad = [
        "velia-daemon.service",
        "app.slice",
        "dbus-:1.2-org.kde.kded6@0.service",
        "app-..@x.service",
        "app-\\xzz@x.service",
        // More that must never name an app.
        "app-.service",
        "app-@x.service",
        "app-firefox.slice",
        "app-firefox",
        "app-firefox.scope",
        "app-firefox-.scope",
        "app--1234.scope",
        "app-flatpak-.scope",
        "app-\\x2e\\x2e@x.service",
        "app-\\x2fetc@x.service",
        "app-\\x00@x.service",
        "app-\\x2@x.service",
        "app-\\xc3@x.service",
        "app-a b@x.service",
        "session-2.scope",
        "init.scope",
        "",
    ];
    for unit in bad {
        assert_eq!(desktop_id_of_unit(unit), None, "{unit}");
    }
    let long = format!("app-{}@x.service", "a".repeat(256));
    assert_eq!(desktop_id_of_unit(&long), None);
}

const U: &str = "user.slice/user-1000.slice";
const DAEMON: &str = "user.slice/user-1000.slice/user@1000.service/app.slice/velia-daemon.service";

fn node(level: u8, path: &str, id: u64) -> CgroupNode {
    CgroupNode {
        level,
        path: path.to_owned(),
        id,
    }
}

/// uid 1000's tree, a second user's, and a system service.
fn tree() -> Vec<CgroupNode> {
    let m = format!("{U}/user@1000.service");
    let a = format!("{m}/app.slice");
    vec![
        node(1, "user.slice", 1),
        node(2, U, 2),
        node(3, &format!("{U}/session-2.scope"), 30),
        node(3, &m, 31),
        node(4, &format!("{m}/init.scope"), 40),
        node(4, &a, 41),
        node(4, &format!("{m}/session.slice"), 42),
        node(4, &format!("{m}/background.slice"), 43),
        node(5, &format!("{a}/app-org.kde.konsole@a1b2.service"), 50),
        node(5, &format!("{a}/app-firefox@0f1e.service"), 51),
        node(
            5,
            &format!("{a}/app-flatpak-org.mozilla.firefox-4242.scope"),
            52,
        ),
        node(
            5,
            &format!("{a}/app-velia\\x2dsplit-00ff00ff00ff00ff.scope"),
            53,
        ),
        node(5, DAEMON, 54),
        node(5, &format!("{a}/app-org.kde.dolphin-1234.scope"), 55),
        node(6, &format!("{a}/app-firefox@0f1e.service/child"), 60),
        node(
            6,
            &format!("{a}/app-org.kde.dolphin-1234.scope/tab.scope"),
            61,
        ),
        node(
            5,
            &format!("{m}/session.slice/plasma-plasmashell.service"),
            56,
        ),
        node(5, &format!("{m}/session.slice/app-firefox@77.service"), 58),
        node(
            5,
            &format!("{m}/background.slice/plasma-baloorunner.service"),
            57,
        ),
        // Another user.
        node(2, "user.slice/user-1001.slice", 3),
        node(3, "user.slice/user-1001.slice/session-3.scope", 70),
        node(3, "user.slice/user-1001.slice/user@1001.service", 71),
        node(
            4,
            "user.slice/user-1001.slice/user@1001.service/init.scope",
            73,
        ),
        node(
            5,
            "user.slice/user-1001.slice/user@1001.service/app.slice/app-firefox@1.service",
            72,
        ),
        // The system.
        node(2, "system.slice/sshd.service", 80),
    ]
}

/// Nodes that look close to uid 1000's but are not its, or lie about their
/// level: never marked.
fn decoys() -> Vec<CgroupNode> {
    vec![
        node(3, "user.slice/user-10000.slice/session-9.scope", 90),
        node(3, "user.slice/user-01000.slice/session-9.scope", 91),
        node(3, "user.slice/user-1000.slice.x/session-9.scope", 92),
        node(
            5,
            "user.slice/user-1000.slice/user@1001.service/app.slice/app-firefox@9.service",
            93,
        ),
        node(
            4,
            &format!("{U}/user@1000.service/app.slice/app-firefox@9.service"),
            94,
        ),
        node(
            5,
            &format!("{U}/user@1000.service/app.slice/x/app-firefox@9.service"),
            95,
        ),
        node(
            5,
            &format!("{U}/user@1000.service/app.slice/../app-firefox@9.service"),
            96,
        ),
        node(
            5,
            &format!("/{U}/user@1000.service/app.slice/app-firefox@9.service"),
            97,
        ),
        node(
            5,
            &format!("{U}/user@1000.service/app.slice/app-firefox@9.service/"),
            98,
        ),
        node(3, &format!("{U}/session-4.scope"), 0),
    ]
}

#[test]
fn exclude_marks_only_listed_apps() {
    let nodes = tree();
    let marked = |apps: &[AppId]| marked_cgroups(&nodes, 1000, Split::Exclude, apps, Some(DAEMON));
    assert_eq!(
        marked(&[app("firefox"), app("org.mozilla.firefox")]),
        ids(&[51, 52, 53])
    );
    assert_eq!(marked(&[app("org.kde.konsole")]), ids(&[50, 53]));
    // velia-split counts as listed, with an empty list too.
    assert_eq!(marked(&[]), ids(&[53]));
    // Only under app.slice: the firefox unit in session.slice (58) stays.
    assert!(!marked(&[app("firefox")]).contains(&58));
    // Listing the daemon's id or a unit name marks nothing more.
    assert_eq!(
        marked(&[app("velia-daemon"), app("velia-daemon.service")]),
        ids(&[53])
    );
}

#[test]
fn include_marks_everything_else() {
    let nodes = tree();
    let marked = marked_cgroups(
        &nodes,
        1000,
        Split::Include,
        &[app("firefox")],
        Some(DAEMON),
    );
    assert_eq!(marked, ids(&[30, 40, 50, 52, 55, 56, 57]));
    // user@1000.service and its three slices are never marked themselves:
    // their children are.
    for id in [31, 41, 42, 43] {
        assert!(!marked.contains(&id));
    }
    // Listed apps are in the tunnel wherever they run.
    assert!(!marked.contains(&51));
    assert!(!marked.contains(&58));
    // velia-split stays in the tunnel.
    assert!(!marked.contains(&53));
}

#[test]
fn include_never_marks_the_daemon() {
    let nodes = tree();
    for daemon in [Some(DAEMON), None] {
        for apps in [vec![], vec![app("firefox")]] {
            let marked = marked_cgroups(&nodes, 1000, Split::Include, &apps, daemon);
            assert!(!marked.contains(&54), "{daemon:?}");
        }
    }
    // A daemon somewhere else is left out too.
    let mut nodes = tree();
    let elsewhere = format!("{U}/user@1000.service/session.slice/velia-daemon.service");
    nodes.push(node(5, &elsewhere, 59));
    let marked = marked_cgroups(&nodes, 1000, Split::Include, &[], Some(&elsewhere));
    assert!(!marked.contains(&59));
    assert!(!marked.contains(&54));
}

#[test]
fn off_marks_nothing() {
    let nodes = tree();
    for apps in [vec![], vec![app("firefox"), app("org.kde.konsole")]] {
        assert!(marked_cgroups(&nodes, 1000, Split::Off, &apps, Some(DAEMON)).is_empty());
    }
}

#[test]
fn other_users_are_never_marked() {
    let mut nodes = tree();
    nodes.extend(decoys());
    let others: BTreeSet<u64> = [3, 70, 71, 72, 73, 80, 90, 91, 92, 93, 94, 95, 96, 97, 98, 0]
        .into_iter()
        .collect();
    for mode in [Split::Exclude, Split::Include] {
        for apps in [vec![], vec![app("firefox")]] {
            let marked = marked_cgroups(&nodes, 1000, mode, &apps, Some(DAEMON));
            assert!(marked.is_disjoint(&others), "{mode:?}: {marked:?}");
        }
    }
    // The same tree for uid 1001 marks only uid 1001's nodes.
    let marked = marked_cgroups(&nodes, 1001, Split::Include, &[], None);
    assert_eq!(marked, ids(&[70, 73, 72]));
    let marked = marked_cgroups(&nodes, 1001, Split::Exclude, &[app("firefox")], None);
    assert_eq!(marked, ids(&[72]));
}

#[test]
fn child_cgroup_follows_its_app() {
    let nodes = tree();
    let excluded = marked_cgroups(&nodes, 1000, Split::Exclude, &[app("firefox")], None);
    // The program finds the level 5 ancestor; the child itself is not needed.
    assert!(excluded.contains(&51));
    assert!(!excluded.contains(&60));
    let included = marked_cgroups(&nodes, 1000, Split::Include, &[app("firefox")], None);
    assert!(included.contains(&55));
    assert!(!included.contains(&61));
    assert!(!included.contains(&60));
}

#[test]
fn constants() {
    assert_eq!(SPLIT_RULE_PRIORITY, 30500);
    assert_eq!(SPLIT_RULE_PROTOCOL, 86);
    assert_eq!(TUNNEL_TABLE, 0x5645_4C41);
    assert_eq!(VELIA_SPLIT_ID, "velia-split");
    assert_eq!(MAX_MARKED, 4096);
    // NetworkManager's rule priorities vary per profile (observed 30914 to
    // 31757); the order against them is checked in the VM, by rule shape.
}

#[test]
fn ip_rule_batches() {
    let ips = [cidr("10.0.0.0/8"), cidr("2001:db8::/32")];
    let add = ip_rule_batch(Split::Exclude, &ips, true);
    assert_eq!(
        add.v4,
        "rule add to 10.0.0.0/8 lookup main priority 30500 protocol 86\n"
    );
    assert_eq!(
        add.v6,
        "rule add to 2001:db8::/32 lookup main priority 30500 protocol 86\n"
    );
    let include = ip_rule_batch(Split::Include, &ips, true);
    assert_eq!(
        include.v4,
        "rule add to 10.0.0.0/8 lookup 1447382081 priority 30500 protocol 86\n"
    );
    assert_eq!(
        include.v6,
        "rule add to 2001:db8::/32 lookup 1447382081 priority 30500 protocol 86\n"
    );
    let del = ip_rule_batch(Split::Exclude, &ips, false);
    assert_eq!(
        del.v4,
        "rule del to 10.0.0.0/8 lookup main priority 30500 protocol 86\n"
    );
    assert_eq!(
        del.v6,
        "rule del to 2001:db8::/32 lookup main priority 30500 protocol 86\n"
    );
    let off = ip_rule_batch(Split::Off, &ips, true);
    assert!(off.v4.is_empty() && off.v6.is_empty());
    // Duplicates go once; the order is stable.
    let twice = ip_rule_batch(
        Split::Exclude,
        &[
            cidr("192.0.2.0/24"),
            cidr("10.0.0.0/8"),
            cidr("192.0.2.0/24"),
        ],
        true,
    );
    assert_eq!(
        twice.v4,
        "rule add to 10.0.0.0/8 lookup main priority 30500 protocol 86\n\
         rule add to 192.0.2.0/24 lookup main priority 30500 protocol 86\n"
    );
    assert!(twice.v6.is_empty());
}

fn rule(table: RuleTable, to: &str) -> IpRule {
    IpRule {
        table,
        to: cidr(to),
    }
}

#[test]
fn ip_rule_update_keeps_what_stays_and_closes_first() {
    use RuleTable::{Main, Tunnel};
    // Nothing there: only additions.
    let up = ip_rule_update(&[], Split::Exclude, &[cidr("10.0.0.0/8")]);
    assert_eq!(
        up.v4,
        "rule add to 10.0.0.0/8 lookup main priority 30500 protocol 86\n"
    );
    // The same set again: nothing to do, no gap.
    let current = [rule(Main, "10.0.0.0/8"), rule(Main, "2001:db8::/32")];
    let same = ip_rule_update(
        &current,
        Split::Exclude,
        &[cidr("2001:db8::/32"), cidr("10.0.0.0/8")],
    );
    assert!(same.v4.is_empty() && same.v6.is_empty(), "{same:?}");
    // Off: everything of ours goes.
    let off = ip_rule_update(&current, Split::Off, &[cidr("192.0.2.0/24")]);
    assert_eq!(
        off.v4,
        "rule del to 10.0.0.0/8 lookup main priority 30500 protocol 86\n"
    );
    assert_eq!(
        off.v6,
        "rule del to 2001:db8::/32 lookup main priority 30500 protocol 86\n"
    );
    // Exclude to include on the same network: the exclusion goes before the
    // inclusion comes, and stale inclusions go last.
    let current = [rule(Main, "10.0.0.0/8"), rule(Tunnel, "192.0.2.0/24")];
    let switch = ip_rule_update(
        &current,
        Split::Include,
        &[cidr("10.0.0.0/8"), cidr("198.51.100.0/24")],
    );
    assert_eq!(
        switch.v4,
        "rule del to 10.0.0.0/8 lookup main priority 30500 protocol 86\n\
         rule add to 10.0.0.0/8 lookup 1447382081 priority 30500 protocol 86\n\
         rule add to 198.51.100.0/24 lookup 1447382081 priority 30500 protocol 86\n\
         rule del to 192.0.2.0/24 lookup 1447382081 priority 30500 protocol 86\n"
    );
    // Include to exclude on the same network: the exclusion is added while
    // the inclusion is still there (the older rule wins at equal priority),
    // and the inclusion goes last.
    let current = [rule(Tunnel, "10.0.0.0/8")];
    let back = ip_rule_update(&current, Split::Exclude, &[cidr("10.0.0.0/8")]);
    assert_eq!(
        back.v4,
        "rule add to 10.0.0.0/8 lookup main priority 30500 protocol 86\n\
         rule del to 10.0.0.0/8 lookup 1447382081 priority 30500 protocol 86\n"
    );
}

#[test]
fn map_changes_remove_before_insert() {
    assert_eq!(
        map_changes(&ids(&[1, 2, 5]), &ids(&[2, 3, 4])),
        vec![
            MapOp::Remove(1),
            MapOp::Remove(5),
            MapOp::Insert(3),
            MapOp::Insert(4)
        ]
    );
    assert!(map_changes(&ids(&[7]), &ids(&[7])).is_empty());
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn split_policy(mode: Split, apps: &[&str], ips: &[&str]) -> Policy {
    Policy {
        split_mode: mode,
        split_apps: apps.iter().map(|a| app(a)).collect(),
        split_ips: ips.iter().map(|c| cidr(c)).collect(),
        ..common::standard_engaged()
    }
}

fn off() -> Policy {
    split_policy(Split::Off, &[], &[])
}

/// `apply_policy_with_split` for `uid` on [`tree`].
fn apply(kernel: &Arc<RecordingKernel>, policy: &Policy, uid: u32) -> Result<SplitTicket, String> {
    let nodes = tree();
    runtime()
        .block_on(apply_policy_with_split(
            kernel,
            &RuleInput {
                policy,
                daemon_cgroup: Some(DAEMON),
                split_uid: Some(uid),
            },
            &SplitInput { uid, tree: &nodes },
        ))
        .map_err(|e| e.to_string())
}

fn wanted(policy: &Policy, uid: u32) -> BTreeSet<u64> {
    if !policy.wants_split() {
        return BTreeSet::new();
    }
    marked_cgroups(
        &tree(),
        uid,
        policy.split_mode,
        &policy.split_apps,
        Some(DAEMON),
    )
}

/// `set_marked` makes the map exactly the set, and removes stale marks
/// before it adds new ones, in both modes: a mark always means "outside the
/// tunnel", so a stale mark is the leak and a missing one is not.
#[test]
fn set_marked_removes_stale_marks_first() {
    let kernel = Arc::new(RecordingKernel::new());
    let exclude = split_policy(Split::Exclude, &["firefox"], &[]);
    let konsole = split_policy(Split::Exclude, &["org.kde.konsole"], &[]);
    let include = split_policy(Split::Include, &["org.kde.konsole"], &[]);
    apply(&kernel, &exclude, 1000).unwrap();
    assert_eq!(kernel.marked(), ids(&[51, 53]));
    kernel.clear_map_ops();
    apply(&kernel, &konsole, 1000).unwrap();
    assert_eq!(kernel.marked(), ids(&[50, 53]));
    assert_eq!(kernel.map_ops(), vec![MapOp::Remove(51), MapOp::Insert(50)]);
    kernel.clear_map_ops();
    apply(&kernel, &include, 1000).unwrap();
    assert_eq!(kernel.marked(), ids(&[30, 40, 51, 52, 55, 56, 57, 58]));
    let ops = kernel.map_ops();
    assert_eq!(&ops[..2], &[MapOp::Remove(50), MapOp::Remove(53)]);
    assert!(ops[2..].iter().all(|op| matches!(op, MapOp::Insert(_))));
}

fn drop_call(uid: u32, keep: &BTreeSet<u64>, daemon: Option<&str>) -> KernelCall {
    KernelCall::DropMarkedSockets {
        uid,
        keep: keep.clone(),
        daemon_cgroup: daemon.map(str::to_owned),
    }
}

/// The full order, from nothing to exclude and back to off.
#[test]
fn split_writes_withdraw_first_and_mark_last() {
    let kernel = Arc::new(RecordingKernel::new());
    let policy = split_policy(Split::Exclude, &["firefox"], &["192.0.2.0/24"]);
    let input = RuleInput {
        policy: &policy,
        daemon_cgroup: Some(DAEMON),
        split_uid: Some(1000),
    };
    apply(&kernel, &policy, 1000).unwrap();
    let marks = ids(&[51, 53]);
    let doc = checked_document(&input).unwrap();
    // Split never used in this process and nothing attached: no socket
    // can carry a mark of ours, so the socket step is skipped.
    let calls = kernel.calls();
    assert_eq!(calls[0], KernelCall::ApplyRules(doc));
    assert!(matches!(calls[1], KernelCall::ApplyApiException(_)));
    assert_eq!(calls[2], KernelCall::AttachSplit(1000));
    assert_eq!(
        calls[3],
        KernelCall::ReplaceIpRules(Split::Exclude, vec![cidr("192.0.2.0/24")])
    );
    assert_eq!(calls[4], KernelCall::SetMarked(marks.clone()));
    assert_eq!(calls.len(), 5);
    assert_eq!(kernel.attached(), Some(1000));
    // Once used, a new apply withdraws first.
    let before = kernel.calls().len();
    apply(&kernel, &policy, 1000).unwrap();
    let calls = kernel.calls()[before..].to_vec();
    assert_eq!(calls[0], KernelCall::RetainMarked(marks.clone()));
    assert_eq!(calls[1], drop_call(1000, &marks, Some(DAEMON)));
    assert!(matches!(calls[2], KernelCall::ApplyRules(_)));

    // Off: marks out, sockets, ip rules, then the rules; the programs stay
    // as a guard with an empty map.
    let before = kernel.calls().len();
    apply(&kernel, &off(), 1000).unwrap();
    let calls = kernel.calls()[before..].to_vec();
    let none = BTreeSet::new();
    assert_eq!(calls[0], KernelCall::RetainMarked(none.clone()));
    assert_eq!(calls[1], drop_call(1000, &none, Some(DAEMON)));
    assert_eq!(calls[2], KernelCall::ReplaceIpRules(Split::Off, vec![]));
    assert!(matches!(calls[3], KernelCall::ApplyRules(_)));
    assert!(matches!(calls[4], KernelCall::ApplyApiException(_)));
    assert_eq!(calls.len(), 5);
    assert_eq!(kernel.attached(), Some(1000));
    assert!(kernel.marked().is_empty());
}

/// Every transition: after the call, and at the moment the new nftables
/// rules go in, the map holds no cgroup the new policy keeps in the tunnel;
/// so it does when a later step fails.
#[test]
fn no_transition_leaves_a_stale_mark() {
    let exclude = split_policy(
        Split::Exclude,
        &["firefox", "org.kde.konsole"],
        &["10.0.0.0/8"],
    );
    let exclude_less = split_policy(Split::Exclude, &["org.kde.konsole"], &["10.0.0.0/8"]);
    let include = split_policy(Split::Include, &["org.kde.dolphin"], &["10.0.0.0/8"]);
    let include_more = split_policy(Split::Include, &["org.kde.dolphin", "firefox"], &[]);
    let idle = Policy {
        engaged: false,
        server: Default::default(),
        ..include.clone()
    };
    // (name, before, before's uid, after, after's uid)
    let transitions: Vec<(&str, Policy, u32, Policy, u32)> = vec![
        ("off to exclude", off(), 1000, exclude.clone(), 1000),
        ("off to include", off(), 1000, include.clone(), 1000),
        (
            "exclude to include",
            exclude.clone(),
            1000,
            include.clone(),
            1000,
        ),
        (
            "include to exclude",
            include.clone(),
            1000,
            exclude.clone(),
            1000,
        ),
        (
            "exclude list shrinks",
            exclude.clone(),
            1000,
            exclude_less.clone(),
            1000,
        ),
        (
            "include list grows",
            include.clone(),
            1000,
            include_more.clone(),
            1000,
        ),
        (
            "owner changes",
            include.clone(),
            1000,
            include.clone(),
            1001,
        ),
        ("exclude to off", exclude.clone(), 1000, off(), 1000),
        ("include to off", include.clone(), 1000, off(), 1000),
        (
            "include to disengaged",
            include.clone(),
            1000,
            idle.clone(),
            1000,
        ),
    ];
    type Failure = Option<fn(&RecordingKernel)>;
    let failures: [(&str, Failure); 4] = [
        ("no failure", None),
        (
            "ip rules fail",
            Some(|k| k.fail_ip_rules(Some("ip failed"))),
        ),
        (
            "marks fail",
            Some(|k| k.fail_set_marked(Some("map failed"))),
        ),
        ("nft fails", Some(|k| k.fail_apply(Some("nft failed")))),
    ];
    for (name, before, before_uid, after, after_uid) in &transitions {
        for (failure, inject) in &failures {
            let kernel = Arc::new(RecordingKernel::new());
            apply(&kernel, before, *before_uid).unwrap();
            assert_eq!(kernel.marked(), wanted(before, *before_uid), "{name}");
            if let Some(inject) = inject {
                inject(&kernel);
            }
            let rules_before = kernel.marks_at_rules().len();
            let calls_before = kernel.calls().len();
            let result = apply(&kernel, after, *after_uid);
            let allowed = wanted(after, *after_uid);
            let what = format!("{name}, {failure}");
            assert!(
                kernel.marked().is_subset(&allowed),
                "{what}: stale marks {:?}",
                kernel.marked().difference(&allowed).collect::<Vec<_>>()
            );
            for at_rules in &kernel.marks_at_rules()[rules_before..] {
                assert!(
                    at_rules.is_subset(&allowed),
                    "{what}: stale when the rules went in"
                );
            }
            if inject.is_none() {
                result.unwrap();
                assert_eq!(kernel.marked(), allowed, "{what}");
            }
            // The withdrawal comes before any other write of the call.
            let calls = &kernel.calls()[calls_before..];
            let withdrawn = calls.iter().position(
                |c| matches!(c, KernelCall::DropMarkedSockets { uid, .. } if uid == after_uid),
            );
            // Skipped only when split was never used: then nothing is marked.
            let Some(withdrawn) = withdrawn else {
                assert_eq!(*before_uid, *after_uid, "{what}");
                assert!(!before.wants_split(), "{what}: the socket step was skipped");
                continue;
            };
            let opening = calls.iter().position(|c| {
                matches!(
                    c,
                    KernelCall::ApplyRules(_)
                        | KernelCall::AttachSplit(_)
                        | KernelCall::ReplaceIpRules(..)
                        | KernelCall::SetMarked(_)
                )
            });
            assert!(opening.is_none_or(|o| o > withdrawn), "{what}");
        }
    }
}

#[test]
fn owner_change_drops_the_old_owner_first() {
    let kernel = Arc::new(RecordingKernel::new());
    let include = split_policy(Split::Include, &[], &[]);
    apply(&kernel, &include, 1000).unwrap();
    let before = kernel.calls().len();
    apply(&kernel, &include, 1001).unwrap();
    let calls = kernel.calls()[before..].to_vec();
    assert_eq!(calls[0], KernelCall::DetachSplit);
    assert_eq!(calls[1], drop_call(1000, &BTreeSet::new(), None));
    assert!(matches!(
        calls[2],
        KernelCall::DropMarkedSockets { uid: 1001, .. }
    ));
    assert_eq!(kernel.attached(), Some(1001));
}

#[test]
fn attach_failure_is_an_error_and_marks_nothing() {
    let kernel = Arc::new(RecordingKernel::new());
    kernel.fail_attach(Some("verifier said no"));
    let policy = split_policy(Split::Exclude, &["firefox"], &["192.0.2.0/24"]);
    let err = apply(&kernel, &policy, 1000).unwrap_err();
    assert!(err.contains("verifier said no"), "{err}");
    assert!(kernel.marked().is_empty());
    assert!(
        !kernel
            .calls()
            .iter()
            .any(|c| matches!(c, KernelCall::SetMarked(_) | KernelCall::ReplaceIpRules(..)))
    );
}

#[test]
fn socket_failure_stops_before_the_rules() {
    let kernel = Arc::new(RecordingKernel::new());
    apply(&kernel, &split_policy(Split::Include, &[], &[]), 1000).unwrap();
    kernel.fail_sockets(Some("SOCK_DESTROY: errno 95"));
    let before = kernel.calls().len();
    let err = apply(&kernel, &off(), 1000).unwrap_err();
    assert!(err.contains("errno 95"), "{err}");
    let calls = kernel.calls()[before..].to_vec();
    // The marks went; nothing else was written.
    assert_eq!(calls[0], KernelCall::RetainMarked(BTreeSet::new()));
    assert!(matches!(calls[1], KernelCall::DropMarkedSockets { .. }));
    assert_eq!(calls.len(), 2);
    assert!(kernel.marked().is_empty());
}

#[test]
fn too_many_marks_change_nothing() {
    let kernel = Arc::new(RecordingKernel::new());
    let mut nodes = tree();
    let base = format!("{U}/user@1000.service/app.slice");
    for i in 0..MAX_MARKED as u64 {
        nodes.push(node(5, &format!("{base}/app-big{i}@1.service"), 10_000 + i));
    }
    let policy = split_policy(Split::Include, &[], &[]);
    let input = RuleInput {
        policy: &policy,
        daemon_cgroup: None,
        split_uid: Some(1000),
    };
    let split = SplitInput {
        uid: 1000,
        tree: &nodes,
    };
    let err = runtime()
        .block_on(apply_policy_with_split(&kernel, &input, &split))
        .unwrap_err();
    assert!(err.to_string().contains("4096"), "{err}");
    assert!(kernel.calls().is_empty());
    // Both kernels check the set with the same function before any write.
    let too_many: BTreeSet<u64> = (1..=MAX_MARKED as u64 + 1).collect();
    assert!(matches!(check_marked(&too_many), Err(KernelError::Bpf(_))));
    let full: BTreeSet<u64> = (1..=MAX_MARKED as u64).collect();
    assert!(check_marked(&full).is_ok());
    assert!(matches!(
        check_marked(&ids(&[0, 1])),
        Err(KernelError::Bpf(_))
    ));
}

#[test]
fn watcher_updates_follow_the_ticket() {
    let kernel = Arc::new(RecordingKernel::new());
    let rt = runtime();
    let policy = split_policy(Split::Exclude, &["firefox"], &["192.0.2.0/24"]);
    let ticket = apply(&kernel, &policy, 1000).unwrap();
    assert!(ticket.wants_split());
    assert_eq!(ticket.uid(), 1000);
    let mut nodes = tree();
    nodes.push(node(
        5,
        &format!("{U}/user@1000.service/app.slice/app-firefox@new.service"),
        99,
    ));
    let before = kernel.calls().len();
    let update = rt
        .block_on(apply_split_marks(&kernel, &ticket, Some(&nodes)))
        .unwrap();
    assert_eq!(update, MarksUpdate::Applied);
    assert_eq!(
        kernel.calls()[before..],
        [
            KernelCall::AttachSplit(1000),
            KernelCall::SetMarked(ids(&[51, 53, 99]))
        ]
    );
    // A newer policy makes the old ticket stale: nothing written.
    let konsole = split_policy(Split::Exclude, &["org.kde.konsole"], &[]);
    let newer = apply(&kernel, &konsole, 1000).unwrap();
    let before = kernel.calls().len();
    let update = rt
        .block_on(apply_split_marks(&kernel, &ticket, Some(&nodes)))
        .unwrap();
    assert_eq!(update, MarksUpdate::Stale);
    assert_eq!(kernel.calls().len(), before);
    assert_eq!(kernel.marked(), ids(&[50, 53]));
    // An unknown tree: every mark goes, the sockets with them.
    let update = rt
        .block_on(apply_split_marks(&kernel, &newer, None))
        .unwrap();
    assert_eq!(update, MarksUpdate::Cleared);
    assert!(kernel.marked().is_empty());
    assert_eq!(
        kernel.calls()[before..],
        [
            KernelCall::RetainMarked(BTreeSet::new()),
            drop_call(1000, &BTreeSet::new(), Some(DAEMON))
        ]
    );
    // With split off, an update does nothing at all.
    let off_ticket = apply(&kernel, &off(), 1000).unwrap();
    let before = kernel.calls().len();
    let update = rt
        .block_on(apply_split_marks(&kernel, &off_ticket, Some(&nodes)))
        .unwrap();
    assert_eq!(update, MarksUpdate::Off);
    assert_eq!(kernel.calls().len(), before);
}

#[test]
fn a_recreated_slice_is_attached_again() {
    let kernel = Arc::new(RecordingKernel::new());
    let rt = runtime();
    let ticket = apply(
        &kernel,
        &split_policy(Split::Exclude, &["firefox"], &[]),
        1000,
    )
    .unwrap();
    assert_eq!(kernel.marked(), ids(&[51, 53]));
    kernel.recreate_slice();
    // Logout and login: the watcher sends the new tree, new ids.
    let new_tree = vec![node(
        5,
        &format!("{U}/user@1000.service/app.slice/app-firefox@1.service"),
        151,
    )];
    let before = kernel.calls().len();
    let update = rt
        .block_on(apply_split_marks(&kernel, &ticket, Some(&new_tree)))
        .unwrap();
    assert_eq!(update, MarksUpdate::Applied);
    assert_eq!(kernel.calls()[before], KernelCall::AttachSplit(1000));
    // Attached again, with only the new marks.
    assert_eq!(kernel.marked(), ids(&[151]));
}

#[test]
fn remove_split_withdraws_then_detaches() {
    let kernel = Arc::new(RecordingKernel::new());
    let rt = runtime();
    apply(
        &kernel,
        &split_policy(Split::Include, &[], &["192.0.2.0/24"]),
        1000,
    )
    .unwrap();
    let before = kernel.calls().len();
    rt.block_on(remove_split(&kernel, Some(1000))).unwrap();
    let none = BTreeSet::new();
    assert_eq!(
        kernel.calls()[before..],
        [
            KernelCall::RetainMarked(none.clone()),
            drop_call(1000, &none, None),
            KernelCall::DetachSplit,
            KernelCall::ReplaceIpRules(Split::Off, vec![])
        ]
    );
    assert_eq!(kernel.attached(), None);
    // The guard stays pinned.
    assert_eq!(kernel.guards(), vec![1000]);
    // A process that never attached (`--recover`) still empties the pinned
    // map and drops the owner's marked sockets.
    let fresh = Arc::new(RecordingKernel::new());
    rt.block_on(remove_split(&fresh, Some(1000))).unwrap();
    assert_eq!(
        fresh.calls(),
        [
            KernelCall::RetainMarked(none.clone()),
            drop_call(1000, &none, None),
            KernelCall::DetachSplit,
            KernelCall::ReplaceIpRules(Split::Off, vec![])
        ]
    );
}

#[test]
fn invalid_policy_touches_no_split() {
    let kernel = Arc::new(RecordingKernel::new());
    let mut policy = split_policy(Split::Exclude, &["firefox"], &[]);
    policy.split_ips = (0..101).map(|i| cidr(&format!("10.{i}.0.0/16"))).collect();
    assert!(apply(&kernel, &policy, 1000).is_err());
    assert!(kernel.calls().is_empty());
}

/// A caller that goes away mid-write does not release the lock early.
/// The first call's future is dropped while its nftables step blocks; a
/// second call starts. The first sequence must still run to its end before
/// the second begins, and its marks never land after the second's.
#[test]
fn a_cancelled_write_finishes_before_the_next() {
    use std::time::Duration;

    let kernel = Arc::new(RecordingKernel::new());
    let first = split_policy(Split::Include, &[], &[]);
    let second = split_policy(Split::Exclude, &["firefox"], &[]);
    let nodes = tree();
    runtime().block_on(async {
        kernel.hold_rules();
        {
            let input = RuleInput {
                policy: &first,
                daemon_cgroup: Some(DAEMON),
                split_uid: Some(1000),
            };
            let split = SplitInput {
                uid: 1000,
                tree: &nodes,
            };
            let mut call = std::pin::pin!(apply_policy_with_split(&kernel, &input, &split));
            // It runs until its nftables step blocks, then its caller goes.
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut call)
                    .await
                    .is_err()
            );
            assert!(
                kernel
                    .calls()
                    .iter()
                    .any(|c| matches!(c, KernelCall::ApplyRules(_)))
            );
        }
        let (k, policy, nodes) = (kernel.clone(), second.clone(), nodes.clone());
        let next = tokio::spawn(async move {
            let input = RuleInput {
                policy: &policy,
                daemon_cgroup: Some(DAEMON),
                split_uid: Some(1000),
            };
            let split = SplitInput {
                uid: 1000,
                tree: &nodes,
            };
            apply_policy_with_split(&k, &input, &split)
                .await
                .map(drop)
                .map_err(|e| e.to_string())
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        kernel.release_rules();
        next.await.unwrap().unwrap();
        // Whatever the first sequence still had to do is done by now.
        tokio::time::sleep(Duration::from_millis(50)).await;
    });
    let calls = kernel.calls();
    let first_marks = KernelCall::SetMarked(wanted(&first, 1000));
    let second_marks = KernelCall::SetMarked(wanted(&second, 1000));
    let first_end = calls
        .iter()
        .position(|c| *c == first_marks)
        .expect("the first sequence ran to its end");
    let second_start = calls
        .iter()
        .position(|c| matches!(c, KernelCall::RetainMarked(_)))
        .expect("the second sequence started");
    assert!(first_end < second_start, "{calls:#?}");
    assert_eq!(calls.last(), Some(&second_marks));
    assert_eq!(kernel.marked(), wanted(&second, 1000));
}

/// While split was never used in this process, a `sock_diag` failure
/// cannot block an `Apply` (the kill switch alone, for example).
#[test]
fn kill_switch_alone_never_needs_sock_diag() {
    let kernel = Arc::new(RecordingKernel::new());
    kernel.fail_sockets(Some("sock_diag is not there"));
    apply(&kernel, &off(), 1000).unwrap();
    apply(&kernel, &off(), 1000).unwrap();
    assert!(
        !kernel
            .calls()
            .iter()
            .any(|c| matches!(c, KernelCall::DropMarkedSockets { .. }))
    );
    // Once split was attached, the socket step runs and its failure stops
    // the apply before the rules.
    kernel.fail_sockets(None);
    apply(&kernel, &split_policy(Split::Include, &[], &[]), 1000).unwrap();
    kernel.fail_sockets(Some("sock_diag is not there"));
    assert!(apply(&kernel, &off(), 1000).is_err());
}
