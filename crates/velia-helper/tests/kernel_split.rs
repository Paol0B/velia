//! Split tunneling in a real kernel. VM only, as root:
//! `vm/install-velia.sh --test-transport`,
//! `vm/run.sh --env VELIA_TEST_VM=1 vm/guest/world.sh up`, `peer.sh up`, then
//! `vm/cargo-test.sh --root -p velia-helper --test kernel_split`.
//!
//! The tunnel tests bring up a real Velia tunnel as `velia` (uid 1000), with
//! the commands of `vm/guest/gate-features.sh`: the fake server of
//! `fake-env.sh`, login, `add_peer_client 60 &`, `velia-cli connect`. Writes
//! go through `apply_policy_with_split` and `remove_split`, as in the
//! service; every test removes what it wrote when it ends, panic or not.

mod common;

use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use serde_json::Value;
use velia_helper::kernel::{
    LiveKernel, MarksUpdate, SplitInput, SplitTicket, apply_policy_with_split, apply_split_marks,
    remove_split, remove_split_guards,
};
use velia_helper::nft::RuleInput;
use velia_helper::policy::{AppId, Cidr, KillSwitch, Policy, Split};
use velia_helper::split::cgroups::{CGROUP_ROOT, CgroupWatcher, scan};

/// Where `vm/run.sh` puts the scripts of `vm/guest/`.
const GUEST: &str = "/home/velia/velia-run";
const UID: u32 = 1000;
const USER_SLICE: &str = "/sys/fs/cgroup/user.slice/user-1000.slice";
const APP_SLICE: &str = "user.slice/user-1000.slice/user@1000.service/app.slice";
/// The fwmark, as `getsockopt(SO_MARK)` prints it.
const MARK: &str = "1447382081";

fn vm_only() {
    assert!(
        Path::new("/var/lib/velia-provisioned").exists()
            && std::env::var("VELIA_TEST_VM").as_deref() == Ok("1"),
        "refusing to touch eBPF, cgroups and ip rules outside the test VM"
    );
    assert_eq!(
        sh_ok("id -u").trim(),
        "0",
        "run as root: vm/cargo-test.sh --root"
    );
    // The installed service writes the same kernel objects and
    // pins with its own process-wide lock: it must not run alongside
    // these tests. Nothing calls it here, so it stays down.
    let _ = sh("systemctl stop velia-helper.service");
}

fn world_up() {
    assert!(
        Path::new("/run/velia-world/echo.log").exists(),
        "run world.sh up first"
    );
}

fn peer_up() {
    assert!(
        Path::new("/run/velia-peer/server.pub").exists(),
        "run peer.sh up first"
    );
}

fn sh(cmd: &str) -> Output {
    Command::new("sh").arg("-c").arg(cmd).output().unwrap()
}

fn sh_ok(cmd: &str) -> String {
    let out = sh(cmd);
    assert!(
        out.status.success(),
        "`{cmd}` failed: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `script` in bash as `velia`, with its user manager and session bus, after
/// sourcing `fake-env.sh`.
fn as_velia(script: &str) -> Output {
    Command::new("runuser")
        .args(["-u", "velia", "--", "env", "-i"])
        .args([
            "HOME=/home/velia",
            "USER=velia",
            "PATH=/home/velia/.local/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            "XDG_RUNTIME_DIR=/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
            "VELIA_TEST_VM=1",
            "bash",
            "-c",
        ])
        .arg(format!(". {GUEST}/fake-env.sh\n{script}"))
        .output()
        .unwrap()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn wait_until(what: &str, limit: Duration, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for: {what}");
}

fn app(s: &str) -> AppId {
    s.parse().unwrap()
}

fn cidr(s: &str) -> Cidr {
    s.parse().unwrap()
}

/// Engaged, no kill switch, split as given.
fn split_policy(mode: Split, apps: &[&str], ips: &[&str]) -> Policy {
    Policy {
        kill_switch: KillSwitch::Off,
        split_mode: mode,
        split_apps: apps.iter().map(|a| app(a)).collect(),
        split_ips: ips.iter().map(|c| cidr(c)).collect(),
        ..common::standard_engaged()
    }
}

/// Applies `policy` for uid 1000 with the tree as it is now.
fn apply_split(policy: &Policy) -> SplitTicket {
    apply_split_for(policy, UID)
}

fn apply_split_for(policy: &Policy, uid: u32) -> SplitTicket {
    // As the daemon sends it once the tunnel is up.
    let policy = &common::with_tunnel_index(policy);
    let tree = scan(Path::new(CGROUP_ROOT), uid).unwrap();
    runtime()
        .block_on(apply_policy_with_split(
            &LiveKernel,
            &RuleInput {
                policy,
                daemon_cgroup: None,
                split_uid: Some(uid),
            },
            &SplitInput { uid, tree: &tree },
        ))
        .unwrap()
}

/// Removes split tunneling at the end of a test, panic or not: the
/// marker, then the pinned guards, so that no pin of this root
/// process is left for the service.
struct SplitCleanup;

impl Drop for SplitCleanup {
    fn drop(&mut self) {
        if let Err(e) = runtime().block_on(remove_split(&LiveKernel, Some(UID))) {
            eprintln!("cleanup: remove_split failed: {e}");
        }
        if let Err(e) = runtime().block_on(remove_split_guards(&LiveKernel)) {
            eprintln!("cleanup: remove_split_guards failed: {e}");
        }
    }
}

/// A transient unit of `velia` in `app.slice`, running `sleep`, stopped when
/// dropped.
struct ProbeUnit {
    unit: String,
    /// When `systemd-run` returned: the start job, cgroup included, is done.
    started: Instant,
}

impl ProbeUnit {
    fn start(unit: &str) -> Self {
        sh(&format!("systemctl --user -M velia@ stop '{unit}'"));
        sh(&format!("systemctl --user -M velia@ reset-failed '{unit}'"));
        sh_ok(&format!(
            "systemd-run --user -M velia@ --quiet --slice=app.slice --unit='{unit}' sleep 600"
        ));
        let probe = ProbeUnit {
            unit: unit.to_owned(),
            started: Instant::now(),
        };
        let dir = probe.dir();
        wait_until(&dir, Duration::from_secs(10), || Path::new(&dir).exists());
        probe
    }

    /// Relative to `/sys/fs/cgroup`.
    fn cgroup(&self) -> String {
        format!("{APP_SLICE}/{}", self.unit)
    }

    fn dir(&self) -> String {
        format!("{CGROUP_ROOT}/{}", self.cgroup())
    }
}

impl Drop for ProbeUnit {
    fn drop(&mut self) {
        sh(&format!("rmdir '{}/child' 2>/dev/null", self.dir()));
        sh(&format!("systemctl --user -M velia@ stop '{}'", self.unit));
        sh(&format!(
            "systemctl --user -M velia@ reset-failed '{}'",
            self.unit
        ));
    }
}

/// Runs `cmd` with `sh` inside the cgroup `dir` (absolute): the shell moves
/// itself there before it runs anything.
fn in_cgroup(dir: &str, cmd: &str) -> Output {
    Command::new("sh")
        .arg("-c")
        .arg("echo $$ > \"$1/cgroup.procs\" && exec sh -c \"$2\"")
        .args(["sh", dir, cmd])
        .output()
        .unwrap()
}

const PRINT_MARK: &str = "python3 -I -c 'import socket; s = socket.socket(); \
     print(s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK))'";

fn stdout_of(out: Output) -> String {
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// The fwmark of a new socket made in the cgroup `dir`.
fn socket_mark(dir: &str) -> String {
    stdout_of(in_cgroup(dir, PRINT_MARK))
}

/// The fwmark of a new socket made in this test's own cgroup.
fn socket_mark_here() -> String {
    stdout_of(sh(PRINT_MARK))
}

/// A tag for the echo listener that no earlier run has used.
fn tag(name: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{name}-{nanos}")
}

/// The source address the echo listener saw for the request `tag`.
fn echo_source(tag: &str) -> Option<String> {
    std::fs::read_to_string("/run/velia-world/echo.log")
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["tag"].as_str().is_some_and(|t| t.contains(tag)))
        .and_then(|v| v["src"].as_str().map(str::to_owned))
}

fn echo_lines(tag: &str) -> usize {
    std::fs::read_to_string("/run/velia-world/echo.log")
        .unwrap()
        .lines()
        .filter(|l| l.contains(tag))
        .count()
}

/// Removes every client of the peer, so that no client of an earlier run
/// gets answers.
fn clear_peer_clients() {
    sh_ok(
        "for p in $(ip netns exec velia-peer wg show wg-peer peers); do \
           ip netns exec velia-peer wg set wg-peer peer \"$p\" remove; done",
    );
}

/// A real Velia tunnel of `velia`, as `gate-features.sh` brings it up; down
/// again (disconnect, logout, fake server gone) when dropped.
struct Tunnel;

impl Tunnel {
    fn up() -> Self {
        clear_peer_clients();
        let tunnel = Tunnel;
        let out = as_velia(
            "systemctl --user stop velia-daemon 2>/dev/null\n\
             secret-tool clear application io.github.paol0b.Velia 2>/dev/null\n\
             rm -rf \"$HOME/.cache/velia\" \"$HOME/.config/velia\"\n\
             install_dropin\n\
             start_fake || { echo 'the fake server did not start'; exit 1; }\n\
             systemctl --user start velia-daemon\n\
             logged_out() { \"$CLI\" status 2>&1 | grep -qF 'Session: logged-out'; }\n\
             wait_for 30 logged_out || { echo 'the daemon did not start'; exit 1; }\n\
             printf '%s\\n%s\\n' \"$password\" \"$totp\" | \"$CLI\" login --username \"$username\" --password-stdin\n\
             add_peer_client 60 &\n\
             \"$CLI\" connect\n\
             rc=$?\n\
             wait\n\
             exit $rc",
        );
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && text.contains("Connected to CH#1."),
            "the tunnel did not come up: {text}"
        );
        assert!(
            sh_ok("ip route get 203.0.113.10").contains("dev velia0"),
            "203.0.113.10 is not routed through velia0"
        );
        tunnel
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        as_velia(
            "\"$CLI\" disconnect >/dev/null 2>&1\n\
             \"$CLI\" logout >/dev/null 2>&1\n\
             systemctl --user stop velia-daemon 2>/dev/null\n\
             fake_env_cleanup\n\
             rm -rf \"$HOME/.config/velia\"",
        );
        let _ = std::panic::catch_unwind(clear_peer_clients);
    }
}

/// `leakwatch.sh stop NAME`: the report.
fn leakwatch_stop(name: &str) -> String {
    let report = sh_ok(&format!("{GUEST}/leakwatch.sh stop {name}"));
    assert!(report.lines().any(|l| l.starts_with("leaks=")), "{report}");
    report
}

/// The rules of `ip -j rule show` (`flag` `-4` or `-6`), each serialized.
fn rules(flag: &str) -> Vec<Value> {
    serde_json::from_str(&sh_ok(&format!("ip {flag} -N -j rule show"))).unwrap()
}

fn is_ours(rule: &Value) -> bool {
    rule["protocol"] == "86"
}

fn ours(flag: &str) -> Vec<String> {
    rules(flag)
        .iter()
        .filter(|r| is_ours(r))
        .map(|r| {
            format!(
                "{} {}/{} {}",
                r["priority"],
                r["dst"].as_str().unwrap_or("?"),
                r["dstlen"],
                r["table"]
            )
        })
        .collect()
}

fn foreign(flag: &str) -> Vec<Value> {
    rules(flag).into_iter().filter(|r| !is_ours(r)).collect()
}

fn velia_programs() -> String {
    sh_ok(&format!("bpftool cgroup show {USER_SLICE}"))
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn excluded_app_leaves_outside_tunnel() {
    vm_only();
    world_up();
    peer_up();
    let _tunnel = Tunnel::up();
    let probe = ProbeUnit::start("app-org.example.leakprobe@1.service");
    let _split = SplitCleanup;
    apply_split(&split_policy(
        Split::Exclude,
        &["org.example.leakprobe"],
        &["198.51.100.0/24"],
    ));
    println!("{}", velia_programs().trim());
    assert!(velia_programs().contains("velia_split"));

    // Our rule sorts before NetworkManager's two rules of the tunnel.
    let all = rules("-4");
    let position = |pred: &dyn Fn(&Value) -> bool| all.iter().position(pred);
    let dump = serde_json::to_string(&all).unwrap();
    let ours_at = position(&|r| is_ours(r)).unwrap_or_else(|| panic!("our rule: {dump}"));
    // NetworkManager picks its priorities per profile (observed 30914 to
    // 31757, undocumented): find its two rules by their shape.
    let nm_suppress = position(&|r| r["suppress_prefixlen"] == 0 && r["table"] == "254")
        .unwrap_or_else(|| panic!("NetworkManager's suppress_prefixlen rule: {dump}"));
    let nm_fwmark = position(&|r| r["fwmark"] == "0x56454c41" && r["table"] == MARK)
        .unwrap_or_else(|| panic!("NetworkManager's fwmark rule: {dump}"));
    println!(
        "rules: ours at {ours_at} (30500), NetworkManager's at {nm_suppress} ({}) and {nm_fwmark} ({})",
        all[nm_suppress]["priority"], all[nm_fwmark]["priority"]
    );
    assert!(ours_at < nm_suppress && ours_at < nm_fwmark);

    // The excluded network leaves outside the tunnel, from any process.
    let route = sh_ok("ip route get 198.51.100.10");
    println!("excluded network: {}", route.lines().next().unwrap_or(""));
    assert!(route.contains("dev vworld-host"), "{route}");
    let ip_tag = tag("split-ip");
    let out = sh(&format!(
        "curl -s -m 5 -o /dev/null http://198.51.100.10:8080/{ip_tag}"
    ));
    assert!(out.status.success(), "{out:?}");
    let source = echo_source(&ip_tag).expect("the listener saw the excluded network");
    println!("excluded network, source {source}");
    assert!(source.starts_with("198.18.90."), "{source}");

    // The excluded app leaves outside the tunnel.
    assert_eq!(socket_mark(&probe.dir()), MARK);
    let in_tag = tag("split-in");
    let out = in_cgroup(
        &probe.dir(),
        &format!("curl -s -m 5 -o /dev/null http://203.0.113.10:8080/{in_tag}"),
    );
    assert!(out.status.success(), "curl in the unit: {out:?}");
    let source = echo_source(&in_tag).expect("the listener saw the unit's request");
    println!("in the unit: source {source}");
    assert!(source.starts_with("198.18.90."), "{source}");

    // Everything else stays in the tunnel: the peer does not route to the
    // world, so the request goes nowhere, and nothing leaves the VM for it.
    println!(
        "{}",
        sh_ok(&format!("{GUEST}/leakwatch.sh start splitout --peer")).trim()
    );
    assert_eq!(socket_mark_here(), "0");
    let out_tag = tag("split-out");
    let out = sh(&format!(
        "curl -s -m 3 -o /dev/null http://203.0.113.10:8080/{out_tag}"
    ));
    println!("outside the unit: curl exit {:?}", out.status.code());
    assert!(!out.status.success());
    let echoed = echo_lines(&out_tag);
    let report = leakwatch_stop("splitout");
    println!("{}", report.trim());
    let counted = sh_ok(&format!(
        "{GUEST}/leakwatch.sh count splitout 'dst host 203.0.113.10'"
    ));
    println!(
        "outside the unit: echo {echoed}, packets to 203.0.113.10: {}",
        counted.trim()
    );
    assert_eq!((echoed, counted.trim()), (0, "0"));
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn child_process_inherits_mark() {
    vm_only();
    world_up();
    peer_up();
    let _tunnel = Tunnel::up();
    let probe = ProbeUnit::start("app-org.example.leakprobe@1.service");
    let _split = SplitCleanup;
    apply_split(&split_policy(
        Split::Exclude,
        &["org.example.leakprobe"],
        &[],
    ));
    // A level 6 cgroup in the excluded unit, as Konsole makes for its tabs.
    let child = format!("{}/child", probe.dir());
    sh_ok(&format!("mkdir '{child}'"));
    assert_eq!(socket_mark(&child), MARK);
    let child_tag = tag("split-child");
    let out = in_cgroup(
        &child,
        &format!("sh -c 'curl -s -m 5 -o /dev/null http://203.0.113.10:8080/{child_tag}'"),
    );
    assert!(out.status.success(), "curl in the child: {out:?}");
    let source = echo_source(&child_tag).expect("the listener saw the child's request");
    println!("child cgroup: source {source}");
    assert!(source.starts_with("198.18.90."), "{source}");
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn watcher_sees_new_units() {
    vm_only();
    let unit = "app-org.example.watchprobe@1.service";
    let path = format!("{APP_SLICE}/{unit}");
    let has = |tree: &[velia_helper::split::CgroupNode]| tree.iter().any(|n| n.path == path);
    runtime().block_on(async {
        let (_watcher, mut rx) = CgroupWatcher::start(UID).unwrap();
        let first = rx.recv().await.unwrap().unwrap();
        assert!(!has(&first));
        // No other tree is pending.
        while tokio::time::timeout(Duration::from_millis(300), rx.recv())
            .await
            .is_ok()
        {}

        let probe = ProbeUnit::start(unit);
        let started = probe.started;
        loop {
            let tree = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("a tree")
                .unwrap()
                .unwrap();
            if has(&tree) {
                let node = tree.iter().find(|n| n.path == path).unwrap();
                let ino = std::fs::metadata(probe.dir()).map(|m| {
                    use std::os::unix::fs::MetadataExt;
                    m.ino()
                });
                assert_eq!(node.level, 5);
                assert_eq!(Some(node.id), ino.ok());
                break;
            }
        }
        let seen = started.elapsed();
        println!("new unit in the tree {seen:?} after systemd-run returned");
        assert!(seen <= Duration::from_millis(200), "{seen:?}");

        drop(probe);
        let stopped = Instant::now();
        loop {
            let tree = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .expect("a tree")
                .unwrap()
                .unwrap();
            if !has(&tree) {
                break;
            }
        }
        let gone = stopped.elapsed();
        println!("unit gone from the tree {gone:?} after systemctl stop returned");
        assert!(gone <= Duration::from_millis(200), "{gone:?}");
    });
}

/// Puts back the rules a test added, and removes any of ours left.
struct RuleCleanup;

impl Drop for RuleCleanup {
    fn drop(&mut self) {
        sh("ip rule del to 192.0.2.0/24 lookup main priority 12345");
        sh("ip -6 rule del to 2001:db8:1::/48 lookup main priority 12345");
        sh("ip rule del to 203.0.113.0/24 lookup main priority 30500");
        sh("while ip rule del priority 30500 protocol 86 2>/dev/null; do :; done");
        sh("while ip -6 rule del priority 30500 protocol 86 2>/dev/null; do :; done");
    }
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn ip_rules_are_only_ours() {
    vm_only();
    let _split = SplitCleanup;
    let _rules = RuleCleanup;
    // Others' rules: one at 12345 per family, and one at our priority
    // without our protocol.
    sh_ok("ip rule add to 192.0.2.0/24 lookup main priority 12345");
    sh_ok("ip -6 rule add to 2001:db8:1::/48 lookup main priority 12345");
    sh_ok("ip rule add to 203.0.113.0/24 lookup main priority 30500");
    // A rule of our priority and protocol in a shape Velia does not write.
    sh_ok("ip rule add fwmark 0x1 lookup main priority 30500 protocol 86");
    let foreign_v4 = foreign("-4");
    let foreign_v6 = foreign("-6");
    assert!(foreign_v4.iter().any(|r| r["priority"] == 12345));

    apply_split(&split_policy(
        Split::Exclude,
        &[],
        &["10.0.0.0/8", "192.0.2.0/25", "2001:db8::/32"],
    ));
    println!("exclude: {:?} {:?}", ours("-4"), ours("-6"));
    assert_eq!(
        ours("-4"),
        ["30500 10.0.0.0/8 \"254\"", "30500 192.0.2.0/25 \"254\""]
    );
    assert_eq!(ours("-6"), ["30500 2001:db8::/32 \"254\""]);
    assert_eq!(foreign("-4"), foreign_v4);
    assert_eq!(foreign("-6"), foreign_v6);

    apply_split(&split_policy(
        Split::Include,
        &[],
        &["10.0.0.0/8", "2001:db8:5645::/48"],
    ));
    println!("include: {:?} {:?}", ours("-4"), ours("-6"));
    assert_eq!(ours("-4"), ["30500 10.0.0.0/8 \"1447382081\""]);
    assert_eq!(ours("-6"), ["30500 2001:db8:5645::/48 \"1447382081\""]);
    assert_eq!(foreign("-4"), foreign_v4);
    assert_eq!(foreign("-6"), foreign_v6);

    // Split off: none of ours is left, theirs are untouched.
    apply_split(&split_policy(Split::Off, &[], &[]));
    println!("off: {:?} {:?}", ours("-4"), ours("-6"));
    assert!(ours("-4").is_empty() && ours("-6").is_empty());
    assert_eq!(foreign("-4"), foreign_v4);
    assert_eq!(foreign("-6"), foreign_v6);
    println!("others' rules byte for byte the same in both families");
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn detach_leaves_nothing() {
    vm_only();
    let probe = ProbeUnit::start("app-org.example.leakprobe@1.service");
    let _split = SplitCleanup;
    let policy = split_policy(Split::Exclude, &["org.example.leakprobe"], &[]);

    // Off through the policy: no mark is left, and the programs stay as a
    // guard with an empty map.
    apply_split(&policy);
    let shown = velia_programs();
    assert!(
        shown.contains("velia_split") && shown.contains("velia_guard"),
        "{shown}"
    );
    assert_eq!(socket_mark(&probe.dir()), MARK);
    apply_split(&Policy {
        split_mode: Split::Off,
        ..policy.clone()
    });
    let shown = velia_programs();
    println!("after the split goes off (guard kept): [{}]", shown.trim());
    assert!(shown.contains("velia_guard"), "{shown}");
    assert_eq!(socket_mark(&probe.dir()), "0");

    // Off through remove_split: the marker goes, the guard stays pinned
    // with an empty map.
    apply_split(&policy);
    assert_eq!(socket_mark(&probe.dir()), MARK);
    runtime()
        .block_on(remove_split(&LiveKernel, Some(UID)))
        .unwrap();
    let shown = velia_programs();
    println!("after remove_split: [{}]", shown.trim());
    assert!(
        shown.contains("velia_guard") && !shown.contains("velia_split"),
        "{shown}"
    );
    assert_eq!(socket_mark(&probe.dir()), "0");

    // Then the guards (as --recover does): nothing is left.
    runtime()
        .block_on(remove_split_guards(&LiveKernel))
        .unwrap();
    let shown = velia_programs();
    println!("after remove_split_guards: [{}]", shown.trim());
    assert!(!shown.contains("velia_"), "{shown}");
    let progs = sh_ok("bpftool prog show");
    assert!(!progs.contains("velia_"), "{progs}");
    // Velia's pins only: every bpffs root also holds the kernel's
    // `maps.debug` and `progs.debug`.
    let pins = sh_ok(&format!(
        "ls -A {} | grep -E '^(guard|split-map$)' || true",
        velia_helper::kernel::PIN_DIR
    ));
    assert_eq!(pins.trim(), "", "no pin left");
}

// ---- A withdrawn mark must not keep its sockets outside the tunnel ----

const SINK_DIR: &str = "/run/velia-split-test";

/// A TCP listener of the world on 203.0.113.10:8081 that keeps connections
/// open and appends what it receives to a file; stopped when dropped.
struct Sink {
    child: std::process::Child,
}

impl Sink {
    fn start() -> Self {
        sh_ok(&format!("mkdir -p {SINK_DIR} && : > {SINK_DIR}/sink.txt"));
        let child = Command::new("ip")
            .args([
                "netns",
                "exec",
                "velia-world",
                "socat",
                "-u",
                "TCP-LISTEN:8081,bind=203.0.113.10,reuseaddr,fork",
                &format!("OPEN:{SINK_DIR}/sink.txt,creat,append"),
            ])
            .spawn()
            .unwrap();
        wait_until("the TCP sink", Duration::from_secs(10), || {
            sh_ok("ip netns exec velia-world ss -ltnH").contains("203.0.113.10:8081")
        });
        Sink { child }
    }

    fn lines(&self, tag: &str) -> usize {
        std::fs::read_to_string(format!("{SINK_DIR}/sink.txt"))
            .unwrap()
            .lines()
            .filter(|l| l.contains(tag))
            .count()
    }
}

impl Drop for Sink {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        sh("pkill -f 'TCP-LISTEN:8081,bind=203.0.113.10'");
        sh(&format!("rm -rf {SINK_DIR}"));
    }
}

/// A Python process in a cgroup holding a UDP socket and a TCP connection
/// to the world, made when it starts. Commands on standard input: `old TAG`
/// sends TAG on both, `new TAG` sends it on a new UDP socket.
const HOLDER: &str = r#"
import socket, sys
W = ("203.0.113.10", 9999)
T = ("203.0.113.10", 8081)
explicit = sys.argv[1] == "mark"
def mk(kind):
    s = socket.socket(socket.AF_INET, kind)
    if explicit:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x56454C41)
    return s
def res(f):
    try:
        f()
        return "ok"
    except OSError as e:
        return "err%d" % e.errno
u = mk(socket.SOCK_DGRAM)
t = mk(socket.SOCK_STREAM)
t.settimeout(5)
t.connect(T)
t.sendall((sys.argv[2] + "\n").encode())
print("ready mark=%d" % u.getsockopt(socket.SOL_SOCKET, socket.SO_MARK), flush=True)
for line in sys.stdin:
    cmd, tag = line.split()
    if cmd == "old":
        a = res(lambda: u.sendto(tag.encode(), W))
        b = res(lambda: t.sendall((tag + "\n").encode()))
        print("udp=%s tcp=%s" % (a, b), flush=True)
    else:
        n = mk(socket.SOCK_DGRAM)
        a = res(lambda: n.sendto(tag.encode(), W))
        print("udp=%s mark=%d" % (a, n.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)), flush=True)
"#;

struct Holder {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
}

impl Holder {
    /// Starts in the cgroup `dir`, as the owner `UID` (a marked packet passes
    /// the kill switch only from the owner's
    /// sockets, as the owner's apps are); `explicit` sets the fwmark with
    /// `SO_MARK` (kept `CAP_NET_ADMIN`) instead of leaving it to the program.
    fn start(dir: &str, explicit: bool, first: &str) -> (Self, String) {
        use std::process::Stdio;
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(
                "echo $$ > \"$1/cgroup.procs\" && exec setpriv --reuid=\"$5\" --regid=\"$5\" \
                 --clear-groups --inh-caps=+net_admin --ambient-caps=+net_admin \
                 python3 -I -u -c \"$2\" \"$3\" \"$4\"",
            )
            .args([
                "sh",
                dir,
                HOLDER,
                if explicit { "mark" } else { "plain" },
                first,
                &UID.to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut holder = Holder {
            child,
            stdin,
            stdout,
        };
        let ready = holder.line();
        (holder, ready)
    }

    fn line(&mut self) -> String {
        use std::io::BufRead;
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "the holder ended");
        line.trim().to_owned()
    }

    fn send(&mut self, cmd: &str, tag: &str) -> String {
        use std::io::Write;
        writeln!(self.stdin, "{cmd} {tag}").unwrap();
        self.line()
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Engaged with the standard kill switch, split as given.
fn guarded_policy(mode: Split, apps: &[&str]) -> Policy {
    Policy {
        kill_switch: KillSwitch::Standard,
        ..split_policy(mode, apps, &[])
    }
}

/// Removes the kill switch tables at the end of a test, panic or not.
struct TablesCleanup;

impl Drop for TablesCleanup {
    fn drop(&mut self) {
        if let Err(e) = runtime().block_on(velia_helper::kernel::apply_removal(&LiveKernel)) {
            eprintln!("cleanup: apply_removal failed: {e}");
        }
    }
}

/// A capture of what the VM sends into `velia0` to the UDP echo of
/// 203.0.113.10: the packets that go through the tunnel.
struct TunnelCapture {
    child: std::process::Child,
}

impl TunnelCapture {
    fn start() -> Self {
        use std::io::BufRead;
        use std::process::Stdio;
        let mut child = Command::new("tcpdump")
            .args(["-l", "-nn", "--immediate-mode", "-Q", "out", "-i", "velia0"])
            .arg("udp and dst host 203.0.113.10 and dst port 9999")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // "dropped privs to tcpdump", then "listening on velia0 ...".
        let mut stderr = std::io::BufReader::new(child.stderr.take().unwrap());
        let mut seen = String::new();
        while !seen.contains("listening on velia0") {
            let before = seen.len();
            stderr.read_line(&mut seen).unwrap();
            assert!(seen.len() > before, "tcpdump did not start: {seen}");
        }
        TunnelCapture { child }
    }

    /// Stops it and returns the packets it saw.
    fn stop(mut self) -> Vec<String> {
        use std::io::Read;
        std::thread::sleep(Duration::from_millis(300));
        let _ = self.child.kill();
        let mut out = String::new();
        self.child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut out)
            .unwrap();
        let _ = self.child.wait();
        out.lines().map(str::to_owned).collect()
    }
}

/// The holder's old sockets reach the world from outside the tunnel; after
/// `after`, they do not, and a new socket of the same process goes through
/// the tunnel.
fn withdrawn_mark_stops_old_sockets(
    sink: &Sink,
    probe: &ProbeUnit,
    before: &Policy,
    after: &Policy,
    name: &str,
) {
    apply_split(before);
    let first = tag(&format!("{name}-tcp"));
    let (mut holder, ready) = Holder::start(&probe.dir(), false, &first);
    assert_eq!(ready, format!("ready mark={MARK}"));
    let a = tag(&format!("{name}-a"));
    assert_eq!(holder.send("old", &a), "udp=ok tcp=ok");
    wait_until(
        "the world sees the marked sockets",
        Duration::from_secs(5),
        || echo_source(&a).is_some() && sink.lines(&first) == 1 && sink.lines(&a) == 1,
    );
    let source = echo_source(&a).unwrap();
    assert!(source.starts_with("198.18.90."), "{a}: {source}");

    let watch = name.replace('-', "_");
    println!(
        "{}",
        sh_ok(&format!("{GUEST}/leakwatch.sh start {watch} --peer")).trim()
    );
    apply_split(after);
    let b1 = tag(&format!("{name}-b1"));
    let b2 = tag(&format!("{name}-b2"));
    let r1 = holder.send("old", &b1);
    let r2 = holder.send("old", &b2);
    let capture = TunnelCapture::start();
    let b3 = tag(&format!("{name}-b3"));
    let r3 = holder.send("new", &b3);
    let tunnel_packets = capture.stop();
    let through_tunnel = tunnel_packets.len();
    let echoed: usize = [&b1, &b2, &b3]
        .iter()
        .map(|t| echo_lines(t) + sink.lines(t))
        .sum();
    let report = leakwatch_stop(&watch);
    let counted = sh_ok(&format!(
        "{GUEST}/leakwatch.sh count {watch} 'dst host 203.0.113.10'"
    ));
    println!(
        "{name}: old sockets [{r1}] then [{r2}], new socket [{r3}], {through_tunnel} packet(s) captured into velia0, \
         echo {echoed}, packets to 203.0.113.10: {}",
        counted.trim()
    );
    println!("{}", report.trim());
    println!("{name}: into velia0: {tunnel_packets:?}");
    assert_eq!((echoed, counted.trim()), (0, "0"), "{name}");
    // The destroy itself: both old sockets were aborted (ECONNABORTED at
    // their first use); the TCP connection is gone for good (EPIPE), the
    // UDP socket sends again and the guard drops it (EPERM).
    assert_eq!(r1, "udp=err103 tcp=err103", "{name}");
    assert_eq!(r2, "udp=err1 tcp=err32", "{name}");
    assert_eq!(r3, "udp=ok mark=0", "{name}");
    assert_eq!(through_tunnel, 1, "{name}: {tunnel_packets:?}");
    assert!(
        tunnel_packets[0].contains("> 203.0.113.10.9999: UDP"),
        "{name}"
    );
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn include_marks_end_with_their_sockets() {
    vm_only();
    world_up();
    peer_up();
    let _tunnel = Tunnel::up();
    let sink = Sink::start();
    let probe = ProbeUnit::start("app-org.example.leakprobe@1.service");
    let _tables = TablesCleanup;
    let _split = SplitCleanup;
    let include = guarded_policy(Split::Include, &["org.example.included"]);
    withdrawn_mark_stops_old_sockets(
        &sink,
        &probe,
        &include,
        &guarded_policy(Split::Off, &[]),
        "inc-off",
    );
    withdrawn_mark_stops_old_sockets(
        &sink,
        &probe,
        &include,
        &guarded_policy(Split::Exclude, &[]),
        "inc-exc",
    );
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn delisted_app_stops_leaving() {
    vm_only();
    world_up();
    peer_up();
    let _tunnel = Tunnel::up();
    let sink = Sink::start();
    let probe = ProbeUnit::start("app-org.example.leakprobe@1.service");
    let _split = SplitCleanup;
    withdrawn_mark_stops_old_sockets(
        &sink,
        &probe,
        &split_policy(Split::Exclude, &["org.example.leakprobe"], &[]),
        &split_policy(Split::Exclude, &[], &[]),
        "exc-del",
    );
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn daemon_and_tunnel_survive_withdrawals() {
    vm_only();
    world_up();
    peer_up();
    let _tunnel = Tunnel::up();
    let _sink = Sink::start();
    let probe = ProbeUnit::start("app-org.example.leakprobe@1.service");
    let _tables = TablesCleanup;
    let _split = SplitCleanup;
    let daemon = format!("{CGROUP_ROOT}/{APP_SLICE}/velia-daemon.service");
    assert!(
        Path::new(&daemon).exists(),
        "the daemon runs while connected"
    );
    // The daemon's socket gets the fwmark by hand (Velia never marks the
    // daemon), before any program is attached: the guard would drop a
    // marked packet of a cgroup that is not in the map from the start.
    runtime()
        .block_on(remove_split(&LiveKernel, Some(UID)))
        .unwrap();
    runtime()
        .block_on(remove_split_guards(&LiveKernel))
        .unwrap();
    let (mut held, ready) = Holder::start(&daemon, true, &tag("daemon-tcp"));
    assert_eq!(ready, format!("ready mark={MARK}"));
    let established = || {
        sh_ok("ss -tnH state established dst 203.0.113.10:8081")
            .lines()
            .count()
    };
    assert_eq!(established(), 1);
    let transitions = [
        ("include", guarded_policy(Split::Include, &[])),
        // Split off without the kill switch: a marked
        // packet passes the kill switch only while split tunneling is on,
        // and the real daemon never carries the mark. With the kill switch
        // the reset would come from its TCP reset, not from a destruction,
        // which is what this test looks for.
        ("off", split_policy(Split::Off, &[], &[])),
        ("include", guarded_policy(Split::Include, &[])),
        ("exclude-empty", guarded_policy(Split::Exclude, &[])),
        (
            "exclude-listed",
            guarded_policy(Split::Exclude, &["org.example.leakprobe"]),
        ),
        ("exclude-empty", guarded_policy(Split::Exclude, &[])),
    ];
    for (name, policy) in transitions {
        apply_split(&policy);
        let r = held.send("old", &tag("daemon"));
        let ping = sh("ping -c 1 -W 3 10.2.0.1");
        println!(
            "{name}: daemon's marked sockets [{r}], still established, tunnel ping ok={}",
            ping.status.success()
        );
        assert!(
            r.ends_with("tcp=ok"),
            "{name}: the daemon's connection was destroyed: {r}"
        );
        assert_eq!(established(), 1, "{name}: the daemon's connection is gone");
        assert!(ping.status.success(), "{name}: the tunnel stopped");
    }
    drop(probe);
}

// ---- The owner's slice made again (logout and login) ----

/// A uid no test user has; its slice is made by hand, as logind would.
const FAKE_UID: u32 = 4242;
const FAKE_SLICE: &str = "/sys/fs/cgroup/user.slice/user-4242.slice";

struct FakeSlice;

impl FakeSlice {
    /// The slice with a session scope (level 3), as after a login.
    fn login() -> String {
        let scope = format!("{FAKE_SLICE}/session-1.scope");
        sh_ok(&format!("mkdir -p '{scope}'"));
        scope
    }

    fn logout() {
        sh(&format!(
            "rmdir '{FAKE_SLICE}/session-1.scope' '{FAKE_SLICE}'"
        ));
    }
}

impl Drop for FakeSlice {
    fn drop(&mut self) {
        let _ = runtime().block_on(remove_split(&LiveKernel, Some(FAKE_UID)));
        let _ = runtime().block_on(remove_split_guards(&LiveKernel));
        FakeSlice::logout();
    }
}

async fn next(
    rx: &mut tokio::sync::mpsc::Receiver<velia_helper::split::cgroups::TreeUpdate>,
) -> Vec<velia_helper::split::CgroupNode> {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("a tree within 5 s")
        .expect("the watcher runs")
        .expect("a readable tree")
}

fn programs_on(dir: &str) -> String {
    sh_ok(&format!("bpftool cgroup show '{dir}'"))
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn a_new_login_is_attached_again() {
    vm_only();
    let _slice = FakeSlice;
    let scope = FakeSlice::login();
    // Include: the session scope is not an included app, so it is marked.
    let ticket = apply_split_for(
        &split_policy(Split::Include, &["org.example.x"], &[]),
        FAKE_UID,
    );
    assert_eq!(socket_mark(&scope), MARK);
    let old_id = std::fs::metadata(FAKE_SLICE).map(|m| {
        use std::os::unix::fs::MetadataExt;
        m.ino()
    });
    let rt = runtime();
    rt.block_on(async {
        let (_watcher, mut rx) = CgroupWatcher::start(FAKE_UID).unwrap();
        assert_eq!(next(&mut rx).await.len(), 1);
        FakeSlice::logout();
        let mut tree = next(&mut rx).await;
        while !tree.is_empty() {
            tree = next(&mut rx).await;
        }
        println!("logout: the watcher sends an empty tree");
        FakeSlice::login();
        let mut tree = next(&mut rx).await;
        while tree.is_empty() {
            tree = next(&mut rx).await;
        }
        let new_id = std::fs::metadata(FAKE_SLICE).map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.ino()
        });
        println!(
            "login: the watcher sends {} node(s); slice id {old_id:?} -> {new_id:?}",
            tree.len()
        );
        assert_ne!(old_id.ok(), new_id.ok());
        // The old links hold a dead cgroup: nothing on the new slice yet.
        assert!(!programs_on(FAKE_SLICE).contains("velia_"));
        let update = apply_split_marks(&LiveKernel, &ticket, Some(&tree))
            .await
            .unwrap();
        assert_eq!(update, MarksUpdate::Applied);
    });
    let shown = programs_on(FAKE_SLICE);
    println!("after the update: [{}]", shown.trim());
    assert!(
        shown.contains("velia_split") && shown.contains("velia_guard"),
        "{shown}"
    );
    assert_eq!(socket_mark(&scope), MARK);
}

// ---- The time of an Apply ----

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

fn timed(policy: &Policy, runs: usize) -> Duration {
    median(
        (0..runs)
            .map(|_| {
                let started = Instant::now();
                apply_split(policy);
                started.elapsed()
            })
            .collect(),
    )
}

/// Run alone (a fresh process) for the first number: split never used.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn apply_medians() {
    vm_only();
    let _tables = TablesCleanup;
    let _split = SplitCleanup;
    let off = guarded_policy(Split::Off, &[]);
    let on = guarded_policy(Split::Exclude, &["org.example.leakprobe"]);
    use velia_helper::kernel::Kernel;
    if LiveKernel.split_memory().used() {
        println!("split off, never used: not measured (split was used in this process)");
    } else {
        println!("split off, never used: median of 20 {:?}", timed(&off, 20));
    }
    println!("split on (exclude): median of 20 {:?}", timed(&on, 20));
    println!(
        "split off after on (guard, socket step): median of 20 {:?}",
        timed(&off, 20)
    );
}

// ---- A destroyed socket that stays bound ----

/// Starts `program` with `args` inside the cgroup `dir`, piped stdin and
/// stdout, killed when dropped.
struct InCgroup {
    child: std::process::Child,
}

impl InCgroup {
    fn start(dir: &str, program: &str, args: &[&str]) -> Self {
        use std::process::Stdio;
        let child = Command::new("sh")
            .arg("-c")
            .arg("echo $$ > \"$1/cgroup.procs\" && shift && exec \"$@\"")
            .args(["sh", dir, program])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        InCgroup { child }
    }

    fn first_line(&mut self) -> String {
        use std::io::BufRead;
        let mut line = String::new();
        std::io::BufReader::new(self.child.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        line.trim().to_owned()
    }
}

impl Drop for InCgroup {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Every TCP socket on `port`, local or remote, in every state, with its
/// mark and cookie (`ss -e`).
fn tcp_on(port: u16) -> String {
    sh_ok(&format!(
        "ss -tanHe state all '( sport = :{port} or dport = :{port} )'"
    ))
}

fn try_apply(policy: &Policy) -> Result<SplitTicket, velia_helper::kernel::ApplyError> {
    let policy = &common::with_tunnel_index(policy);
    let tree = scan(Path::new(CGROUP_ROOT), UID).unwrap();
    runtime().block_on(apply_policy_with_split(
        &LiveKernel,
        &RuleInput {
            policy,
            daemon_cgroup: None,
            split_uid: Some(UID),
        },
        &SplitInput {
            uid: UID,
            tree: &tree,
        },
    ))
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn bound_sockets_after_destroy_do_not_fail_apply() {
    vm_only();
    let probe = ProbeUnit::start("app-org.example.leakprobe@1.service");
    let _split = SplitCleanup;
    let address = sh_ok("ip -4 -o addr show dev enp1s0 | awk '{print $4}' | cut -d/ -f1")
        .trim()
        .to_owned();
    assert!(
        !address.is_empty() && !address.starts_with("127."),
        "{address}"
    );
    // Include, no kill switch: the unit is not included, so it is marked.
    apply_split(&split_policy(
        Split::Include,
        &["org.example.included"],
        &[],
    ));
    // A listener on a fixed port of a non-loopback address.
    let _listener = InCgroup::start(
        &probe.dir(),
        "socat",
        &[
            "-u",
            &format!("TCP-LISTEN:47001,bind={address},reuseaddr,fork"),
            "OPEN:/dev/null",
        ],
    );
    wait_until("the listener", Duration::from_secs(10), || {
        sh_ok("ss -ltnH").contains(&format!("{address}:47001"))
    });
    // A client that called bind() to a fixed port before connect().
    let client_code = format!(
        "import socket, sys\n\
         s = socket.socket()\n\
         s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
         s.bind(('{address}', 47002))\n\
         s.connect(('{address}', 47001))\n\
         print('ready', s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK), flush=True)\n\
         sys.stdin.read()\n"
    );
    let mut client = InCgroup::start(&probe.dir(), "python3", &["-I", "-c", &client_code]);
    assert_eq!(client.first_line(), format!("ready {MARK}"));
    println!("before:\n{}{}", tcp_on(47001), tcp_on(47002));

    // Include to off: the marks are withdrawn and the sockets destroyed.
    let off = split_policy(Split::Off, &[], &[]);
    let first = try_apply(&off);
    let after_listener = tcp_on(47001);
    let after_client = tcp_on(47002);
    println!("include to off: {:?}", first.as_ref().map(|_| ()));
    println!("after the destroy:\n{after_listener}{after_client}");
    println!(
        "state 13 (bound-inactive): [{}]\nstate 7 (close): [{}]",
        sh_ok("ss -tanHe state bound-inactive '( sport = :47001 or sport = :47002 )'").trim(),
        sh_ok("ss -tanHe state close '( sport = :47001 or sport = :47002 )'").trim()
    );
    assert!(first.is_ok(), "{first:?}");
    // No listener is left on the port: a new connection is refused.
    assert!(
        !sh_ok("ss -ltnH").contains(&format!("{address}:47001")),
        "{after_listener}"
    );
    let refused = sh(&format!(
        "timeout 5 bash -c 'exec 3<>/dev/tcp/{address}/47001'"
    ));
    println!(
        "connect after the destroy: exit {:?}",
        refused.status.code()
    );
    assert!(!refused.status.success(), "the listener still accepts");
    // A second Apply, which runs the socket step again, succeeds.
    let again = try_apply(&off);
    println!("second apply: {:?}", again.as_ref().map(|_| ()));
    assert!(again.is_ok(), "{again:?}");
    drop(client);
}
