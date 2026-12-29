//! The installed `velia-helper`: `--boot` through its unit, `--recover`,
//! the restart after a crash, and the pinned guard. VM only, as root,
//! after `vm/install-velia.sh --test-transport` and
//! `vm/run.sh --env VELIA_TEST_VM=1 vm/guest/world.sh up`:
//! `vm/cargo-test.sh --root -p velia-helper --test modes_vm`.
//!
//! Policies go in as an `Apply` from the cgroup of `velia`'s
//! `velia-daemon.service` (the daemon's cgroup, active Plasma session),
//! through `busctl`. Every test starts and ends with `--recover`.

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use velia_helper::policy::{KillSwitch, Policy};
use velia_helper::store::Persisted;

const HELPER: &str = "/usr/libexec/velia-helper";
const STATE: &str = "/var/lib/velia/state.json";
const BAD: &str = "/var/lib/velia/state.json.bad";
const PINS: &str = "/run/velia/bpf";
const UNIT: &str = "velia-daemon";
const GUEST: &str = "/home/velia/velia-run";
const USER_SLICE: &str = "/sys/fs/cgroup/user.slice/user-1000.slice";
const APP_SLICE: &str = "user.slice/user-1000.slice/user@1000.service/app.slice";
const PROBE: &str = "app-org.example.leakprobe@1.service";
/// The fwmark, as `getsockopt(SO_MARK)` prints it.
const MARK: &str = "1447382081";

fn vm_only() {
    assert!(
        Path::new("/var/lib/velia-provisioned").exists()
            && std::env::var("VELIA_TEST_VM").as_deref() == Ok("1"),
        "refusing to run velia-helper outside the test VM"
    );
    assert_eq!(
        sh_ok("id -u").trim(),
        "0",
        "run as root: vm/cargo-test.sh --root"
    );
    assert!(Path::new(HELPER).exists(), "install the helper first");
}

fn world_up() {
    assert!(
        Path::new("/run/velia-world/echo.log").exists(),
        "run world.sh up first"
    );
}

fn sh(cmd: &str) -> Output {
    Command::new("sh").arg("-c").arg(cmd).output().unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn sh_ok(cmd: &str) -> String {
    let out = sh(cmd);
    assert!(out.status.success(), "`{cmd}` failed: {}", text(&out));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn wait_until(what: &str, limit: Duration, mut ok: impl FnMut() -> bool) -> Duration {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
    start.elapsed()
}

/// `script` in bash as `velia`, with its user manager reachable.
fn as_velia(script: &str) -> Output {
    Command::new("runuser")
        .args(["-u", "velia", "--", "env", "-i"])
        .args([
            "HOME=/home/velia",
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "XDG_RUNTIME_DIR=/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
            "bash",
            "-c",
        ])
        .arg(script)
        .output()
        .unwrap()
}

/// `script` as `velia` in the cgroup of its `velia-daemon.service` (its
/// user manager): the daemon's cgroup. The installed unit is started if it
/// does not run; a root shell moves itself into its cgroup (only root may
/// move a process across users' slices), then becomes `velia`. A transient
/// unit of that name cannot be made: the installed unit file holds it.
fn as_daemon_unit(script: &str) -> Output {
    let started = as_velia(&format!("systemctl --user start {UNIT}.service"));
    assert!(started.status.success(), "{}", text(&started));
    Command::new("sh")
        .arg("-c")
        .arg(
            "echo $$ > \"$1\" && exec runuser -u velia -- env -i HOME=/home/velia \
             PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR=/run/user/1000 \
             DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus bash -c \"$2\"",
        )
        .args([
            "sh",
            &format!(
                "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/{UNIT}.service/cgroup.procs"
            ),
            script,
        ])
        .output()
        .unwrap()
}

fn call(member_and_args: &str) -> String {
    format!(
        "busctl --system call io.github.paol0b.Velia.Helper1 /io/github/paol0b/Velia/Helper1 \
         io.github.paol0b.Velia.Helper1 {member_and_args}"
    )
}

/// `Apply` as `busctl` reads it.
fn apply_args(
    kill_switch: &str,
    engaged: bool,
    split: &str,
    apps: &[&str],
    ips: &[&str],
) -> String {
    let list = |items: &[&str]| {
        let mut s = items.len().to_string();
        for i in items {
            s.push(' ');
            s.push_str(i);
        }
        s
    };
    format!(
        "Apply a{{sv}} 10 KillSwitch s {kill_switch} Engaged b {engaged} AllowLan b true \
         TunnelIpv6 b true ServerIps as 0 ServerUdpPorts aq 0 ServerTcpPorts aq 0 \
         SplitMode s {split} SplitApps as {} SplitIps as {}",
        list(apps),
        list(ips)
    )
}

fn daemon_apply(args: &str) -> String {
    let out = as_daemon_unit(&call(args));
    assert!(out.status.success(), "Apply failed: {}", text(&out));
    text(&out)
}

/// The `State` property, as `busctl` prints it.
fn state_property() -> String {
    sh_ok(
        "busctl --system get-property io.github.paol0b.Velia.Helper1 /io/github/paol0b/Velia/Helper1 \
         io.github.paol0b.Velia.Helper1 State",
    )
}

fn velia_tables() -> String {
    sh_ok("nft list tables")
        .lines()
        .filter(|l| l.contains("velia_ks"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn proto86() -> usize {
    sh_ok("ip -4 rule show; ip -6 rule show")
        .lines()
        .filter(|l| l.contains("proto 86"))
        .count()
}

fn programs_on_slice() -> String {
    sh_ok(&format!("bpftool cgroup show {USER_SLICE}"))
}

/// Velia's pins: the guards' links and programs and the map (the kernel's own `maps.debug`
/// and `progs.debug` of every bpffs root are left out).
fn pins() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(PINS)
        .map(|d| {
            d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("guard") || n == "split-map")
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

fn main_pid() -> u32 {
    sh_ok("systemctl show -p MainPID --value velia-helper.service")
        .trim()
        .parse()
        .unwrap()
}

/// `--recover`, as root; its output.
fn recover() -> Output {
    sh(&format!("{HELPER} --recover"))
}

/// Recovers at the end of a test, panic or not, and removes the files the
/// test made.
struct Recover;

impl Drop for Recover {
    fn drop(&mut self) {
        let out = recover();
        if !out.status.success() {
            eprintln!("cleanup: --recover failed: {}", text(&out));
        }
        let _ = std::fs::remove_file(BAD);
    }
}

/// A clean start: nothing of Velia anywhere. The tests start and stop the
/// service faster than systemd's start limit allows (5 in 10 s): its
/// counter is reset, as an administrator would after a burst.
fn fresh() -> Recover {
    let out = recover();
    assert!(out.status.success(), "{}", text(&out));
    let _ = std::fs::remove_file(BAD);
    // As after a reboot: `--boot` does nothing once the service has run in
    // this boot, and the tests start the boot unit themselves.
    let _ = std::fs::remove_file(velia_helper::modes::SERVICE_STARTED);
    let _ = sh("systemctl reset-failed velia-helper.service");
    Recover
}

fn write_state(bytes: &[u8]) {
    std::fs::write(STATE, bytes).unwrap();
    sh_ok(&format!(
        "chown velia-helper:velia-helper {STATE} && chmod 0600 {STATE}"
    ));
}

fn advanced_state() -> Vec<u8> {
    serde_json::to_vec(&Persisted {
        version: 1,
        owner: 1000,
        policy: Policy {
            kill_switch: KillSwitch::Advanced,
            // LAN allowed keeps ssh reachable.
            allow_lan: true,
            ..Policy::off()
        },
        daemon_cgroup: None,
    })
    .unwrap()
}

fn run_boot_unit() {
    sh_ok("systemctl restart velia-helper-boot.service");
    assert_eq!(
        sh_ok("systemctl show -p Result --value velia-helper-boot.service").trim(),
        "success"
    );
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn boot_mode_restores_advanced() {
    vm_only();
    let _r = fresh();
    write_state(&advanced_state());
    let _ = sh("nft delete table inet velia_ks");
    assert_eq!(velia_tables(), "");

    run_boot_unit();
    let table = sh_ok("nft list table inet velia_ks");
    assert!(!table.contains("socket cgroupv2"), "{table}");
    println!(
        "{}",
        sh_ok("journalctl -b -u velia-helper-boot.service -n 1 -o cat")
    );
    // --boot never changes the saved state.
    assert_eq!(std::fs::read(STATE).unwrap(), advanced_state());

    // The first activation of the service restores the saved owner;
    // nobody is orphaned.
    let state = state_property();
    println!("State after boot and activation: {}", state.trim());
    assert!(state.contains("\"Blocking\" b true"), "{state}");
    assert!(state.contains("\"Owner\" u 1000"), "{state}");
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn corrupt_state_boots_blocked_and_orphaned() {
    vm_only();
    let _r = fresh();
    write_state(b"{\"version\": 1, \"owner\": ");
    run_boot_unit();
    assert!(Path::new(BAD).exists());
    assert!(!Path::new(STATE).exists());
    let table = sh_ok("nft list table inet velia_ks");
    // Advanced with LAN: the private networks are let out.
    assert!(table.contains("192.168.0.0/16"), "{table}");

    // The service starts with no owner over these tables: orphaned.
    let state = state_property();
    println!("State with a corrupt file: {}", state.trim());
    assert!(state.contains("\"Blocking\" b true"), "{state}");
    assert!(!state.contains("Owner"), "{state}");
    // NotOwner: busctl prints only its message.
    let out = as_daemon_unit(&call(&apply_args("off", false, "off", &[], &[])));
    assert!(!out.status.success());
    assert!(
        text(&out).contains("an administrator must disable them"),
        "{}",
        text(&out)
    );
    assert!(velia_tables().contains("inet velia_ks"));

    // Only the administrator path and --recover work: --recover names the
    // bad file and keeps it.
    let out = recover();
    let said = text(&out);
    println!("{said}");
    assert!(out.status.success(), "{said}");
    assert!(said.contains(&format!("kept: {BAD}")), "{said}");
    assert!(Path::new(BAD).exists());
    assert_eq!(velia_tables(), "");
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn recover_removes_everything() {
    vm_only();
    let _r = fresh();
    // Somebody else's table and rule.
    sh_ok(
        "nft add table inet velia_test_foreign && \
         ip rule add to 203.0.113.0/24 lookup main priority 12345",
    );
    let _foreign = Foreign;
    let _probe = ProbeUnit::start();
    daemon_apply(&apply_args(
        "standard",
        true,
        "exclude",
        &["org.example.leakprobe"],
        &["198.51.100.0/24"],
    ));
    assert!(velia_tables().contains("inet velia_ks"));
    assert_eq!(proto86(), 1);
    let shown = programs_on_slice();
    assert!(
        shown.contains("velia_split") && shown.contains("velia_guard"),
        "{shown}"
    );
    assert!(
        pins().iter().any(|p| p.starts_with("guard-1000-")),
        "{:?}",
        pins()
    );
    assert!(Path::new(STATE).exists());
    let main_pid = || sh_ok("systemctl show velia-helper.service -p MainPID --value");
    let before = main_pid();
    assert_ne!(before.trim(), "0", "the service holds the policy");

    let out = recover();
    let said = text(&out);
    println!("{said}");
    assert_eq!(out.status.code(), Some(0), "{said}");
    for line in [
        "removed: ip rule protocol 86 (1)",
        "removed: split tunneling guard pins in /run/velia/bpf (1)",
        "removed: nftables table inet velia_ks",
        "removed: state file /var/lib/velia/state.json",
        "velia-helper: recovery done",
    ] {
        assert!(said.contains(line), "missing `{line}` in {said}");
    }
    assert_eq!(velia_tables(), "");
    assert_eq!(proto86(), 0);
    let shown = programs_on_slice();
    assert!(!shown.contains("velia_"), "{shown}");
    let progs = sh_ok("bpftool prog show");
    assert!(!progs.contains("velia_"), "{progs}");
    assert_eq!(pins(), Vec::<String>::new());
    assert!(!Path::new(STATE).exists());
    // The instance that held the policy is gone. A daemon that got the
    // `Recovered` hint may have started a new one by reading `State`; that
    // one holds nothing (the checks above).
    assert_ne!(main_pid(), before, "stopped");
    // Others' table and rule stay.
    assert!(sh_ok("nft list tables").contains("inet velia_test_foreign"));
    assert!(sh_ok("ip rule show").contains("12345"));

    // Nothing there: still exit 0.
    let out = recover();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).ends_with("velia-helper: recovery done\n"));
}

/// Removes the foreign table and rule of [`recover_removes_everything`].
struct Foreign;

impl Drop for Foreign {
    fn drop(&mut self) {
        let _ = sh("nft delete table inet velia_test_foreign");
        let _ = sh("ip rule del to 203.0.113.0/24 lookup main priority 12345");
    }
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn recover_refuses_without_root() {
    vm_only();
    let out = Command::new("runuser")
        .args(["-u", "velia", "--", HELPER, "--recover"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("must run as root"), "{}", text(&out));
    // The service itself refuses root.
    let out = sh(&format!("{HELPER} --boot"));
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        text(&out).contains("must not run as root"),
        "{}",
        text(&out)
    );
}

/// A transient unit of `velia` in `app.slice`, running `sleep`; stopped
/// when dropped.
struct ProbeUnit;

impl ProbeUnit {
    fn start() -> Self {
        sh(&format!("systemctl --user -M velia@ stop '{PROBE}'"));
        sh(&format!(
            "systemctl --user -M velia@ reset-failed '{PROBE}'"
        ));
        sh_ok(&format!(
            "systemd-run --user -M velia@ --quiet --slice=app.slice --unit='{PROBE}' sleep 600"
        ));
        let dir = Self::dir();
        wait_until(&dir, Duration::from_secs(10), || Path::new(&dir).exists());
        ProbeUnit
    }

    fn dir() -> String {
        format!("/sys/fs/cgroup/{APP_SLICE}/{PROBE}")
    }
}

impl Drop for ProbeUnit {
    fn drop(&mut self) {
        sh(&format!("systemctl --user -M velia@ stop '{PROBE}'"));
        sh(&format!(
            "systemctl --user -M velia@ reset-failed '{PROBE}'"
        ));
    }
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn helper_restart_restores_split() {
    vm_only();
    let _r = fresh();
    let _probe = ProbeUnit::start();
    daemon_apply(&apply_args(
        "off",
        true,
        "exclude",
        &["org.example.leakprobe"],
        &[],
    ));
    let old = main_pid();
    assert!(old > 0);
    assert!(programs_on_slice().contains("velia_split"));
    let pinned = pins();
    let guards = guard_ids();
    assert_eq!(pinned.len(), 3, "link, program and map: {pinned:?}");

    sh_ok("systemctl kill -s KILL velia-helper.service");
    let took = wait_until(
        "the service back with velia_split",
        Duration::from_secs(5),
        || {
            let pid = main_pid();
            pid != 0
                && pid != old
                && sh("systemctl is-active velia-helper.service")
                    .status
                    .success()
                && programs_on_slice().contains("velia_split")
        },
    );
    println!("back with velia_split after {took:?}");
    // One guard, the pinned one: the restart adopted it.
    let shown = programs_on_slice();
    assert_eq!(shown.matches("velia_guard").count(), 1, "{shown}");
    assert_eq!(socket_mark(&ProbeUnit::dir()), MARK);
    assert!(state_property().contains("\"Split\" b true"));
    // The restart checked the pinned guard and kept it: the same pins
    // and the same program, not a new one.
    assert_eq!(pins(), pinned);
    assert_eq!(guard_ids(), guards);
    println!("pins kept across the restart: {pinned:?}, guard program {guards:?}");
}

/// The ids of the `velia_guard` programs on the owner's slice.
fn guard_ids() -> Vec<String> {
    programs_on_slice()
        .lines()
        .filter(|l| l.contains("velia_guard"))
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect()
}

/// The fwmark of a new socket made in the cgroup `dir`.
fn socket_mark(dir: &str) -> String {
    let out = Command::new("sh")
        .arg("-c")
        .arg(
            "echo $$ > \"$1/cgroup.procs\" && exec python3 -I -c 'import socket; \
             s = socket.socket(); print(s.getsockopt(socket.SOL_SOCKET, socket.SO_MARK))'",
        )
        .args(["sh", dir])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A Python process in a cgroup holding one UDP socket, made when it
/// starts. `send TAG` sends TAG to the world's echo listener.
const SENDER: &str = r#"
import socket, sys
W = ("203.0.113.10", 9999)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
print("ready mark=%d" % u.getsockopt(socket.SOL_SOCKET, socket.SO_MARK), flush=True)
for line in sys.stdin:
    try:
        u.sendto(line.split()[1].encode(), W)
        print("ok", flush=True)
    except OSError as e:
        print("err%d" % e.errno, flush=True)
"#;

struct Sender {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: std::io::BufReader<std::process::ChildStdout>,
}

impl Sender {
    fn start(dir: &str) -> (Self, String) {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("echo $$ > \"$1/cgroup.procs\" && exec python3 -I -u -c \"$2\"")
            .args(["sh", dir, SENDER])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut sender = Sender {
            child,
            stdin,
            stdout,
        };
        let ready = sender.line();
        (sender, ready)
    }

    fn line(&mut self) -> String {
        use std::io::BufRead;
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "the sender ended");
        line.trim().to_owned()
    }

    /// Sends `tag` twice: the first send after a destroy reports the
    /// abort, the second is what the guard does.
    fn send(&mut self, tag: &str) -> String {
        use std::io::Write;
        let mut out = Vec::new();
        for _ in 0..2 {
            writeln!(self.stdin, "send {tag}").unwrap();
            out.push(self.line());
        }
        out.join(",")
    }
}

impl Drop for Sender {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tag(name: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{name}-{nanos}")
}

fn echo_lines(tag: &str) -> usize {
    std::fs::read_to_string("/run/velia-world/echo.log")
        .unwrap()
        .lines()
        .filter(|l| l.contains(tag))
        .count()
}

fn echo_source(tag: &str) -> Option<String> {
    std::fs::read_to_string("/run/velia-world/echo.log")
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v["tag"].as_str().is_some_and(|t| t.contains(tag)))
        .and_then(|v| v["src"].as_str().map(str::to_owned))
}

const DST: &str = "udp and dst host 203.0.113.10 and dst port 9999";

/// Watches the VM's interfaces while `body` runs; the count of packets
/// matching `DST` that left through the world's interface.
fn leaks_during(name: &str, body: impl FnOnce()) -> usize {
    sh_ok(&format!("{GUEST}/leakwatch.sh start {name}"));
    body();
    std::thread::sleep(Duration::from_millis(500));
    // A watch that cannot vouch for its count fails here.
    println!(
        "{}",
        sh_ok(&format!("{GUEST}/leakwatch.sh stop {name}")).trim()
    );
    let counted = sh_ok(&format!("{GUEST}/leakwatch.sh count {name} '{DST}'"));
    counted
        .trim()
        .parse()
        .unwrap_or_else(|_| panic!("no count in `{counted}`"))
}

/// A UDP socket made while its app was marked keeps its mark. After
/// split goes off, and after the service is killed (before and after it
/// is back), the pinned guard drops what it sends: nothing reaches the
/// world, and the leak watch counts 0 packets to the target.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn pinned_guard_holds_after_split_off_and_a_crash() {
    vm_only();
    world_up();
    let _r = fresh();
    let _probe = ProbeUnit::start();
    // No kill switch: the guard alone stands between the mark and the world.
    let exclude = apply_args("off", true, "exclude", &["org.example.leakprobe"], &[]);
    daemon_apply(&exclude);
    let (mut sender, ready) = Sender::start(&ProbeUnit::dir());
    assert_eq!(ready, format!("ready mark={MARK}"));
    // The witness: while marked, the socket reaches the world outside the
    // tunnel (no tunnel here: the world is the default route).
    let before = tag("g4-before");
    assert_eq!(sender.send(&before), "ok,ok");
    wait_until(
        "the echo of the marked socket",
        Duration::from_secs(5),
        || echo_lines(&before) > 0,
    );
    println!("marked: source {:?}", echo_source(&before));

    // (a) Split goes off: the map is empty (the marker, if this process
    // keeps it, marks nothing), the guard stays pinned.
    daemon_apply(&apply_args("off", true, "off", &[], &[]));
    let shown = programs_on_slice();
    println!("after split off: {}", shown.trim());
    assert!(shown.contains("velia_guard"), "{shown}");
    assert_eq!(socket_mark(&ProbeUnit::dir()), "0");
    let off = tag("g4-off");
    let mut result = String::new();
    let leaks = leaks_during("g4off", || result = sender.send(&off));
    println!(
        "split off: sends [{result}], leaks={leaks}, echo {}",
        echo_lines(&off)
    );
    assert!(result.ends_with("err1"), "{result}");
    assert_eq!(leaks, 0);
    assert_eq!(echo_lines(&off), 0);

    // (b) The service is killed: the guard is pinned and holds, before the
    // restart and after it.
    let pid = main_pid();
    assert!(pid > 0, "the service runs");
    let crash = tag("g4-crash");
    let after = tag("g4-after");
    let mut during = String::new();
    let mut later = String::new();
    let leaks = leaks_during("g4crash", || {
        sh_ok("systemctl kill -s KILL velia-helper.service");
        during = sender.send(&crash);
        wait_until("the service back", Duration::from_secs(5), || {
            let now = main_pid();
            now != 0 && now != pid
        });
        // The restart cleaned what an earlier process left (nothing saved
        // wants split): give it a moment.
        std::thread::sleep(Duration::from_millis(500));
        later = sender.send(&after);
    });
    println!(
        "crash: during [{during}], after the restart [{later}], leaks={leaks}, echo {} {}",
        echo_lines(&crash),
        echo_lines(&after)
    );
    assert!(during.ends_with("err1"), "{during}");
    assert!(later.ends_with("err1"), "{later}");
    assert_eq!(leaks, 0);
    assert_eq!(echo_lines(&crash) + echo_lines(&after), 0);
    assert!(programs_on_slice().contains("velia_guard"));

    // --recover: the pins and every program go.
    drop(sender);
    let out = recover();
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(pins(), Vec::<String>::new());
    let progs = sh_ok("bpftool prog show");
    assert!(!progs.contains("velia_"), "{progs}");
    println!("after --recover: pins {:?}, no velia program", pins());
}

// ---- The lock directory, the mask, firewalld.

const LOCK_DIR: &str = "/run/velia-helper";

/// Starts the service through D-Bus: its runtime directory is made.
fn activate() {
    let state = state_property();
    assert!(state.contains("Blocking"), "{state}");
}

/// Whatever the service user leaves in its runtime directory, root's
/// `--recover` creates and follows nothing there.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn recover_never_follows_the_lock_path() {
    vm_only();
    let _r = fresh();
    activate();
    // A root-owned directory the service user cannot write, and a target in
    // it that does not exist; the service user plants a link to it.
    let _ = sh("rm -rf /run/velia-c1-test");
    sh_ok("install -d -m 0755 -o root -g root /run/velia-c1-test");
    let target = "/run/velia-c1-test/planted";
    sh_ok(&format!(
        "runuser -u velia-helper -- /usr/bin/ln -s {target} {LOCK_DIR}/lock"
    ));
    println!("{}", sh_ok(&format!("ls -la {LOCK_DIR}")).trim());

    let out = recover();
    println!("{}", text(&out));
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        std::fs::symlink_metadata(target).is_err(),
        "--recover made {target}"
    );
    let _ = sh(&format!("rm -f {LOCK_DIR}/lock; rm -rf /run/velia-c1-test"));
}

/// No other user can open the lock, before or after `--recover`; the
/// service still starts.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn no_other_user_can_hold_the_lock() {
    vm_only();
    let _r = fresh();
    let hold = format!(
        "python3 -I -c 'import os, fcntl; fd = os.open(\"{LOCK_DIR}\", os.O_RDONLY | os.O_DIRECTORY); \
         fcntl.flock(fd, fcntl.LOCK_EX); print(\"held\")'"
    );
    for when in ["after --recover", "while the service runs"] {
        if when == "while the service runs" {
            activate();
        }
        let mode = sh_ok(&format!("stat -c '%U %a' {LOCK_DIR}"));
        let out = as_velia(&hold);
        println!(
            "{when}: {LOCK_DIR} {} → velia: {}",
            mode.trim(),
            text(&out).trim()
        );
        assert!(!out.status.success(), "{when}: {}", text(&out));
        assert!(text(&out).contains("Permission denied"), "{}", text(&out));
    }
    // Activation works after a recovery left a root-made directory.
    let out = recover();
    assert!(out.status.success(), "{}", text(&out));
    let _ = sh("systemctl reset-failed velia-helper.service");
    activate();
    assert_eq!(
        sh_ok(&format!("stat -c '%U %a' {LOCK_DIR}")).trim(),
        "velia-helper 700"
    );
}

/// A lock directory that cannot be trusted: `--recover` still cleans the
/// kernel, then says so and exits 1.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn recover_cleans_even_with_an_untrusted_lock_directory() {
    vm_only();
    let _r = fresh();
    write_state(&advanced_state());
    run_boot_unit();
    assert!(velia_tables().contains("inet velia_ks"));
    sh_ok(&format!("chmod 0755 {LOCK_DIR}"));
    let out = recover();
    let said = text(&out);
    println!("{said}");
    sh_ok(&format!("chmod 0700 {LOCK_DIR}"));
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("cannot be used"), "{said}");
    assert!(said.contains("velia-helper: recovery incomplete"), "{said}");
    assert_eq!(velia_tables(), "", "cleaned all the same");
    assert!(!Path::new(STATE).exists());
}

/// Calls to the bus name during `--recover` do not bring the service
/// back with rules.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn recover_holds_off_activation() {
    vm_only();
    let _r = fresh();
    daemon_apply(&apply_args("standard", true, "off", &[], &[]));
    assert!(velia_tables().contains("inet velia_ks"));
    // A caller that keeps asking while the recovery runs.
    let caller = Command::new("sh")
        .arg("-c")
        .arg(
            "for i in $(seq 1 60); do busctl --system get-property io.github.paol0b.Velia.Helper1 \
             /io/github/paol0b/Velia/Helper1 io.github.paol0b.Velia.Helper1 State >/dev/null 2>&1 \
             && echo ok || echo refused; sleep 0.05; done",
        )
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let out = recover();
    let calls = caller.wait_with_output().unwrap();
    let calls = String::from_utf8_lossy(&calls.stdout);
    println!(
        "{}calls during and after: ok {}, refused {}",
        text(&out),
        calls.matches("ok").count(),
        calls.matches("refused").count()
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(calls.contains("refused"), "the mask was hit: {calls}");
    assert_eq!(velia_tables(), "");
    assert!(!Path::new(STATE).exists());
    // Unmasked at the end.
    assert_ne!(
        sh_ok("systemctl is-enabled velia-helper.service || true").trim(),
        "masked-runtime"
    );
}

/// The tables firewalld must never touch, before and after `what`.
fn firewalld_keeps(table: &str, what: &str) {
    let before = sh_ok(&format!("nft list table {table}"));
    sh_ok(what);
    let after = sh_ok(&format!("nft list table {table}"));
    assert_eq!(before, after, "{table} changed by `{what}`");
    println!("after `{what}`: {table} unchanged");
}

/// `firewall-cmd --reload` and a restart of firewalld keep Velia's
/// tables, both of them.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn firewalld_reload_keeps_velia_tables() {
    vm_only();
    let _r = fresh();
    println!(
        "nftables.service: {} / {}; firewalld: {}",
        text(&sh("systemctl is-enabled nftables.service")).trim(),
        text(&sh("systemctl is-active nftables.service")).trim(),
        text(&sh("systemctl is-active firewalld.service")).trim()
    );
    write_state(&advanced_state());
    run_boot_unit();
    firewalld_keeps("inet velia_ks", "firewall-cmd --reload");
    firewalld_keeps("inet velia_ks", "systemctl restart firewalld.service");

    // The IPv6 table: no kill switch, a tunnel without IPv6.
    let out = recover();
    assert!(out.status.success(), "{}", text(&out));
    let _ = sh("systemctl reset-failed velia-helper.service");
    daemon_apply(
        "Apply a{sv} 10 KillSwitch s off Engaged b true AllowLan b true \
         TunnelIpv6 b false ServerIps as 0 ServerUdpPorts aq 0 ServerTcpPorts aq 0 \
         SplitMode s off SplitApps as 0 SplitIps as 0",
    );
    assert!(
        velia_tables().contains("ip6 velia_ks_ipv6"),
        "{}",
        velia_tables()
    );
    firewalld_keeps("ip6 velia_ks_ipv6", "firewall-cmd --reload");
    firewalld_keeps("ip6 velia_ks_ipv6", "systemctl restart firewalld.service");
    assert_eq!(
        sh_ok("systemctl is-active firewalld.service").trim(),
        "active"
    );
}

// ---- Guards from another version, signals and masks of --recover.

/// How many `velia_guard` links the slice has, sampled every few
/// milliseconds while it runs; stop it to read the samples.
struct GuardSampler {
    child: std::process::Child,
}

impl GuardSampler {
    fn start() -> Self {
        let _ = std::fs::remove_file("/run/velia-guard-samples");
        let child = Command::new("sh")
            .arg("-c")
            .arg(format!(
                "while :; do bpftool cgroup show {USER_SLICE} | grep -c velia_guard \
                 >> /run/velia-guard-samples; done"
            ))
            .spawn()
            .unwrap();
        GuardSampler { child }
    }

    fn stop(mut self) -> Vec<u32> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::fs::read_to_string("/run/velia-guard-samples")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }
}

/// A guard pinned by an earlier version (no program pin) is replaced
/// make-before-break when the service starts: the slice never goes without
/// a guard, and a surviving marked UDP socket still cannot send.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn a_guard_of_an_older_version_is_replaced_without_a_gap() {
    vm_only();
    world_up();
    let _r = fresh();
    let _probe = ProbeUnit::start();
    daemon_apply(&apply_args(
        "off",
        true,
        "exclude",
        &["org.example.leakprobe"],
        &[],
    ));
    let (mut sender, ready) = Sender::start(&ProbeUnit::dir());
    assert_eq!(ready, format!("ready mark={MARK}"));
    daemon_apply(&apply_args("off", true, "off", &[], &[]));
    sh_ok("systemctl stop velia-helper.service");
    let old = guard_ids();
    assert_eq!(old.len(), 1, "{}", programs_on_slice());
    // An older version pinned no program: take it away by hand.
    sh_ok(&format!("rm {PINS}/guardprog-1000-*"));
    println!("before the start: pins {:?}, guard {old:?}", pins());

    let sampler = GuardSampler::start();
    std::thread::sleep(Duration::from_millis(200));
    activate();
    std::thread::sleep(Duration::from_millis(500));
    let samples = sampler.stop();
    let new = guard_ids();
    println!(
        "after the start: pins {:?}, guard {new:?}; {} samples, min {:?}, max {:?}",
        pins(),
        samples.len(),
        samples.iter().min(),
        samples.iter().max()
    );
    assert!(samples.len() > 10, "the sampler ran");
    assert!(samples.iter().all(|n| *n >= 1), "a sample without a guard");
    assert_eq!(new.len(), 1, "one guard at the end");
    assert_ne!(new, old, "replaced");
    assert!(pins().iter().any(|p| p.starts_with("guardprog-1000-")));
    assert!(!pins().iter().any(|p| p.ends_with("-new")));
    let journal = sh_ok("journalctl -u velia-helper.service -n 20 -o cat --no-pager");
    assert!(journal.contains("not this version's"), "{journal}");

    let after = tag("upg-after");
    let mut result = String::new();
    let leaks = leaks_during("upgafter", || result = sender.send(&after));
    println!(
        "the surviving marked socket: [{result}], leaks={leaks}, echo {}",
        echo_lines(&after)
    );
    assert!(result.ends_with("err1"), "{result}");
    assert_eq!(leaks, 0);
    assert_eq!(echo_lines(&after), 0);
}

fn unit_enabled() -> String {
    text(&sh("systemctl is-enabled velia-helper.service"))
        .trim()
        .to_owned()
}

/// SIGINT, SIGTERM and SIGHUP do not stop `--recover`; it finishes
/// and the service is not left masked.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn recover_survives_signals_and_unmasks() {
    vm_only();
    let _r = fresh();
    daemon_apply(&apply_args("standard", true, "off", &[], &[]));
    assert!(main_pid() > 0);
    let child = Command::new(HELPER)
        .arg("--recover")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    // Once it has masked the service it is in its stop wait: signal it
    // there, more than once.
    wait_until("the mask of --recover", Duration::from_secs(5), || {
        unit_enabled() == "masked-runtime"
    });
    let masked_seen = true;
    for signal in ["INT", "TERM", "HUP", "INT"] {
        let _ = sh(&format!("kill -{signal} {pid}"));
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    println!(
        "{}masked while it ran: {masked_seen}; after: {}",
        text(&out),
        unit_enabled()
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert!(text(&out).contains("velia-helper: recovery done"));
    assert_ne!(unit_enabled(), "masked-runtime");
    assert_eq!(velia_tables(), "");
}

/// An administrator's own runtime mask stays.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn recover_keeps_an_administrators_mask() {
    vm_only();
    let _r = fresh();
    sh_ok("systemctl mask --runtime velia-helper.service");
    let out = recover();
    let enabled = unit_enabled();
    sh_ok("systemctl unmask --runtime velia-helper.service");
    println!("{}after: {enabled}", text(&out));
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("masked already"), "{}", text(&out));
    assert_eq!(enabled, "masked-runtime");
}

// ---- A recovery without a terminal.

/// With standard output and error closed, or written to a pipe whose
/// reader is gone, `--recover` still cleans the kernel and unmasks the
/// service (a `println!` would panic and skip both).
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn recover_finishes_without_a_terminal() {
    vm_only();
    let _r = fresh();
    for how in [
        format!("{HELPER} --recover >&- 2>&-"),
        format!("{HELPER} --recover 2>&1 | true"),
    ] {
        daemon_apply(&apply_args("standard", true, "off", &[], &[]));
        assert!(velia_tables().contains("inet velia_ks"));
        let out = sh(&format!("{how}; echo \"status ${{PIPESTATUS[0]:-$?}}\""));
        let status = text(&out);
        let enabled = unit_enabled();
        println!(
            "`{how}`: {} / tables [{}] / {enabled}",
            status.trim(),
            velia_tables()
        );
        assert_eq!(velia_tables(), "", "`{how}` cleaned the kernel");
        assert!(!Path::new(STATE).exists());
        assert_ne!(enabled, "masked-runtime", "`{how}` unmasked");
        let _ = sh("systemctl reset-failed velia-helper.service");
    }
    // A line comes before the cleanup here ("masked already"): with no
    // terminal, a `println!` would panic before anything was removed.
    daemon_apply(&apply_args("standard", true, "off", &[], &[]));
    sh_ok("systemctl mask --runtime velia-helper.service");
    let out = sh(&format!("{HELPER} --recover >&- 2>&-; echo \"status $?\""));
    let enabled = unit_enabled();
    sh_ok("systemctl unmask --runtime velia-helper.service");
    println!(
        "masked by the administrator, no terminal: {} / tables [{}] / {enabled}",
        text(&out).trim(),
        velia_tables()
    );
    assert_eq!(text(&out).trim(), "status 0");
    assert_eq!(velia_tables(), "");
    assert_eq!(enabled, "masked-runtime", "the administrator's mask stays");
}
