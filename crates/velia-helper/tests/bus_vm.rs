//! The installed `velia-helper` on the VM's system bus, with the real polkit
//! and kernel. VM only, as root, after the service is installed:
//! `vm/install-velia.sh`, `vm/guest/install-helper.sh`,
//! `vm/run.sh --env VELIA_TEST_VM=1 vm/guest/world.sh up`, then
//! `vm/cargo-test.sh --root -p velia-helper --test bus_vm`.
//!
//! Calls go through `busctl --system` from three kinds of callers: a
//! process of `velia` in the cgroup of its `velia-daemon.service` (its user
//! manager, which polkit counts as the active Plasma session), a
//! process of `velia` outside it (the test runs under `sudo`, in root's
//! session scope: not an active session of `velia`, like an ssh shell), and
//! the system unit of another user (`intruder`). Every test disables the
//! kill switch when it ends.

use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

const UNIT: &str = "velia-daemon";
const API_TARGET: &str = "203.0.113.20";

/// `Apply` of an advanced kill switch, idle, LAN allowed, as `busctl` reads
/// it.
const ADVANCED: &str = "Apply a{sv} 10 KillSwitch s advanced Engaged b false AllowLan b true \
    TunnelIpv6 b false ServerIps as 0 ServerUdpPorts aq 0 ServerTcpPorts aq 0 \
    SplitMode s off SplitApps as 0 SplitIps as 0";

fn vm_only() {
    assert!(
        Path::new("/var/lib/velia-provisioned").exists()
            && std::env::var("VELIA_TEST_VM").as_deref() == Ok("1"),
        "refusing to call velia-helper outside the test VM"
    );
    assert_eq!(
        sh_ok("id -u").trim(),
        "0",
        "run as root: vm/cargo-test.sh --root"
    );
    assert!(
        sh("busctl --system status io.github.paol0b.Velia.Helper1")
            .status
            .success()
            || Path::new(
                "/usr/share/dbus-1/system-services/io.github.paol0b.Velia.Helper1.service"
            )
            .exists(),
        "install the service first"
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

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn call(member_and_args: &str) -> String {
    format!(
        "busctl --system call io.github.paol0b.Velia.Helper1 /io/github/paol0b/Velia/Helper1 \
         io.github.paol0b.Velia.Helper1 {member_and_args}"
    )
}

/// `script` in bash as `velia`, in the cgroup of this process (root's
/// session scope under `sudo`: no active session of `velia`), with its user
/// manager reachable.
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

/// Restarts `velia-daemon.service`: the same path, a new cgroup.
fn restart_daemon_unit() {
    let out = as_velia(&format!("systemctl --user restart {UNIT}.service"));
    assert!(out.status.success(), "{}", text(&out));
}

fn velia_tables() -> String {
    let tables = sh_ok("nft list tables");
    tables
        .lines()
        .filter(|l| l.contains("velia_ks"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Disables the kill switch as the daemon unit when dropped.
struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = as_daemon_unit(&call("DisableKillSwitch"));
    }
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn daemon_caller_is_authorized() {
    vm_only();
    let _cleanup = Cleanup;
    let out = as_daemon_unit(&call(ADVANCED));
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("\"Blocking\" b true"), "{}", text(&out));
    assert!(
        text(&out).contains("\"ApiException\" b true"),
        "{}",
        text(&out)
    );
    assert!(velia_tables().contains("inet velia_ks"));
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn ssh_caller_is_refused() {
    vm_only();
    let _cleanup = Cleanup;
    let out = as_velia(&call(ADVANCED));
    assert!(!out.status.success());
    // NotAuthorized: busctl prints only its message.
    assert!(
        text(&out).contains("not authorized: io.github.paol0b.Velia.kill-switch"),
        "{}",
        text(&out)
    );
    assert_eq!(velia_tables(), "");
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn intruder_is_refused() {
    vm_only();
    let _cleanup = Cleanup;
    assert!(
        sh("id intruder").status.success(),
        "the VM needs the user `intruder`"
    );
    let out = sh(&format!(
        "systemd-run --uid=intruder --quiet --wait --pipe --collect {}",
        call(ADVANCED)
    ));
    assert!(!out.status.success());
    // NotAuthorized: busctl prints only its message.
    assert!(
        text(&out).contains("not authorized: io.github.paol0b.Velia.kill-switch"),
        "{}",
        text(&out)
    );
    assert_eq!(velia_tables(), "");
}

fn exception_chain() -> String {
    sh_ok("nft list chain inet velia_ks api_exception")
}

/// A table of the test, not of Velia: after `velia_ks` (priority 0) on the
/// output hook, it counts the new TCP connections to the API address that
/// the kill switch let through (`ct state new`: a late FIN or ACK of an
/// earlier connection is not counted). Removed when dropped.
struct PassedCounter;

const PROBE_TABLE: &str = "velia_test_probe";

impl PassedCounter {
    fn new() -> Self {
        let _ = sh(&format!("nft delete table inet {PROBE_TABLE}"));
        sh_ok(&format!(
            "nft add table inet {PROBE_TABLE} && \
             nft add chain inet {PROBE_TABLE} passed '{{ type filter hook output priority 100; policy accept; }}' && \
             nft add rule inet {PROBE_TABLE} passed ip daddr {API_TARGET} tcp dport 443 ct state new counter"
        ));
        PassedCounter
    }

    /// Packets counted so far.
    fn packets(&self) -> u64 {
        let listing = sh_ok(&format!("nft list chain inet {PROBE_TABLE} passed"));
        listing
            .split_whitespace()
            .skip_while(|w| *w != "packets")
            .nth(1)
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("no counter in {listing}"))
    }
}

impl Drop for PassedCounter {
    fn drop(&mut self) {
        let _ = sh(&format!("nft delete table inet {PROBE_TABLE}"));
    }
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn api_exception_follows_daemon_restart() {
    vm_only();
    assert!(
        Path::new("/run/velia-world/echo.log").exists(),
        "run world.sh up first"
    );
    let _cleanup = Cleanup;
    let counter = PassedCounter::new();
    let curl = format!(
        "curl -s -o /dev/null --connect-timeout 3 -k https://{API_TARGET}/; echo \" exit $?\""
    );

    // First daemon: Apply, then the API address from the unit. Its packets
    // pass the kill switch.
    let start = counter.packets();
    let first = as_daemon_unit(&format!("{} && {curl}", call(ADVANCED)));
    assert!(first.status.success(), "{}", text(&first));
    assert!(
        exception_chain().contains("socket cgroupv2 level 5"),
        "{}",
        exception_chain()
    );
    let after_first = counter.packets();
    assert!(
        after_first > start,
        "the first daemon did not reach the API address"
    );

    // The unit is gone and comes back with the same name: a new cgroup.
    // Before its new Apply, the rule still holds the old cgroup's id, so
    // the new process is refused: the old group is valid for no one.
    std::thread::sleep(Duration::from_millis(200));
    restart_daemon_unit();
    let before_apply = as_daemon_unit(&curl);
    let refused = text(&before_apply);
    assert!(
        refused.contains("exit 7") || refused.contains("exit 28"),
        "the restarted unit passed before its Apply: {refused}"
    );
    assert_eq!(
        counter.packets(),
        after_first,
        "nothing passed before the Apply"
    );

    // Its new Apply binds the rule to the new cgroup: it passes again.
    let second = as_daemon_unit(&format!("{} && {curl}", call(ADVANCED)));
    assert!(second.status.success(), "{}", text(&second));
    let after_second = counter.packets();
    assert!(
        after_second > after_first,
        "the restarted daemon did not reach the API address after its Apply"
    );

    // The shell is not the daemon: refused, nothing counted.
    let shell = as_velia(&curl);
    let refused = text(&shell);
    assert!(
        refused.contains("exit 7") || refused.contains("exit 28"),
        "the ssh shell reached the API address: {refused}"
    );
    assert_eq!(
        counter.packets(),
        after_second,
        "the shell's packets passed"
    );
}
