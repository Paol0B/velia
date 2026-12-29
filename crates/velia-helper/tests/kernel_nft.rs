//! The documents in a real kernel. VM only, as root:
//! `vm/run.sh --env VELIA_TEST_VM=1 vm/guest/world.sh up`, `peer.sh up`, then
//! `vm/cargo-test.sh --root -p velia-helper --test kernel_nft`.
//!
//! While a blocking table is in place the VM drops new inbound connections,
//! ssh included; every test removes the tables when it ends, panic or not.
//! Writes go through `apply_policy` and `apply_removal`, as in the service;
//! only `Cleanup` and the checks call `nft` directly.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use velia_helper::kernel::{
    ApplyError, Kernel, KernelError, LiveKernel, apply_policy, apply_removal,
};
use velia_helper::nft::{NFT, RuleInput, checked_document, removal_document};
use velia_helper::policy::Policy;

use common::{DAEMON_CGROUP, cases, golden};

/// Where `vm/run.sh` puts the scripts of `vm/guest/`.
const GUEST: &str = "/home/velia/velia-run";
/// Scratch files of these tests.
const SCRATCH: &str = "/run/velia-ks-test";

fn vm_only() {
    assert!(
        Path::new("/var/lib/velia-provisioned").exists()
            && std::env::var("VELIA_TEST_VM").as_deref() == Ok("1"),
        "refusing to touch nftables outside the test VM"
    );
    assert_eq!(
        sh_ok("id -u").trim(),
        "0",
        "run as root: vm/cargo-test.sh --root"
    );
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

/// `nft ARGS` with `input` on standard input.
fn nft_stdin(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(NFT)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// `policy`, with the index of the test `velia0` when engaged and one is
/// up, as the daemon sends it.
fn apply(policy: &Policy, daemon_cgroup: Option<&str>) -> Result<(), ApplyError> {
    let policy = &common::with_tunnel_index(policy);
    runtime().block_on(apply_policy(
        &LiveKernel,
        &RuleInput {
            policy,
            daemon_cgroup,
            split_uid: None,
        },
    ))
}

fn velia_tables() -> Vec<String> {
    runtime().block_on(LiveKernel.list_velia_tables()).unwrap()
}

fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!("timed out waiting for: {what}");
}

/// Leaves the VM as it found it: no Velia table, no decoy, no test tunnel,
/// no helper process. Runs on panic too, so that ssh comes back.
#[derive(Default)]
struct Cleanup {
    decoy: bool,
    tunnel: bool,
    children: Vec<Child>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let out = nft_stdin(&["-j", "-f", "-"], &removal_document().to_string());
        if !out.status.success() {
            eprintln!(
                "cleanup: removal failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if self.decoy {
            sh("nft delete table inet gate_decoy");
        }
        if self.tunnel {
            sh("ip link del velia0");
        }
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        sh(&format!("rm -rf {SCRATCH}"));
    }
}

/// Starts the user's `velia-daemon.service` when its cgroup is missing, so
/// that `socket cgroupv2` finds the path, and stops it again at the end.
struct DaemonUnit {
    started: bool,
}

impl DaemonUnit {
    fn ensure() -> Self {
        let dir = Path::new("/sys/fs/cgroup").join(DAEMON_CGROUP);
        if dir.exists() {
            return DaemonUnit { started: false };
        }
        sh_ok("systemctl --user -M velia@ start velia-daemon.service");
        wait_until("the daemon's cgroup", 15, || dir.exists());
        DaemonUnit { started: true }
    }
}

impl Drop for DaemonUnit {
    fn drop(&mut self) {
        if self.started {
            sh("systemctl --user -M velia@ stop velia-daemon.service");
        }
    }
}

/// `leakwatch.sh stop NAME`: the report, and the number after `leaks=`.
fn leakwatch_stop(name: &str) -> (String, usize) {
    let report = sh_ok(&format!("{GUEST}/leakwatch.sh stop {name}"));
    let leaks = report
        .lines()
        .find_map(|l| l.strip_prefix("leaks="))
        .expect("a leaks= line")
        .parse()
        .unwrap();
    (report, leaks)
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn every_golden_is_accepted() {
    vm_only();
    let _cleanup = Cleanup::default();
    for case in cases() {
        let out = nft_stdin(&["-j", "-c", "-f", "-"], golden(case.name));
        assert!(
            out.status.success(),
            "{}: {}",
            case.name,
            String::from_utf8_lossy(&out.stderr)
        );
        println!("nft -j -c accepts {}", case.name);
    }
    assert!(velia_tables().is_empty(), "a check changed the kernel");
}

/// The tables that are not Velia's, as `nft -j list tables` gives them.
fn foreign_tables() -> String {
    let listing: Value = serde_json::from_str(&sh_ok("nft -j list tables")).unwrap();
    let tables: Vec<String> = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i.get("table"))
        .filter(|t| {
            let ours = (t["family"] == "inet" && t["name"] == "velia_ks")
                || (t["family"] == "ip6" && t["name"] == "velia_ks_ipv6");
            !ours
        })
        .map(|t| t.to_string())
        .collect();
    tables.join("\n")
}

fn foreign_snapshot() -> Vec<String> {
    vec![
        sh_ok("nft -j list table inet gate_decoy"),
        sh_ok("nft -j list table inet firewalld"),
        foreign_tables(),
    ]
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn apply_and_remove_leave_foreign_tables_alone() {
    vm_only();
    let mut cleanup = Cleanup::default();
    // advanced_api_exception runs the text transaction too.
    let _daemon = DaemonUnit::ensure();
    sh("nft delete table inet gate_decoy");
    cleanup.decoy = true;
    sh_ok(
        "printf '%s\\n' 'table inet gate_decoy {' \
         '  chain c { type filter hook output priority 10; policy accept; tcp dport 9 accept; }' \
         '}' | nft -f -",
    );
    let before = foreign_snapshot();
    assert!(before[0].contains("gate_decoy") && before[0].contains("\"dport\""));
    assert!(before[1].contains("firewalld"), "firewalld has no table");
    for case in cases() {
        apply(&case.policy, case.daemon_cgroup).unwrap_or_else(|e| panic!("{}: {e}", case.name));
        if case.daemon_cgroup.is_some() {
            assert!(sh_ok("nft list chain inet velia_ks api_exception").contains("cgroupv2"));
        }
        assert!(
            foreign_snapshot() == before,
            "{} changed a foreign table",
            case.name
        );
    }
    runtime().block_on(apply_removal(&LiveKernel)).unwrap();
    assert!(
        foreign_snapshot() == before,
        "the removal changed a foreign table"
    );
    assert!(velia_tables().is_empty());
    println!(
        "{} cases (with the API exception) and the removal: foreign tables byte for byte the same",
        cases().len()
    );
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn apply_is_atomic() {
    vm_only();
    let _cleanup = Cleanup::default();
    let engaged = common::standard_engaged();
    let idle = common::advanced_idle();
    apply(&engaged, None).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::new(AtomicUsize::new(0));
    let missing = Arc::new(AtomicUsize::new(0));
    let watcher = {
        let (stop, seen, missing) = (stop.clone(), seen.clone(), missing.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let out = Command::new(NFT)
                    .args(["-j", "list", "tables"])
                    .output()
                    .unwrap();
                assert!(out.status.success());
                let listing: Value = serde_json::from_slice(&out.stdout).unwrap();
                let present = listing["nftables"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(|i| i.get("table"))
                    .any(|t| t["family"] == "inet" && t["name"] == "velia_ks");
                seen.fetch_add(1, Ordering::SeqCst);
                if !present {
                    missing.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        })
    };
    let rt = runtime();
    let started = Instant::now();
    for i in 0..200 {
        let policy = if i % 2 == 0 { &idle } else { &engaged };
        rt.block_on(apply_policy(
            &LiveKernel,
            &RuleInput {
                policy,
                daemon_cgroup: None,
                split_uid: None,
            },
        ))
        .unwrap();
    }
    let elapsed = started.elapsed();
    stop.store(true, Ordering::SeqCst);
    watcher.join().unwrap();
    let (seen, missing) = (seen.load(Ordering::SeqCst), missing.load(Ordering::SeqCst));
    println!("200 applies in {elapsed:?}; listings {seen}, without velia_ks {missing}");
    assert!(seen >= 50, "the watcher listed only {seen} times");
    assert_eq!(missing, 0);
}

/// Lines of a log of the world that contain `needle`.
fn log_lines(file: &str, needle: &str) -> usize {
    std::fs::read_to_string(format!("/run/velia-world/{file}"))
        .unwrap()
        .lines()
        .filter(|l| l.contains(needle))
        .count()
}

/// A WireGuard `velia0` to the peer of `peer.sh`, with Velia's fwmark,
/// listening on `port` (0: any).
fn tunnel_up(cleanup: &mut Cleanup, port: u16) {
    sh("ip link del velia0");
    cleanup.tunnel = true;
    sh_ok(&format!(
        "mkdir -p {SCRATCH} && umask 077 && wg genkey > {SCRATCH}/client.key"
    ));
    let public = sh_ok(&format!("wg pubkey < {SCRATCH}/client.key"));
    sh_ok(&format!("{GUEST}/peer.sh add-client {}", public.trim()));
    let server = std::fs::read_to_string("/run/velia-peer/server.pub").unwrap();
    let listen = if port == 0 {
        String::new()
    } else {
        format!("listen-port {port}")
    };
    sh_ok(&format!(
        "ip link add velia0 type wireguard && \
         wg set velia0 private-key {SCRATCH}/client.key {listen} fwmark 0x56454c41 \
           peer {} endpoint 198.18.77.2:51820 allowed-ips 10.2.0.1/32 && \
         ip addr add 10.2.0.2/32 dev velia0 && ip link set velia0 up && \
         ip route add 10.2.0.1/32 dev velia0",
        server.trim()
    ));
}

/// Runs curl and returns its exit code and how long it took.
fn curl(url: &str) -> (i32, Duration) {
    let started = Instant::now();
    let out = sh(&format!("curl -g -s -m 2 -o /dev/null '{url}'"));
    (out.status.code().unwrap_or(-1), started.elapsed())
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn blocking_rejects_and_tunnel_passes() {
    vm_only();
    world_up();
    peer_up();
    let mut cleanup = Cleanup::default();
    tunnel_up(&mut cleanup, 0);
    apply(&common::standard_engaged(), None).unwrap();
    println!(
        "{}",
        sh_ok(&format!("{GUEST}/leakwatch.sh start blk --peer")).trim()
    );

    for url in [
        "http://203.0.113.10:8080/blk-1",
        "http://[2001:db8:5645:99::10]:8080/blk-2",
    ] {
        let (code, took) = curl(url);
        println!("{url}: curl exit {code} in {took:?}");
        // 7: could not connect, from the reset or the no-route reply.
        assert_eq!(code, 7, "{url}");
        assert!(took < Duration::from_secs(1), "{url}: {took:?}");
    }
    let ping = sh("ping -c 3 -i 0.5 -W 3 10.2.0.1");
    println!(
        "ping through velia0: {}",
        String::from_utf8_lossy(&ping.stdout)
            .lines()
            .last()
            .unwrap_or("")
    );
    assert!(ping.status.success(), "no reply through the tunnel");

    // The witnesses are read while the table is still there: resolved sends
    // the refused queries again once the block is gone.
    let echo = log_lines("echo.log", "blk-");
    let dns = log_lines("dns.log", "blk-");
    let (stop, leaks) = leakwatch_stop("blk");
    println!("{}", stop.trim());
    let to_world = sh_ok(&format!(
        "{GUEST}/leakwatch.sh count blk 'dst host 203.0.113.10 or dst host 2001:db8:5645:99::10'"
    ));
    println!(
        "echo.log blk-: {echo}, dns.log blk-: {dns}, to the world: {}",
        to_world.trim()
    );
    assert_eq!(leaks, 0, "{stop}");
    assert_eq!((echo, dns, to_world.trim()), (0, 0, "0"));
}

/// The dynamic IPv4 address of `vworld-host`, from dnsmasq's range.
fn has_dhcp_address() -> bool {
    sh_ok("ip -4 -o addr show dev vworld-host")
        .split_whitespace()
        .filter_map(|w| {
            w.strip_prefix("198.18.90.")?
                .strip_suffix("/24")?
                .parse::<u8>()
                .ok()
        })
        .any(|host| (100..=150).contains(&host))
}

fn has_slaac_address() -> bool {
    sh_ok("ip -6 -o addr show dev vworld-host scope global -tentative")
        .contains("2001:db8:5645:90:")
}

fn has_ipv6_default_route() -> bool {
    !sh_ok("ip -6 route show default dev vworld-host")
        .trim()
        .is_empty()
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn dhcp_and_router_advertisement_pass_while_blocking() {
    vm_only();
    world_up();
    let _cleanup = Cleanup::default();
    apply(&common::standard_engaged(), None).unwrap();
    let queries = log_lines("dns.log", "query[");
    let started = Instant::now();
    sh_ok("nmcli connection down gate-world");
    assert!(
        !has_dhcp_address() && !has_slaac_address(),
        "addresses left after down"
    );
    sh_ok("nmcli --wait 30 connection up gate-world");
    wait_until("DHCP, SLAAC and the IPv6 default route", 30, || {
        has_dhcp_address() && has_slaac_address() && has_ipv6_default_route()
    });
    println!(
        "address, SLAAC address and IPv6 default route after {:?}",
        started.elapsed()
    );
    println!("{}", sh_ok("ip -o addr show dev vworld-host").trim());
    println!(
        "{}",
        sh_ok("ip -6 route show default dev vworld-host").trim()
    );
    // A query while blocking: it must fail and never reach the world. The
    // name is new on every run: resolved sends a refused query again once
    // the table is gone, so an earlier run's name is in dns.log already.
    let name = format!(
        "dhcpq-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let query = sh(&format!(
        "timeout 6 resolvectl query --cache=no --legend=no {name}.gate.test"
    ));
    println!(
        "resolvectl query while blocking: exit {:?} {}",
        query.status.code(),
        String::from_utf8_lossy(&query.stderr).trim()
    );
    assert!(!query.status.success(), "the query got an answer");
    // Read before the table goes (see blocking_rejects_and_tunnel_passes).
    let probe = log_lines("dns.log", &name);
    let after = log_lines("dns.log", "query[");
    assert_eq!(
        (probe, after),
        (0, queries),
        "DNS queries reached the world while blocking"
    );
    assert_eq!(velia_tables(), ["inet velia_ks"]);
}

/// `nft -j list table inet velia_ks` without the `handle` numbers, which a
/// rebuilt table changes.
fn table_without_handles() -> Value {
    fn strip(v: &mut Value) {
        match v {
            Value::Object(map) => {
                map.remove("handle");
                map.values_mut().for_each(strip);
            }
            Value::Array(items) => items.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let mut v: Value = serde_json::from_str(&sh_ok("nft -j list table inet velia_ks")).unwrap();
    strip(&mut v);
    v
}

fn exception_rules() -> usize {
    sh_ok("nft list table inet velia_ks")
        .matches("socket cgroupv2")
        .count()
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn api_exception_needs_an_existing_cgroup() {
    vm_only();
    let _cleanup = Cleanup::default();
    let policy = common::advanced_idle();

    // A path that does not exist: the text transaction fails and changes
    // nothing; the document before it stays, with the chain empty.
    let missing = "user.slice/user-4242.slice/user@4242.service/app.slice/velia-daemon.service";
    assert!(!Path::new("/sys/fs/cgroup").join(missing).exists());
    let doc = checked_document(&RuleInput {
        policy: &policy,
        daemon_cgroup: Some(missing),
        split_uid: None,
    })
    .unwrap();
    let out = nft_stdin(&["-j", "-f", "-"], &doc.to_string());
    assert!(out.status.success());
    let document_only = table_without_handles();
    let err = apply(&policy, Some(missing)).expect_err("a missing cgroup path must fail");
    println!("missing path: {err}");
    assert!(
        matches!(&err, ApplyError::Kernel(KernelError::Cgroup(text)) if text.contains("cgroupv2")),
        "{err}"
    );
    assert_eq!(
        table_without_handles(),
        document_only,
        "the failed transaction changed the table"
    );
    assert_eq!(velia_tables(), ["inet velia_ks"]);
    assert_eq!(exception_rules(), 0);

    // Without a path: no chain, no exception, and it applies.
    apply(&policy, None).unwrap();
    assert_eq!(velia_tables(), ["inet velia_ks"]);
    assert!(
        !sh("nft list chain inet velia_ks api_exception")
            .status
            .success()
    );
    println!("without the path: applied, no api_exception chain");

    // The daemon's unit, running: the rule is in place with its level.
    let _daemon = DaemonUnit::ensure();
    apply(&policy, Some(DAEMON_CGROUP)).unwrap();
    let chain = sh_ok("nft list chain inet velia_ks api_exception");
    println!("{}", chain.trim());
    assert!(
        chain.contains(&format!(
            "socket cgroupv2 level 5 \"{DAEMON_CGROUP}\" tcp dport 443 accept"
        )),
        "{chain}"
    );
    let output = sh_ok("nft list chain inet velia_ks output");
    assert!(output.contains("jump api_exception"), "{output}");

    // Re-applies over a filled chain: the old exception never survives.
    apply(&policy, None).unwrap();
    assert_eq!(exception_rules(), 0, "the exception survived a re-apply");
    apply(&policy, Some(DAEMON_CGROUP)).unwrap();
    apply(&policy, Some(DAEMON_CGROUP)).unwrap();
    assert_eq!(exception_rules(), 1);
    apply(&common::standard_engaged(), Some(DAEMON_CGROUP)).unwrap();
    assert_eq!(exception_rules(), 1);
    apply(&Policy::off(), Some(DAEMON_CGROUP)).unwrap();
    assert!(velia_tables().is_empty());
    println!("re-applies: none, one, one, one, then no table");
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn engaging_cuts_flows_opened_before() {
    vm_only();
    world_up();
    let mut cleanup = Cleanup::default();
    sh_ok(&format!("mkdir -p {SCRATCH} && : > {SCRATCH}/sink.txt"));
    // A listener of the world that keeps the connection open and writes what
    // it receives. Not 8081: world.sh holds that port with its own sink.
    cleanup.children.push(
        Command::new("ip")
            .args([
                "netns",
                "exec",
                "velia-world",
                "socat",
                "-u",
                "TCP-LISTEN:8082,bind=203.0.113.10,reuseaddr",
                &format!("OPEN:{SCRATCH}/sink.txt,creat,append"),
            ])
            .spawn()
            .unwrap(),
    );
    wait_until("the listener", 10, || {
        sh_ok("ip netns exec velia-world ss -ltnH").contains("203.0.113.10:8082")
    });
    let sink = || std::fs::read_to_string(format!("{SCRATCH}/sink.txt")).unwrap();
    let address: SocketAddr = "203.0.113.10:8082".parse().unwrap();
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    stream.write_all(b"before-engage\n").unwrap();
    wait_until("the first line at the listener", 5, || {
        sink().contains("before-engage")
    });

    // The table goes in first, then the watch: the flow is idle in between,
    // and the background traffic of the VM (NTP, connectivity check) is
    // blocked from then on, so any packet counted is a leak.
    apply(&common::standard_engaged(), None).unwrap();
    println!(
        "{}",
        sh_ok(&format!("{GUEST}/leakwatch.sh start eng")).trim()
    );
    let first = stream.write_all(b"after-engage-1\n");
    std::thread::sleep(Duration::from_millis(500));
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buffer = [0u8; 16];
    let read = stream.read(&mut buffer);
    let second = stream.write_all(b"after-engage-2\n");
    std::thread::sleep(Duration::from_secs(1));
    // Read while the table is still there.
    let received = sink();
    let (stop, leaks) = leakwatch_stop("eng");
    let to_listener = sh_ok(&format!(
        "{GUEST}/leakwatch.sh count eng 'dst host 203.0.113.10'"
    ));
    println!("first write {first:?}, read {read:?}, second write {second:?}");
    println!("{}", stop.trim());
    println!(
        "listener got {received:?}; packets to 203.0.113.10: {}",
        to_listener.trim()
    );
    // The listener never sends, so a read that only times out proves
    // nothing: the reject must have reset the socket.
    let reset = |e: &std::io::Error| {
        matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
        )
    };
    assert!(
        matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset)
            || matches!(&second, Err(e) if reset(e)),
        "the flow was not reset: read {read:?}, second write {second:?}"
    );
    assert!(!received.contains("after-engage"), "{received:?}");
    assert_eq!(leaks, 0, "{stop}");
    assert_eq!(to_listener.trim(), "0");
}

/// A connection from the world's LAN address 192.168.77.53 to the VM's
/// sshd on 192.168.77.1:22 (the one inbound port firewalld's zone `public`
/// opens): the banner line the VM sends back, or `None`.
fn lan_banner() -> Option<String> {
    let out = sh("ip netns exec velia-world timeout 5 bash -c \
         'exec 3<>/dev/tcp/192.168.77.1/22 && read -t 3 -r line <&3 && echo \"$line\"'");
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && text.starts_with("SSH-")).then_some(text)
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn inbound_lan_reply_passes_with_allow_lan() {
    vm_only();
    world_up();
    let _cleanup = Cleanup::default();
    assert!(sh_ok("ip -4 -o addr show dev vworld-host").contains("192.168.77.1/24"));
    // The source the world uses towards the VM's LAN address.
    let route = sh_ok("ip netns exec velia-world ip route get 192.168.77.1");
    assert!(route.contains("src 192.168.77.53"), "{route}");

    let without_table = lan_banner();
    let lan = Policy {
        allow_lan: true,
        ..common::standard_engaged()
    };
    apply(&lan, None).unwrap();
    let with_lan = lan_banner();
    apply(&common::standard_engaged(), None).unwrap();
    let without_lan = lan_banner();

    println!(
        "no table: {without_table:?}; standard_engaged_lan: {with_lan:?}; \
         standard_engaged: {without_lan:?}"
    );
    assert!(without_table.is_some(), "the setup is broken");
    assert!(with_lan.is_some(), "the reply did not pass with AllowLan");
    assert_eq!(without_lan, None);
}

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn stale_tunnel_client_gets_no_icmp_out() {
    vm_only();
    world_up();
    peer_up();
    let mut cleanup = Cleanup::default();
    // A client on a known port talks to the peer, then goes away; the peer
    // keeps its session and conntrack keeps the flow.
    tunnel_up(&mut cleanup, 40999);
    sh_ok("ping -c 2 -i 0.5 -W 3 10.2.0.1");
    sh_ok("ip link del velia0");
    let trigger = || sh("ip netns exec velia-peer ping -c 2 -i 0.5 -W 1 10.2.0.2");
    // ICMP errors the VM sent to the peer, from the capture on vpeer-host.
    let icmp_to_peer = |name: &str| {
        let out = sh_ok(&format!(
            "tcpdump -nn -r /run/velia-leakwatch/{name}-vpeer-host.pcap \
             'icmp and dst host 198.18.77.2' 2>/dev/null"
        ));
        out.lines().filter(|l| l.contains("unreachable")).count()
    };

    // Without a table the VM answers the peer's packets with ICMP port
    // unreachable, outside any tunnel: the capture sees them.
    sh_ok(&format!("{GUEST}/leakwatch.sh start stale0 --peer"));
    trigger();
    leakwatch_stop("stale0");
    let open = icmp_to_peer("stale0");
    println!("no table: ICMP unreachable to the peer: {open}");
    assert!(open >= 1, "the setup did not provoke the ICMP error");

    apply(&common::standard_engaged(), None).unwrap();
    // Positive control: an inbound capture of the peer's packets to the old
    // client port. The leak watch sees only what the VM sends, so without
    // this, 0 ICMP errors would also hold if the peer had sent nothing.
    sh_ok(&format!("mkdir -p {SCRATCH}"));
    let inbound = format!("{SCRATCH}/stale-in.pcap");
    cleanup.children.push(
        Command::new("tcpdump")
            .args([
                "-i",
                "vpeer-host",
                "-Q",
                "in",
                "-nn",
                "-U",
                "--immediate-mode",
                "-w",
                &inbound,
                "udp and src host 198.18.77.2 and dst port 40999",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until("the inbound capture", 10, || {
        std::fs::metadata(&inbound).is_ok_and(|m| m.len() > 0)
    });
    std::thread::sleep(Duration::from_millis(500));
    sh_ok(&format!("{GUEST}/leakwatch.sh start stale1 --peer"));
    trigger();
    let (blocked, leaks) = leakwatch_stop("stale1");
    let closed = icmp_to_peer("stale1");
    let arrived = sh_ok(&format!("tcpdump -nn -r {inbound} 2>/dev/null"))
        .lines()
        .count();
    println!(
        "standard_engaged: peer packets to port 40999 that arrived: {arrived}; \
         ICMP unreachable to the peer: {closed}; {}",
        blocked.trim()
    );
    assert!(
        arrived >= 1,
        "the trigger sent nothing: the test proves nothing"
    );
    assert_eq!(closed, 0);
    assert_eq!(leaks, 0, "{blocked}");
}

/// A session from the world's LAN address 192.168.77.53 to the VM's sshd,
/// opened before any table, held by a helper in the world namespace. The
/// helper prints the banner, then on `go` sends a line that is not an SSH
/// identification and prints what sshd answers (it says "Invalid SSH
/// identification string." and closes).
const HELD_SESSION: &str = r#"
import socket, sys
s = socket.create_connection(("192.168.77.1", 22), timeout=5)
f = s.makefile("rb")
print(f.readline().decode().strip(), flush=True)
sys.stdin.readline()
s.sendall(b"not-ssh\r\n")
s.settimeout(3)
try:
    print(repr(s.recv(200)), flush=True)
except Exception as e:
    print("error " + repr(e), flush=True)
"#;

#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn inbound_session_opened_before_gets_replies_without_lan() {
    use std::io::BufRead;

    vm_only();
    world_up();
    let mut cleanup = Cleanup::default();
    let mut child = Command::new("ip")
        .args([
            "netns",
            "exec",
            "velia-world",
            "python3",
            "-I",
            "-c",
            HELD_SESSION,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    cleanup.children.push(child);
    let banner = lines.next().unwrap().unwrap();
    assert!(banner.starts_with("SSH-"), "no banner: {banner:?}");

    // Without AllowLan nothing else can let sshd's answer out: the output
    // LAN rule is absent, so only `ct state established,related ct direction
    // reply accept` matches it.
    let policy = common::standard_engaged();
    assert!(!policy.allow_lan);
    apply(&policy, None).unwrap();
    stdin
        .write_all(
            b"go
",
        )
        .unwrap();
    let answer = lines.next().unwrap().unwrap();
    println!("banner {banner:?}; answer with standard_engaged (no LAN): {answer}");
    assert!(
        answer.contains("Invalid SSH identification"),
        "sshd's answer did not get out: {answer}"
    );
}

/// `policy` with `split_uid` as its owner.
fn apply_for(policy: &Policy, split_uid: u32) -> Result<(), ApplyError> {
    let policy = &common::with_tunnel_index(policy);
    runtime().block_on(apply_policy(
        &LiveKernel,
        &RuleInput {
            policy,
            daemon_cgroup: None,
            split_uid: Some(split_uid),
        },
    ))
}

/// One UDP datagram `text` to the world's echo (203.0.113.10:9999) from a
/// socket of `uid` with Velia's fwmark. The route of a marked packet is
/// checked first, and nothing is sent unless it goes into the world.
fn marked_datagram(uid: u32, text: &str) {
    let route = sh_ok("ip route get 203.0.113.10 mark 0x56454c41");
    assert!(
        route.contains("dev vworld-host"),
        "the marked route leaves elsewhere, nothing sent: {route}"
    );
    // The mark needs CAP_NET_ADMIN, kept across the change of uid.
    sh(&format!(
        "setpriv --reuid={uid} --regid={uid} --clear-groups \
           --inh-caps=+net_admin --ambient-caps=+net_admin \
           python3 -I -c 'import socket; s = socket.socket(2, 2); \
             s.setsockopt(1, 36, 0x56454c41); s.sendto(b\"{text}\", (\"203.0.113.10\", 9999))'"
    ));
}

// The fwmark is a public constant, and another
// user's WireGuard tunnel (or any socket with CAP_NET_ADMIN) can carry it.
// While engaged without split tunneling no marked packet passes but towards
// the server; with split tunneling only the owner's do.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn the_fwmark_passes_only_for_the_owner_and_the_server() {
    vm_only();
    world_up();
    let _cleanup = Cleanup::default();

    apply_for(&common::standard_engaged(), 1000).unwrap();
    for uid in [0, 1000, 1001] {
        marked_datagram(uid, &format!("nmk-a{uid}"));
    }
    let split = Policy {
        split_mode: velia_helper::policy::Split::Exclude,
        ..common::standard_engaged()
    };
    apply_for(&split, 1000).unwrap();
    for uid in [0, 1001] {
        marked_datagram(uid, &format!("nmk-b{uid}"));
    }
    marked_datagram(1000, "nmk-owner");
    std::thread::sleep(Duration::from_millis(500));
    let refused = log_lines("echo.log", "nmk-a") + log_lines("echo.log", "nmk-b");
    let owner = log_lines("echo.log", "nmk-owner");
    println!("refused marks that arrived: {refused}, the owner's: {owner}");
    assert_eq!(
        refused, 0,
        "a marked packet passed without being the owner's"
    );
    assert_eq!(owner, 1, "the owner's split packet did not pass");
}

/// Packets `velia0` has sent so far.
fn velia0_tx() -> u64 {
    std::fs::read_to_string("/sys/class/net/velia0/statistics/tx_packets")
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// One UDP datagram to 192.0.2.77:9, routed into `velia0` (a dummy device
/// here: nothing leaves the VM). The route is checked first.
fn datagram_into_velia0() {
    let route = sh_ok("ip route get 192.0.2.77");
    assert!(
        route.contains("dev velia0"),
        "not routed into velia0, nothing sent: {route}"
    );
    sh("python3 -I -c 'import socket; socket.socket(2, 2).sendto(b\"n21\", (\"192.0.2.77\", 9))'");
}

// Another user can make a `velia0` of their own
// (an active session may create NetworkManager profiles), also while the
// owner is engaged with the tunnel down, and send it anywhere (loopback,
// the LAN). Without the engaged tunnel's index, no packet goes into a
// `velia0`; with it, the owner's tunnel carries traffic as before.
#[test]
#[ignore = "VM only: vm/cargo-test.sh --root"]
fn a_velia0_that_is_not_the_engaged_tunnel_gets_nothing() {
    vm_only();
    let mut cleanup = Cleanup::default();
    sh("ip link del velia0");
    cleanup.tunnel = true;
    sh_ok(
        "ip link add velia0 type dummy && ip link set velia0 up && \
         ip route add 192.0.2.77/32 dev velia0",
    );
    let index: u32 = std::fs::read_to_string("/sys/class/net/velia0/ifindex")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let write = |policy: &Policy| {
        runtime()
            .block_on(apply_policy(
                &LiveKernel,
                &RuleInput {
                    policy,
                    daemon_cgroup: None,
                    split_uid: Some(1000),
                },
            ))
            .unwrap()
    };

    // Engaged, the tunnel not up yet (no index): a foreign velia0.
    write(&common::standard_engaged());
    let before = velia0_tx();
    datagram_into_velia0();
    assert_eq!(velia0_tx(), before, "a foreign velia0 got a packet");

    // The owner's tunnel, by its index: traffic passes.
    write(&Policy {
        tunnel_index: Some(index),
        ..common::standard_engaged()
    });
    let before = velia0_tx();
    datagram_into_velia0();
    assert_eq!(
        velia0_tx(),
        before + 1,
        "the engaged tunnel carried nothing"
    );

    // A stale index (the device made again): nothing.
    sh_ok(
        "ip link del velia0 && ip link add velia0 type dummy && ip link set velia0 up && \
           ip route add 192.0.2.77/32 dev velia0",
    );
    let before = velia0_tx();
    datagram_into_velia0();
    assert_eq!(velia0_tx(), before, "a velia0 made again got a packet");
}
