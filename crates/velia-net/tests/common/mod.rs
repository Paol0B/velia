//! Helpers of the NetworkManager tests, which only run in the test VM.
#![allow(dead_code)]

use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub fn vm_only() {
    assert!(
        Path::new("/var/lib/velia-provisioned").exists()
            && std::env::var("VELIA_TEST_VM").as_deref() == Ok("1"),
        "refusing to touch NetworkManager outside the test VM"
    );
}

pub fn sh(cmd: &str) -> Output {
    Command::new("sh").arg("-c").arg(cmd).output().unwrap()
}

pub fn sh_ok(cmd: &str) -> String {
    let out = sh(cmd);
    assert!(
        out.status.success(),
        "`{cmd}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    panic!("timed out waiting for: {what}");
}

/// Search `dirs` as root for the key, which is fed through stdin.
pub fn grep_key(key: &str, dirs: &str) -> Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(format!("sudo grep -rlF -f - {dirs}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(key.trim().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// The public key of the peer that `vm/guest/peer.sh up` starts.
pub const PEER_KEY: &str = "/run/velia-peer/server.pub";

/// A client key pair: the base64 private key and the base64 public key.
pub fn client_keys() -> (Zeroizing<String>, String) {
    let mut seed = [0u8; 32];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut seed)
        .unwrap();
    let secret = StaticSecret::from(seed);
    let public = PublicKey::from(&secret);
    (
        Zeroizing::new(STANDARD.encode(secret.to_bytes())),
        STANDARD.encode(public.as_bytes()),
    )
}

/// The public key of the peer that `vm/guest/peer.sh up` starts.
pub fn peer_public_key() -> [u8; 32] {
    let server_pub = match std::fs::read_to_string(PEER_KEY) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => panic!(
            "peer not running: run `vm/run.sh --env VELIA_TEST_VM=1 vm/guest/peer.sh up` first"
        ),
        Err(e) => panic!("cannot read {PEER_KEY}: {e}"),
    };
    STANDARD
        .decode(server_pub.trim())
        .unwrap()
        .try_into()
        .unwrap()
}

/// The names of the connections NetworkManager holds, with their UUIDs.
pub fn connections() -> Vec<(String, String)> {
    sh_ok("nmcli -t -f NAME,UUID connection show")
        .lines()
        .filter_map(|l| l.rsplit_once(':'))
        .map(|(name, uuid)| (name.to_owned(), uuid.to_owned()))
        .collect()
}

pub fn has_connection(name: &str) -> bool {
    connections().iter().any(|(n, _)| n == name)
}

/// Runs `body`, then always `cleanup`, then lets a panic of `body` go on: a
/// failed assertion never leaves a tunnel, a profile or a file behind.
pub async fn cleanup_after(
    body: impl std::future::Future<Output = ()>,
    cleanup: impl std::future::Future<Output = ()>,
) {
    use futures_util::FutureExt;
    let outcome = std::panic::AssertUnwindSafe(body).catch_unwind().await;
    cleanup.await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

/// How many times `private-key` appears in the secrets of `setting` of the
/// connection at `settings_path`, and a SHA-256 of the whole reply. Read as
/// root. The secret itself is never printed or kept.
pub fn secrets_digest(settings_path: &str, setting: &str) -> (usize, String) {
    let out = sh_ok(&format!(
        "out=$(sudo busctl call org.freedesktop.NetworkManager {settings_path} org.freedesktop.NetworkManager.Settings.Connection GetSecrets s {setting}) || exit 1; \
         printf '%s\\n' \"$(printf '%s' \"$out\" | grep -o private-key | wc -l)\"; printf '%s' \"$out\" | sha256sum | cut -d' ' -f1"
    ));
    let mut lines = out.lines();
    let count = lines.next().unwrap().trim().parse().unwrap();
    (count, lines.next().unwrap().trim().to_owned())
}

/// `Flags` of a Settings.Connection, from the system bus.
pub fn connection_flags(settings_path: &str) -> u32 {
    let out = sh_ok(&format!(
        "busctl get-property org.freedesktop.NetworkManager {settings_path} org.freedesktop.NetworkManager.Settings.Connection Flags"
    ));
    out.trim()
        .strip_prefix("u ")
        .unwrap_or_else(|| panic!("unexpected busctl output: {out}"))
        .parse()
        .unwrap()
}

/// True once `ok` holds, false after `secs`. Never panics.
pub fn becomes(secs: u64, mut ok: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}
