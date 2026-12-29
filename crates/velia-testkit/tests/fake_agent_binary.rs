//! The `velia-fake-agent` binary: the CA kept in its folder, and its log.

use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

struct Binary(Child);

impl Drop for Binary {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(dir: &std::path::Path, extra: &[&str]) -> Binary {
    let mut child = Command::new(env!("CARGO_BIN_EXE_velia-fake-agent"))
        .args(["--listen", "127.0.0.1:0", "--nat-pmp", "127.0.0.1:0"])
        .arg("--ca-dir")
        .arg(dir)
        .arg("--log")
        .arg(dir.join("agent.log"))
        .args(extra)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let binary = Binary(child);
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    assert!(line.starts_with("listening on "), "{line}");
    binary
}

#[test]
fn restart_keeps_the_ca_and_the_modes() {
    let dir = tempfile::tempdir().unwrap();
    let first = start(dir.path(), &[]);
    let ca = std::fs::read(dir.path().join("agent-ca.pem")).unwrap();
    let key = std::fs::read(dir.path().join("agent-ca.key")).unwrap();
    let mode = |name: &str| {
        std::fs::metadata(dir.path().join(name))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("agent-ca.key"), 0o600);
    assert_eq!(mode("agent.log"), 0o644);
    drop(first);

    let _second = start(dir.path(), &["--jail-code", "86112"]);
    assert_eq!(std::fs::read(dir.path().join("agent-ca.pem")).unwrap(), ca);
    assert_eq!(std::fs::read(dir.path().join("agent-ca.key")).unwrap(), key);
}

#[test]
fn tls_sink_logs_the_first_byte() {
    let dir = tempfile::tempdir().unwrap();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sink = probe.local_addr().unwrap().to_string();
    drop(probe);
    let _binary = start(dir.path(), &["--tls-sink", &sink]);
    let mut tcp = std::net::TcpStream::connect(&sink).unwrap();
    std::io::Write::write_all(&mut tcp, &[22, 3, 1, 0, 5]).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let log = std::fs::read_to_string(dir.path().join("agent.log")).unwrap();
        if let Some(line) = log.lines().next() {
            let event: Value = serde_json::from_str(line).unwrap();
            assert_eq!(event["event"], "tls-sink");
            assert_eq!(event["first_byte"], 22);
            return;
        }
        assert!(Instant::now() < deadline, "no event in the log");
        std::thread::sleep(Duration::from_millis(50));
    }
}
