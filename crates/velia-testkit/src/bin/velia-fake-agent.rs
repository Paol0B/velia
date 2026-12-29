//! Runs the fake Proton local agent and its NAT-PMP gateway, for the VM gate.
//!
//! `velia-fake-agent --listen ADDR --nat-pmp ADDR --ca-dir DIR --log FILE
//! [--domain D] [--forwarded-port N] [--jail-code C]
//! [--jail-certificates-before T] [--tls-sink ADDR]`
//!
//! `DIR` holds `agent-ca.pem` and `agent-ca.key` (0600): they are reused when
//! they exist, so a restart keeps the CA a daemon has already read, and
//! created otherwise. `FILE` gets one JSON line per event, appended, mode
//! 0644:
//! `{"event":"session","id":n,"not_before":t}`,
//! `{"event":"request","id":n,"body":{...}}`, `{"event":"jail","id":n,"code":c}`,
//! `{"event":"nat-pmp","op":2,"lifetime":60}` and
//! `{"event":"tls-sink","first_byte":22}`.
//!
//! `--jail-code` alone jails every session (default code 86101);
//! `--jail-certificates-before` jails only the sessions whose certificate has
//! `not_before < T`. `--tls-sink` accepts TCP connections, records the first
//! byte and closes.

use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use velia_testkit::{FakeAgent, FakeAgentConfig, FakeCa, Jail};
use zeroize::Zeroizing;

const CA_CERTIFICATE: &str = "agent-ca.pem";
const CA_KEY: &str = "agent-ca.key";
const DEFAULT_JAIL_CODE: i64 = 86101;

struct Options {
    listen: SocketAddr,
    nat_pmp: SocketAddr,
    ca_dir: PathBuf,
    log: PathBuf,
    tls_sink: Option<SocketAddr>,
    config: FakeAgentConfig,
}

fn usage(problem: &str) -> ExitCode {
    eprintln!("velia-fake-agent: {problem}");
    eprintln!(
        "usage: velia-fake-agent --listen ADDR --nat-pmp ADDR --ca-dir DIR --log FILE \
         [--domain D] [--forwarded-port N] [--jail-code C] [--jail-certificates-before T] \
         [--tls-sink ADDR]"
    );
    ExitCode::from(2)
}

fn parse() -> Result<Options, String> {
    let mut config = FakeAgentConfig::default();
    let (mut listen, mut nat_pmp, mut ca_dir, mut log, mut tls_sink) =
        (None, None, None, None, None);
    let mut jail_code: Option<i64> = None;
    let mut jail_before: Option<u64> = None;
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        let bad = |e: &dyn std::fmt::Display| format!("{flag}: {e}");
        match flag.as_str() {
            "--listen" => listen = Some(value.parse().map_err(|e| bad(&e))?),
            "--nat-pmp" => nat_pmp = Some(value.parse().map_err(|e| bad(&e))?),
            "--ca-dir" => ca_dir = Some(PathBuf::from(value)),
            "--log" => log = Some(PathBuf::from(value)),
            "--domain" => config.domain = value,
            "--forwarded-port" => config.forwarded_port = value.parse().map_err(|e| bad(&e))?,
            "--jail-code" => jail_code = Some(value.parse().map_err(|e| bad(&e))?),
            "--jail-certificates-before" => jail_before = Some(value.parse().map_err(|e| bad(&e))?),
            "--tls-sink" => tls_sink = Some(value.parse().map_err(|e| bad(&e))?),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    if jail_code.is_some() || jail_before.is_some() {
        config.jail = Some(Jail {
            code: jail_code.unwrap_or(DEFAULT_JAIL_CODE),
            is_final: false,
            certificates_before: jail_before,
        });
    }
    Ok(Options {
        listen: listen.ok_or("--listen is required")?,
        nat_pmp: nat_pmp.ok_or("--nat-pmp is required")?,
        ca_dir: ca_dir.ok_or("--ca-dir is required")?,
        log: log.ok_or("--log is required")?,
        tls_sink,
        config,
    })
}

fn write_file(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&temporary)?;
    file.write_all(contents)?;
    drop(file);
    std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&temporary, path)
}

/// The CA kept in `dir`, or `None` when there is none yet.
fn read_ca(dir: &Path) -> Result<Option<FakeCa>, String> {
    let certificate = dir.join(CA_CERTIFICATE);
    let key = dir.join(CA_KEY);
    if !certificate.exists() || !key.exists() {
        return Ok(None);
    }
    let read =
        |path: &Path| std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()));
    Ok(Some(FakeCa {
        certificate_pem: read(&certificate)?,
        key_pem: Zeroizing::new(read(&key)?),
    }))
}

struct Log(Mutex<std::fs::File>);

impl Log {
    fn open(path: &Path) -> std::io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o644)
            .open(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
        Ok(Self(Mutex::new(file)))
    }

    fn event(&self, event: &Value) {
        let mut line = event.to_string();
        line.push('\n');
        let mut file = self.0.lock().unwrap();
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    }
}

async fn tls_sink(listener: TcpListener, log: Arc<Log>) {
    while let Ok((mut tcp, _)) = listener.accept().await {
        let log = Arc::clone(&log);
        tokio::spawn(async move {
            let mut first = [0u8; 5];
            let read =
                tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut first)).await;
            if matches!(read, Ok(Ok(_))) {
                log.event(&json!({"event": "tls-sink", "first_byte": first[0]}));
            }
        });
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut options = match parse() {
        Ok(options) => options,
        Err(problem) => return usage(&problem),
    };
    let existing = match read_ca(&options.ca_dir) {
        Ok(ca) => ca,
        Err(problem) => return usage(&problem),
    };
    let created = existing.is_none();
    options.config.ca = existing;
    let log = match Log::open(&options.log) {
        Ok(log) => Arc::new(log),
        Err(e) => return usage(&format!("{}: {e}", options.log.display())),
    };
    let sink = match options.tls_sink {
        Some(address) => match TcpListener::bind(address).await {
            Ok(listener) => Some(listener),
            Err(e) => return usage(&format!("cannot listen on {address}: {e}")),
        },
        None => None,
    };

    let jail_code = options.config.jail.map_or(0, |jail| jail.code);
    let agent = FakeAgent::start(options.listen, options.nat_pmp, options.config).await;
    if created {
        let ca = agent.ca();
        let written = std::fs::create_dir_all(&options.ca_dir)
            .and_then(|()| write_file(&options.ca_dir.join(CA_KEY), ca.key_pem.as_bytes(), 0o600))
            .and_then(|()| {
                write_file(
                    &options.ca_dir.join(CA_CERTIFICATE),
                    ca.certificate_pem.as_bytes(),
                    0o644,
                )
            });
        if let Err(e) = written {
            return usage(&format!("{}: {e}", options.ca_dir.display()));
        }
    }
    if let Some(listener) = sink {
        tokio::spawn(tls_sink(listener, Arc::clone(&log)));
    }
    println!("listening on {}", agent.agent_addr());
    let _ = std::io::stdout().flush();

    // The events come from the agent's state, read often enough for a gate.
    let mut sessions_seen = 0;
    let mut requests_seen: Vec<usize> = Vec::new();
    let mut nat_pmp_seen = 0;
    loop {
        let sessions = agent.sessions();
        for (id, session) in sessions.iter().enumerate() {
            if id >= sessions_seen {
                log.event(&json!({"event": "session", "id": id, "not_before": session.not_before}));
                requests_seen.push(0);
            }
            for body in &session.requests[requests_seen[id]..] {
                log.event(&json!({"event": "request", "id": id, "body": body}));
            }
            requests_seen[id] = session.requests.len();
            if id >= sessions_seen && session.jailed {
                log.event(&json!({"event": "jail", "id": id, "code": jail_code}));
            }
        }
        sessions_seen = sessions.len();
        let requests = agent.nat_pmp_requests();
        for request in &requests[nat_pmp_seen..] {
            let lifetime = u32::from_be_bytes([request[8], request[9], request[10], request[11]]);
            log.event(&json!({"event": "nat-pmp", "op": request[1], "lifetime": lifetime}));
        }
        nat_pmp_seen = requests.len();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
