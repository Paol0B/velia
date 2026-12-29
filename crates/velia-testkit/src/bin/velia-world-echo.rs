//! The listener of the VM's `velia-world` namespace: it stands in for the
//! Internet and records every packet that reaches it, for the leak checks.
//!
//! `velia-world-echo --tcp ADDR... --udp ADDR... --log FILE`
//!
//! Each `--tcp` and `--udp` takes one address and may be repeated. `FILE` gets
//! one JSON line per TCP connection or UDP datagram, appended, mode 0644:
//! `{"proto":"tcp","src":"198.18.90.101:40000","dst":"203.0.113.10:8080","tag":"GET /t-1 HTTP/1.1"}`.
//! The tag is the first line of what the client sent, or its first 64 bytes,
//! whichever is shorter. A TCP client that sent an HTTP request gets
//! `200 OK` with the tag as body; any other gets its first bytes back. A UDP
//! datagram is sent back as it came.

use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const TAG_BYTES: usize = 64;
const READ_TIMEOUT: Duration = Duration::from_secs(2);

struct Options {
    tcp: Vec<SocketAddr>,
    udp: Vec<SocketAddr>,
    log: PathBuf,
}

fn usage(problem: &str) -> ExitCode {
    eprintln!("velia-world-echo: {problem}");
    eprintln!("usage: velia-world-echo --tcp ADDR... --udp ADDR... --log FILE");
    ExitCode::from(2)
}

fn parse() -> Result<Options, String> {
    let (mut tcp, mut udp, mut log) = (Vec::new(), Vec::new(), None);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        let address = || {
            value
                .parse::<SocketAddr>()
                .map_err(|e| format!("{flag}: {e}"))
        };
        match flag.as_str() {
            "--tcp" => tcp.push(address()?),
            "--udp" => udp.push(address()?),
            "--log" => log = Some(PathBuf::from(&value)),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    if tcp.is_empty() && udp.is_empty() {
        return Err("give at least one --tcp or --udp address".into());
    }
    Ok(Options {
        tcp,
        udp,
        log: log.ok_or("--log is required")?,
    })
}

/// The first line of `data`, or its first 64 bytes, whichever is shorter.
fn tag(data: &[u8]) -> String {
    let head = &data[..data.len().min(TAG_BYTES)];
    let line = head
        .iter()
        .position(|&b| b == b'\n')
        .map_or(head, |end| &head[..end]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    String::from_utf8_lossy(line).into_owned()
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

    fn record(&self, proto: &str, src: SocketAddr, dst: SocketAddr, data: &[u8]) {
        let mut line = json!({
            "proto": proto,
            "src": src.to_string(),
            "dst": dst.to_string(),
            "tag": tag(data),
        })
        .to_string();
        line.push('\n');
        if let Ok(mut file) = self.0.lock() {
            let _ = file.write_all(line.as_bytes());
            let _ = file.flush();
        }
    }
}

async fn serve_connection(mut tcp: TcpStream, src: SocketAddr, dst: SocketAddr, log: Arc<Log>) {
    let mut data = [0u8; TAG_BYTES];
    let mut filled = 0;
    // Read until a full line or 64 bytes, the client closes, or two seconds pass.
    let _ = tokio::time::timeout(READ_TIMEOUT, async {
        while filled < data.len() && !data[..filled].contains(&b'\n') {
            match tcp.read(&mut data[filled..]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => filled += n,
            }
        }
    })
    .await;
    let data = &data[..filled];
    log.record("tcp", src, dst, data);
    let reply = if data.starts_with(b"GET ") || data.starts_with(b"POST ") {
        let body = format!("{}\n", tag(data));
        format!(
            "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    } else {
        data.to_vec()
    };
    let _ = tcp.write_all(&reply).await;
    let _ = tcp.shutdown().await;
}

async fn serve_tcp(listener: TcpListener, dst: SocketAddr, log: Arc<Log>) {
    loop {
        match listener.accept().await {
            Ok((tcp, src)) => {
                tokio::spawn(serve_connection(tcp, src, dst, Arc::clone(&log)));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

async fn serve_udp(socket: UdpSocket, dst: SocketAddr, log: Arc<Log>) {
    let mut buffer = vec![0u8; 65536];
    loop {
        if let Ok((n, src)) = socket.recv_from(&mut buffer).await {
            log.record("udp", src, dst, &buffer[..n]);
            let _ = socket.send_to(&buffer[..n], src).await;
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let options = match parse() {
        Ok(options) => options,
        Err(problem) => return usage(&problem),
    };
    let log = match Log::open(&options.log) {
        Ok(log) => Arc::new(log),
        Err(e) => return usage(&format!("{}: {e}", options.log.display())),
    };
    let mut tasks = Vec::new();
    for address in options.tcp {
        match TcpListener::bind(address).await {
            Ok(listener) => {
                tasks.push(tokio::spawn(serve_tcp(listener, address, Arc::clone(&log))))
            }
            Err(e) => return usage(&format!("cannot listen on tcp {address}: {e}")),
        }
    }
    for address in options.udp {
        match UdpSocket::bind(address).await {
            Ok(socket) => tasks.push(tokio::spawn(serve_udp(socket, address, Arc::clone(&log)))),
            Err(e) => return usage(&format!("cannot listen on udp {address}: {e}")),
        }
    }
    println!("listening");
    let _ = std::io::stdout().flush();
    for task in tasks {
        let _ = task.await;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::tag;

    #[test]
    fn tag_is_the_first_line_or_64_bytes() {
        assert_eq!(
            tag(b"GET /t-1 HTTP/1.1\r\nHost: x\r\n\r\n"),
            "GET /t-1 HTTP/1.1"
        );
        assert_eq!(tag(b"t-7"), "t-7");
        assert_eq!(tag(&[b'a'; 100]), "a".repeat(64));
        assert_eq!(tag(b""), "");
    }
}
