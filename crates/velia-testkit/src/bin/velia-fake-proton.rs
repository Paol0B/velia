//! Runs the fake Proton API on a port, for the VM gate and manual tests.
//!
//! `velia-fake-proton --listen <addr:port> [--username U] [--password P]
//! [--totp CODE | --no-totp] [--wg-endpoint IP:PORT] [--wg-public-key-file F]
//! [--synthetic-servers N] [--certificate-lifetime SECONDS]
//! [--client-key-out F] [--tls-ports LIST] [--max-tier N]
//! [--extra-server NAME:TIER[:SCORE[:IP]]]... [--server-ipv6 NAME]...
//! [--change-server-limits A,S,L]
//! [--refuse-certificates-after N] [--always-modified]
//! [--doh-listen ADDR --doh-answer HOST:PORT [--doh-address HOST=IP]...]`
//!
//! `--extra-server` takes an optional entry IPv4 address (default: the first
//! server's); `--server-ipv6 NAME` sets the IPv6 feature bit (16) of that server.
//!
//! The fake DoH provider of `--doh-listen` answers `--doh-answer` to every
//! TXT query, and each `--doh-address HOST=IP` to the A (IPv4) or AAAA (IPv6)
//! queries for HOST, with a TTL of 300 s: the resolution of the API while the
//! kill switch blocks the network. Repeat it for more addresses of a host.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use velia_testkit::{FakeConfig, FakeDoh, FakeProton, FakeServer};

fn usage(problem: &str) -> ExitCode {
    eprintln!("velia-fake-proton: {problem}");
    eprintln!(
        "usage: velia-fake-proton --listen <addr:port> [--username U] [--password P] \
         [--totp CODE | --no-totp] [--wg-endpoint IP:PORT] [--wg-public-key-file F] \
         [--synthetic-servers N] [--certificate-lifetime SECONDS] [--client-key-out F] \
         [--tls-ports LIST] [--max-tier N] [--extra-server NAME:TIER[:SCORE[:IP]]]... \
         [--server-ipv6 NAME]... [--change-server-limits A,S,L] [--refuse-certificates-after N] [--always-modified] \
         [--doh-listen ADDR --doh-answer HOST:PORT [--doh-address HOST=IP]...]"
    );
    ExitCode::from(2)
}

/// The TTL of the `--doh-address` answers.
const DOH_ADDRESS_TTL: u32 = 300;

struct Parsed {
    listen: SocketAddr,
    config: FakeConfig,
    doh: Option<(SocketAddr, String)>,
    /// The addresses of each host for the A and AAAA queries.
    doh_addresses: BTreeMap<String, Vec<IpAddr>>,
}

/// `HOST=IP` of `--doh-address`.
fn parse_doh_address(value: &str) -> Result<(String, IpAddr), String> {
    let (host, ip) = value
        .split_once('=')
        .filter(|(host, _)| !host.is_empty())
        .ok_or(format!("--doh-address: expected HOST=IP: {value}"))?;
    let ip = ip
        .parse()
        .map_err(|e| format!("--doh-address: {value}: {e}"))?;
    Ok((host.to_ascii_lowercase(), ip))
}

fn parse_list<T: std::str::FromStr>(flag: &str, value: &str) -> Result<Vec<T>, String>
where
    T::Err: std::fmt::Display,
{
    value
        .split(',')
        .map(|item| item.parse().map_err(|e| format!("{flag}: {e}")))
        .collect()
}

/// `NAME:TIER[:SCORE[:IP]]` of `--extra-server`; an empty SCORE keeps the first server's.
type ExtraServer = (String, u8, Option<f64>, Option<Ipv4Addr>);

fn parse_extra_server(value: &str) -> Result<ExtraServer, String> {
    let bad = || format!("--extra-server: expected NAME:TIER[:SCORE[:IP]]: {value}");
    let mut parts = value.split(':');
    let name = parts.next().filter(|n| !n.is_empty()).ok_or_else(bad)?;
    let tier = parts
        .next()
        .and_then(|t| t.parse::<u8>().ok())
        .ok_or_else(bad)?;
    let score = match parts.next() {
        None | Some("") => None,
        Some(s) => Some(s.parse::<f64>().map_err(|_| bad())?),
    };
    let ip = match parts.next() {
        None => None,
        Some(i) => Some(i.parse::<Ipv4Addr>().map_err(|_| bad())?),
    };
    if parts.next().is_some() {
        return Err(bad());
    }
    Ok((name.to_owned(), tier, score, ip))
}

/// The feature bit of a server with IPv6.
const FEATURE_IPV6: u32 = 16;

fn parse() -> Result<Parsed, String> {
    parse_args(std::env::args().skip(1))
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Parsed, String> {
    let mut config = FakeConfig::default();
    let mut listen = None;
    let mut endpoint: Option<SocketAddrV4> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut extra: Vec<ExtraServer> = Vec::new();
    let mut ipv6_names: Vec<String> = Vec::new();
    let mut doh_listen: Option<SocketAddr> = None;
    let mut doh_answer: Option<String> = None;
    let mut doh_addresses: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    let mut args = args;
    while let Some(flag) = args.next() {
        if flag == "--no-totp" {
            config.totp = None;
            continue;
        }
        if flag == "--always-modified" {
            config.always_modified = true;
            continue;
        }
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--listen" => listen = Some(value.parse().map_err(|e| format!("--listen: {e}"))?),
            "--username" => config.username = value,
            "--password" => config.password = value,
            "--totp" => config.totp = Some(value),
            "--wg-endpoint" => {
                endpoint = Some(value.parse().map_err(|e| format!("--wg-endpoint: {e}"))?);
            }
            "--wg-public-key-file" => key_file = Some(value.into()),
            "--synthetic-servers" => {
                config.synthetic_servers = value
                    .parse()
                    .map_err(|e| format!("--synthetic-servers: {e}"))?;
            }
            "--certificate-lifetime" => {
                config.certificate_lifetime = Duration::from_secs(
                    value
                        .parse()
                        .map_err(|e| format!("--certificate-lifetime: {e}"))?,
                );
            }
            "--client-key-out" => config.client_key_out = Some(value.into()),
            "--tls-ports" => config.wireguard_tls_ports = parse_list(&flag, &value)?,
            "--max-tier" => {
                config.max_tier = value.parse().map_err(|e| format!("--max-tier: {e}"))?;
            }
            "--extra-server" => extra.push(parse_extra_server(&value)?),
            "--server-ipv6" => ipv6_names.push(value),
            "--change-server-limits" => {
                let limits: Vec<u32> = parse_list(&flag, &value)?;
                let [attempts, short, long] = limits[..] else {
                    return Err("--change-server-limits: expected A,S,L".into());
                };
                config.change_server_limits = (attempts, short, long);
            }
            "--refuse-certificates-after" => {
                config.refuse_certificates_after = Some(
                    value
                        .parse()
                        .map_err(|e| format!("--refuse-certificates-after: {e}"))?,
                );
            }
            "--doh-listen" => {
                doh_listen = Some(value.parse().map_err(|e| format!("--doh-listen: {e}"))?);
            }
            "--doh-answer" => doh_answer = Some(value),
            "--doh-address" => {
                let (host, ip) = parse_doh_address(&value)?;
                doh_addresses.entry(host).or_default().push(ip);
            }
            other => return Err(format!("unknown flag {other}")),
        }
    }
    if let Some(endpoint) = endpoint {
        config.servers[0].entry_ip = *endpoint.ip();
        config.wireguard_port = endpoint.port();
    }
    if let Some(path) = key_file {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let bytes = BASE64
            .decode(text.trim())
            .map_err(|e| format!("{}: not base64: {e}", path.display()))?;
        config.servers[0].x25519_public_key = bytes
            .try_into()
            .map_err(|_| format!("{}: not a 32-byte key", path.display()))?;
    }
    // The extra servers share the endpoint and the key of the first one.
    let first = config.servers[0].clone();
    for (name, tier, score, ip) in extra {
        config.servers.push(FakeServer {
            name,
            tier,
            score: score.unwrap_or(first.score),
            entry_ip: ip.unwrap_or(first.entry_ip),
            ..first.clone()
        });
    }
    for name in ipv6_names {
        let server = config
            .servers
            .iter_mut()
            .find(|s| s.name == name)
            .ok_or(format!("--server-ipv6: no server named {name}"))?;
        server.features |= FEATURE_IPV6;
    }
    let doh = match (doh_listen, doh_answer) {
        (Some(listen), Some(answer)) => Some((listen, answer)),
        (None, None) => None,
        _ => return Err("--doh-listen and --doh-answer go together".into()),
    };
    if doh.is_none() && !doh_addresses.is_empty() {
        return Err("--doh-address needs --doh-listen".into());
    }
    Ok(Parsed {
        listen: listen.ok_or("--listen is required")?,
        config,
        doh,
        doh_addresses,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let Parsed {
        listen,
        config,
        doh,
        doh_addresses,
    } = match parse() {
        Ok(parsed) => parsed,
        Err(problem) => return usage(&problem),
    };
    let listener = match TcpListener::bind(listen) {
        Ok(listener) => listener,
        Err(e) => return usage(&format!("cannot listen on {listen}: {e}")),
    };
    let address = listener.local_addr().expect("local address");
    let _server = FakeProton::start_on(listener, config).await;
    let _doh = match doh {
        Some((address, answer)) => {
            let doh = FakeDoh::start(address, answer).await;
            for (host, addrs) in &doh_addresses {
                doh.answer_address(host, addrs, DOH_ADDRESS_TTL);
            }
            Some(doh)
        }
        None => None,
    };
    println!("listening on http://{address}");
    let _ = std::io::stdout().flush();
    std::future::pending::<()>().await;
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> impl Iterator<Item = String> {
        list.iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn extra_server_takes_an_entry_address() {
        let parsed = parse_args(args(&[
            "--listen",
            "127.0.0.1:0",
            "--extra-server",
            "CH#2:0:0.5:198.18.77.6",
            "--extra-server",
            "CH#3:2",
        ]))
        .unwrap();
        let servers = &parsed.config.servers;
        assert_eq!(servers[1].name, "CH#2");
        assert_eq!(servers[1].entry_ip, Ipv4Addr::new(198, 18, 77, 6));
        assert_eq!(servers[1].score, 0.5);
        assert_eq!(servers[2].entry_ip, servers[0].entry_ip);
        assert_eq!(servers[2].tier, 2);
    }

    #[test]
    fn extra_server_refuses_bad_values() {
        for bad in [
            "CH#2",
            "CH#2:x",
            "CH#2:0:y",
            "CH#2:0:0.5:300.1.1.1",
            "CH#2:0:0.5:1.1.1.1:9",
            ":0",
        ] {
            assert!(
                parse_args(args(&["--listen", "127.0.0.1:0", "--extra-server", bad])).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn server_ipv6_sets_bit_16_on_the_named_server_only() {
        let parsed = parse_args(args(&[
            "--listen",
            "127.0.0.1:0",
            "--extra-server",
            "CH#2:0",
            "--server-ipv6",
            "CH#1",
        ]))
        .unwrap();
        assert_eq!(parsed.config.servers[0].features & 16, 16);
        assert_eq!(parsed.config.servers[1].features & 16, 0);
        assert!(
            parse_args(args(&[
                "--listen",
                "127.0.0.1:0",
                "--server-ipv6",
                "nobody"
            ]))
            .is_err()
        );
    }
}
