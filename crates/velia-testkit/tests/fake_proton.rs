//! The fake Proton API against `velia-api`.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use secrecy::SecretString;
use serde_json::Value;
use velia_api::keys::VpnKeys;
use velia_api::servers::{self, LOGICALS_PATH};
use velia_api::vpn::{self, CertificateFeatures};
use velia_api::{ApiClient, ClientIdentity, Conditional, Method, auth};
use velia_core::ServerList;
use velia_core::servers::is_available;
use velia_testkit::{FakeConfig, FakeProton};

fn client(server: &FakeProton) -> ApiClient {
    ApiClient::new_insecure_for_tests(&server.uri(), ClientIdentity::new("0.1.0", "fedora", "45"))
}

async fn logged_in(server: &FakeProton) -> ApiClient {
    let client = client(server);
    let password = SecretString::from(FakeConfig::default().password);
    let session = auth::login(&client, "velia-test", &password).await.unwrap();
    assert!(auth::needs_two_factor(&session));
    let scopes = auth::submit_totp(&client, "918273").await.unwrap();
    assert!(scopes.iter().any(|s| s == "vpn"), "{scopes:?}");
    client
}

#[tokio::test]
async fn login_and_totp_with_velia_api() {
    let server = FakeProton::start(FakeConfig::default()).await;
    let client = logged_in(&server).await;
    let info = vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(info.max_tier, 2);
    assert_eq!(info.plan_name.as_deref(), Some("vpnplus"));
}

#[tokio::test]
async fn certificate_passes_the_x509_check() {
    let server = FakeProton::start(FakeConfig::default()).await;
    let client = logged_in(&server).await;
    let keys = VpnKeys::generate();
    vpn::request_certificate(&client, &keys, &CertificateFeatures::default())
        .await
        .unwrap();
    assert!(server.client_keys().contains(&keys.x25519_public()));
}

#[tokio::test]
async fn clock_offset_moves_the_certificate_times() {
    let server = FakeProton::start(FakeConfig::default()).await;
    let client = logged_in(&server).await;
    let keys = VpnKeys::generate();
    let features = CertificateFeatures::default();
    let before = vpn::request_certificate(&client, &keys, &features)
        .await
        .unwrap();

    let offset = 25 * 3600;
    server.set_clock_offset(Duration::from_secs(offset));
    let after = vpn::request_certificate(&client, &keys, &features)
        .await
        .unwrap();
    let moved = i64::try_from(offset).unwrap();
    // Issued within a second or two of each other.
    let shift = after.expiration_time - before.expiration_time;
    assert!((moved..=moved + 2).contains(&shift), "{shift}");
    let shift = after.refresh_time - before.refresh_time;
    assert!((moved..=moved + 2).contains(&shift), "{shift}");
}

#[tokio::test]
async fn expired_access_token_is_refreshed() {
    let server = FakeProton::start(FakeConfig::default()).await;
    let client = logged_in(&server).await;
    server.expire_access_token();
    vpn::get_vpn_info(&client).await.unwrap();
    let refreshes = server
        .requests()
        .await
        .iter()
        .filter(|r| r.url.path() == "/auth/refresh")
        .count();
    assert_eq!(refreshes, 1);
}

#[tokio::test]
async fn logicals_parse_and_revalidate() {
    let server = FakeProton::start(FakeConfig::default()).await;
    let client = logged_in(&server).await;
    assert!(LOGICALS_PATH.starts_with("/vpn/v1/logicals"));
    let Conditional::Modified {
        body,
        last_modified,
    } = servers::get_logicals(&client, None, None).await.unwrap()
    else {
        panic!("the first request must return the list");
    };
    let list = ServerList::from_api_json(&body).unwrap();
    assert_eq!(list.servers.len(), 1);
    assert_eq!(&*list.servers[0].name, "CH#1");

    let again = servers::get_logicals(&client, last_modified.as_deref(), None)
        .await
        .unwrap();
    assert!(matches!(again, Conditional::NotModified));
}

#[tokio::test]
async fn synthetic_servers_parse() {
    let server = FakeProton::start(FakeConfig {
        synthetic_servers: 15_000,
        ..FakeConfig::default()
    })
    .await;
    let client = logged_in(&server).await;
    let Conditional::Modified { body, .. } =
        servers::get_logicals(&client, None, None).await.unwrap()
    else {
        panic!("the first request must return the list");
    };
    let list = ServerList::from_api_json(&body).unwrap();
    assert_eq!(list.servers.len(), 15_001);
    let fastest = list
        .servers
        .iter()
        .filter(|s| is_available(s, 2))
        .min_by(|a, b| a.score.total_cmp(&b.score))
        .unwrap();
    assert_eq!(&*fastest.name, "CH#1");
}

struct Binary(Child);

impl Drop for Binary {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn binary_serves_ping() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_velia-fake-proton"))
        .args(["--listen", "127.0.0.1:0"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let _binary = Binary(child);
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let uri = line
        .trim()
        .strip_prefix("listening on ")
        .expect("first line names the address");
    let reply: Value =
        ApiClient::new_insecure_for_tests(uri, ClientIdentity::new("0.1.0", "fedora", "45"))
            .request(Method::GET, "/tests/ping", None)
            .await
            .unwrap();
    assert_eq!(reply, serde_json::json!({"Code": 1000}));
}

#[tokio::test]
async fn two_factor_scope_blocks_vpn_calls() {
    let server = FakeProton::start(FakeConfig::default()).await;
    let client = client(&server);
    let password = SecretString::from(FakeConfig::default().password);
    auth::login(&client, "velia-test", &password).await.unwrap();
    let blocked = vpn::get_vpn_info(&client).await.unwrap_err();
    assert!(
        matches!(&blocked, velia_api::Error::Api(api) if api.http_status == 403),
        "{blocked:?}"
    );
    auth::submit_totp(&client, "918273").await.unwrap();
    vpn::get_vpn_info(&client).await.unwrap();
}

#[tokio::test]
async fn client_config_has_tls_ports_and_limits() {
    let server = FakeProton::start(FakeConfig {
        wireguard_tls_ports: vec![443, 8443],
        change_server_limits: (3, 10, 30),
        ..FakeConfig::default()
    })
    .await;
    let client = logged_in(&server).await;
    let config = servers::get_client_config(&client).await.unwrap();
    assert_eq!(config.wireguard_tls_ports, [443, 8443]);
    assert_eq!(config.change_server.attempt_limit, 3);
    assert_eq!(config.change_server.short_delay_secs, 10);
    assert_eq!(config.change_server.long_delay_secs, 30);
    assert_eq!(config.wireguard_udp_ports, [51820]);
}

#[tokio::test]
async fn certificates_are_refused_after_the_limit() {
    let server = FakeProton::start(FakeConfig {
        refuse_certificates_after: Some(1),
        ..FakeConfig::default()
    })
    .await;
    let client = logged_in(&server).await;
    let keys = VpnKeys::generate();
    let features = CertificateFeatures::default();
    vpn::request_certificate(&client, &keys, &features)
        .await
        .unwrap();
    let refused = vpn::request_certificate(&client, &keys, &features)
        .await
        .unwrap_err();
    assert!(
        matches!(&refused, velia_api::Error::Api(api) if api.http_status == 500),
        "{refused:?}"
    );
}

#[tokio::test]
async fn always_modified_never_answers_304() {
    let server = FakeProton::start(FakeConfig {
        always_modified: true,
        ..FakeConfig::default()
    })
    .await;
    let client = logged_in(&server).await;
    let Conditional::Modified { last_modified, .. } =
        servers::get_logicals(&client, None, None).await.unwrap()
    else {
        panic!("the first request must return the list");
    };
    let again = servers::get_logicals(&client, last_modified.as_deref(), None)
        .await
        .unwrap();
    assert!(matches!(again, Conditional::Modified { .. }));
}

#[tokio::test]
async fn binary_flags_shape_the_server_list_and_the_limits() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_velia-fake-proton"))
        .args(["--listen", "127.0.0.1:0", "--synthetic-servers", "0"])
        .args(["--max-tier", "0", "--tls-ports", "443,8443"])
        .args(["--extra-server", "CH#2:0:0.5", "--extra-server", "CH#3:2"])
        .args(["--change-server-limits", "2,5,20"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let _binary = Binary(child);
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let uri = line.trim().strip_prefix("listening on ").unwrap();
    let client =
        ApiClient::new_insecure_for_tests(uri, ClientIdentity::new("0.1.0", "fedora", "45"));
    let password = SecretString::from(FakeConfig::default().password);
    auth::login(&client, "velia-test", &password).await.unwrap();
    auth::submit_totp(&client, "918273").await.unwrap();

    assert_eq!(vpn::get_vpn_info(&client).await.unwrap().max_tier, 0);
    let Conditional::Modified { body, .. } =
        servers::get_logicals(&client, None, None).await.unwrap()
    else {
        panic!("the first request must return the list");
    };
    let list = ServerList::from_api_json(&body).unwrap();
    let mut seen: Vec<_> = list
        .servers
        .iter()
        .map(|s| (s.name.to_string(), s.score))
        .collect();
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        seen,
        [
            ("CH#1".to_string(), 0.1),
            ("CH#2".to_string(), 0.5),
            ("CH#3".to_string(), 0.1)
        ]
    );
    let config = servers::get_client_config(&client).await.unwrap();
    assert_eq!(config.wireguard_tls_ports, [443, 8443]);
    assert_eq!(config.change_server.attempt_limit, 2);
    assert_eq!(config.change_server.long_delay_secs, 20);
}

/// A stand-in for the system resolver that refuses every name: the blocked
/// client must never ask it.
struct NoSystemResolver;

impl velia_api::test_support::Resolve for NoSystemResolver {
    fn resolve(&self, _name: velia_api::test_support::Name) -> velia_api::test_support::Resolving {
        Box::pin(async { Err("the system resolver must not be asked".into()) })
    }
}

#[tokio::test]
async fn binary_doh_answers_addresses() {
    let refused = Command::new(env!("CARGO_BIN_EXE_velia-fake-proton"))
        .args([
            "--listen",
            "127.0.0.1:0",
            "--doh-address",
            "api.gate.test=127.0.0.1",
        ])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(refused.code(), Some(2));

    let doh_address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_velia-fake-proton"))
        .args(["--listen", "127.0.0.1:0"])
        .args(["--doh-listen", &doh_address.to_string()])
        .args(["--doh-answer", "alt.gate.test:443"])
        .args(["--doh-address", "api.gate.test=127.0.0.1"])
        .args(["--doh-address", "API.gate.test=::1"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let _binary = Binary(child);
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let uri = line.trim().strip_prefix("listening on ").unwrap();
    let port = uri.rsplit(':').next().unwrap();

    let client = ApiClient::new_insecure_for_tests(
        &format!("http://api.gate.test:{port}"),
        ClientIdentity::new("0.1.0", "fedora", "45"),
    );
    client.set_doh_endpoints_for_tests(vec![format!("http://{doh_address}/dns-query")]);
    client.set_system_resolver_for_tests(std::sync::Arc::new(NoSystemResolver));
    client.set_network_blocked(true);
    let reply: Value = client
        .request(Method::GET, "/tests/ping", None)
        .await
        .unwrap();
    assert_eq!(reply, serde_json::json!({"Code": 1000}));
}
