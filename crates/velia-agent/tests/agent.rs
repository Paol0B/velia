//! The agent client against the fake agent of `velia-testkit`, on 127.0.0.1.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::net::TcpListener;
use velia_agent::{
    AgentConnection, AgentCredentials, AgentError, AgentFeatures, AgentReader, AgentRoots,
    AgentWriter, ReasonCode, Request, Response, State, Status,
};
use velia_api::keys::VpnKeys;
use velia_api::test_support::{signed_certificate, signed_certificate_between};
use velia_testkit::{FakeAgent, FakeAgentConfig, Jail};

/// A name the fake agent's `*.example.net` certificate covers.
const DOMAIN: &str = "node-ch-1.example.net";
const TIMEOUT: Duration = Duration::from_secs(5);

fn any_local_port() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

async fn start(config: FakeAgentConfig) -> FakeAgent {
    FakeAgent::start(any_local_port(), any_local_port(), config).await
}

fn public_key(keys: &VpnKeys) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&keys.seed())
        .verifying_key()
        .to_bytes()
}

/// Credentials with a certificate valid for an hour from now.
fn credentials(keys: &VpnKeys) -> AgentCredentials {
    let certificate = signed_certificate(
        &public_key(keys),
        Duration::from_secs(3600),
        Duration::from_secs(1800),
    );
    AgentCredentials {
        certificate_pem: certificate.pem,
        ed25519_seed: keys.seed(),
    }
}

fn test_roots(fake: &FakeAgent) -> AgentRoots {
    AgentRoots::with_test_root(&fake.ca_pem()).unwrap()
}

async fn connect(fake: &FakeAgent, keys: &VpnKeys) -> (AgentReader, AgentWriter) {
    AgentConnection::connect(
        fake.agent_addr(),
        None,
        DOMAIN,
        &credentials(keys),
        &test_roots(fake),
        TIMEOUT,
    )
    .await
    .unwrap()
    .split()
}

fn expect_err(result: Result<AgentConnection, AgentError>) -> AgentError {
    match result {
        Ok(_) => panic!("the connection succeeded"),
        Err(err) => err,
    }
}

fn status(response: Result<Response, AgentError>) -> Status {
    match response {
        Ok(Response::Status(status)) => status,
        other => panic!("not a status: {other:?}"),
    }
}

/// A frame as the agent writes it: big-endian length, then the body.
fn frame(body: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    frame
}

async fn read(reader: &mut AgentReader) -> Result<Response, AgentError> {
    tokio::time::timeout(TIMEOUT, reader.read())
        .await
        .expect("the reader waited for data that never comes")
}

fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).unwrap().as_secs()
}

#[tokio::test]
async fn connects_with_client_certificate() {
    let fake = start(FakeAgentConfig::default()).await;
    let keys = VpnKeys::generate();
    let (mut reader, _writer) = connect(&fake, &keys).await;

    let first = status(read(&mut reader).await);
    assert_eq!(first.state, State::Connected);
    assert_eq!(first.reason, None);
    let details = first.connection_details.unwrap();
    assert_eq!(details.device_country.as_deref(), Some("CH"));
    assert_eq!(details.server_ipv4.as_deref(), Some("198.18.77.2"));

    let sessions = fake.sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].client_key, public_key(&keys));
    assert!(!sessions[0].jailed);
}

#[tokio::test]
async fn wrong_server_certificate_is_refused() {
    let fake = start(FakeAgentConfig::default()).await;
    let keys = VpnKeys::generate();
    let err = expect_err(
        AgentConnection::connect(
            fake.agent_addr(),
            None,
            DOMAIN,
            &credentials(&keys),
            &AgentRoots::proton(),
            TIMEOUT,
        )
        .await,
    );
    assert!(
        matches!(&err, AgentError::Tls(text) if text.contains("UnknownIssuer")),
        "{err:?}"
    );
    assert!(fake.sessions().is_empty());
}

#[tokio::test]
async fn server_name_must_match_domain() {
    let fake = start(FakeAgentConfig::default()).await;
    let keys = VpnKeys::generate();
    let err = expect_err(
        AgentConnection::connect(
            fake.agent_addr(),
            None,
            "node-ch-1.example.org",
            &credentials(&keys),
            &test_roots(&fake),
            TIMEOUT,
        )
        .await,
    );
    assert!(
        matches!(&err, AgentError::Tls(text) if text.contains("not valid for name")),
        "{err:?}"
    );
    assert!(fake.sessions().is_empty());
}

#[tokio::test]
async fn expired_client_certificate_is_not_sent() {
    let keys = VpnKeys::generate();
    let now = SystemTime::now();
    let expired = signed_certificate_between(
        &public_key(&keys),
        now - Duration::from_secs(7200),
        now - Duration::from_secs(3600),
    );
    let credentials = AgentCredentials {
        certificate_pem: expired.pem,
        ed25519_seed: keys.seed(),
    };

    let fake = start(FakeAgentConfig::default()).await;
    let err = expect_err(
        AgentConnection::connect(
            fake.agent_addr(),
            None,
            DOMAIN,
            &credentials,
            &test_roots(&fake),
            TIMEOUT,
        )
        .await,
    );
    assert_eq!(err, AgentError::CertificateExpired);
    assert!(fake.sessions().is_empty());

    // Not even a TCP connection is opened.
    let listener = TcpListener::bind(any_local_port()).await.unwrap();
    let err = expect_err(
        AgentConnection::connect(
            listener.local_addr().unwrap(),
            None,
            DOMAIN,
            &credentials,
            &test_roots(&fake),
            TIMEOUT,
        )
        .await,
    );
    assert_eq!(err, AgentError::CertificateExpired);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err(),
        "the client opened a connection"
    );
}

#[tokio::test]
async fn features_set_is_kebab_case() {
    let fake = start(FakeAgentConfig::default()).await;
    let (mut reader, mut writer) = connect(&fake, &VpnKeys::generate()).await;
    status(read(&mut reader).await);

    let features = AgentFeatures {
        netshield_level: Some(1),
        randomized_nat: Some(true),
        split_tcp: Some(true),
        port_forwarding: Some(true),
        bouncing: Some("0".into()),
        ..AgentFeatures::default()
    };
    writer
        .send(&Request::FeaturesSet(features.clone()))
        .await
        .unwrap();
    let reply = status(read(&mut reader).await);

    assert_eq!(
        fake.sessions()[0].requests,
        vec![json!({"features-set":{
            "netshield-level":1,
            "randomized-nat":true,
            "split-tcp":true,
            "port-forwarding":true,
            "bouncing":"0"
        }})]
    );
    let merged = reply.features.unwrap();
    assert_eq!(merged.netshield_level, Some(1));
    assert_eq!(merged.port_forwarding, Some(true));
    assert_eq!(merged.bouncing.as_deref(), Some("0"));
}

#[tokio::test]
async fn status_get_reads_statistics() {
    let fake = start(FakeAgentConfig::default()).await;
    let (mut reader, mut writer) = connect(&fake, &VpnKeys::generate()).await;
    status(read(&mut reader).await);

    writer
        .send(&Request::StatusGet {
            features_statistics: true,
        })
        .await
        .unwrap();
    let reply = status(read(&mut reader).await);

    assert_eq!(
        fake.sessions()[0].requests,
        vec![json!({"status-get":{"features-statistics":true}})]
    );
    let statistics = reply.statistics.unwrap();
    assert_eq!(statistics.malware, Some(3));
    assert_eq!(statistics.ads, Some(7));
    assert_eq!(statistics.trackers, Some(5));
}

#[tokio::test]
async fn hard_jailed_reason_is_read() {
    let fake = start(FakeAgentConfig {
        jail: Some(Jail {
            code: 86101,
            is_final: true,
            certificates_before: None,
        }),
        ..FakeAgentConfig::default()
    })
    .await;
    let (mut reader, _writer) = connect(&fake, &VpnKeys::generate()).await;

    let first = status(read(&mut reader).await);
    assert_eq!(first.state, State::HardJailed);
    let reason = first.reason.unwrap();
    assert_eq!(reason.code, ReasonCode(86101));
    assert_eq!(reason.code, ReasonCode::CERTIFICATE_EXPIRED);
    assert!(reason.is_final);
    assert!(fake.sessions()[0].jailed);
}

/// The fake's jail rule other tasks rely on: `not_before < T`, in whole seconds.
#[tokio::test]
async fn jail_applies_to_certificates_before() {
    let keys = VpnKeys::generate();
    let now = unix_seconds(SystemTime::now());
    let not_before = UNIX_EPOCH + Duration::from_secs(now - 60);
    let certificate = signed_certificate_between(
        &public_key(&keys),
        not_before,
        not_before + Duration::from_secs(7200),
    );
    let credentials = AgentCredentials {
        certificate_pem: certificate.pem,
        ed25519_seed: keys.seed(),
    };
    let fake = start(FakeAgentConfig::default()).await;
    let roots = test_roots(&fake);

    for (before, jailed) in [(now - 60, false), (now - 59, true)] {
        fake.set_jail(Some(Jail {
            code: 86102,
            is_final: false,
            certificates_before: Some(before),
        }));
        let (mut reader, _writer) = AgentConnection::connect(
            fake.agent_addr(),
            None,
            DOMAIN,
            &credentials,
            &roots,
            TIMEOUT,
        )
        .await
        .unwrap()
        .split();
        let first = status(read(&mut reader).await);
        let expected = if jailed {
            State::HardJailed
        } else {
            State::Connected
        };
        assert_eq!(first.state, expected, "certificates_before {before}");
    }

    let sessions = fake.sessions();
    assert_eq!(sessions.len(), 2);
    assert!(sessions.iter().all(|s| s.not_before == now - 60));
    assert_eq!(
        sessions.iter().map(|s| s.jailed).collect::<Vec<_>>(),
        vec![false, true]
    );
}

#[tokio::test]
async fn error_message_is_read() {
    let fake = start(FakeAgentConfig::default()).await;
    let (mut reader, _writer) = connect(&fake, &VpnKeys::generate()).await;
    status(read(&mut reader).await);

    fake.send_raw(frame(
        br#"{"error":{"code":86203,"description":"session has no fingerprint"}}"#,
    ));
    assert_eq!(
        read(&mut reader).await.unwrap(),
        Response::Error {
            code: 86203,
            description: "session has no fingerprint".into(),
        }
    );
}

#[tokio::test]
async fn oversized_message_is_refused() {
    let fake = start(FakeAgentConfig::default()).await;
    let (mut reader, _writer) = connect(&fake, &VpnKeys::generate()).await;
    status(read(&mut reader).await);

    // Only the length goes out: a reader that waited for the body would hang.
    fake.send_raw(0x0100_0000_u32.to_be_bytes().to_vec());
    assert_eq!(
        read(&mut reader).await.unwrap_err(),
        AgentError::MessageTooLarge(16_777_216)
    );
}

#[tokio::test]
async fn cut_message_is_an_error() {
    let fake = start(FakeAgentConfig::default()).await;
    let (mut reader, _writer) = connect(&fake, &VpnKeys::generate()).await;
    status(read(&mut reader).await);

    let mut cut = 100_u32.to_be_bytes().to_vec();
    cut.extend_from_slice(&[b'{'; 10]);
    fake.send_raw(cut);
    fake.drop_sessions();
    let err = read(&mut reader).await.unwrap_err();
    assert!(matches!(err, AgentError::Io(_)), "{err:?}");
}

#[tokio::test]
async fn unknown_state_and_fields_are_kept() {
    let fake = start(FakeAgentConfig::default()).await;
    let (mut reader, _writer) = connect(&fake, &VpnKeys::generate()).await;
    status(read(&mut reader).await);

    let body = json!({
        "status": {
            "state": "soft-jailed",
            "mood": "curious",
            "features": {"netshield-level": 2, "safe-mode": false},
            "connection-details": {"device-country": "CH", "isp": "unknown"}
        },
        "extra": [1, 2, 3]
    });
    fake.send_raw(frame(&serde_json::to_vec(&body).unwrap()));

    let unknown = status(read(&mut reader).await);
    assert_eq!(unknown.state, State::Other("soft-jailed".into()));
    assert_eq!(unknown.features.unwrap().netshield_level, Some(2));
    assert_eq!(
        unknown
            .connection_details
            .unwrap()
            .device_country
            .as_deref(),
        Some("CH")
    );
}

#[tokio::test]
async fn restart_with_the_same_ca_keeps_clients_working() {
    let first = start(FakeAgentConfig::default()).await;
    let roots = test_roots(&first);
    let second = start(FakeAgentConfig {
        ca: Some(first.ca()),
        ..FakeAgentConfig::default()
    })
    .await;
    assert_eq!(second.ca_pem(), first.ca_pem());
    drop(first);

    let keys = VpnKeys::generate();
    let (mut reader, _writer) = AgentConnection::connect(
        second.agent_addr(),
        None,
        DOMAIN,
        &credentials(&keys),
        &roots,
        TIMEOUT,
    )
    .await
    .unwrap()
    .split();
    assert_eq!(status(read(&mut reader).await).state, State::Connected);
    assert_eq!(second.sessions()[0].client_key, public_key(&keys));
}

#[tokio::test]
async fn the_connection_leaves_through_the_named_interface_only() {
    let fake = start(FakeAgentConfig::default()).await;
    let keys = VpnKeys::generate();
    // The fake listens on 127.0.0.1, behind `lo`.
    let agent = AgentConnection::connect(
        fake.agent_addr(),
        Some("lo"),
        DOMAIN,
        &credentials(&keys),
        &test_roots(&fake),
        TIMEOUT,
    )
    .await;
    assert!(agent.is_ok(), "{:?}", agent.err());
    // An interface that is not there: never another route.
    let err = expect_err(
        AgentConnection::connect(
            fake.agent_addr(),
            Some("velia-none0"),
            DOMAIN,
            &credentials(&keys),
            &test_roots(&fake),
            TIMEOUT,
        )
        .await,
    );
    assert!(
        matches!(&err, AgentError::Io(text) if text.contains("velia-none0")),
        "{err:?}"
    );
}
