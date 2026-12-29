//! No secret and no account name reaches the logs. A test binary of its own:
//! it installs the global subscriber.

mod common;

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use tracing_subscriber::fmt::MakeWriter;
use velia_dbus::{DaemonError, agent_state, connection_state, keys, login_result, session_state};
use velia_net::TunnelProfile;
use velia_testkit::{FakeAgent, FakeAgentConfig, FakeConfig, FakeProton};
use zbus::{OwnedVariant, Variant};

/// The fixed start of an Ed25519 private key in PKCS#8 (RFC 8410), before
/// the 32 bytes of the seed.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Base64 of `der`, whole and in PEM lines of 64 characters.
fn base64_forms(der: &[u8]) -> Vec<String> {
    let whole = BASE64.encode(der);
    let mut forms: Vec<String> = whole
        .as_bytes()
        .chunks(64)
        .map(|line| String::from_utf8(line.to_vec()).unwrap())
        .collect();
    forms.push(whole);
    forms
}

/// Collects every log line in memory.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Buffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buffer {
    type Writer = Buffer;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_never_contain_secrets() {
    let buffer = Buffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(buffer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("global subscriber");

    let fake = FakeProton::start(FakeConfig {
        captcha_first: true,
        ..FakeConfig::default()
    })
    .await;
    let store = MemoryStore::new();
    let tunnel = FakeTunnel::new(Knobs::default());
    let local = "127.0.0.1:0".parse().unwrap();
    let agent = FakeAgent::start(local, local, FakeAgentConfig::default()).await;
    let probe = FakeProbe::new(true);
    let t = TestDaemon::new(&fake)
        .store(store.clone())
        .tunnel(tunnel.clone())
        .agent(&agent)
        .probe(probe.clone())
        .start()
        .await;

    // The fake asks for the CAPTCHA on the first `/auth/info` only.
    let (result, _) = login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    assert_eq!(result, login_result::HUMAN_VERIFICATION_REQUIRED);
    match login(&t.proxy, USERNAME, "a wrong password").await {
        Err(DaemonError::WrongCredentials(_)) => {}
        other => panic!("expected WrongCredentials, got {other:?}"),
    }
    let (result, _) = login_verified(&t.proxy, "hv-token", "captcha")
        .await
        .unwrap();
    assert_eq!(result, login_result::TWO_FACTOR_REQUIRED);
    let (result, _) = t.proxy.submit_totp(TOTP).await.unwrap();
    assert_eq!(result, login_result::LOGGED_IN);
    wait_until::<bool>(&t.proxy, "SessionPersistent", |p| *p).await;
    wait_for("GET /vpn/v2", async || {
        !requests_to(&fake, "GET", "/vpn/v2").await.is_empty()
    })
    .await;

    // With the agent and port forwarding.
    t.proxy
        .set_settings(HashMap::from([(
            keys::PORT_FORWARDING,
            Variant::from(true),
        )]))
        .await
        .unwrap();
    assert_eq!(t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");
    wait_until::<String>(&t.proxy, "ConnectionState", |s| {
        s == connection_state::CONNECTED
    })
    .await;
    wait_until::<HashMap<String, OwnedVariant>>(&t.proxy, "Connection", |c| {
        c.get(keys::AGENT_STATE).is_some_and(|s| {
            String::try_from(s.clone()).ok().as_deref() == Some(agent_state::CONNECTED)
        }) && c.contains_key(keys::FORWARDED_PORT)
    })
    .await;
    let certificate = t
        .daemon
        .certificate_changes()
        .borrow()
        .clone()
        .expect("the certificate of the tunnel");
    let vpn_keys = t.daemon.vpn_keys().expect("VPN keys while logged in");
    let private_key = vpn_keys.x25519_private().to_base64();
    let seed = vpn_keys.seed();
    // Compared without printing either key.
    let TunnelProfile::WireGuard(profile) = &tunnel.profiles()[0] else {
        panic!("a WireGuard profile");
    };
    assert!(
        profile.private_key == private_key,
        "the tunnel got another key"
    );
    t.proxy.disconnect().await.unwrap();

    // Smart falls back to Stealth, whose profile holds the key too.
    probe.fail_next(1);
    assert_eq!(t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");
    wait_until::<String>(&t.proxy, "ConnectionState", |s| {
        s == connection_state::CONNECTED
    })
    .await;
    let TunnelProfile::Stealth(profile) = &tunnel.profiles()[2] else {
        panic!("a Stealth profile third");
    };
    assert!(
        profile.private_key == private_key,
        "the tunnel got another key"
    );
    t.proxy.disconnect().await.unwrap();

    t.proxy.logout().await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_OUT).await;
    wait_for("the store emptied", async || store.session().is_none()).await;

    let logs = buffer.text();
    assert!(logs.contains("velia_daemon"), "nothing logged:\n{logs}");
    assert!(logs.contains("port forwarding starts"), "{logs}");
    // The lines the VM gate looks for, in this order.
    let probe_failed = logs.find("smart probe failed").expect("the failed probe");
    let attempt = logs.find("stealth attempt").expect("the Stealth attempt");
    assert!(probe_failed < attempt, "{logs}");
    // Compared without printing the certificate.
    for line in certificate.pem.lines().filter(|l| !l.starts_with("-----")) {
        assert!(
            !logs.contains(line),
            "a line of the certificate is in the logs"
        );
    }
    let mut secrets = fake.secrets();
    secrets.extend([PASSWORD, "a wrong password", USERNAME, TOTP, "hv-token"].map(str::to_string));
    secrets.push(private_key.to_string());
    secrets.push(BASE64.encode(seed.as_slice()));
    secrets.push(seed.iter().map(|b| format!("{b:02x}")).collect());
    // The agent's key in PKCS#8: as velia-agent encodes it, and as the
    // fixed prefix and the seed.
    let encoded = ed25519_dalek::SigningKey::from_bytes(&seed)
        .to_pkcs8_der()
        .unwrap();
    secrets.extend(base64_forms(encoded.as_bytes()));
    let mut plain = ED25519_PKCS8_PREFIX.to_vec();
    plain.extend_from_slice(seed.as_slice());
    secrets.extend(base64_forms(&plain));
    for secret in &secrets {
        assert!(
            !logs.contains(secret.as_str()),
            "{secret:?} is in the logs:\n{logs}"
        );
    }
}
