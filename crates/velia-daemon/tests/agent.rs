//! The server's local agent beside the tunnel: its session, the features it
//! sets, its jails, its drops and its garbage, port forwarding through
//! NAT-PMP, NetShield's counters and the features in the certificate,
//! against the fake agent and the fake Proton API on 127.0.0.1 and a fake
//! tunnel. The real agent is tested in the VM.

mod common;

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use futures_util::StreamExt;
use serde_json::{Value, json};
use velia_api::keys::VpnKeys;
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_daemon::{AgentEndpoints, Config};
use velia_dbus::{
    Daemon1Proxy, DaemonError, agent_state, connection_state, keys, last_error, session_state,
};
use velia_net::TunnelHandle;
use velia_testkit::{FakeAgent, FakeAgentConfig, FakeConfig, FakeProton, Jail};
use zbus::fdo::PropertiesChangedStream;
use zbus::{OwnedVariant, Variant};

type Dict = HashMap<String, OwnedVariant>;
type Changes = HashMap<&'static str, Variant<'static>>;

const CERTIFICATE: &str = "/vpn/v1/certificate";

fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

fn free_plan() -> FakeConfig {
    FakeConfig {
        max_tier: 0,
        ..without_two_factor()
    }
}

fn local() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

async fn fake_agent(config: FakeAgentConfig) -> FakeAgent {
    FakeAgent::start(local(), local(), config).await
}

/// A daemon logged in to `fake`, with a fake tunnel and the agent at
/// `agent`, if any; `config` changes its configuration.
struct Running {
    t: TestDaemon,
    tunnel: Arc<FakeTunnel>,
}

async fn logged_in(
    fake: &FakeProton,
    agent: Option<&FakeAgent>,
    config: impl FnOnce(&mut Config),
) -> Running {
    let tunnel = FakeTunnel::new(Knobs::default());
    let mut builder = TestDaemon::new(fake).tunnel(tunnel.clone()).config(config);
    if let Some(agent) = agent {
        builder = builder.agent(agent);
    }
    let t = builder.start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    Running { t, tunnel }
}

async fn set_settings(t: &TestDaemon, changes: Changes) {
    t.proxy.set_settings(changes).await.unwrap();
}

async fn connect_and_wait(t: &TestDaemon) {
    assert_eq!(t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
}

async fn disconnect_and_wait(t: &TestDaemon) {
    t.proxy.disconnect().await.unwrap();
    wait_for_connection_state(&t.proxy, connection_state::DISCONNECTED).await;
}

async fn wait_for_connection_state(proxy: &Daemon1Proxy<'_>, expected: &str) {
    wait_until::<String>(proxy, "ConnectionState", |state| state == expected).await;
}

fn text(dict: &Dict, key: &str) -> Option<String> {
    dict.get(key)
        .map(|value| String::try_from(value.clone()).unwrap_or_else(|e| panic!("{key}: {e}")))
}

fn number(dict: &Dict, key: &str) -> Option<u32> {
    dict.get(key)
        .map(|value| u32::try_from(value.clone()).unwrap_or_else(|e| panic!("{key}: {e}")))
}

/// `Connection` once its `AgentState` is `expected`.
async fn wait_for_agent_state(t: &TestDaemon, expected: &str) -> Dict {
    wait_until::<Dict>(&t.proxy, "Connection", |c| {
        text(c, keys::AGENT_STATE).as_deref() == Some(expected)
    })
    .await
}

/// Every request the fake agent got, in all its sessions, in order.
fn requests(agent: &FakeAgent) -> Vec<Value> {
    agent
        .sessions()
        .into_iter()
        .flat_map(|session| session.requests)
        .collect()
}

fn features_sets(agent: &FakeAgent) -> Vec<Value> {
    requests(agent)
        .into_iter()
        .filter_map(|request| request.get("features-set").cloned())
        .collect()
}

/// The `Features` of every certificate request, `None` when it had none.
async fn certificate_features(fake: &FakeProton) -> Vec<Option<Value>> {
    requests_to(fake, "POST", CERTIFICATE)
        .await
        .iter()
        .map(|request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            body.get("Features").cloned()
        })
        .collect()
}

fn public_key(keys: &VpnKeys) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&keys.seed())
        .verifying_key()
        .to_bytes()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The PropertiesChanged signals of the daemon from now on.
async fn property_changes(proxy: &Daemon1Proxy<'_>) -> PropertiesChangedStream {
    zbus::fdo::PropertiesProxy::builder(proxy.inner().connection())
        .destination(DAEMON_BUS_NAME)
        .path(DAEMON_OBJECT_PATH)
        .build()
        .await
        .unwrap()
        .receive_properties_changed()
        .await
        .unwrap()
}

/// Every `AgentState` of `Connection` signalled in `changes` until none
/// comes for 300 ms, in order, `-` where `Connection` had none.
async fn agent_states(changes: &mut PropertiesChangedStream) -> Vec<String> {
    let mut states = Vec::new();
    while let Ok(Some(signal)) =
        tokio::time::timeout(Duration::from_millis(300), changes.next()).await
    {
        let args = signal.args().unwrap();
        let Some(connection) = args.changed_properties().get("Connection") else {
            continue;
        };
        let dict = Dict::try_from(connection.try_to_owned().unwrap()).unwrap();
        let state = text(&dict, keys::AGENT_STATE).unwrap_or_else(|| "-".into());
        if states.last() != Some(&state) {
            states.push(state);
        }
    }
    states
}

/// `states` without the first ones, while they are `current`.
fn since_change<'a>(states: &'a [String], current: &str) -> &'a [String] {
    let first = states.iter().take_while(|s| *s == current).count();
    &states[first..]
}

/// A frame as the agent writes it: big-endian length, then the body.
fn frame(body: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    frame.extend_from_slice(body);
    frame
}

#[test]
fn agent_endpoints_default_to_the_tunnel() {
    let endpoints = AgentEndpoints::default();
    assert_eq!(endpoints.agent, velia_agent::AGENT_ADDR);
    assert_eq!(endpoints.nat_pmp, velia_agent::NAT_PMP_ADDR);
    assert_eq!(endpoints.connect_timeout, Duration::from_secs(10));
    // Before the 60 s lease ends, with a reply's round trip to spare.
    assert_eq!(endpoints.mapping_interval, Duration::from_secs(45));
    assert_eq!(endpoints.interface.as_deref(), Some("velia0"));
    assert_eq!(endpoints.drop_retry_max, Duration::from_secs(10));

    // Tests never reach 10.2.0.1, which would leave the user's network.
    let dir = tempfile::tempdir().unwrap();
    let config = Config::for_tests(dir.path());
    for addr in [config.agent.agent, config.agent.nat_pmp] {
        assert!(addr.ip().is_loopback(), "{addr}");
    }
    assert_eq!(config.agent.drop_retry_max, Duration::from_millis(500));
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_connects_after_tunnel_up() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    connect_and_wait(&r.t).await;

    let connection = wait_for_agent_state(&r.t, agent_state::CONNECTED).await;
    // The fake's default status: NetShield off until the features are set.
    assert!(
        number(&connection, keys::NET_SHIELD).is_some(),
        "{connection:?}"
    );
    let sessions = agent.sessions();
    assert_eq!(sessions.len(), 1);
    let keys = r.t.daemon.vpn_keys().expect("the session's keys");
    assert_eq!(sessions[0].client_key, public_key(&keys));
    assert_eq!(r.tunnel.ups(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn paid_features_are_sent() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    set_settings(
        &r.t,
        Changes::from([
            (keys::NET_SHIELD, Variant::from(1_u32)),
            (keys::PORT_FORWARDING, Variant::from(true)),
        ]),
    )
    .await;
    connect_and_wait(&r.t).await;

    let expected = json!({"features-set":{
        "netshield-level":1,
        "randomized-nat":true,
        "split-tcp":true,
        "port-forwarding":true,
        "bouncing":""
    }});
    wait_for("the features", async || {
        agent
            .sessions()
            .first()
            .and_then(|session| session.requests.last().cloned())
            == Some(expected.clone())
    })
    .await;
    let connection = wait_until::<Dict>(&r.t.proxy, "Connection", |c| {
        number(c, keys::NET_SHIELD) == Some(1)
    })
    .await;
    assert_eq!(
        text(&connection, keys::AGENT_STATE).as_deref(),
        Some(agent_state::CONNECTED)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn free_plan_sends_no_features() {
    let fake = FakeProton::start(free_plan()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    // Saved, but not in effect on the free plan.
    set_settings(
        &r.t,
        Changes::from([(keys::PORT_FORWARDING, Variant::from(true))]),
    )
    .await;
    connect_and_wait(&r.t).await;

    let connection = wait_for_agent_state(&r.t, agent_state::CONNECTED).await;
    assert_eq!(number(&connection, keys::NET_SHIELD), Some(0));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(agent.sessions().len(), 1);
    assert_eq!(features_sets(&agent), Vec::<Value>::new());
    assert!(agent.nat_pmp_requests().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_carries_effective_features() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, None, |_| {}).await;

    set_settings(
        &r.t,
        Changes::from([
            (keys::NET_SHIELD, Variant::from(1_u32)),
            (keys::MODERATE_NAT, Variant::from(true)),
            (keys::VPN_ACCELERATOR, Variant::from(false)),
            (keys::PORT_FORWARDING, Variant::from(true)),
        ]),
    )
    .await;
    connect_and_wait(&r.t).await;
    disconnect_and_wait(&r.t).await;

    set_settings(
        &r.t,
        Changes::from([
            (keys::NET_SHIELD, Variant::from(0_u32)),
            (keys::MODERATE_NAT, Variant::from(false)),
            (keys::VPN_ACCELERATOR, Variant::from(true)),
            (keys::PORT_FORWARDING, Variant::from(false)),
        ]),
    )
    .await;
    connect_and_wait(&r.t).await;
    disconnect_and_wait(&r.t).await;

    // The defaults.
    set_settings(
        &r.t,
        Changes::from([(keys::NET_SHIELD, Variant::from(2_u32))]),
    )
    .await;
    connect_and_wait(&r.t).await;
    disconnect_and_wait(&r.t).await;

    assert_eq!(
        certificate_features(&fake).await,
        [
            Some(json!({
                "NetShieldLevel":1,
                "SplitTCP":false,
                "RandomNAT":false,
                "PortForwarding":true
            })),
            None,
            Some(json!({"NetShieldLevel":2})),
        ]
    );

    // On the free plan, whatever is saved.
    let free = FakeProton::start(free_plan()).await;
    let r = logged_in(&free, None, |_| {}).await;
    set_settings(
        &r.t,
        Changes::from([
            (keys::NET_SHIELD, Variant::from(1_u32)),
            (keys::MODERATE_NAT, Variant::from(true)),
            (keys::VPN_ACCELERATOR, Variant::from(false)),
            (keys::PORT_FORWARDING, Variant::from(true)),
        ]),
    )
    .await;
    connect_and_wait(&r.t).await;
    assert_eq!(certificate_features(&free).await, [None]);
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_features_get_a_new_certificate() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, None, |_| {}).await;
    connect_and_wait(&r.t).await;
    disconnect_and_wait(&r.t).await;

    // The same features: the certificate is kept.
    connect_and_wait(&r.t).await;
    disconnect_and_wait(&r.t).await;
    assert_eq!(requests_to(&fake, "POST", CERTIFICATE).await.len(), 1);

    set_settings(
        &r.t,
        Changes::from([(keys::NET_SHIELD, Variant::from(1_u32))]),
    )
    .await;
    connect_and_wait(&r.t).await;
    assert_eq!(
        certificate_features(&fake).await,
        [
            Some(json!({"NetShieldLevel":2})),
            Some(json!({"NetShieldLevel":1}))
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn live_setting_change_sends_features_without_reconnect() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    set_settings(
        &r.t,
        Changes::from([(keys::NET_SHIELD, Variant::from(1_u32))]),
    )
    .await;
    connect_and_wait(&r.t).await;
    wait_until::<Dict>(&r.t.proxy, "Connection", |c| {
        number(c, keys::NET_SHIELD) == Some(1)
    })
    .await;

    let pending =
        r.t.proxy
            .set_settings(Changes::from([(keys::NET_SHIELD, Variant::from(2_u32))]))
            .await
            .unwrap();
    assert!(pending.is_empty(), "{pending:?}");
    wait_for("a features-set with NetShield 2", async || {
        features_sets(&agent)
            .last()
            .is_some_and(|set| set["netshield-level"] == 2)
    })
    .await;
    wait_until::<Dict>(&r.t.proxy, "Connection", |c| {
        number(c, keys::NET_SHIELD) == Some(2)
    })
    .await;
    assert_eq!(
        features_sets(&agent)
            .iter()
            .map(|set| set["netshield-level"].clone())
            .collect::<Vec<_>>(),
        [json!(1), json!(2)]
    );
    assert_eq!(agent.sessions().len(), 1);
    assert_eq!(r.tunnel.ups(), 1);
    assert_eq!(r.tunnel.downs_started(), 0);
    assert_eq!(requests_to(&fake, "POST", CERTIFICATE).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn custom_dns_turns_netshield_off() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    set_settings(
        &r.t,
        Changes::from([
            (keys::NET_SHIELD, Variant::from(2_u32)),
            (keys::CUSTOM_DNS, Variant::from(vec!["1.1.1.1".to_string()])),
        ]),
    )
    .await;
    connect_and_wait(&r.t).await;

    wait_for("the features", async || !features_sets(&agent).is_empty()).await;
    assert_eq!(features_sets(&agent)[0]["netshield-level"], 0);
    assert_eq!(certificate_features(&fake).await, [None]);
}

#[tokio::test(flavor = "multi_thread")]
async fn port_forwarding_reports_the_port() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |config| {
        config.agent.mapping_interval = Duration::from_secs(1);
    })
    .await;
    set_settings(
        &r.t,
        Changes::from([(keys::PORT_FORWARDING, Variant::from(true))]),
    )
    .await;
    connect_and_wait(&r.t).await;

    wait_until::<Dict>(&r.t.proxy, "Connection", |c| {
        number(c, keys::FORWARDED_PORT) == Some(51234)
    })
    .await;
    let first = agent.nat_pmp_requests().len();
    assert!(first >= 1);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let requests = agent.nat_pmp_requests();
    assert!(requests.len() >= first + 2, "{} requests", requests.len());
    // A TCP mapping of 60 s.
    for request in &requests {
        assert_eq!(request, &[0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 60]);
    }

    agent.set_forwarded_port(51235);
    wait_until::<Dict>(&r.t.proxy, "Connection", |c| {
        number(c, keys::FORWARDED_PORT) == Some(51235)
    })
    .await;
    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn port_forwarding_off_stops_mapping() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |config| {
        config.agent.mapping_interval = Duration::from_secs(1);
    })
    .await;
    set_settings(
        &r.t,
        Changes::from([(keys::PORT_FORWARDING, Variant::from(true))]),
    )
    .await;
    connect_and_wait(&r.t).await;
    wait_until::<Dict>(&r.t.proxy, "Connection", |c| {
        c.contains_key(keys::FORWARDED_PORT)
    })
    .await;

    set_settings(
        &r.t,
        Changes::from([(keys::PORT_FORWARDING, Variant::from(false))]),
    )
    .await;
    wait_until::<Dict>(&r.t.proxy, "Connection", |c| {
        !c.contains_key(keys::FORWARDED_PORT)
    })
    .await;
    wait_for("a features-set without port forwarding", async || {
        features_sets(&agent)
            .last()
            .is_some_and(|set| set["port-forwarding"] == false)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let stopped = agent.nat_pmp_requests().len();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(agent.nat_pmp_requests().len(), stopped);
    assert_eq!(r.tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_reason_renews_certificate() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;
    let mut changes = property_changes(&r.t.proxy).await;
    let first = requests_to(&fake, "POST", CERTIFICATE).await.len();
    assert_eq!(first, 1);

    // The old certificate came in an earlier second than T, the new one
    // in T or later.
    let started = unix_now();
    while unix_now() == started {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let before = unix_now();
    agent.set_jail(Some(Jail {
        code: 86101,
        is_final: false,
        certificates_before: Some(before),
    }));
    agent.drop_sessions();

    wait_for_within(
        "a new certificate and an agent session with it",
        Duration::from_secs(3),
        async || {
            let renewed = requests_to(&fake, "POST", CERTIFICATE).await.len() == first + 1;
            let session = agent
                .sessions()
                .iter()
                .any(|s| s.not_before >= before && !s.jailed);
            let connection = r.t.proxy.connection().await.unwrap();
            renewed
                && session
                && text(&connection, keys::AGENT_STATE).as_deref() == Some(agent_state::CONNECTED)
        },
    )
    .await;
    let sessions = agent.sessions();
    assert!(
        sessions.iter().any(|s| s.jailed && s.not_before < before),
        "{sessions:?}"
    );
    let states = agent_states(&mut changes).await;
    assert!(
        states.ends_with(&[agent_state::JAILED.into(), agent_state::CONNECTED.into()]),
        "{states:?}"
    );
    assert_eq!(r.tunnel.ups(), 1);
    assert_eq!(r.tunnel.downs_started(), 0);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn max_sessions_takes_the_tunnel_down() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig {
        jail: Some(Jail {
            code: 86112,
            is_final: false,
            certificates_before: None,
        }),
        ..FakeAgentConfig::default()
    })
    .await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    // The agent refuses at once: `connected` may be over before a wait for
    // it could see it.
    assert_eq!(r.t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");

    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    let (code, _) = r.t.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::MAX_SESSIONS);
    assert_eq!(r.tunnel.downs(), 1);
    assert_eq!(r.tunnel.up_now(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_final_reason_ends_disconnected() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;

    agent.set_jail(Some(Jail {
        code: 86121,
        is_final: true,
        certificates_before: None,
    }));
    agent.drop_sessions();
    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (
            last_error::AGENT.to_string(),
            "jailed by the fake agent, code 86121".to_string()
        )
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(r.tunnel.ups_started(), 1);
    assert_eq!(r.tunnel.downs(), 1);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_drop_is_retried() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;

    agent.drop_sessions();
    wait_for_within("a new agent session", Duration::from_secs(2), async || {
        agent.sessions().len() == 2
    })
    .await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;
    assert_eq!(r.tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn adopted_tunnel_gets_an_agent() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let session = fake_session(&fake).await;
    let keys = VpnKeys::from_ed25519_seed(session.vpn_key_seed.clone());
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(TunnelHandle {
            certificate_expires: Some(unix_now() + 18 * 3600),
            endpoint: Some(Ipv4Addr::new(198, 18, 77, 2)),
            ..FakeTunnel::handle("Velia CH#1", "wireguard", Some("velia0"))
        }),
        ..Knobs::default()
    });
    // The renewal at take-over is slow: until it ends, no certificate.
    fake.set_delay(CERTIFICATE, Some(Duration::from_secs(2)));
    let t = TestDaemon::new(&fake)
        .store(MemoryStore::with_session(&session))
        .tunnel(tunnel.clone())
        .agent(&agent)
        .start()
        .await;
    let mut changes = property_changes(&t.proxy).await;

    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    let connection = t.proxy.connection().await.unwrap();
    assert_eq!(
        text(&connection, keys::AGENT_STATE).as_deref(),
        Some(agent_state::CONNECTING)
    );
    assert!(t.daemon.certificate_changes().borrow().is_none());
    assert!(agent.sessions().is_empty());

    wait_until_within::<Dict>(&t.proxy, "Connection", Duration::from_secs(8), |c| {
        text(c, keys::AGENT_STATE).as_deref() == Some(agent_state::CONNECTED)
    })
    .await;
    let sessions = agent.sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].client_key, public_key(&keys));
    let states = agent_states(&mut changes).await;
    assert!(
        !states.contains(&agent_state::UNREACHABLE.to_string()),
        "{states:?}"
    );
    assert_eq!(tunnel.ups_started(), 0);
    assert_eq!(tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_garbage_keeps_tunnel() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;
    let mut changes = property_changes(&r.t.proxy).await;

    // A length far over 64 KiB: the session is dropped and made again.
    agent.send_raw(u32::MAX.to_be_bytes().to_vec());
    wait_for_within("a new agent session", Duration::from_secs(2), async || {
        agent.sessions().len() == 2
    })
    .await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;

    // Frames that are not JSON: skipped, the session goes on.
    agent.send_raw(frame(b"{\"status\": not json"));
    agent.send_raw(frame(b"[]"));
    let started = Instant::now();
    assert_eq!(r.t.proxy.version().await.unwrap(), velia_daemon::VERSION);
    assert!(started.elapsed() < Duration::from_secs(1));

    // `connected` first when NetShield's level came after the subscription.
    let states = agent_states(&mut changes).await;
    let states = since_change(&states, agent_state::CONNECTED);
    assert_eq!(
        states,
        [agent_state::UNREACHABLE, agent_state::CONNECTED],
        "{states:?}"
    );
    // Longer than a retry after a drop: no third session.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(agent.sessions().len(), 2);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(r.tunnel.downs_started(), 0);
    assert_eq!(r.tunnel.up_now(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_tunnel_that_stays_up_is_not_hammered() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig {
        jail: Some(Jail {
            code: 86112,
            is_final: false,
            certificates_before: None,
        }),
        ..FakeAgentConfig::default()
    })
    .await;
    // NetworkManager never takes the tunnel down.
    let tunnel = FakeTunnel::new(Knobs {
        down_failures: usize::MAX,
        ..Knobs::default()
    });
    let t = TestDaemon::new(&fake)
        .tunnel(tunnel.clone())
        .agent(&agent)
        .start()
        .await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    connect_and_wait(&t).await;

    wait_for("a teardown that failed", async || {
        tunnel.downs_started() >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(3500)).await;
    // The agent is reached again after 1 s, then 2 s: at most 4 sessions,
    // where a loop would make hundreds.
    let sessions = agent.sessions().len();
    assert!((2..=4).contains(&sessions), "{sessions} agent sessions");
    assert!(
        tunnel.downs_started() <= 4,
        "{} downs",
        tunnel.downs_started()
    );
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    let (code, _) = t.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::NETWORK_MANAGER);
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_problem_renews_then_takes_the_tunnel_down() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;

    // Every new session is jailed, whatever its certificate.
    agent.set_jail(Some(Jail {
        code: 86102,
        is_final: false,
        certificates_before: None,
    }));
    agent.drop_sessions();
    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    // The first jail got a new certificate and a new session; the same code
    // again within 60 s took the tunnel down.
    assert_eq!(requests_to(&fake, "POST", CERTIFICATE).await.len(), 2);
    let sessions = agent.sessions();
    assert_eq!(
        sessions.iter().map(|s| s.jailed).collect::<Vec<_>>(),
        [false, true, true]
    );
    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (
            last_error::AGENT.to_string(),
            "jailed by the fake agent, code 86102".to_string()
        )
    );
    assert_eq!(r.tunnel.ups(), 1);
    assert_eq!(r.tunnel.downs(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_error_keeps_tunnel_and_answers_stats() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;

    // A `NetShieldStats` call waits for the agent, which answers an error.
    agent.hold_replies(true);
    let proxy = r.t.proxy.clone();
    let call = tokio::spawn(async move { proxy.net_shield_stats().await });
    wait_for("the question for the counters", async || {
        requests(&agent).contains(&json!({"status-get":{"features-statistics":true}}))
    })
    .await;
    let description = format!("no\u{1b}[31m fingerprint\n{}", "x".repeat(1000));
    let error = json!({"error":{"code":86203,"description":description}});
    let started = Instant::now();
    agent.send_raw(frame(error.to_string().as_bytes()));
    let answer = call.await.unwrap();
    assert!(
        matches!(answer, Err(DaemonError::InvalidState(_))),
        "{answer:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(2));

    // The agent's text, without control characters, at most 512 of them.
    let (code, message) =
        wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| e.0 == last_error::AGENT).await;
    assert_eq!(code, last_error::AGENT);
    assert!(message.starts_with("no[31m fingerprint"), "{message}");
    assert!(!message.chars().any(char::is_control), "{message:?}");
    assert_eq!(message.chars().count(), 512);

    // Without a description: the code, and the tunnel stays.
    let error = json!({"error":{"code":86204,"description":" "}});
    agent.send_raw(frame(error.to_string().as_bytes()));
    wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| {
        e == &(
            last_error::AGENT.to_string(),
            "the local agent answered with error 86204".to_string(),
        )
    })
    .await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(
        text(&connection, keys::AGENT_STATE).as_deref(),
        Some(agent_state::CONNECTED)
    );
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(agent.sessions().len(), 1);
    assert_eq!(r.tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_state_and_reason_keep_tunnel() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;
    let mut changes = property_changes(&r.t.proxy).await;

    // A state this version does not know: ignored.
    agent.send_raw(frame(br#"{"status":{"state":"soft-jailed"}}"#));
    // A code this version does not know, not final: jailed until the next
    // status.
    agent.send_raw(frame(
        br#"{"status":{"state":"hard-jailed","reason":{"code":86199,"final":false,"description":"new"}}}"#,
    ));
    wait_for_agent_state(&r.t, agent_state::JAILED).await;
    agent.send_raw(frame(br#"{"status":{"state":"connected"}}"#));
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;

    let states = agent_states(&mut changes).await;
    assert_eq!(
        since_change(&states, agent_state::CONNECTED),
        [agent_state::JAILED, agent_state::CONNECTED],
        "{states:?}"
    );
    assert_eq!(agent.sessions().len(), 1);
    assert_eq!(requests_to(&fake, "POST", CERTIFICATE).await.len(), 1);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(r.tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_not_yet_valid_is_retried() {
    let fake = FakeProton::start(without_two_factor()).await;
    // A server clock 2 s ahead: the certificate is not valid yet when it
    // comes.
    fake.set_certificate_start(Duration::from_secs(2));
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    let mut changes = property_changes(&r.t.proxy).await;
    connect_and_wait(&r.t).await;

    wait_until_within::<Dict>(&r.t.proxy, "Connection", Duration::from_secs(8), |c| {
        text(c, keys::AGENT_STATE).as_deref() == Some(agent_state::CONNECTED)
    })
    .await;
    let states = agent_states(&mut changes).await;
    assert_eq!(
        states,
        [
            agent_state::CONNECTING,
            agent_state::UNREACHABLE,
            agent_state::CONNECTED
        ],
        "{states:?}"
    );
    // The certificate is never shown before it is valid.
    assert_eq!(agent.sessions().len(), 1);
    assert_eq!(requests_to(&fake, "POST", CERTIFICATE).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_unreachable_does_not_block_connected() {
    let fake = FakeProton::start(without_two_factor()).await;
    // No agent: the default configuration points at a closed port.
    let r = logged_in(&fake, None, |_| {}).await;
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::UNREACHABLE).await;
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(r.tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn netshield_stats_method() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(FakeAgentConfig::default()).await;
    let r = logged_in(&fake, Some(&agent), |_| {}).await;
    assert!(matches!(
        r.t.proxy.net_shield_stats().await,
        Err(DaemonError::InvalidState(_))
    ));
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::CONNECTED).await;

    let stats = r.t.proxy.net_shield_stats().await.unwrap();
    assert_eq!(
        stats,
        HashMap::from([
            (keys::MALWARE.to_string(), 3),
            (keys::ADS.to_string(), 7),
            (keys::TRACKERS.to_string(), 5),
        ])
    );
    assert!(
        requests(&agent).contains(&json!({"status-get":{"features-statistics":true}})),
        "{:?}",
        requests(&agent)
    );

    // Without an agent.
    let other = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&other, None, |_| {}).await;
    connect_and_wait(&r.t).await;
    wait_for_agent_state(&r.t, agent_state::UNREACHABLE).await;
    assert!(matches!(
        r.t.proxy.net_shield_stats().await,
        Err(DaemonError::InvalidState(_))
    ));
}
