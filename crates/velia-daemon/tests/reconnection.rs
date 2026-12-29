//! The reconnection: after a lost tunnel, after a resume
//! or a network change that finds the tunnel dead, and on `Reconnect`; its
//! waits, its stop conditions, and the take-over cases a reconnection
//! meets, against the fake Proton API, a fake tunnel, a fake probe and fake
//! system events on a private bus. A real suspend is tried in the VM.

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::fake_events::FakeEvents;
use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use futures_util::StreamExt;
use velia_api::keys::VpnKeys;
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_daemon::Config;
use velia_dbus::{Daemon1Proxy, DaemonError, connection_state, keys, last_error, session_state};
use velia_net::events::SystemEvent;
use velia_net::{NetError, TunnelHandle, TunnelProfile};
use velia_testkit::{FakeAgent, FakeAgentConfig, FakeConfig, FakeProton, FakeServer, Jail};
use zbus::{OwnedVariant, Variant};

type Dict = HashMap<String, OwnedVariant>;
type Target = HashMap<&'static str, Variant<'static>>;

const CERTIFICATE: &str = "/vpn/v1/certificate";

fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

/// Certificates the daemon never takes from its cache: within 5 minutes of
/// their expiry from the start, so every connection asks the API.
fn short_certificates() -> FakeConfig {
    FakeConfig {
        certificate_lifetime: Duration::from_secs(240),
        ..without_two_factor()
    }
}

/// A free server of the fake with one physical server at `198.18.77.<host>`.
fn server(name: &str, score: f64, host: u8) -> FakeServer {
    FakeServer {
        name: name.into(),
        exit_country: "CH".into(),
        tier: 0,
        features: 0,
        score,
        entry_ip: Ipv4Addr::new(198, 18, 77, host),
        x25519_public_key: VpnKeys::generate().x25519_public(),
    }
}

/// `CH#1`, the fastest, `CH#2` and `CH#3`.
fn three_servers() -> FakeConfig {
    FakeConfig {
        servers: vec![
            server("CH#1", 0.1, 2),
            server("CH#2", 0.5, 3),
            server("CH#3", 0.9, 4),
        ],
        ..without_two_factor()
    }
}

/// A daemon logged in to a fake, with its fakes.
struct Running {
    t: TestDaemon,
    tunnel: Arc<FakeTunnel>,
    probe: Arc<FakeProbe>,
    events: Arc<FakeEvents>,
}

#[derive(Default)]
struct Options<'a> {
    knobs: Knobs,
    agent: Option<&'a FakeAgent>,
    config: Option<fn(&mut Config)>,
}

async fn logged_in(fake: &FakeProton, options: Options<'_>) -> Running {
    let tunnel = FakeTunnel::new(options.knobs);
    let probe = FakeProbe::new(true);
    let events = FakeEvents::new();
    let mut builder = TestDaemon::new(fake)
        .tunnel(tunnel.clone())
        .probe(probe.clone())
        .events(events.clone());
    if let Some(agent) = options.agent {
        builder = builder.agent(agent);
    }
    if let Some(config) = options.config {
        builder = builder.config(config);
    }
    let t = builder.start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    events.subscribed().await;
    Running {
        t,
        tunnel,
        probe,
        events,
    }
}

fn fastest() -> Target {
    Target::new()
}

fn to_server(name: &'static str) -> Target {
    Target::from([(keys::SERVER, Variant::from(name))])
}

async fn wait_for_connection_state(proxy: &Daemon1Proxy<'_>, expected: &str) {
    wait_until::<String>(proxy, "ConnectionState", |state| state == expected).await;
}

async fn connect_and_wait(t: &TestDaemon, target: Target) -> String {
    let server = t.proxy.connect(target).await.unwrap();
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    server
}

async fn disconnect_and_wait(t: &TestDaemon) {
    t.proxy.disconnect().await.unwrap();
    wait_for_connection_state(&t.proxy, connection_state::DISCONNECTED).await;
}

/// Every value `ConnectionState` takes from now on, in order.
async fn record_connection_states(proxy: &Daemon1Proxy<'_>) -> Arc<Mutex<Vec<String>>> {
    let mut changes = zbus::fdo::PropertiesProxy::builder(proxy.inner().connection())
        .destination(DAEMON_BUS_NAME)
        .path(DAEMON_OBJECT_PATH)
        .build()
        .await
        .unwrap()
        .receive_properties_changed()
        .await
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Some(signal) = changes.next().await {
            let args = signal.args().unwrap();
            if let Some(state) = args.changed_properties().get("ConnectionState") {
                let state = state.downcast_ref::<&str>().unwrap().to_string();
                sink.lock().unwrap().push(state);
            }
        }
    });
    seen
}

fn text(dict: &Dict, key: &str) -> String {
    let value = dict
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {dict:?}"));
    String::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

fn time(dict: &Dict, key: &str) -> u64 {
    let value = dict
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {dict:?}"));
    u64::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not t: {e}"))
}

fn attempt(dict: &Dict) -> Option<u32> {
    dict.get(keys::ATTEMPT)
        .map(|value| u32::try_from(value.clone()).unwrap_or_else(|e| panic!("Attempt: {e}")))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `Connection` once its `Attempt` is `failed`.
async fn wait_for_attempt(t: &TestDaemon, failed: u32) -> Dict {
    wait_until_within::<Dict>(
        &t.proxy,
        "Connection",
        Duration::from_secs(10),
        |connection| attempt(connection) == Some(failed),
    )
    .await
}

/// The server of every profile given to `up`, in order.
fn servers_brought_up(tunnel: &FakeTunnel) -> Vec<String> {
    tunnel
        .profiles()
        .iter()
        .map(|profile| match profile {
            TunnelProfile::WireGuard(p) => p.server_name.clone(),
            TunnelProfile::Stealth(p) => p.server_name.clone(),
        })
        .collect()
}

/// The `up` and `down` events of `tunnel`, in order.
fn ups_and_downs(tunnel: &FakeTunnel) -> Vec<String> {
    tunnel
        .events()
        .into_iter()
        .filter(|e| e.starts_with("up ") || e.starts_with("down "))
        .collect()
}

/// The path of an `up <protocol> <path>` or `down <path>` event.
fn path_of(event: &str) -> &str {
    event.rsplit(' ').next().unwrap()
}

/// No `up` starts for `quiet`, and the daemon stays `disconnected`.
async fn stays_disconnected(r: &Running, quiet: Duration) {
    let ups = r.tunnel.ups_started();
    tokio::time::sleep(quiet).await;
    assert_eq!(r.tunnel.ups_started(), ups);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert!(r.t.proxy.connection().await.unwrap().is_empty());
}

fn activation_failed() -> NetError {
    NetError::ActivationFailed { reason: 1 }
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_tunnel_reconnects() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    let states = record_connection_states(&r.t.proxy).await;

    r.tunnel.drop_tunnel();

    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    let seen = states.lock().unwrap().clone();
    assert_eq!(
        seen,
        [connection_state::RECONNECTING, connection_state::CONNECTED],
        "{seen:?}"
    );
    // A tunnel that went down without a Disconnect.
    assert_eq!(
        r.t.proxy.last_error().await.unwrap().0,
        last_error::TUNNEL_LOST
    );
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::SERVER), "CH#1");
    assert!(!connection.contains_key(keys::ATTEMPT), "{connection:?}");
    assert!(
        !connection.contains_key(keys::NEXT_ATTEMPT),
        "{connection:?}"
    );
    assert_eq!(r.tunnel.up_now(), 1);
    // NetworkManager is asked first, so that no second tunnel comes up.
    let events = r.tunnel.events();
    let second = events
        .iter()
        .rposition(|e| e.starts_with("up "))
        .unwrap_or_else(|| panic!("{events:?}"));
    assert!(
        events[..second].contains(&"find_existing".to_string()),
        "{events:?}"
    );

    // A new Connect after a Disconnect clears the error.
    disconnect_and_wait(&r.t).await;
    connect_and_wait(&r.t, fastest()).await;
    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_waits_grow() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    r.tunnel.fail_next_ups(4, activation_failed);

    r.tunnel.drop_tunnel();

    let connection = wait_for_attempt(&r.t, 2).await;
    let next = time(&connection, keys::NEXT_ATTEMPT);
    let now = unix_now();
    assert!((now + 1..=now + 3).contains(&next), "{next} at {now}");
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::RECONNECTING
    );
    wait_for_within("five ups", Duration::from_secs(10), async || {
        r.tunnel.ups_started() == 5
    })
    .await;
    let started = r.tunnel.ups_started_at();
    for (i, expected) in [1.0, 2.0, 4.0].into_iter().enumerate() {
        let gap = started[i + 2].duration_since(started[i + 1]).as_secs_f64();
        assert!(
            (expected * 0.85..=expected * 1.15).contains(&gap),
            "wait {i}: {gap} s, not about {expected} s"
        );
    }
    let connection = wait_for_attempt(&r.t, 4).await;
    assert!(time(&connection, keys::NEXT_ATTEMPT) >= unix_now() + 5);
    disconnect_and_wait(&r.t).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn network_up_retries_at_once() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    r.tunnel.fail_next_ups(3, activation_failed);
    r.tunnel.drop_tunnel();
    // Three tries failed: the next waits about 4 s.
    wait_for_attempt(&r.t, 3).await;
    assert_eq!(r.tunnel.ups_started(), 4);

    // A subscription starts with the network as it is: up again is no news.
    r.events.send(SystemEvent::NetworkUp);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(r.tunnel.ups_started(), 4);

    r.events.send(SystemEvent::NetworkDown);
    let sent = Instant::now();
    r.events.send(SystemEvent::NetworkUp);

    wait_for("an up at once", async || r.tunnel.ups_started() == 5).await;
    assert!(
        sent.elapsed() < Duration::from_millis(500),
        "{:?}",
        sent.elapsed()
    );
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(r.tunnel.up_now(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_stops_reconnection() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    r.tunnel.fail_next_ups(100, activation_failed);
    r.tunnel.drop_tunnel();
    wait_for_attempt(&r.t, 1).await;

    r.t.proxy.disconnect().await.unwrap();

    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    stays_disconnected(&r, Duration::from_secs(3)).await;
    assert_eq!(r.tunnel.up_now(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_stops_reconnection() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    r.tunnel.fail_next_ups(100, activation_failed);
    r.tunnel.drop_tunnel();
    wait_for_attempt(&r.t, 1).await;

    r.t.proxy.logout().await.unwrap();

    assert_eq!(
        r.t.proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    stays_disconnected(&r, Duration::from_secs(3)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn session_expired_stops_reconnection() {
    let fake = FakeProton::start(short_certificates()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    // The refresh of the session is refused: the next request ends it.
    fake.expire_access_token();
    fake.set_failure("/auth/refresh", Some(422));

    r.tunnel.drop_tunnel();

    let (code, _) = wait_until::<(String, String)>(&r.t.proxy, "LastError", |(code, _)| {
        code == last_error::SESSION_EXPIRED
    })
    .await;
    assert_eq!(code, last_error::SESSION_EXPIRED);
    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    assert_eq!(
        r.t.proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
    stays_disconnected(&r, Duration::from_secs(5)).await;
    assert_eq!(r.tunnel.ups_started(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn client_rejected_stops_reconnection() {
    let fake = FakeProton::start(short_certificates()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    r.tunnel.fail_next_ups(1, activation_failed);
    r.tunnel.drop_tunnel();
    wait_for_attempt(&r.t, 1).await;

    // Proton refuses this version of the client from now on.
    fake.set_failure_code(CERTIFICATE, 422, 5003);

    let (_, message) = wait_until_within::<(String, String)>(
        &r.t.proxy,
        "LastError",
        Duration::from_secs(10),
        |(code, _)| code == last_error::ACCOUNT,
    )
    .await;
    assert!(message.contains("5003"), "{message}");
    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    stays_disconnected(&r, Duration::from_secs(3)).await;
    assert_eq!(r.tunnel.ups_started(), 2);
}

async fn fake_agent(jail: Option<Jail>) -> FakeAgent {
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    FakeAgent::start(
        local,
        local,
        FakeAgentConfig {
            jail,
            ..FakeAgentConfig::default()
        },
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn max_sessions_does_not_reconnect() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(Some(Jail {
        code: 86112,
        is_final: false,
        certificates_before: None,
    }))
    .await;
    let r = logged_in(
        &fake,
        Options {
            agent: Some(&agent),
            ..Options::default()
        },
    )
    .await;
    r.t.proxy.connect(fastest()).await.unwrap();

    let (code, _) = wait_until::<(String, String)>(&r.t.proxy, "LastError", |(code, _)| {
        code == last_error::MAX_SESSIONS
    })
    .await;
    assert_eq!(code, last_error::MAX_SESSIONS);
    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    stays_disconnected(&r, Duration::from_secs(5)).await;
    assert_eq!(r.tunnel.ups_started(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_final_reason_does_not_reconnect() {
    let fake = FakeProton::start(without_two_factor()).await;
    let agent = fake_agent(Some(Jail {
        code: 86121,
        is_final: true,
        certificates_before: None,
    }))
    .await;
    let r = logged_in(
        &fake,
        Options {
            agent: Some(&agent),
            ..Options::default()
        },
    )
    .await;
    r.t.proxy.connect(fastest()).await.unwrap();

    let (code, _) = wait_until::<(String, String)>(&r.t.proxy, "LastError", |(code, _)| {
        code == last_error::AGENT
    })
    .await;
    assert_eq!(code, last_error::AGENT);
    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    stays_disconnected(&r, Duration::from_secs(5)).await;
    assert_eq!(r.tunnel.ups_started(), 1);
}

/// After a resume the tunnel carries no traffic. It goes
/// down, and the reconnection brings up WireGuard again, never Stealth.
#[tokio::test(flavor = "multi_thread")]
async fn resume_with_dead_tunnel_reconnects() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    // Each probe reads its answer once its 500 ms are over.
    r.probe.set_delay(Duration::from_millis(500));
    connect_and_wait(&r.t, fastest()).await;
    let first = path_of(&ups_and_downs(&r.tunnel)[0]).to_string();

    r.probe.set_passes(false);
    r.events.send(SystemEvent::Resumed);
    wait_for_connection_state(&r.t.proxy, connection_state::RECONNECTING).await;
    r.probe.set_passes(true);

    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    let events = ups_and_downs(&r.tunnel);
    assert_eq!(events[1], format!("down {first}"), "{events:?}");
    assert!(events[2].starts_with("up wireguard "), "{events:?}");
    assert_eq!(events.len(), 3, "{events:?}");
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::PROTOCOL), "wireguard");
    assert_eq!(
        r.t.proxy.last_error().await.unwrap().0,
        last_error::TUNNEL_LOST
    );
    assert_eq!(r.tunnel.up_now(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_with_live_tunnel_stays() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    let states = record_connection_states(&r.t.proxy).await;
    let finds = r.tunnel.finds();

    r.events.send(SystemEvent::Resumed);

    // The health check: NetworkManager lists the tunnel, the probe passes.
    wait_for("the health check", async || {
        r.probe.calls() == 2 && r.tunnel.finds() > finds
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(r.tunnel.downs_started(), 0);
    assert_eq!(r.tunnel.ups_started(), 1);
    assert!(states.lock().unwrap().is_empty());
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn network_change_with_failing_probe_reconnects() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    r.probe.set_delay(Duration::from_millis(500));
    connect_and_wait(&r.t, fastest()).await;

    r.probe.set_passes(false);
    r.events.send(SystemEvent::NetworkChanged);
    wait_for_connection_state(&r.t.proxy, connection_state::RECONNECTING).await;
    r.probe.set_passes(true);

    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    let events = ups_and_downs(&r.tunnel);
    assert!(events[2].starts_with("up wireguard "), "{events:?}");
    assert_eq!(r.tunnel.downs(), 1);
    assert_eq!(r.tunnel.up_now(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn network_change_with_passing_probe_stays() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    let states = record_connection_states(&r.t.proxy).await;

    r.events.send(SystemEvent::NetworkChanged);

    wait_for("the health check", async || r.probe.calls() == 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(r.tunnel.downs_started(), 0);
    assert_eq!(r.tunnel.ups_started(), 1);
    assert!(states.lock().unwrap().is_empty());
}

/// The health check after a change of the network finds the tunnel no
/// longer listed by NetworkManager, although it never went down: the
/// daemon reconnects.
#[tokio::test(flavor = "multi_thread")]
async fn network_change_with_the_tunnel_gone_reconnects() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    let states = record_connection_states(&r.t.proxy).await;

    r.tunnel.hide_from_listing();
    r.events.send(SystemEvent::NetworkChanged);

    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (
            last_error::TUNNEL_LOST.to_string(),
            "NetworkManager no longer lists the tunnel after a change of the network".to_string()
        )
    );
    let seen = states.lock().unwrap().clone();
    assert_eq!(
        seen,
        [connection_state::RECONNECTING, connection_state::CONNECTED],
        "{seen:?}"
    );
    // The probe was not needed: the listing decided.
    assert_eq!(r.probe.calls(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_method() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    let first = path_of(&ups_and_downs(&r.tunnel)[0]).to_string();

    r.t.proxy.reconnect().await.unwrap();
    // The reply comes once the state left `connected`.
    assert_ne!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );

    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    let events = ups_and_downs(&r.tunnel);
    assert_eq!(events[1], format!("down {first}"), "{events:?}");
    assert_eq!(r.tunnel.up_now(), 1);
    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );

    // From `reconnecting`: an attempt at once.
    r.tunnel.fail_next_ups(3, activation_failed);
    r.tunnel.drop_tunnel();
    wait_for_attempt(&r.t, 3).await;
    let ups = r.tunnel.ups_started();
    let asked = Instant::now();
    r.t.proxy.reconnect().await.unwrap();
    wait_for("an up at once", async || r.tunnel.ups_started() == ups + 1).await;
    assert!(asked.elapsed() < Duration::from_millis(500));
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;

    disconnect_and_wait(&r.t).await;
    match r.t.proxy.reconnect().await {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("expected InvalidState, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_to_uses_the_chosen_server() {
    let fake = FakeProton::start(three_servers()).await;
    let r = logged_in(&fake, Options::default()).await;
    assert_eq!(connect_and_wait(&r.t, fastest()).await, "CH#1");

    // The first attempt goes to the chosen server, without a new choice.
    let first =
        r.t.daemon
            .reconnect_to_for_tests(HashMap::new(), Some("CH#2".to_string()))
            .await
            .unwrap();
    assert_eq!(first.await, Ok(true));
    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(servers_brought_up(&r.tunnel), ["CH#1", "CH#2"]);
    assert_eq!(
        text(&r.t.proxy.connection().await.unwrap(), keys::SERVER),
        "CH#2"
    );

    // The request kept is still the fastest server.
    r.tunnel.drop_tunnel();
    wait_for("a third up", async || r.tunnel.ups() == 3).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(servers_brought_up(&r.tunnel), ["CH#1", "CH#2", "CH#1"]);

    // A first attempt that fails: the reconnection goes on with the
    // request kept.
    r.tunnel.fail_next_ups(1, activation_failed);
    let first =
        r.t.daemon
            .reconnect_to_for_tests(HashMap::new(), Some("CH#3".to_string()))
            .await
            .unwrap();
    assert_eq!(first.await, Ok(false));
    wait_for_within("a fourth up", Duration::from_secs(5), async || {
        r.tunnel.ups() == 4
    })
    .await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(
        servers_brought_up(&r.tunnel),
        ["CH#1", "CH#2", "CH#1", "CH#3", "CH#1"]
    );
}

/// A change of server is counted only when its first attempt brought
/// up the chosen server: a tunnel found running and taken over instead
/// does not count.
#[tokio::test(flavor = "multi_thread")]
async fn first_attempt_counts_only_the_chosen_server() {
    let fake = FakeProton::start(three_servers()).await;
    let r = logged_in(&fake, Options::default()).await;
    assert_eq!(connect_and_wait(&r.t, fastest()).await, "CH#1");
    // NetworkManager does not answer the `up` of the first attempt in time:
    // the daemon is unsure, and asks it first next time.
    r.tunnel.fail_next_ups(1, || NetError::Timeout);
    r.tunnel.drop_tunnel();
    wait_for_attempt(&r.t, 1).await;

    // Meanwhile a Velia tunnel to CH#3 runs, which the daemon did not bring
    // up.
    r.tunnel.bring_up_unknown(FakeTunnel::handle(
        "Velia CH#3",
        "wireguard",
        Some("velia0"),
    ));
    let first =
        r.t.daemon
            .reconnect_to_for_tests(HashMap::new(), Some("CH#2".to_string()))
            .await
            .unwrap();

    assert_eq!(first.await, Ok(false));
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(
        text(&r.t.proxy.connection().await.unwrap(), keys::SERVER),
        "CH#3"
    );
    assert!(
        !servers_brought_up(&r.tunnel).contains(&"CH#2".to_string()),
        "{:?}",
        servers_brought_up(&r.tunnel)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_keeps_a_server_target() {
    let fake = FakeProton::start(three_servers()).await;
    let r = logged_in(&fake, Options::default()).await;
    assert_eq!(connect_and_wait(&r.t, to_server("CH#2")).await, "CH#2");

    r.tunnel.drop_tunnel();

    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(servers_brought_up(&r.tunnel), ["CH#2", "CH#2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_reselects_the_fastest() {
    let fake = FakeProton::start(FakeConfig {
        servers: vec![server("CH#1", 0.1, 2), server("CH#2", 0.5, 3)],
        ..without_two_factor()
    })
    .await;
    let r = logged_in(
        &fake,
        Options {
            config: Some(|config| config.intervals.loads = Duration::from_millis(100)),
            ..Options::default()
        },
    )
    .await;
    assert_eq!(connect_and_wait(&r.t, fastest()).await, "CH#1");

    fake.set_server_status("CH#1", 0);
    let loads = requests_to(&fake, "GET", "/vpn/v1/loads").await.len();
    wait_for("two more reads of the loads", async || {
        requests_to(&fake, "GET", "/vpn/v1/loads").await.len() >= loads + 2
    })
    .await;
    r.tunnel.drop_tunnel();

    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(servers_brought_up(&r.tunnel), ["CH#1", "CH#2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_while_reconnecting_is_invalid_state() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    r.tunnel.fail_next_ups(100, activation_failed);
    r.tunnel.drop_tunnel();
    wait_for_attempt(&r.t, 1).await;

    match r.t.proxy.connect(fastest()).await {
        Err(DaemonError::InvalidState(message)) => {
            assert!(message.contains("reconnecting"), "{message}");
        }
        other => panic!("expected InvalidState, got {other:?}"),
    }
    disconnect_and_wait(&r.t).await;
}

/// `Reconnect` uses the profile as it is saved now, and once it is
/// deleted, the profile as the connection used it.
#[tokio::test(flavor = "multi_thread")]
async fn reconnect_follows_the_saved_profile() {
    let fake = FakeProton::start(three_servers()).await;
    let r = logged_in(&fake, Options::default()).await;
    let profile = |server: &'static str| {
        HashMap::from([
            (keys::NAME, Variant::from("Office")),
            (
                keys::TARGET,
                Variant::from(HashMap::from([(keys::SERVER, Variant::from(server))])),
            ),
        ])
    };
    let id = r.t.proxy.save_profile(profile("CH#2")).await.unwrap();
    let with_profile = Target::from([(keys::PROFILE, Variant::from(id.clone()))]);
    assert_eq!(connect_and_wait(&r.t, with_profile).await, "CH#2");

    // Edited while connected: the reconnection goes where it says now.
    let mut edited = profile("CH#3");
    edited.insert(keys::ID, Variant::from(id.as_str()));
    r.t.proxy.save_profile(edited).await.unwrap();
    r.t.proxy.reconnect().await.unwrap();
    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::SERVER), "CH#3");
    assert_eq!(text(&connection, keys::PROFILE), id);

    // Deleted while connected: where the connection went, not the fastest.
    r.t.proxy.delete_profile(&id).await.unwrap();
    r.t.proxy.reconnect().await.unwrap();
    wait_for("a third up", async || r.tunnel.ups() == 3).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(servers_brought_up(&r.tunnel), ["CH#2", "CH#3", "CH#3"]);
}

/// A target the plan does not include never will by waiting: the
/// reconnection stops at once, with the reason, instead of trying every
/// 256 s.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_outside_the_plan_stops_the_reconnection() {
    let mut config = three_servers();
    config.max_tier = 1;
    config.servers.push(FakeServer {
        tier: 2,
        ..server("CH#9", 0.2, 9)
    });
    let fake = FakeProton::start(config).await;
    let r = logged_in(&fake, Options::default()).await;
    let profile = |server: &'static str| {
        HashMap::from([
            (keys::NAME, Variant::from("Office")),
            (
                keys::TARGET,
                Variant::from(HashMap::from([(keys::SERVER, Variant::from(server))])),
            ),
        ])
    };
    let id = r.t.proxy.save_profile(profile("CH#2")).await.unwrap();
    let with_profile = Target::from([(keys::PROFILE, Variant::from(id.clone()))]);
    assert_eq!(connect_and_wait(&r.t, with_profile).await, "CH#2");

    // Now it asks for a server of a higher plan.
    let mut edited = profile("CH#9");
    edited.insert(keys::ID, Variant::from(id.as_str()));
    r.t.proxy.save_profile(edited).await.unwrap();
    r.t.proxy.reconnect().await.unwrap();

    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    let (code, message) = r.t.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::NO_SERVER);
    assert!(message.contains("not included in your plan"), "{message}");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(r.tunnel.ups_started(), 1);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
}

/// NetworkManager brings the tunnel up after
/// the time limit of `up`. The daemon asks again once, 30 s later.
#[tokio::test(flavor = "multi_thread")]
async fn late_activation_after_timeout_is_taken_over() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            knobs: Knobs {
                fail_with: Some(|| NetError::Timeout),
                up_anyway: true,
                ..Knobs::default()
            },
            ..Options::default()
        },
    )
    .await;
    r.t.proxy.connect(fastest()).await.unwrap();
    let error = wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(error.0, last_error::NETWORK_MANAGER);
    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    let failed_at = Instant::now();

    wait_until_within::<String>(
        &r.t.proxy,
        "ConnectionState",
        Duration::from_secs(40),
        |state| state == connection_state::CONNECTED,
    )
    .await;
    assert!(failed_at.elapsed() >= Duration::from_secs(25));
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::SERVER), "CH#1");
    assert_eq!(
        r.t.proxy.last_error().await.unwrap().0,
        last_error::NETWORK_MANAGER
    );
    assert_eq!(r.tunnel.ups_started(), 1);
    assert_eq!(r.tunnel.up_now(), 1);
    // Probed before it counts as connected.
    assert_eq!(r.probe.calls(), 1);
}

/// NetworkManager gone at the take-over
/// leaves the daemon unsure, and the next `Connect` asks again.
#[tokio::test(flavor = "multi_thread")]
async fn take_over_with_networkmanager_missing_stays_unsure() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(FakeTunnel::handle(
            "Velia CH#1",
            "wireguard",
            Some("velia0"),
        )),
        ..Knobs::default()
    });
    tunnel.fail_next_finds(5, || NetError::NetworkManagerMissing);
    let t = TestDaemon::new(&fake).tunnel(tunnel.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    wait_for_within(
        "the take-over gives up",
        Duration::from_secs(15),
        async || tunnel.finds() == 5,
    )
    .await;

    // Asked again: the running tunnel is taken over, none comes up.
    t.proxy.connect(fastest()).await.unwrap();
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    assert_eq!(tunnel.ups_started(), 0);
    assert_eq!(tunnel.up_now(), 1);
    assert_eq!(
        t.proxy.last_error().await.unwrap().0,
        last_error::NETWORK_MANAGER
    );
}

/// L186: a `Disconnect` while a `Connect` asks NetworkManager, the daemon
/// being unsure, ends with the unknown tunnel down.
#[tokio::test(flavor = "multi_thread")]
async fn cancelled_connect_while_unsure() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            knobs: Knobs {
                up_delay: Duration::from_millis(300),
                find_delay: Duration::from_millis(300),
                fail_with: Some(|| NetError::Timeout),
                up_anyway: true,
                ..Knobs::default()
            },
            ..Options::default()
        },
    )
    .await;
    r.t.proxy.connect(fastest()).await.unwrap();
    let error = wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(error.0, last_error::NETWORK_MANAGER);
    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    assert_eq!(r.tunnel.up_now(), 1);

    // Unsure: this Connect asks NetworkManager first, and is cancelled.
    let finds = r.tunnel.finds();
    r.t.proxy.connect(fastest()).await.unwrap();
    wait_for("the Connect asks NetworkManager", async || {
        r.tunnel.finds() > finds
    })
    .await;
    r.t.proxy.disconnect().await.unwrap();

    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert_eq!(r.tunnel.up_now(), 0);
    assert_eq!(r.tunnel.ups_started(), 1);
    stays_disconnected(&r, Duration::from_millis(500)).await;
}

/// L188: a `Disconnect` that waits for the take-over at start, which ends
/// reconnecting, stops the reconnection instead of replying at once.
#[tokio::test(flavor = "multi_thread")]
async fn wait_sees_a_later_epoch() {
    let fake = FakeProton::start(without_two_factor()).await;
    let session = fake_session(&fake).await;
    let store = MemoryStore::with_session(&session);
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(FakeTunnel::handle(
            "Velia CH#1",
            "wireguard",
            Some("velia0"),
        )),
        ..Knobs::default()
    });
    let probe = FakeProbe::new(true);
    // The probe of the take-over fails, after 500 ms.
    probe.set_delay(Duration::from_millis(500));
    probe.fail_next(1);
    let t = TestDaemon::new(&fake)
        .store(store)
        .tunnel(tunnel.clone())
        .probe(probe.clone())
        .start()
        .await;
    wait_for("the probe of the take-over", async || probe.calls() == 1).await;

    t.proxy.disconnect().await.unwrap();

    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert_eq!(tunnel.ups_started(), 0);
    assert_eq!(tunnel.up_now(), 0);
}

/// L176: a `Logout` while a `Connect` brings the tunnel up.
#[tokio::test(flavor = "multi_thread")]
async fn logout_racing_connect() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            knobs: Knobs {
                up_delay: Duration::from_millis(300),
                ..Knobs::default()
            },
            ..Options::default()
        },
    )
    .await;

    r.t.proxy.connect(fastest()).await.unwrap();
    wait_for("the up has started", async || r.tunnel.ups_started() == 1).await;
    r.t.proxy.logout().await.unwrap();

    assert_eq!(
        r.t.proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert_eq!(r.tunnel.up_now(), 0);
    stays_disconnected(&r, Duration::from_secs(1)).await;
}

/// A tunnel taken over at start that carries no traffic is never
/// `connected`: it goes down, and the reconnection brings up another.
#[tokio::test(flavor = "multi_thread")]
async fn dead_tunnel_taken_over_at_start_reconnects() {
    let fake = FakeProton::start(without_two_factor()).await;
    let session = fake_session(&fake).await;
    let store = MemoryStore::with_session(&session);
    let preexisting = FakeTunnel::handle("Velia CH#1", "wireguard", Some("velia0"));
    let dead = preexisting.active_connection.as_str().to_string();
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(TunnelHandle {
            certificate_expires: Some(unix_now() + 3600),
            ..preexisting
        }),
        ..Knobs::default()
    });
    let probe = FakeProbe::new(true);
    probe.fail_next(1);
    let t = TestDaemon::new(&fake)
        .store(store)
        .tunnel(tunnel.clone())
        .probe(probe.clone())
        .start()
        .await;
    let states = record_connection_states(&t.proxy).await;

    wait_for("an up", async || tunnel.ups() == 1).await;
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    let events = ups_and_downs(&tunnel);
    assert_eq!(events[0], format!("down {dead}"), "{events:?}");
    assert!(events[1].starts_with("up wireguard "), "{events:?}");
    assert_eq!(tunnel.up_now(), 1);
    assert_eq!(
        t.proxy.last_error().await.unwrap().0,
        last_error::TUNNEL_LOST
    );
    let seen = states.lock().unwrap().clone();
    assert_eq!(
        seen.iter()
            .filter(|s| *s == connection_state::CONNECTED)
            .count(),
        1,
        "{seen:?}"
    );
}

/// An unknown tunnel that NetworkManager lists while the daemon is
/// unsure is probed; one that carries no traffic is taken down, and the
/// connection brings up its own.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_tunnel_without_traffic_is_replaced() {
    let fake = FakeProton::start(without_two_factor()).await;
    let preexisting = FakeTunnel::handle("Velia CH#1", "wireguard", Some("velia0"));
    let unknown = preexisting.active_connection.as_str().to_string();
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(preexisting),
        // The take-over gives up: the daemon is unsure.
        find_failures: 5,
        ..Knobs::default()
    });
    let probe = FakeProbe::new(true);
    let t = TestDaemon::new(&fake)
        .tunnel(tunnel.clone())
        .probe(probe.clone())
        .start()
        .await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    wait_for_within(
        "the take-over gives up",
        Duration::from_secs(15),
        async || tunnel.finds() == 5,
    )
    .await;

    probe.fail_next(1);
    connect_and_wait(&t, fastest()).await;

    let events = ups_and_downs(&tunnel);
    assert_eq!(events[0], format!("down {unknown}"), "{events:?}");
    assert!(events[1].starts_with("up wireguard "), "{events:?}");
    assert_eq!(tunnel.up_now(), 1);
    assert_eq!(
        t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
}

/// The session ends by itself, from a request in the background, while the
/// reconnection waits and NetworkManager cannot be asked: the reconnection
/// stops, and does not ask NetworkManager again and again.
#[tokio::test(flavor = "multi_thread")]
async fn session_end_while_network_manager_fails_stops() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            // The loads are read often: the next read finds the session
            // expired.
            config: Some(|config| config.intervals.loads = Duration::from_millis(200)),
            ..Options::default()
        },
    )
    .await;
    connect_and_wait(&r.t, fastest()).await;
    let states = record_connection_states(&r.t.proxy).await;
    r.tunnel.fail_next_finds(usize::MAX, || {
        NetError::DBus("NetworkManager does not answer".into())
    });
    r.tunnel.drop_tunnel();
    wait_for_attempt(&r.t, 1).await;

    fake.expire_access_token();
    fake.set_failure("/auth/refresh", Some(422));

    wait_for_session_state(&r.t.proxy, session_state::LOGGED_OUT).await;
    wait_for_connection_state(&r.t.proxy, connection_state::DISCONNECTED).await;
    let finds = r.tunnel.finds();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(r.tunnel.finds(), finds);
    assert_eq!(
        r.t.proxy.last_error().await.unwrap().0,
        last_error::SESSION_EXPIRED
    );
    let seen = states.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|s| s == connection_state::CONNECTED),
        "{seen:?}"
    );
}

/// The tunnel taken over at start carries no traffic, its `down` fails,
/// and there is no session: the reconnection stops at once, and the next
/// `Disconnect` takes the tunnel down.
#[tokio::test(flavor = "multi_thread")]
async fn dead_tunnel_at_start_without_session_stops() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(FakeTunnel::handle(
            "Velia CH#1",
            "wireguard",
            Some("velia0"),
        )),
        down_failures: 1,
        ..Knobs::default()
    });
    let probe = FakeProbe::new(true);
    probe.fail_next(1);
    let t = TestDaemon::new(&fake)
        .tunnel(tunnel.clone())
        .probe(probe.clone())
        .start()
        .await;

    wait_for("the down of the dead tunnel", async || {
        tunnel.downs_started() >= 1
    })
    .await;
    wait_for_connection_state(&t.proxy, connection_state::DISCONNECTED).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(tunnel.downs_started(), 1);
    assert_eq!(tunnel.ups_started(), 0);
    assert_eq!(tunnel.up_now(), 1);

    // Still known dead: the next command takes it down.
    t.proxy.disconnect().await.unwrap();
    assert_eq!(tunnel.up_now(), 0);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
}

/// A `Disconnect` that stops a reconnection before its
/// attempt swept the inactive profile of a lost Stealth tunnel sweeps it.
#[tokio::test(flavor = "multi_thread")]
async fn disconnect_while_reconnecting_sweeps_stealth_leftovers() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    let stealth = Target::from([(keys::PROTOCOL, Variant::from("stealth"))]);
    connect_and_wait(&r.t, stealth).await;
    // The first attempt cannot ask NetworkManager, and sweeps nothing.
    r.tunnel.fail_next_finds(1, || {
        NetError::DBus("NetworkManager does not answer".into())
    });
    r.tunnel.drop_tunnel();
    wait_for_attempt(&r.t, 1).await;
    assert_eq!(r.tunnel.inactive_profiles(), 1);

    r.t.proxy.disconnect().await.unwrap();

    assert_eq!(r.tunnel.inactive_profiles(), 0);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
}

/// After a resume the network is not back yet, and the probe fails: the
/// daemon waits for the network, probes again, and keeps the tunnel.
#[tokio::test(flavor = "multi_thread")]
async fn resume_waits_for_the_network_before_replacing() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;
    let states = record_connection_states(&r.t.proxy).await;

    r.events.send(SystemEvent::NetworkDown);
    r.probe.set_passes(false);
    r.events.send(SystemEvent::Resumed);
    wait_for("the probe after the resume", async || r.probe.calls() >= 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    r.probe.set_passes(true);
    r.events.send(SystemEvent::NetworkUp);
    wait_for("the probe once the network is back", async || {
        r.probe.calls() >= 4
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(states.lock().unwrap().is_empty());
    assert_eq!(r.tunnel.downs_started(), 0);
    assert_eq!(r.tunnel.ups_started(), 1);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
}

/// While the network is down, a reconnection with Smart does not try
/// Stealth when WireGuard carries no traffic: the attempt fails and waits.
#[tokio::test(flavor = "multi_thread")]
async fn no_stealth_while_the_network_is_down() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, fastest()).await;

    r.events.send(SystemEvent::NetworkDown);
    r.probe.set_passes(false);
    r.tunnel.drop_tunnel();

    let (code, _) = wait_until::<(String, String)>(&r.t.proxy, "LastError", |(code, _)| {
        code == last_error::NETWORK
    })
    .await;
    assert_eq!(code, last_error::NETWORK);
    wait_for_attempt(&r.t, 1).await;
    assert!(
        !r.tunnel
            .events()
            .iter()
            .any(|e| e.starts_with("up stealth ")),
        "{:?}",
        r.tunnel.events()
    );

    // The network is back: an attempt at once, which carries traffic.
    r.probe.set_passes(true);
    r.events.send(SystemEvent::NetworkUp);
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::PROTOCOL), "wireguard");
    assert!(
        !r.tunnel
            .events()
            .iter()
            .any(|e| e.starts_with("up stealth "))
    );
}
