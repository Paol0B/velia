//! "Cambia server" on the free plan: the choice, the
//! waits and the limit, the state in `change-server.json`, and what a failed
//! change or a paid plan does, against the fake Proton API, a fake tunnel
//! and a fake probe on a private bus.

mod common;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use velia_api::keys::VpnKeys;
use velia_daemon::Clock;
use velia_dbus::{DaemonError, connection_state, keys, session_state};
use velia_net::NetError;
use velia_testkit::{FakeConfig, FakeProton, FakeServer};
use zbus::{OwnedVariant, Variant};

type Dict = HashMap<String, OwnedVariant>;
type Changes = HashMap<&'static str, Variant<'static>>;

/// A server of the fake on the endpoint every server shares.
fn server(name: &str, country: &str, tier: u8, score: f64) -> FakeServer {
    FakeServer {
        name: name.into(),
        exit_country: country.into(),
        tier,
        features: 0,
        score,
        entry_ip: Ipv4Addr::new(198, 18, 88, 2),
        x25519_public_key: VpnKeys::generate().x25519_public(),
    }
}

/// Limits `(2, 5, 20)` and two free servers, `CH#1` the fastest.
fn config(max_tier: u8, servers: Vec<FakeServer>) -> FakeConfig {
    FakeConfig {
        totp: None,
        max_tier,
        servers,
        change_server_limits: (2, 5, 20),
        ..FakeConfig::default()
    }
}

fn free_servers() -> Vec<FakeServer> {
    vec![server("CH#1", "CH", 0, 0.1), server("CH#2", "CH", 0, 0.5)]
}

struct Running {
    t: TestDaemon,
    tunnel: Arc<FakeTunnel>,
    clock: Arc<ManualClock>,
}

async fn start(fake: &FakeProton) -> Running {
    start_with(fake, |builder| builder, MemoryStore::new()).await
}

async fn start_with(
    fake: &FakeProton,
    change: impl FnOnce(TestDaemonBuilder) -> TestDaemonBuilder,
    store: Arc<MemoryStore>,
) -> Running {
    let tunnel = FakeTunnel::new(Knobs::default());
    let clock = ManualClock::new();
    let t = change(
        TestDaemon::new(fake)
            .store(store)
            .tunnel(tunnel.clone())
            .clock(clock.clone())
            .probe(FakeProbe::new(true)),
    )
    .start()
    .await;
    Running { t, tunnel, clock }
}

async fn log_in(t: &TestDaemon) {
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
}

async fn wait_for_connection_state(t: &TestDaemon, expected: &str) {
    wait_until::<String>(&t.proxy, "ConnectionState", |state| state == expected).await;
}

/// Logs in and connects to the fastest server.
async fn connected(fake: &FakeProton) -> Running {
    let r = start(fake).await;
    log_in(&r.t).await;
    connect_fastest(&r.t).await;
    r
}

async fn connect_fastest(t: &TestDaemon) -> String {
    let server = t.proxy.connect(Changes::new()).await.unwrap();
    wait_for_connection_state(t, connection_state::CONNECTED).await;
    server
}

fn text(dict: &Dict, key: &str) -> String {
    let value = dict
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {dict:?}"));
    String::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

async fn current_server(t: &TestDaemon) -> String {
    text(&t.proxy.connection().await.unwrap(), keys::SERVER)
}

fn unix_now(clock: &ManualClock) -> u64 {
    u64::try_from(clock.unix_now()).unwrap()
}

/// `ChangeServerAt`, once the change shows.
async fn change_server_at(t: &TestDaemon) -> u64 {
    wait_until::<u64>(&t.proxy, "ChangeServerAt", |at| *at != 0).await
}

/// A change, then `connected` with the change counted.
async fn change_and_settle(r: &Running) -> (String, u64) {
    let chosen = r.t.proxy.change_server().await.unwrap();
    wait_for_connection_state(&r.t, connection_state::CONNECTED).await;
    (chosen, change_server_at(&r.t).await)
}

fn state_file(t: &TestDaemon) -> std::path::PathBuf {
    t.daemon.config.cache_dir.join("change-server.json")
}

fn attempts_in_file(t: &TestDaemon) -> u64 {
    let text = std::fs::read_to_string(state_file(t)).expect("change-server.json");
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    value["attempts"].as_u64().unwrap()
}

fn activation_failed() -> NetError {
    NetError::ActivationFailed { reason: 1 }
}

#[tokio::test(flavor = "multi_thread")]
async fn change_server_picks_another_free_server() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let r = connected(&fake).await;
    assert_eq!(current_server(&r.t).await, "CH#1");

    let (chosen, _) = change_and_settle(&r).await;
    assert_eq!(chosen, "CH#2");
    assert_eq!(current_server(&r.t).await, "CH#2");
    assert_eq!(r.tunnel.ups(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn change_server_too_soon_is_invalid_state() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let r = connected(&fake).await;
    let before = unix_now(&r.clock);
    let (_, at) = change_and_settle(&r).await;
    assert!(at >= before + 5 && at <= before + 8, "{at} from {before}");

    let error = r.t.proxy.change_server().await.unwrap_err();
    let DaemonError::InvalidState(message) = &error else {
        panic!("{error:?}");
    };
    assert!(message.contains("change server available in "), "{message}");
    assert_eq!(current_server(&r.t).await, "CH#2");
}

#[tokio::test(flavor = "multi_thread")]
async fn limit_reached_uses_long_delay() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let r = connected(&fake).await;
    change_and_settle(&r).await;
    assert_eq!(attempts_in_file(&r.t), 1);

    r.clock.advance(Duration::from_secs(6));
    let before = unix_now(&r.clock);
    let chosen = r.t.proxy.change_server().await.unwrap();
    assert_eq!(chosen, "CH#1");
    wait_for_connection_state(&r.t, connection_state::CONNECTED).await;
    let at = wait_until::<u64>(&r.t.proxy, "ChangeServerAt", |at| *at >= before + 20).await;
    assert!(at <= before + 23, "{at} from {before}");
    assert_eq!(attempts_in_file(&r.t), 2);

    r.clock.advance(Duration::from_secs(21));
    let before = unix_now(&r.clock);
    r.t.proxy.change_server().await.unwrap();
    wait_for_connection_state(&r.t, connection_state::CONNECTED).await;
    // The counter starts again from 1: the short delay.
    let at = wait_until::<u64>(&r.t.proxy, "ChangeServerAt", |at| {
        *at >= before + 5 && *at < before + 15
    })
    .await;
    assert!(at <= before + 8, "{at} from {before}");
    assert_eq!(attempts_in_file(&r.t), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn paid_plan_cannot_change_server() {
    let servers = vec![
        server("CH#1", "CH", 0, 0.1),
        server("CH#2", "CH", 2, 0.5),
        server("CH#3", "CH", 0, 0.7),
    ];
    let fake = FakeProton::start(config(2, servers)).await;
    let r = connected(&fake).await;

    let error = r.t.proxy.change_server().await.unwrap_err();
    assert!(matches!(error, DaemonError::InvalidState(_)), "{error:?}");
    assert_eq!(r.t.proxy.change_server_at().await.unwrap(), 0);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert!(!state_file(&r.t).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnected_cannot_change_server() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let r = start(&fake).await;
    log_in(&r.t).await;

    let error = r.t.proxy.change_server().await.unwrap_err();
    assert!(matches!(error, DaemonError::InvalidState(_)), "{error:?}");
    assert_eq!(r.t.proxy.change_server_at().await.unwrap(), 0);
    assert_eq!(r.tunnel.ups_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn change_server_state_survives_restart() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let first = connected(&fake).await;
    let (_, at) = change_and_settle(&first).await;
    let cache_dir = first.t.daemon.config.cache_dir.clone();

    let session = fake_session(&fake).await;
    let second = start_with(
        &fake,
        |builder| builder.config(|c| c.cache_dir = cache_dir.clone()),
        MemoryStore::with_session(&session),
    )
    .await;
    wait_for_session_state(&second.t.proxy, session_state::LOGGED_IN).await;
    let shown = wait_until::<u64>(&second.t.proxy, "ChangeServerAt", |at| *at != 0).await;
    assert_eq!(shown, at);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_resets_change_server() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let r = connected(&fake).await;
    change_and_settle(&r).await;
    assert!(state_file(&r.t).exists());

    r.t.proxy.logout().await.unwrap();
    wait_until::<u64>(&r.t.proxy, "ChangeServerAt", |at| *at == 0).await;
    wait_for("the file is deleted", async || !state_file(&r.t).exists()).await;

    log_in(&r.t).await;
    assert_eq!(r.t.proxy.change_server_at().await.unwrap(), 0);
    assert!(!state_file(&r.t).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn change_server_honours_exclusions() {
    let servers = vec![
        server("CH#1", "CH", 0, 0.1),
        server("CH#2", "CH", 0, 0.5),
        server("NL-FREE#1", "NL", 0, 0.9),
    ];
    let fake = FakeProton::start(config(0, servers)).await;
    let r = connected(&fake).await;
    assert_eq!(current_server(&r.t).await, "CH#1");
    let pending =
        r.t.proxy
            .set_settings(Changes::from([(
                keys::EXCLUDED_LOCATIONS,
                Variant::from(vec!["CH"]),
            )]))
            .await
            .unwrap();
    assert!(pending.is_empty(), "{pending:?}");

    let (chosen, _) = change_and_settle(&r).await;
    assert_eq!(chosen, "NL-FREE#1");
    assert_eq!(current_server(&r.t).await, "NL-FREE#1");
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_change_does_not_count() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let r = connected(&fake).await;
    let (_, at) = change_and_settle(&r).await;
    assert_eq!(attempts_in_file(&r.t), 1);
    r.clock.advance(Duration::from_secs(6));
    r.tunnel.fail_next_ups(1, activation_failed);

    let chosen = r.t.proxy.change_server().await.unwrap();
    assert_eq!(chosen, "CH#1");
    // The first attempt fails, the reconnection brings up the fastest
    // server with the request the connection kept.
    wait_until_within::<String>(
        &r.t.proxy,
        "ConnectionState",
        Duration::from_secs(10),
        |state| state == connection_state::CONNECTED,
    )
    .await;
    wait_for("the tunnel is up again", async || r.tunnel.ups() == 3).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(attempts_in_file(&r.t), 1);
    assert_eq!(r.t.proxy.change_server_at().await.unwrap(), at);

    // Not counted, and not pending: another change is allowed at once.
    r.t.proxy.change_server().await.unwrap();
    wait_for_connection_state(&r.t, connection_state::CONNECTED).await;
    wait_until::<u64>(&r.t.proxy, "ChangeServerAt", |shown| *shown > at).await;
    assert_eq!(attempts_in_file(&r.t), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn change_waits_for_the_one_not_counted() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let r = connected(&fake).await;
    change_and_settle(&r).await;
    r.clock.advance(Duration::from_secs(6));

    // The count of the second change waits: a call sent as soon as
    // `connected` shows is refused, and so the limit cannot be skipped.
    let held = r.t.daemon.lock_cache_for_tests().await;
    r.t.proxy.change_server().await.unwrap();
    wait_for_connection_state(&r.t, connection_state::CONNECTED).await;
    let error = r.t.proxy.change_server().await.unwrap_err();
    assert!(matches!(error, DaemonError::InvalidState(_)), "{error:?}");
    drop(held);

    // The limit of 2 is reached: the long wait applies.
    let before = unix_now(&r.clock);
    let at = wait_until::<u64>(&r.t.proxy, "ChangeServerAt", |at| *at >= before + 19).await;
    assert!(at <= before + 23, "{at} from {before}");
    assert_eq!(attempts_in_file(&r.t), 2);
    let error = r.t.proxy.change_server().await.unwrap_err();
    let DaemonError::InvalidState(message) = &error else {
        panic!("{error:?}");
    };
    assert!(message.contains("available in "), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn all_other_servers_excluded_is_no_server() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let r = connected(&fake).await;
    r.t.proxy
        .set_settings(Changes::from([(
            keys::EXCLUDED_LOCATIONS,
            Variant::from(vec!["CH"]),
        )]))
        .await
        .unwrap();

    let error = r.t.proxy.change_server().await.unwrap_err();
    assert!(matches!(error, DaemonError::NoServer(_)), "{error:?}");
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    // Nothing is pending: once the exclusion is lifted, a change works.
    r.t.proxy
        .set_settings(Changes::from([(
            keys::EXCLUDED_LOCATIONS,
            Variant::from(Vec::<&str>::new()),
        )]))
        .await
        .unwrap();
    assert_eq!(r.t.proxy.change_server().await.unwrap(), "CH#2");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_plan_is_refused() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let session = fake_session(&fake).await;
    // The plan arrives late, while the tunnel of the last run is taken over.
    fake.set_delay("/vpn/v2", Some(Duration::from_secs(4)));
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(FakeTunnel::handle(
            "Velia CH#1",
            "wireguard",
            Some("velia0"),
        )),
        ..Knobs::default()
    });
    let t = TestDaemon::new(&fake)
        .store(MemoryStore::with_session(&session))
        .tunnel(tunnel)
        .probe(FakeProbe::new(true))
        .start()
        .await;
    wait_for_connection_state(&t, connection_state::CONNECTED).await;
    assert_eq!(t.proxy.max_tier().await.unwrap(), -1);

    let error = t.proxy.change_server().await.unwrap_err();
    let DaemonError::InvalidState(message) = &error else {
        panic!("{error:?}");
    };
    assert!(message.contains("plan is not known yet"), "{message}");
    assert_eq!(t.proxy.change_server_at().await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn change_server_at_follows_the_limits() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    // No client configuration yet: the defaults, 90 s.
    fake.set_failure("/vpn/v2/clientconfig", Some(500));
    let r = start_with(
        &fake,
        |builder| builder.config(|c| c.intervals.retry_first = Duration::from_millis(200)),
        MemoryStore::new(),
    )
    .await;
    log_in(&r.t).await;
    connect_fastest(&r.t).await;
    let before = unix_now(&r.clock);
    let (_, at) = change_and_settle(&r).await;
    assert!(at >= before + 90, "{at} from {before}");

    // The limits arrive: the short delay is 5 s, and the property follows.
    fake.set_failure("/vpn/v2/clientconfig", None);
    let at = wait_until::<u64>(&r.t.proxy, "ChangeServerAt", |at| *at < before + 20).await;
    assert!(at >= before + 5, "{at} from {before}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_last_attempt_in_the_future_is_capped() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("cache");
    std::fs::create_dir_all(&cache_dir).unwrap();
    // A clock set back, or an edited file.
    std::fs::write(
        cache_dir.join("change-server.json"),
        r#"{"attempts":1,"last_attempt":4102444800}"#,
    )
    .unwrap();
    let r = start_with(
        &fake,
        |builder| builder.config(|c| c.cache_dir = cache_dir.clone()),
        MemoryStore::new(),
    )
    .await;
    let before = unix_now(&r.clock);
    log_in(&r.t).await;

    let at = change_server_at(&r.t).await;
    assert!(at <= before + 10, "{at} from {before}");
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_after_change_keeps_working() {
    let fake = FakeProton::start(config(0, free_servers())).await;
    let r = connected(&fake).await;
    change_and_settle(&r).await;
    assert_eq!(r.tunnel.ups(), 2);

    r.tunnel.drop_tunnel();
    wait_for_within(
        "the tunnel is brought up again",
        Duration::from_secs(10),
        async || r.tunnel.ups() == 3,
    )
    .await;
    wait_for_connection_state(&r.t, connection_state::CONNECTED).await;
    // The request kept is the fastest server, which the free plan allows.
    assert_eq!(current_server(&r.t).await, "CH#1");
}
