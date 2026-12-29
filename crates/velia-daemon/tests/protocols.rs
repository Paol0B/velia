//! The protocols of a connection, WireGuard, Stealth and Smart, its targets
//! (country, city, server, random, feature and profile), the excluded
//! locations, the custom DNS and "connect and go", against the fake Proton
//! API, a fake tunnel, a fake probe and a fake launcher on a private bus.
//! NetworkManager and the `protun` plugin are tested in the VM.

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use futures_util::StreamExt;
use serde_json::{Value, json};
use velia_api::keys::VpnKeys;
use velia_core::profiles::ConnectAndGo;
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_dbus::{Daemon1Proxy, DaemonError, connection_state, keys, last_error, session_state};
use velia_net::{NetError, TunnelProfile};
use velia_testkit::{FakeAgent, FakeAgentConfig, FakeConfig, FakeProton, FakeServer};
use zbus::{OwnedVariant, Variant};

type Dict = HashMap<String, OwnedVariant>;
type Target = HashMap<&'static str, Variant<'static>>;

fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

/// A server of the fake with one physical server at `198.18.77.<host>`.
fn server(name: &str, country: &str, features: u32, score: f64, host: u8) -> FakeServer {
    FakeServer {
        name: name.into(),
        exit_country: country.into(),
        tier: 0,
        features,
        score,
        entry_ip: Ipv4Addr::new(198, 18, 77, host),
        x25519_public_key: VpnKeys::generate().x25519_public(),
    }
}

/// A raw logical server that exits in Switzerland, at `entry_ip`; `extra`
/// replaces its fields.
fn logical(name: &str, entry_ip: &str, extra: Value) -> Value {
    let mut entry = json!({
        "ID": format!("raw-{name}"),
        "Name": name,
        "EntryCountry": "CH",
        "ExitCountry": "CH",
        "Tier": 0,
        "Status": 1,
        "Score": 1.0,
        "Servers": [{
            "EntryIP": entry_ip,
            "Domain": "raw.example.net",
            "Label": "",
            "X25519PublicKey": BASE64.encode(VpnKeys::generate().x25519_public()),
            "Status": 1,
        }],
    });
    for (key, value) in extra.as_object().unwrap() {
        entry[key] = value.clone();
    }
    entry
}

/// A daemon logged in to a fake, with its fakes.
struct Running {
    t: TestDaemon,
    tunnel: Arc<FakeTunnel>,
    probe: Arc<FakeProbe>,
    launcher: Arc<FakeLauncher>,
}

#[derive(Default)]
struct Options<'a> {
    knobs: Knobs,
    /// No `protun` plugin is installed.
    no_plugin: bool,
    agent: Option<&'a FakeAgent>,
}

async fn logged_in(fake: &FakeProton, options: Options<'_>) -> Running {
    let tunnel = FakeTunnel::new(options.knobs);
    let probe = FakeProbe::new(true);
    let launcher = FakeLauncher::new();
    let mut builder = TestDaemon::new(fake)
        .tunnel(tunnel.clone())
        .probe(probe.clone())
        .launcher(launcher.clone());
    if options.no_plugin {
        builder = builder.config(|config| {
            config.vpn_plugin_dirs = vec![config.config_dir.join("no-plugins")];
        });
    }
    if let Some(agent) = options.agent {
        builder = builder.agent(agent);
    }
    let t = builder.start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    Running {
        t,
        tunnel,
        probe,
        launcher,
    }
}

fn fastest() -> Target {
    Target::new()
}

fn target(pairs: Vec<(&'static str, Variant<'static>)>) -> Target {
    pairs.into_iter().collect()
}

fn with_protocol(protocol: &'static str) -> Target {
    target(vec![(keys::PROTOCOL, Variant::from(protocol))])
}

fn with_profile(id: &'static str) -> Target {
    target(vec![(keys::PROFILE, Variant::from(id))])
}

async fn set_settings(t: &TestDaemon, changes: Vec<(&'static str, Variant<'static>)>) {
    t.proxy
        .set_settings(changes.into_iter().collect())
        .await
        .unwrap();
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

/// `LastError` once its code is `code`; the connection is then over.
async fn wait_for_last_error(t: &TestDaemon, code: &str) -> String {
    let (_, message) =
        wait_until::<(String, String)>(&t.proxy, "LastError", |(c, _)| c == code).await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    message
}

fn text(dict: &Dict, key: &str) -> String {
    let value = dict
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {dict:?}"));
    String::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

fn flag(dict: &Dict, key: &str) -> bool {
    let value = dict
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {dict:?}"));
    bool::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not b: {e}"))
}

fn no_server(result: Result<String, DaemonError>) -> String {
    match result {
        Err(DaemonError::NoServer(message)) => message,
        other => panic!("expected NoServer, got {other:?}"),
    }
}

fn invalid_arguments(result: Result<String, DaemonError>) -> String {
    match result {
        Err(DaemonError::InvalidArguments(message)) => message,
        other => panic!("expected InvalidArguments, got {other:?}"),
    }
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

/// Every tunnel that came up went down again, after it came up, and none
/// is left.
fn every_up_was_taken_down(tunnel: &FakeTunnel) {
    let events = ups_and_downs(tunnel);
    for (i, event) in events.iter().enumerate() {
        if event.starts_with("up ") {
            let down = format!("down {}", path_of(event));
            assert!(events[i + 1..].contains(&down), "{events:?}");
        }
    }
    assert_eq!(tunnel.up_now(), 0, "{events:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn stealth_uses_tls_ports_only() {
    for tls_ports in [vec![443], vec![8443, 443]] {
        let fake = FakeProton::start(FakeConfig {
            wireguard_tls_ports: tls_ports.clone(),
            ..without_two_factor()
        })
        .await;
        let r = logged_in(&fake, Options::default()).await;

        assert_eq!(
            connect_and_wait(&r.t, with_protocol("stealth")).await,
            "CH#1"
        );

        let connection = r.t.proxy.connection().await.unwrap();
        assert_eq!(text(&connection, keys::PROTOCOL), "stealth");
        assert!(!flag(&connection, keys::SMART));
        let profiles = r.tunnel.profiles();
        assert_eq!(profiles.len(), 1, "{profiles:?}");
        let TunnelProfile::Stealth(profile) = &profiles[0] else {
            panic!("a Stealth profile, got {profiles:?}");
        };
        assert_eq!(profile.server_name, "CH#1");
        assert_eq!(profile.endpoint, Ipv4Addr::new(198, 18, 77, 2));
        assert_eq!(profile.ports.tls, tls_ports);
        assert!(profile.ports.udp.is_empty(), "{profile:?}");
        assert!(profile.ports.tcp.is_empty(), "{profile:?}");
        assert_eq!(profile.owner, "velia-tester");
        // NetworkManager activates a Stealth tunnel before it carries
        // traffic: `connected` waited for the probe.
        assert_eq!(r.probe.calls(), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stealth_without_plugin_is_not_supported() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            no_plugin: true,
            ..Options::default()
        },
    )
    .await;
    assert!(!r.t.proxy.stealth_available().await.unwrap());

    let not_supported = |result: Result<String, DaemonError>| match result {
        Err(DaemonError::NotSupported(message)) => {
            assert!(message.contains("protun"), "{message}");
        }
        other => panic!("expected NotSupported, got {other:?}"),
    };
    not_supported(r.t.proxy.connect(with_protocol("stealth")).await);
    // The profile `work-school` sets Stealth.
    not_supported(r.t.proxy.connect(with_profile("work-school")).await);
    set_settings(&r.t, vec![(keys::PROTOCOL, Variant::from("stealth"))]).await;
    not_supported(r.t.proxy.connect(fastest()).await);

    assert_eq!(r.tunnel.ups_started(), 0);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert!(
        requests_to(&fake, "POST", "/vpn/v1/certificate")
            .await
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_keeps_wireguard_when_probe_passes() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;

    assert_eq!(connect_and_wait(&r.t, fastest()).await, "CH#1");

    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::PROTOCOL), "wireguard");
    assert!(flag(&connection, keys::SMART));
    assert_eq!(r.tunnel.ups_started(), 1);
    let events = ups_and_downs(&r.tunnel);
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].starts_with("up wireguard "), "{events:?}");
    assert_eq!(r.probe.calls(), 1);
    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_falls_back_to_stealth() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    // WireGuard carries no traffic, Stealth does.
    r.probe.fail_next(1);

    assert_eq!(connect_and_wait(&r.t, fastest()).await, "CH#1");

    let events = ups_and_downs(&r.tunnel);
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(events[0].starts_with("up wireguard "), "{events:?}");
    assert_eq!(events[1], format!("down {}", path_of(&events[0])));
    assert!(events[2].starts_with("up stealth "), "{events:?}");
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::PROTOCOL), "stealth");
    assert!(flag(&connection, keys::SMART));
    assert_eq!(r.probe.calls(), 2);
    assert_eq!(r.tunnel.up_now(), 1);
    let profiles = r.tunnel.profiles();
    let TunnelProfile::Stealth(stealth) = &profiles[1] else {
        panic!("a Stealth profile second, got {profiles:?}");
    };
    assert_eq!(stealth.ports.tls, [443]);
    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_without_plugin_reports_vpn_blocked() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            no_plugin: true,
            ..Options::default()
        },
    )
    .await;
    r.probe.set_passes(false);

    assert_eq!(r.t.proxy.connect(fastest()).await.unwrap(), "CH#1");

    let message = wait_for_last_error(&r.t, last_error::VPN_BLOCKED).await;
    assert!(message.contains("Stealth"), "{message}");
    let events = ups_and_downs(&r.tunnel);
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events[0].starts_with("up wireguard "), "{events:?}");
    every_up_was_taken_down(&r.tunnel);
    assert_eq!(r.tunnel.ups_started(), 1);
    assert!(!r.t.proxy.stealth_available().await.unwrap());
    assert!(r.t.proxy.connection().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_does_not_hide_a_network_manager_failure() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    r.tunnel
        .fail_next_ups(1, || NetError::PermissionDenied("set by the test".into()));

    r.t.proxy.connect(fastest()).await.unwrap();

    // Stealth would meet the same NetworkManager.
    let message = wait_for_last_error(&r.t, last_error::NETWORK_MANAGER).await;
    assert!(message.contains("set by the test"), "{message}");
    assert_eq!(r.tunnel.ups_started(), 1);
    assert_eq!(r.probe.calls(), 0);

    // Only the next `up` failed.
    connect_and_wait(&r.t, fastest()).await;
    assert_eq!(ups_and_downs(&r.tunnel).len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn stealth_failure_leaves_no_profile() {
    // Smart: WireGuard carries no traffic, and Stealth does not come up.
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            knobs: Knobs {
                fail_protocol: Some(("stealth", || NetError::ActivationFailed { reason: 9 })),
                ..Knobs::default()
            },
            ..Options::default()
        },
    )
    .await;
    r.probe.set_passes(false);

    r.t.proxy.connect(fastest()).await.unwrap();

    wait_for_last_error(&r.t, last_error::STEALTH).await;
    assert_eq!(r.tunnel.ups_started(), 2);
    let events = ups_and_downs(&r.tunnel);
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events[0].starts_with("up wireguard "), "{events:?}");
    every_up_was_taken_down(&r.tunnel);
    // What a failed Stealth `up` could not delete goes too.
    let events = r.tunnel.events();
    assert_eq!(
        events.last().map(String::as_str),
        Some("sweep"),
        "{events:?}"
    );

    // Stealth comes up and carries no traffic.
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    r.probe.set_passes(false);

    r.t.proxy.connect(with_protocol("stealth")).await.unwrap();

    let message = wait_for_last_error(&r.t, last_error::STEALTH).await;
    assert!(message.contains("no traffic"), "{message}");
    let events = ups_and_downs(&r.tunnel);
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events[0].starts_with("up stealth "), "{events:?}");
    every_up_was_taken_down(&r.tunnel);
    assert!(r.t.proxy.connection().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_stealth_down_is_swept_and_disconnect_ends_it() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            knobs: Knobs {
                down_failures: 1,
                ..Knobs::default()
            },
            ..Options::default()
        },
    )
    .await;
    r.probe.set_passes(false);

    r.t.proxy.connect(with_protocol("stealth")).await.unwrap();

    wait_for_last_error(&r.t, last_error::STEALTH).await;
    let events = r.tunnel.events();
    let up = events
        .iter()
        .position(|e| e.starts_with("up stealth "))
        .unwrap_or_else(|| panic!("{events:?}"));
    assert!(
        events[up + 1..].contains(&"sweep".to_string()),
        "{events:?}"
    );
    // NetworkManager may still hold it: the daemon asks before anything else.
    assert_eq!(r.tunnel.up_now(), 1);

    disconnect_and_wait(&r.t).await;

    every_up_was_taken_down(&r.tunnel);
}

#[tokio::test(flavor = "multi_thread")]
async fn dead_tunnel_is_never_taken_over() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            knobs: Knobs {
                down_failures: 1,
                ..Knobs::default()
            },
            ..Options::default()
        },
    )
    .await;
    // Smart: WireGuard carries no traffic, and NetworkManager keeps it up.
    r.probe.set_passes(false);
    r.t.proxy.connect(fastest()).await.unwrap();
    wait_for_last_error(&r.t, last_error::NETWORK_MANAGER).await;
    assert_eq!(r.tunnel.up_now(), 1);
    let dead = ups_and_downs(&r.tunnel)[0].clone();
    assert!(dead.starts_with("up wireguard "), "{dead}");
    let dead = path_of(&dead).to_string();

    // The next connection takes it down and brings up a tunnel of its own,
    // probed again, instead of taking over the dead one.
    r.probe.set_passes(true);
    assert_eq!(connect_and_wait(&r.t, fastest()).await, "CH#1");

    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
    let events = r.tunnel.events();
    let down = events
        .iter()
        .position(|e| *e == format!("down {dead}"))
        .unwrap_or_else(|| panic!("{events:?}"));
    let fresh = events
        .iter()
        .position(|e| e.starts_with("up wireguard ") && path_of(e) != dead)
        .unwrap_or_else(|| panic!("{events:?}"));
    assert!(down < fresh, "{events:?}");
    assert!(
        events[down..fresh].contains(&"sweep".to_string()),
        "{events:?}"
    );
    assert_eq!(r.tunnel.up_now(), 1);
    assert_eq!(r.probe.calls(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_never_shows_the_dead_tunnel_connected() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            knobs: Knobs {
                down_failures: 2,
                ..Knobs::default()
            },
            ..Options::default()
        },
    )
    .await;
    let states = record_connection_states(&r.t.proxy).await;
    // Smart: WireGuard carries no traffic, and NetworkManager keeps it up.
    r.probe.set_passes(false);
    r.t.proxy.connect(fastest()).await.unwrap();
    wait_for_last_error(&r.t, last_error::NETWORK_MANAGER).await;
    let dead = path_of(&ups_and_downs(&r.tunnel)[0]).to_string();

    // Its `down` fails again: still no traffic, so never `connected`.
    match r.t.proxy.disconnect().await {
        Err(DaemonError::NetworkManager(message)) => {
            assert!(message.contains("no traffic"), "{message}");
        }
        other => panic!("expected NetworkManager, got {other:?}"),
    }

    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert!(r.t.proxy.connection().await.unwrap().is_empty());
    let (code, _) = r.t.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::NETWORK_MANAGER);
    assert_eq!(r.tunnel.up_now(), 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let seen = states.lock().unwrap().clone();
    assert!(
        !seen.iter().any(|s| s == connection_state::CONNECTED),
        "{seen:?}"
    );
    assert_eq!(
        seen.last().map(String::as_str),
        Some(connection_state::DISCONNECTED),
        "{seen:?}"
    );
    // Never followed: no renewal asks for a certificate for it.
    assert_eq!(
        requests_to(&fake, "POST", "/vpn/v1/certificate")
            .await
            .len(),
        1
    );

    // Still known dead: the next connection takes it down, now that the
    // `down` works, and brings up its own.
    r.probe.set_passes(true);
    assert_eq!(connect_and_wait(&r.t, fastest()).await, "CH#1");

    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
    let events = r.tunnel.events();
    let down = events
        .iter()
        .position(|e| *e == format!("down {dead}"))
        .unwrap_or_else(|| panic!("{events:?}"));
    let fresh = events
        .iter()
        .position(|e| e.starts_with("up wireguard ") && path_of(e) != dead)
        .unwrap_or_else(|| panic!("{events:?}"));
    assert!(down < fresh, "{events:?}");
    assert_eq!(r.tunnel.up_now(), 1);
    assert_eq!(r.probe.calls(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_stealth_disconnect_is_swept() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            knobs: Knobs {
                delete_failures: 1,
                ..Knobs::default()
            },
            ..Options::default()
        },
    )
    .await;
    connect_and_wait(&r.t, with_protocol("stealth")).await;

    // The tunnel goes down, the delete of its profile fails.
    r.t.proxy.disconnect().await.unwrap();

    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    let events = r.tunnel.events();
    let up = events
        .iter()
        .position(|e| e.starts_with("up stealth "))
        .unwrap_or_else(|| panic!("{events:?}"));
    assert!(
        events[up + 1..].contains(&"sweep".to_string()),
        "{events:?}"
    );
    assert_eq!(r.tunnel.inactive_profiles(), 0);
    assert_eq!(r.tunnel.up_now(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_stealth_tunnel_is_swept() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    connect_and_wait(&r.t, with_protocol("stealth")).await;

    // NetworkManager drops it; its in-memory profile stays, inactive.
    r.tunnel.drop_tunnel();

    // Swept before the reconnection brings up another.
    wait_for("a second up", async || r.tunnel.ups() == 2).await;
    wait_for_connection_state(&r.t.proxy, connection_state::CONNECTED).await;
    assert_eq!(
        r.t.proxy.last_error().await.unwrap().0,
        last_error::TUNNEL_LOST
    );
    assert_eq!(r.tunnel.inactive_profiles(), 0);
    let events = r.tunnel.events();
    let ups: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| e.starts_with("up stealth "))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(ups.len(), 2, "{events:?}");
    assert!(
        events[ups[0] + 1..ups[1]].contains(&"sweep".to_string()),
        "{events:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_during_the_probe_takes_the_tunnel_down() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    r.probe.set_delay(Duration::from_secs(3));

    r.t.proxy.connect(fastest()).await.unwrap();
    wait_for("the probe has started", async || r.probe.calls() == 1).await;
    disconnect_and_wait(&r.t).await;

    every_up_was_taken_down(&r.tunnel);
    assert_eq!(ups_and_downs(&r.tunnel).len(), 2);
    // No Stealth attempt follows the cancelled probe.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(r.tunnel.ups_started(), 1);
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn leftover_stealth_profile_is_swept_at_start() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let _t = TestDaemon::new(&fake).tunnel(tunnel.clone()).start().await;

    wait_for("the take-over has asked NetworkManager", async || {
        tunnel.finds() > 0
    })
    .await;

    let events = tunnel.events();
    assert_eq!(events[..2], ["sweep", "find_existing"], "{events:?}");
    assert_eq!(tunnel.sweeps(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn explicit_protocol_beats_profile_and_settings() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    set_settings(&r.t, vec![(keys::PROTOCOL, Variant::from("stealth"))]).await;

    // Each step: the target, then the protocol and Smart of the connection.
    let steps: Vec<(Target, &str, bool)> = vec![
        (with_protocol("wireguard"), "wireguard", false),
        (fastest(), "stealth", false),
        (
            target(vec![
                (keys::PROFILE, Variant::from("work-school")),
                (keys::PROTOCOL, Variant::from("wireguard")),
            ]),
            "wireguard",
            false,
        ),
        (with_protocol("smart"), "wireguard", true),
    ];
    for (target, protocol, smart) in steps {
        let shown = format!("{target:?}");
        connect_and_wait(&r.t, target).await;
        let connection = r.t.proxy.connection().await.unwrap();
        assert_eq!(text(&connection, keys::PROTOCOL), protocol, "{shown}");
        assert_eq!(flag(&connection, keys::SMART), smart, "{shown}");
        disconnect_and_wait(&r.t).await;
    }

    // A profile's protocol beats the setting.
    set_settings(&r.t, vec![(keys::PROTOCOL, Variant::from("wireguard"))]).await;
    connect_and_wait(&r.t, with_profile("work-school")).await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::PROTOCOL), "stealth");
    assert!(!flag(&connection, keys::SMART));
    disconnect_and_wait(&r.t).await;

    // WireGuard alone is never probed: three probes, for two Stealth
    // connections and one Smart.
    assert_eq!(r.probe.calls(), 3);
    let kinds: Vec<_> = r
        .tunnel
        .profiles()
        .iter()
        .map(TunnelProfile::protocol)
        .collect();
    assert_eq!(
        kinds,
        ["wireguard", "stealth", "wireguard", "wireguard", "stealth"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn profile_target_and_overrides() {
    let agent = FakeAgent::start(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        FakeAgentConfig::default(),
    )
    .await;
    let fake = FakeProton::start(FakeConfig {
        servers: vec![
            server("CH#1", "CH", 0, 0.1, 2),
            server("SE#1", "SE", 4, 0.5, 3),
            server("NL#1", "NL", 4, 0.3, 4),
        ],
        ..without_two_factor()
    })
    .await;
    let r = logged_in(
        &fake,
        Options {
            agent: Some(&agent),
            ..Options::default()
        },
    )
    .await;

    // The default profile `p2p`: the fastest P2P server, port forwarding on.
    assert_eq!(connect_and_wait(&r.t, with_profile("p2p")).await, "NL#1");

    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::SERVER), "NL#1");
    assert_eq!(text(&connection, keys::PROFILE), "p2p");
    assert_eq!(text(&connection, keys::PROFILE_NAME), "P2P");
    wait_for("the agent has the features of the profile", async || {
        agent
            .sessions()
            .iter()
            .flat_map(|session| session.requests.iter())
            .filter_map(|request| request.get("features-set"))
            .any(|set| set["port-forwarding"] == true)
    })
    .await;
    let certificates = requests_to(&fake, "POST", "/vpn/v1/certificate").await;
    let body: Value = serde_json::from_slice(&certificates[0].body).unwrap();
    assert_eq!(body["Features"]["PortForwarding"], true, "{body}");
    disconnect_and_wait(&r.t).await;

    // Without the profile: no profile in `Connection`, the fastest server.
    assert_eq!(connect_and_wait(&r.t, fastest()).await, "CH#1");
    let connection = r.t.proxy.connection().await.unwrap();
    assert!(!connection.contains_key(keys::PROFILE), "{connection:?}");
    assert!(
        !connection.contains_key(keys::PROFILE_NAME),
        "{connection:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn free_plan_refuses_profiles() {
    let fake = FakeProton::start(FakeConfig {
        max_tier: 0,
        ..without_two_factor()
    })
    .await;
    let r = logged_in(&fake, Options::default()).await;

    for id in ["random", "p2p"] {
        let message = invalid_arguments(r.t.proxy.connect(with_profile(id)).await);
        assert!(message.contains("paid plan"), "{message}");
    }
    assert_eq!(r.tunnel.ups_started(), 0);
    // The free plan connects without a profile.
    assert_eq!(connect_and_wait(&r.t, fastest()).await, "CH#1");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_or_mixed_profile_targets_are_refused() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;

    let message = invalid_arguments(r.t.proxy.connect(with_profile("nowhere")).await);
    assert!(message.contains("nowhere"), "{message}");
    invalid_arguments(
        r.t.proxy
            .connect(target(vec![
                (keys::PROFILE, Variant::from("p2p")),
                (keys::COUNTRY, Variant::from("CH")),
            ]))
            .await,
    );
    invalid_arguments(r.t.proxy.connect(with_protocol("ikev2")).await);
    invalid_arguments(
        r.t.proxy
            .connect(target(vec![(keys::PROFILE, Variant::from(1_u32))]))
            .await,
    );
    assert_eq!(r.tunnel.ups_started(), 0);
}

/// `CH#1` and `CH#2` in Zurich, then `SE#1`, the slowest.
fn two_countries() -> FakeConfig {
    FakeConfig {
        servers: vec![
            server("CH#1", "CH", 0, 0.1, 2),
            server("SE#1", "SE", 0, 0.9, 3),
        ],
        extra_logicals: vec![logical(
            "CH#2",
            "198.18.77.4",
            json!({"City": "Zurich", "Score": 0.2}),
        )],
        ..without_two_factor()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn excluded_country_target_is_refused() {
    let fake = FakeProton::start(two_countries()).await;
    let r = logged_in(&fake, Options::default()).await;
    set_settings(
        &r.t,
        vec![(keys::EXCLUDED_LOCATIONS, Variant::from(vec!["CH"]))],
    )
    .await;

    for refused in [
        target(vec![(keys::COUNTRY, Variant::from("CH"))]),
        target(vec![(keys::SERVER, Variant::from("CH#1"))]),
        target(vec![
            (keys::COUNTRY, Variant::from("CH")),
            (keys::CITY, Variant::from("Zurich")),
        ]),
    ] {
        let message = no_server(r.t.proxy.connect(refused).await);
        assert!(message.contains("excluded"), "{message}");
    }

    // Only the city is excluded: the rest of the country is not.
    set_settings(
        &r.t,
        vec![(keys::EXCLUDED_LOCATIONS, Variant::from(vec!["CH/Zurich"]))],
    )
    .await;
    let message = no_server(
        r.t.proxy
            .connect(target(vec![(keys::SERVER, Variant::from("CH#2"))]))
            .await,
    );
    assert!(message.contains("excluded"), "{message}");
    assert_eq!(r.tunnel.ups_started(), 0);
    let to_ch = target(vec![(keys::COUNTRY, Variant::from("CH"))]);
    assert_eq!(connect_and_wait(&r.t, to_ch).await, "CH#1");
}

#[tokio::test(flavor = "multi_thread")]
async fn fastest_skips_excluded_countries() {
    let fake = FakeProton::start(two_countries()).await;
    let r = logged_in(&fake, Options::default()).await;
    set_settings(
        &r.t,
        vec![(keys::EXCLUDED_LOCATIONS, Variant::from(vec!["CH"]))],
    )
    .await;

    assert_eq!(connect_and_wait(&r.t, fastest()).await, "SE#1");
    disconnect_and_wait(&r.t).await;
    for _ in 0..5 {
        let random = target(vec![(keys::RANDOM, Variant::from(true))]);
        assert_eq!(connect_and_wait(&r.t, random).await, "SE#1");
        disconnect_and_wait(&r.t).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn all_excluded_is_no_server() {
    let fake = FakeProton::start(two_countries()).await;
    let r = logged_in(&fake, Options::default()).await;
    set_settings(
        &r.t,
        vec![(keys::EXCLUDED_LOCATIONS, Variant::from(vec!["CH", "SE"]))],
    )
    .await;

    for refused in [fastest(), target(vec![(keys::RANDOM, Variant::from(true))])] {
        let message = no_server(r.t.proxy.connect(refused).await);
        assert!(message.contains("all servers are excluded"), "{message}");
    }
    assert_eq!(r.tunnel.ups_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn feature_and_city_targets() {
    let fake = FakeProton::start(FakeConfig {
        extra_logicals: vec![
            logical(
                "IS-CH#1",
                "198.18.77.5",
                json!({"EntryCountry": "IS", "Tier": 2, "Features": 1}),
            ),
            logical(
                "CH#2",
                "198.18.77.6",
                json!({"City": "Zurich", "Score": 0.5}),
            ),
            logical(
                "CH#3",
                "198.18.77.7",
                json!({"City": "Geneva", "Score": 0.2}),
            ),
        ],
        ..without_two_factor()
    })
    .await;
    let r = logged_in(&fake, Options::default()).await;

    let secure_core = target(vec![(keys::FEATURE, Variant::from("secure-core"))]);
    assert_eq!(connect_and_wait(&r.t, secure_core).await, "IS-CH#1");
    disconnect_and_wait(&r.t).await;
    let zurich = target(vec![
        (keys::COUNTRY, Variant::from("CH")),
        (keys::CITY, Variant::from("Zurich")),
    ]);
    assert_eq!(connect_and_wait(&r.t, zurich).await, "CH#2");
    let profiles = r.tunnel.profiles();
    let TunnelProfile::WireGuard(profile) = &profiles[1] else {
        panic!("a WireGuard profile, got {profiles:?}");
    };
    assert_eq!(profile.endpoint.to_string(), "198.18.77.6:51820");
    disconnect_and_wait(&r.t).await;

    let message = invalid_arguments(
        r.t.proxy
            .connect(target(vec![(keys::CITY, Variant::from("Zurich"))]))
            .await,
    );
    assert!(message.contains("City"), "{message}");
    invalid_arguments(
        r.t.proxy
            .connect(target(vec![
                (keys::FEATURE, Variant::from("p2p")),
                (keys::SERVER, Variant::from("CH#1")),
            ]))
            .await,
    );
    invalid_arguments(
        r.t.proxy
            .connect(target(vec![
                (keys::RANDOM, Variant::from(true)),
                (keys::COUNTRY, Variant::from("CH")),
            ]))
            .await,
    );
    assert_eq!(r.tunnel.ups_started(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn custom_dns_and_ipv6_reach_the_profile() {
    let fake = FakeProton::start(FakeConfig {
        // 16: the server has IPv6.
        servers: vec![server("CH#1", "CH", 16, 0.1, 2)],
        ..without_two_factor()
    })
    .await;
    let r = logged_in(&fake, Options::default()).await;
    let dns: Vec<IpAddr> = vec![
        "10.2.0.53".parse().unwrap(),
        "2001:db8::53".parse().unwrap(),
    ];
    set_settings(
        &r.t,
        vec![(
            keys::CUSTOM_DNS,
            Variant::from(vec!["10.2.0.53", "2001:db8::53"]),
        )],
    )
    .await;

    connect_and_wait(&r.t, fastest()).await;
    disconnect_and_wait(&r.t).await;
    set_settings(&r.t, vec![(keys::IPV6, Variant::from(false))]).await;
    connect_and_wait(&r.t, with_protocol("stealth")).await;
    disconnect_and_wait(&r.t).await;

    let profiles = r.tunnel.profiles();
    let TunnelProfile::WireGuard(wireguard) = &profiles[0] else {
        panic!("a WireGuard profile first, got {profiles:?}");
    };
    assert_eq!(wireguard.dns, dns);
    assert!(wireguard.ipv6);
    let TunnelProfile::Stealth(stealth) = &profiles[1] else {
        panic!("a Stealth profile second, got {profiles:?}");
    };
    assert_eq!(stealth.dns, dns);
    assert!(!stealth.ipv6, "the setting turns IPv6 off");
    // A custom DNS turns NetShield off.
    let certificates = requests_to(&fake, "POST", "/vpn/v1/certificate").await;
    let body: Value = serde_json::from_slice(&certificates[0].body).unwrap();
    assert!(body["Features"].get("NetShieldLevel").is_none(), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn free_plan_has_no_custom_dns() {
    let fake = FakeProton::start(FakeConfig {
        max_tier: 0,
        ..without_two_factor()
    })
    .await;
    let r = logged_in(&fake, Options::default()).await;
    set_settings(
        &r.t,
        vec![(keys::CUSTOM_DNS, Variant::from(vec!["10.2.0.53"]))],
    )
    .await;

    connect_and_wait(&r.t, fastest()).await;

    let profiles = r.tunnel.profiles();
    let TunnelProfile::WireGuard(profile) = &profiles[0] else {
        panic!("a WireGuard profile, got {profiles:?}");
    };
    assert!(profile.dns.is_empty(), "{profile:?}");
}

/// Saves a profile named `name` that opens `go`; its id.
async fn profile_opening(
    t: &TestDaemon,
    name: &'static str,
    go: (&'static str, &'static str),
) -> String {
    let opens = HashMap::from([(go.0, Variant::from(go.1))]);
    let input = HashMap::from([
        (keys::NAME, Variant::from(name)),
        (keys::CONNECT_AND_GO, Variant::from(opens)),
    ]);
    t.proxy.save_profile(input).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_and_go_opens_website() {
    let url = "https://example.org/start";
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(
        &fake,
        Options {
            no_plugin: true,
            ..Options::default()
        },
    )
    .await;
    let id = profile_opening(&r.t, "Docs", (keys::WEBSITE, url)).await;
    let from_profile = || Target::from([(keys::PROFILE, Variant::from(id.clone()))]);

    // Nothing opens without a profile, nor for a connection that failed.
    connect_and_wait(&r.t, fastest()).await;
    disconnect_and_wait(&r.t).await;
    r.probe.set_passes(false);
    r.t.proxy.connect(from_profile()).await.unwrap();
    wait_for_last_error(&r.t, last_error::VPN_BLOCKED).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(r.launcher.opened().is_empty(), "{:?}", r.launcher.opened());

    r.probe.set_passes(true);
    connect_and_wait(&r.t, from_profile()).await;

    wait_for("the website is opened", async || {
        !r.launcher.opened().is_empty()
    })
    .await;
    assert_eq!(
        r.launcher.opened(),
        [ConnectAndGo::Website(url.to_string())]
    );
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::PROFILE), id);
    assert_eq!(text(&connection, keys::PROFILE_NAME), "Docs");
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_and_go_failure_keeps_the_tunnel() {
    let fake = FakeProton::start(without_two_factor()).await;
    let r = logged_in(&fake, Options::default()).await;
    r.launcher.fail_with("no such application");
    let id = profile_opening(
        &r.t,
        "Mail",
        (keys::APPLICATION, "org.example.Mail.desktop"),
    )
    .await;

    connect_and_wait(&r.t, Target::from([(keys::PROFILE, Variant::from(id))])).await;

    wait_for("the application is opened", async || {
        !r.launcher.opened().is_empty()
    })
    .await;
    assert_eq!(
        r.launcher.opened(),
        [ConnectAndGo::Application(
            "org.example.Mail.desktop".to_string()
        )]
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(r.tunnel.downs_started(), 0);
    assert_eq!(
        r.t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
}
