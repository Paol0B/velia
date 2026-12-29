//! `Connect` and `Disconnect`, the certificate and the take-over of a
//! running tunnel at start, against the fake Proton API and a fake tunnel on
//! a private bus. The loss of the tunnel is in `reconnection.rs`.
//! NetworkManager itself is tested in the VM.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use futures_util::StreamExt;
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_dbus::{Daemon1Proxy, DaemonError, connection_state, keys, last_error, session_state};
use velia_net::{NetError, TunnelHandle, TunnelProfile};
use velia_testkit::{FakeConfig, FakeProton};
use zbus::fdo::PropertiesChangedStream;
use zbus::proxy::CacheProperties;
use zbus::{OwnedVariant, Variant};

type Dict = HashMap<String, OwnedVariant>;
type Target = HashMap<&'static str, Variant<'static>>;

const NO_ERROR: (&str, &str) = ("", "");

fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

fn fake_tunnel() -> Arc<FakeTunnel> {
    FakeTunnel::new(Knobs::default())
}

/// A daemon logged in to `fake`, with `tunnel` in place of NetworkManager.
async fn logged_in(fake: &FakeProton, tunnel: &Arc<FakeTunnel>) -> TestDaemon {
    let t = TestDaemon::new(fake).tunnel(tunnel.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    t
}

fn fastest() -> Target {
    Target::new()
}

fn target(key: &'static str, value: &'static str) -> Target {
    Target::from([(key, Variant::from(value))])
}

async fn wait_for_connection_state(proxy: &Daemon1Proxy<'_>, expected: &str) {
    wait_until::<String>(proxy, "ConnectionState", |state| state == expected).await;
}

/// `disconnected` once a certificate of 6 s has expired.
async fn wait_for_expiry(t: &TestDaemon) {
    wait_until_within::<String>(
        &t.proxy,
        "ConnectionState",
        Duration::from_secs(10),
        |state| state == connection_state::DISCONNECTED,
    )
    .await;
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

async fn last_error(t: &TestDaemon) -> (String, String) {
    t.proxy.last_error().await.unwrap()
}

fn no_error() -> (String, String) {
    (NO_ERROR.0.to_string(), NO_ERROR.1.to_string())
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

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn invalid_state(result: Result<String, DaemonError>) {
    match result {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("expected InvalidState, got {other:?}"),
    }
}

fn invalid_arguments(result: Result<String, DaemonError>) -> String {
    match result {
        Err(DaemonError::InvalidArguments(message)) => message,
        other => panic!("expected InvalidArguments, got {other:?}"),
    }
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

/// The next value of `ConnectionState` in `changes`.
async fn next_connection_state(changes: &mut PropertiesChangedStream) -> String {
    loop {
        let signal = tokio::time::timeout(WAIT, changes.next())
            .await
            .expect("PropertiesChanged within 5 s")
            .expect("signal stream open");
        let args = signal.args().unwrap();
        if let Some(state) = args.changed_properties().get("ConnectionState") {
            return state.downcast_ref::<&str>().unwrap().to_string();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_fastest_reaches_connected() {
    let config = without_two_factor();
    let peer_key = config.servers[0].x25519_public_key;
    let fake = FakeProton::start(config).await;
    let tunnel = fake_tunnel();
    let t = logged_in(&fake, &tunnel).await;
    let mut changes = property_changes(&t.proxy).await;

    let before = unix_now();
    assert_eq!(t.proxy.connect(fastest()).await.unwrap(), "CH#1");
    assert_eq!(
        next_connection_state(&mut changes).await,
        connection_state::CONNECTING
    );
    assert_eq!(
        next_connection_state(&mut changes).await,
        connection_state::CONNECTED
    );

    let connection = t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::SERVER), "CH#1");
    assert_eq!(text(&connection, keys::COUNTRY), "CH");
    assert_eq!(text(&connection, keys::ENTRY_IP), "198.18.77.2");
    assert_eq!(text(&connection, keys::INTERFACE), "velia0");
    assert_eq!(text(&connection, keys::PROTOCOL), "wireguard");
    // Smart is the default protocol: WireGuard, and the probe passed.
    assert!(bool::try_from(connection[keys::SMART].clone()).unwrap());
    let since = time(&connection, keys::SINCE);
    assert!((before..=unix_now()).contains(&since), "Since {since}");
    // The fake's certificates last a day.
    let expires = time(&connection, keys::CERTIFICATE_EXPIRES);
    assert!(
        expires > unix_now() + 23 * 3600,
        "CertificateExpires {expires}"
    );
    assert_eq!(last_error(&t).await, no_error());

    let profiles = tunnel.profiles();
    assert_eq!(profiles.len(), 1);
    let TunnelProfile::WireGuard(profile) = &profiles[0] else {
        panic!("a WireGuard profile");
    };
    assert_eq!(profile.server_name, "CH#1");
    assert_eq!(profile.endpoint.to_string(), "198.18.77.2:51820");
    assert_eq!(profile.peer_public_key, peer_key);
    assert!(!profile.ipv6);
    assert_eq!(profile.owner, "velia-tester");
    let private: [u8; 32] = BASE64
        .decode(profile.private_key.as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private));
    assert_eq!(fake.client_keys()[0], public.to_bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn country_and_server_targets() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = fake_tunnel();
    let t = logged_in(&fake, &tunnel).await;

    for (key, value) in [
        (keys::COUNTRY, "CH"),
        (keys::COUNTRY, "ch"),
        (keys::SERVER, "CH#1"),
        (keys::SERVER, "ch#1"),
    ] {
        assert_eq!(
            connect_and_wait(&t, target(key, value)).await,
            "CH#1",
            "{key} {value}"
        );
        assert_eq!(
            text(&t.proxy.connection().await.unwrap(), keys::SERVER),
            "CH#1"
        );
        disconnect_and_wait(&t).await;
    }
    assert_eq!(tunnel.ups(), 4);
    assert_eq!(tunnel.downs(), 4);

    let both = Target::from([
        (keys::COUNTRY, Variant::from("CH")),
        (keys::SERVER, Variant::from("CH#1")),
    ]);
    invalid_arguments(t.proxy.connect(both).await);
    invalid_arguments(t.proxy.connect(target("City", "Zurich")).await);
    invalid_arguments(t.proxy.connect(target(keys::COUNTRY, "Switzerland")).await);
    invalid_arguments(t.proxy.connect(target(keys::SERVER, "CH")).await);
    let wrong_type = Target::from([(keys::COUNTRY, Variant::from(7_u32))]);
    invalid_arguments(t.proxy.connect(wrong_type).await);
    match t.proxy.connect(target(keys::SERVER, "XX#9")).await {
        Err(DaemonError::NoServer(_)) => {}
        other => panic!("expected NoServer, got {other:?}"),
    }
    match t.proxy.connect(target(keys::COUNTRY, "SE")).await {
        Err(DaemonError::NoServer(_)) => {}
        other => panic!("expected NoServer, got {other:?}"),
    }
    assert_eq!(tunnel.ups_started(), 4);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn free_plan_rejects_country() {
    let fake = FakeProton::start(FakeConfig {
        max_tier: 0,
        ..without_two_factor()
    })
    .await;
    let tunnel = fake_tunnel();
    let t = logged_in(&fake, &tunnel).await;

    let message = invalid_arguments(t.proxy.connect(target(keys::COUNTRY, "CH")).await);
    assert!(message.contains("free plan"), "{message}");
    let message = invalid_arguments(t.proxy.connect(target(keys::SERVER, "CH#1")).await);
    assert!(message.contains("free plan"), "{message}");
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert_eq!(tunnel.ups_started(), 0);

    // The fastest server is what the free plan gets.
    assert_eq!(connect_and_wait(&t, fastest()).await, "CH#1");
}

#[tokio::test(flavor = "multi_thread")]
async fn not_logged_in_is_invalid_state() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = fake_tunnel();
    let t = TestDaemon::new(&fake).tunnel(tunnel.clone()).start().await;

    invalid_state(t.proxy.connect(fastest()).await);
    invalid_state(t.proxy.connect(target(keys::COUNTRY, "CH")).await);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert_eq!(tunnel.ups_started(), 0);
    assert!(
        requests_to(&fake, "POST", "/vpn/v1/certificate")
            .await
            .is_empty()
    );
    // Disconnect is idempotent.
    t.proxy.disconnect().await.unwrap();
    assert_eq!(tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_is_reused_until_five_minutes_before_expiry() {
    // A certificate of a day: the second connection uses it again.
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = fake_tunnel();
    let t = logged_in(&fake, &tunnel).await;
    for _ in 0..2 {
        connect_and_wait(&t, fastest()).await;
        disconnect_and_wait(&t).await;
    }
    assert_eq!(
        requests_to(&fake, "POST", "/vpn/v1/certificate")
            .await
            .len(),
        1
    );

    // A certificate of 60 s is due for renewal from the start: it ends
    // within the five minutes before the end, so RefreshTime counts as past.
    let fake = FakeProton::start(FakeConfig {
        certificate_lifetime: Duration::from_secs(60),
        ..without_two_factor()
    })
    .await;
    let tunnel = fake_tunnel();
    let t = logged_in(&fake, &tunnel).await;
    for _ in 0..2 {
        connect_and_wait(&t, fastest()).await;
        disconnect_and_wait(&t).await;
    }
    assert_eq!(
        requests_to(&fake, "POST", "/vpn/v1/certificate")
            .await
            .len(),
        2
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_certificate_disconnects() {
    let fake = FakeProton::start(FakeConfig {
        certificate_lifetime: Duration::from_secs(6),
        ..without_two_factor()
    })
    .await;
    let tunnel = fake_tunnel();
    let t = logged_in(&fake, &tunnel).await;
    connect_and_wait(&t, fastest()).await;
    fake.set_failure("/vpn/v1/certificate", Some(500));
    let expires = time(
        &t.proxy.connection().await.unwrap(),
        keys::CERTIFICATE_EXPIRES,
    );

    // The profile keeps the expiry, for a daemon that takes the tunnel over.
    let TunnelProfile::WireGuard(profile) = &tunnel.profiles()[0] else {
        panic!("a WireGuard profile");
    };
    assert_eq!(profile.certificate_expires, expires);

    wait_for_expiry(&t).await;
    assert_eq!(last_error(&t).await.0, last_error::CERTIFICATE_EXPIRED);
    assert!(unix_now() >= expires);
    assert!(t.proxy.connection().await.unwrap().is_empty());
    assert_eq!(tunnel.downs(), 1);
}

/// A tunnel taken over after a restart of the daemon goes down when the
/// certificate it carries expires, as one the daemon brought up.
#[tokio::test(flavor = "multi_thread")]
async fn adopted_tunnel_expires() {
    let fake = FakeProton::start(without_two_factor()).await;
    let expires = unix_now() + 6;
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(TunnelHandle {
            certificate_expires: Some(expires),
            ..FakeTunnel::handle("Velia CH#1", "wireguard", Some("velia0"))
        }),
        ..Knobs::default()
    });
    let t = TestDaemon::new(&fake).tunnel(tunnel.clone()).start().await;

    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    let connection = t.proxy.connection().await.unwrap();
    assert_eq!(time(&connection, keys::CERTIFICATE_EXPIRES), expires);

    wait_for_expiry(&t).await;
    assert_eq!(last_error(&t).await.0, last_error::CERTIFICATE_EXPIRED);
    assert!(unix_now() >= expires);
    assert!(t.proxy.connection().await.unwrap().is_empty());
    assert_eq!(tunnel.downs(), 1);
    assert_eq!(tunnel.up_now(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_during_connecting_cancels() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        up_delay: Duration::from_secs(2),
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;

    assert_eq!(t.proxy.connect(fastest()).await.unwrap(), "CH#1");
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTING
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    wait_for("the tunnel is coming up", async || {
        tunnel.ups_started() == 1
    })
    .await;
    t.proxy.disconnect().await.unwrap();

    wait_for_connection_state(&t.proxy, connection_state::DISCONNECTED).await;
    assert_eq!(last_error(&t).await, no_error());
    assert!(t.proxy.connection().await.unwrap().is_empty());
    // The `up` ran to its end, and a `down` followed it.
    let events: Vec<_> = tunnel
        .events()
        .into_iter()
        .filter(|e| e.starts_with("up ") || e.starts_with("down "))
        .collect();
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(events[0].starts_with("up wireguard "), "{events:?}");
    assert_eq!(events[1], events[0].replacen("up wireguard ", "down ", 1));

    // It stays down.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert_eq!(tunnel.ups_started(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_while_connecting_is_invalid_state() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        up_delay: Duration::from_secs(1),
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;

    assert_eq!(t.proxy.connect(fastest()).await.unwrap(), "CH#1");
    invalid_state(t.proxy.connect(fastest()).await);
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    // Connected: a new Connect waits for a Disconnect.
    invalid_state(t.proxy.connect(target(keys::SERVER, "CH#1")).await);
    assert_eq!(tunnel.ups_started(), 1);
    assert_eq!(last_error(&t).await, no_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn two_clients_connect_at_once() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = fake_tunnel();
    let t = logged_in(&fake, &tunnel).await;
    let client = t.bus.connect().await.unwrap();
    let other = Daemon1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();

    let (first, second) = tokio::join!(t.proxy.connect(fastest()), other.connect(fastest()));
    let (accepted, refused) = match (first, second) {
        (Ok(server), refused @ Err(_)) | (refused @ Err(_), Ok(server)) => (server, refused),
        other => panic!("expected one Ok and one error, got {other:?}"),
    };
    assert_eq!(accepted, "CH#1");
    invalid_state(refused);

    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(tunnel.ups_started(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_while_connected_disconnects_first() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        down_delay: Duration::from_millis(500),
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;
    connect_and_wait(&t, fastest()).await;

    let proxy = t.proxy.clone();
    let logout = tokio::spawn(async move { proxy.logout().await });
    wait_for("the tunnel is going down", async || {
        tunnel.downs_started() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        requests_to(&fake, "DELETE", "/auth").await.is_empty(),
        "DELETE /auth before the tunnel was down"
    );

    logout.await.unwrap().unwrap();
    assert_eq!(tunnel.downs(), 1);
    wait_for("DELETE /auth", async || {
        !requests_to(&fake, "DELETE", "/auth").await.is_empty()
    })
    .await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    wait_for_session_state(&t.proxy, session_state::LOGGED_OUT).await;
}

// What a tunnel taken over was built with is not known,
// so every later change of a key that applies from the next connection is
// pending, even back to an earlier value, until the next connection.
#[tokio::test(flavor = "multi_thread")]
async fn pending_settings_of_a_tunnel_taken_over() {
    let fake = FakeProton::start(without_two_factor()).await;
    let session = fake_session(&fake).await;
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
        .tunnel(tunnel.clone())
        .start()
        .await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    wait_until::<Dict>(&t.proxy, "Connection", |c| c.contains_key(keys::COUNTRY)).await;
    assert!(t.proxy.pending_settings().await.unwrap().is_empty());
    let set = async |key: &'static str, value: Variant<'static>| {
        t.proxy
            .set_settings(HashMap::from([(key, value)]))
            .await
            .unwrap()
    };
    assert_eq!(
        set(keys::CUSTOM_DNS, Variant::from(vec!["9.9.9.9"])).await,
        ["CustomDns"]
    );
    assert_eq!(t.proxy.pending_settings().await.unwrap(), ["CustomDns"]);
    set(keys::IPV6, Variant::from(false)).await;
    set(keys::IPV6, Variant::from(true)).await;
    // Back to the value of the file at the take-over: still not known to be
    // the tunnel's.
    assert_eq!(
        t.proxy.pending_settings().await.unwrap(),
        ["CustomDns", "Ipv6"]
    );
    // A key that applies at once is never pending.
    set(keys::ALLOW_LAN, Variant::from(false)).await;
    assert_eq!(
        t.proxy.pending_settings().await.unwrap(),
        ["CustomDns", "Ipv6"]
    );
    // The next connection uses the saved settings.
    t.proxy.reconnect().await.unwrap();
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    wait_until::<Vec<String>>(&t.proxy, "PendingSettings", |p| p.is_empty()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn existing_tunnel_is_adopted_at_start() {
    let fake = FakeProton::start(without_two_factor()).await;
    let session = fake_session(&fake).await;
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(FakeTunnel::handle(
            "Velia CH#1",
            "wireguard",
            Some("velia0"),
        )),
        // NetworkManager takes a while to answer.
        find_delay: Duration::from_millis(500),
        ..Knobs::default()
    });
    let t = TestDaemon::new(&fake)
        .store(MemoryStore::with_session(&session))
        .tunnel(tunnel.clone())
        .start()
        .await;

    // A Connect during the take-over waits for it, and brings up no second
    // tunnel.
    invalid_state(t.proxy.connect(fastest()).await);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    let connection = t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::SERVER), "CH#1");
    assert_eq!(text(&connection, keys::INTERFACE), "velia0");
    assert_eq!(text(&connection, keys::PROTOCOL), "wireguard");
    assert!(!connection.contains_key(keys::SINCE), "{connection:?}");
    // Whether Smart chose it is not known.
    assert!(!connection.contains_key(keys::SMART), "{connection:?}");

    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    let connection =
        wait_until::<Dict>(&t.proxy, "Connection", |c| c.contains_key(keys::COUNTRY)).await;
    assert_eq!(text(&connection, keys::COUNTRY), "CH");
    assert_eq!(text(&connection, keys::ENTRY_IP), "198.18.77.2");
    assert_eq!(text(&connection, keys::SERVER), "CH#1");
    assert_eq!(tunnel.ups_started(), 0);
    // The location is never read through the tunnel.
    assert!(
        requests_to(&fake, "GET", "/vpn/v1/location")
            .await
            .is_empty()
    );

    // Disconnect takes the adopted tunnel down.
    disconnect_and_wait(&t).await;
    assert_eq!(tunnel.downs(), 1);
    wait_for("the location after the disconnection", async || {
        !requests_to(&fake, "GET", "/vpn/v1/location")
            .await
            .is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn adopted_server_missing_from_catalog_keeps_country_unknown() {
    let fake = FakeProton::start(without_two_factor()).await;
    let session = fake_session(&fake).await;
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(FakeTunnel::handle(
            "Velia XX#9",
            "wireguard",
            Some("velia0"),
        )),
        ..Knobs::default()
    });
    let t = TestDaemon::new(&fake)
        .store(MemoryStore::with_session(&session))
        .tunnel(tunnel.clone())
        .start()
        .await;

    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    t.daemon.catalog(WAIT).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let connection = t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::SERVER), "XX#9");
    assert!(!connection.contains_key(keys::COUNTRY), "{connection:?}");
    assert!(!connection.contains_key(keys::ENTRY_IP), "{connection:?}");
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn foreign_profiles_are_never_adopted() {
    for (id, interface) in [("ProtonVPN", "proton0"), ("Velia home", "wg-home")] {
        let fake = FakeProton::start(without_two_factor()).await;
        let tunnel = FakeTunnel::new(Knobs {
            preexisting: Some(FakeTunnel::handle(id, "wireguard", Some(interface))),
            ..Knobs::default()
        });
        let t = TestDaemon::new(&fake).tunnel(tunnel.clone()).start().await;

        wait_for("the daemon looks for a tunnel", async || {
            tunnel.finds() == 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            t.proxy.connection_state().await.unwrap(),
            connection_state::DISCONNECTED,
            "{id}"
        );
        assert!(t.proxy.connection().await.unwrap().is_empty(), "{id}");

        // Logout and Disconnect leave it alone too.
        t.proxy.disconnect().await.unwrap();
        t.proxy.logout().await.unwrap();
        assert_eq!(tunnel.downs_started(), 0, "{id}");
        assert_eq!(tunnel.ups_started(), 0, "{id}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn network_manager_missing_is_reported() {
    let fake = FakeProton::start(without_two_factor()).await;
    // No tunnel: as without NetworkManager.
    let t = TestDaemon::new(&fake).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    // The start only logs a warning.
    assert_eq!(last_error(&t).await, no_error());

    assert_eq!(t.proxy.connect(fastest()).await.unwrap(), "CH#1");
    let error = wait_until::<(String, String)>(&t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(error.0, last_error::NETWORK_MANAGER);
    wait_for_connection_state(&t.proxy, connection_state::DISCONNECTED).await;
    assert!(t.proxy.connection().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn location_is_refreshed_after_disconnect() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = fake_tunnel();
    let t = TestDaemon::new(&fake)
        .tunnel(tunnel.clone())
        .config(|c| c.intervals.location_max_age = Duration::from_secs(3))
        .start()
        .await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    let locations = async || requests_to(&fake, "GET", "/vpn/v1/location").await.len();
    wait_for("the first location", async || locations().await == 1).await;
    connect_and_wait(&t, fastest()).await;

    // The location turns stale while connected, and is not read then.
    tokio::time::sleep(Duration::from_millis(3200)).await;
    assert_eq!(locations().await, 1);

    let disconnected = Instant::now();
    t.proxy.disconnect().await.unwrap();
    // Its timer may read it again soon after.
    wait_for("the location after the disconnection", async || {
        locations().await >= 2
    })
    .await;
    // Its timer, at least 2.3 s after it found the tunnel up, would be later.
    assert!(
        disconnected.elapsed() < Duration::from_millis(500),
        "read after {:?}",
        disconnected.elapsed()
    );
}

fn network_manager_error(result: Result<(), DaemonError>) {
    match result {
        Err(DaemonError::NetworkManager(_)) => {}
        other => panic!("expected NetworkManager, got {other:?}"),
    }
}

/// `LastError` once `accept` takes it, within `limit`.
async fn wait_for_last_error(
    t: &TestDaemon,
    limit: Duration,
    accept: impl Fn(&(String, String)) -> bool,
) -> (String, String) {
    let deadline = Instant::now() + limit;
    loop {
        let error = last_error(t).await;
        if accept(&error) {
            return error;
        }
        assert!(
            Instant::now() < deadline,
            "LastError is {error:?} after {limit:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_down_keeps_the_tunnel() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        down_failures: 1,
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;
    connect_and_wait(&t, fastest()).await;
    let locations = async || requests_to(&fake, "GET", "/vpn/v1/location").await.len();
    let before = locations().await;

    // NetworkManager still lists the tunnel: it stays connected.
    network_manager_error(t.proxy.disconnect().await);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(last_error(&t).await.0, last_error::NETWORK_MANAGER);
    assert_eq!(
        text(&t.proxy.connection().await.unwrap(), keys::SERVER),
        "CH#1"
    );
    assert_eq!(tunnel.up_now(), 1);
    // No second tunnel, and no location read through this one.
    invalid_state(t.proxy.connect(fastest()).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(locations().await, before);

    // Disconnect again works, and clears the error of the first one.
    disconnect_and_wait(&t).await;
    assert_eq!(tunnel.downs_started(), 2);
    assert_eq!(tunnel.up_now(), 0);
    assert_eq!(last_error(&t).await, no_error());
    wait_for("the location after the disconnection", async || {
        locations().await > before
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_down_of_a_cancelled_connection_is_reported() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        up_delay: Duration::from_secs(1),
        down_failures: 1,
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;

    assert_eq!(t.proxy.connect(fastest()).await.unwrap(), "CH#1");
    wait_for("the tunnel is coming up", async || {
        tunnel.ups_started() == 1
    })
    .await;
    network_manager_error(t.proxy.disconnect().await);
    // The tunnel it brought up is still there, and shown.
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(last_error(&t).await.0, last_error::NETWORK_MANAGER);
    assert_eq!(tunnel.up_now(), 1);

    disconnect_and_wait(&t).await;
    assert_eq!(tunnel.up_now(), 0);
    assert_eq!(tunnel.ups(), 1);
    assert_eq!(tunnel.downs(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_completes_when_the_tunnel_cannot_go_down() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        down_failures: usize::MAX,
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;
    connect_and_wait(&t, fastest()).await;

    t.proxy.logout().await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_OUT).await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(last_error(&t).await.0, last_error::NETWORK_MANAGER);
    wait_for("DELETE /auth", async || {
        !requests_to(&fake, "DELETE", "/auth").await.is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn take_over_retries_after_network_manager_errors() {
    let fake = FakeProton::start(without_two_factor()).await;
    let session = fake_session(&fake).await;
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(FakeTunnel::handle(
            "Velia CH#1",
            "wireguard",
            Some("velia0"),
        )),
        find_failures: 2,
        ..Knobs::default()
    });
    let t = TestDaemon::new(&fake)
        .store(MemoryStore::with_session(&session))
        .tunnel(tunnel.clone())
        .start()
        .await;

    // Connect waits for the take-over, which finds the tunnel at its third try.
    invalid_state(t.proxy.connect(fastest()).await);
    assert_eq!(tunnel.finds(), 3);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(last_error(&t).await, no_error());
    assert_eq!(tunnel.ups_started(), 0);
    assert!(
        requests_to(&fake, "GET", "/vpn/v1/location")
            .await
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn take_over_gives_up_and_asks_again_before_connecting() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        find_failures: 5,
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;

    let error = wait_for_last_error(&t, Duration::from_secs(15), |e| !e.0.is_empty()).await;
    assert_eq!(error.0, last_error::NETWORK_MANAGER);
    assert_eq!(tunnel.finds(), 5);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    // A tunnel may run unknown: the location is not read.
    t.daemon.catalog(WAIT).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        requests_to(&fake, "GET", "/vpn/v1/location")
            .await
            .is_empty()
    );

    // The next connection asks NetworkManager first.
    connect_and_wait(&t, fastest()).await;
    assert_eq!(tunnel.finds(), 6);
    assert_eq!(tunnel.ups(), 1);
    assert_eq!(last_error(&t).await, no_error());

    disconnect_and_wait(&t).await;
    wait_for("the location after the disconnection", async || {
        !requests_to(&fake, "GET", "/vpn/v1/location")
            .await
            .is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn location_is_read_after_every_disconnection() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = fake_tunnel();
    // The default location age: 15 min.
    let t = logged_in(&fake, &tunnel).await;
    let locations = async || requests_to(&fake, "GET", "/vpn/v1/location").await.len();
    wait_for("the first location", async || locations().await == 1).await;

    for read in 2..=3 {
        connect_and_wait(&t, fastest()).await;
        disconnect_and_wait(&t).await;
        wait_for("the location after the disconnection", async || {
            locations().await == read
        })
        .await;
    }
}

/// A daemon logged in, whose `up` timed out but whose tunnel NetworkManager
/// brought up all the same: the daemon is unsure.
async fn unsure_with_a_tunnel(fake: &FakeProton, knobs: Knobs) -> (TestDaemon, Arc<FakeTunnel>) {
    let tunnel = FakeTunnel::new(Knobs {
        fail_with: Some(|| NetError::Timeout),
        up_anyway: true,
        ..knobs
    });
    let t = logged_in(fake, &tunnel).await;
    assert_eq!(t.proxy.connect(fastest()).await.unwrap(), "CH#1");
    let error = wait_until::<(String, String)>(&t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(error.0, last_error::NETWORK_MANAGER);
    wait_for_connection_state(&t.proxy, connection_state::DISCONNECTED).await;
    assert_eq!(tunnel.up_now(), 1);
    (t, tunnel)
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_while_unsure_takes_down_the_unknown_tunnel() {
    let fake = FakeProton::start(without_two_factor()).await;
    let (t, tunnel) = unsure_with_a_tunnel(
        &fake,
        Knobs {
            down_failures: 1,
            ..Knobs::default()
        },
    )
    .await;

    // NetworkManager still lists it after a failed down: it is shown.
    network_manager_error(t.proxy.disconnect().await);
    assert_eq!(tunnel.downs_started(), 1);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(
        text(&t.proxy.connection().await.unwrap(), keys::SERVER),
        "CH#1"
    );
    assert_eq!(last_error(&t).await.0, last_error::NETWORK_MANAGER);

    // Once NetworkManager lists none, Disconnect is done.
    disconnect_and_wait(&t).await;
    assert_eq!(tunnel.downs(), 1);
    assert_eq!(tunnel.up_now(), 0);
    assert_eq!(last_error(&t).await, no_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_while_unsure_takes_down_the_unknown_tunnel() {
    let fake = FakeProton::start(without_two_factor()).await;
    let (t, tunnel) = unsure_with_a_tunnel(
        &fake,
        Knobs {
            down_delay: Duration::from_millis(500),
            ..Knobs::default()
        },
    )
    .await;

    let proxy = t.proxy.clone();
    let logout = tokio::spawn(async move { proxy.logout().await });
    wait_for("the tunnel is going down", async || {
        tunnel.downs_started() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        requests_to(&fake, "DELETE", "/auth").await.is_empty(),
        "DELETE /auth before the tunnel was down"
    );
    logout.await.unwrap().unwrap();
    assert_eq!(tunnel.downs(), 1);
    assert_eq!(tunnel.up_now(), 0);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    wait_for("DELETE /auth", async || {
        !requests_to(&fake, "DELETE", "/auth").await.is_empty()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_while_unsure_with_nothing_listed_is_done() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        fail_with: Some(|| NetError::Timeout),
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;
    t.proxy.connect(fastest()).await.unwrap();
    wait_until::<(String, String)>(&t.proxy, "LastError", |e| !e.0.is_empty()).await;
    let finds = tunnel.finds();

    t.proxy.disconnect().await.unwrap();
    assert_eq!(tunnel.finds(), finds + 1);
    assert_eq!(tunnel.downs_started(), 0);
    assert_eq!(last_error(&t).await, no_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn network_manager_gone_after_down_leaves_the_daemon_unsure() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = fake_tunnel();
    let t = logged_in(&fake, &tunnel).await;
    connect_and_wait(&t, fastest()).await;
    let locations = async || requests_to(&fake, "GET", "/vpn/v1/location").await.len();
    let before = locations().await;

    tunnel.fail_next_finds(usize::MAX, || NetError::NetworkManagerMissing);
    network_manager_error(t.proxy.disconnect().await);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert_eq!(last_error(&t).await.0, last_error::NETWORK_MANAGER);
    // A device NetworkManager left behind may carry the traffic: no location.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(locations().await, before);

    // The next connection asks NetworkManager first, and gives up.
    t.proxy.connect(fastest()).await.unwrap();
    wait_until::<(String, String)>(&t.proxy, "LastError", |e| !e.0.is_empty()).await;
    wait_for_connection_state(&t.proxy, connection_state::DISCONNECTED).await;
    assert_eq!(tunnel.ups_started(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_disconnect_reports_what_it_waited_for() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        down_delay: Duration::from_millis(300),
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;
    connect_and_wait(&t, fastest()).await;

    // The tunnel goes down, but NetworkManager cannot say so: neither the
    // Disconnect that took it down nor the one that waited for it is done.
    tunnel.fail_next_finds(usize::MAX, || NetError::Timeout);
    let (first, second) = tokio::join!(t.proxy.disconnect(), t.proxy.disconnect());
    network_manager_error(first);
    network_manager_error(second);
    assert_eq!(tunnel.downs(), 1);
}

/// A `velia0`
/// that no connection uses, such as the TUN of a Stealth plugin that
/// outlived a crash of NetworkManager, is removed before the `up`, so it
/// does not make every later connection fail.
#[tokio::test(flavor = "multi_thread")]
async fn stray_velia0_device_is_removed_before_up() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        stray_device: true,
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;
    connect_and_wait(&t, fastest()).await;
    let events = tunnel.events();
    let removed = events.iter().position(|e| e == "remove-stray").unwrap();
    let up = events.iter().position(|e| e.starts_with("up ")).unwrap();
    assert!(removed < up, "{events:?}");
    assert_eq!(tunnel.ups_started(), 1);
}

/// The removal of a stray `velia0` waits at
/// most 5 s, then the connection goes on.
#[tokio::test(flavor = "multi_thread")]
async fn stray_device_removal_is_bounded() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        stray_delay: Duration::from_secs(60),
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;
    let started = Instant::now();
    t.proxy.connect(fastest()).await.unwrap();
    wait_until_within::<String>(&t.proxy, "ConnectionState", Duration::from_secs(10), |s| {
        s == connection_state::CONNECTED
    })
    .await;
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(9), "{elapsed:?}");
}

/// A `Disconnect` ends the wait for the removal
/// with the connection.
#[tokio::test(flavor = "multi_thread")]
async fn stray_device_removal_ends_with_the_connection() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs {
        stray_delay: Duration::from_secs(60),
        ..Knobs::default()
    });
    let t = logged_in(&fake, &tunnel).await;
    t.proxy.connect(fastest()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let started = Instant::now();
    disconnect_and_wait(&t).await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(tunnel.ups_started(), 0);
}
