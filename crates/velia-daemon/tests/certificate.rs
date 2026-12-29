//! The renewal of the certificate without dropping the tunnel, the wall
//! clock across a suspend, the renewal of a tunnel taken over at start, and
//! the waits of a tunnel on the API, against the fake Proton API, a fake
//! tunnel, fake system events and a wall clock the test moves.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::fake_events::FakeEvents;
use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use futures_util::StreamExt;
use velia_api::keys::VpnKeys;
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_dbus::{Daemon1Proxy, connection_state, keys, last_error, session_state};
use velia_net::TunnelHandle;
use velia_net::events::SystemEvent;
use velia_testkit::{FakeConfig, FakeProton};
use zbus::OwnedVariant;
use zbus::fdo::PropertiesChangedStream;

type Dict = HashMap<String, OwnedVariant>;

const CERTIFICATE: &str = "/vpn/v1/certificate";
const HOUR: u64 = 3600;

/// Certificates of a day, as Proton gives.
fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

fn lasting(lifetime: Duration) -> FakeConfig {
    FakeConfig {
        certificate_lifetime: lifetime,
        ..without_two_factor()
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The daemon of `builder`, logged in.
async fn logged_in(builder: TestDaemonBuilder) -> TestDaemon {
    let t = builder.start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    t
}

async fn wait_for_connection_state(proxy: &Daemon1Proxy<'_>, expected: &str) {
    wait_until::<String>(proxy, "ConnectionState", |state| state == expected).await;
}

async fn connect_and_wait(t: &TestDaemon) {
    assert_eq!(t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
}

async fn certificate_requests(fake: &FakeProton) -> usize {
    requests_to(fake, "POST", CERTIFICATE).await.len()
}

fn time(dict: &Dict, key: &str) -> u64 {
    let value = dict
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {dict:?}"));
    u64::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not t: {e}"))
}

fn text(dict: &Dict, key: &str) -> String {
    let value = dict
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {dict:?}"));
    String::try_from(value.clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

/// `CertificateExpires` of the tunnel now.
async fn expires(t: &TestDaemon) -> u64 {
    time(
        &t.proxy.connection().await.unwrap(),
        keys::CERTIFICATE_EXPIRES,
    )
}

/// `CertificateExpires` once it is past `after`, within `limit`.
async fn renewed_after(t: &TestDaemon, after: u64, limit: Duration) -> u64 {
    let connection = wait_until_within::<Dict>(&t.proxy, "Connection", limit, |c| {
        c.get(keys::CERTIFICATE_EXPIRES)
            .and_then(|e| u64::try_from(e.clone()).ok())
            .is_some_and(|e| e > after)
    })
    .await;
    time(&connection, keys::CERTIFICATE_EXPIRES)
}

async fn last_error(t: &TestDaemon) -> (String, String) {
    t.proxy.last_error().await.unwrap()
}

fn no_error() -> (String, String) {
    (String::new(), String::new())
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

/// Every `ConnectionState` signalled so far in `changes`, in order.
async fn connection_states(changes: &mut PropertiesChangedStream) -> Vec<String> {
    let mut states = Vec::new();
    while let Ok(Some(signal)) =
        tokio::time::timeout(Duration::from_millis(200), changes.next()).await
    {
        let args = signal.args().unwrap();
        if let Some(state) = args.changed_properties().get("ConnectionState") {
            states.push(state.downcast_ref::<&str>().unwrap().to_string());
        }
    }
    states
}

/// A Velia tunnel that NetworkManager runs from the start, with `expires`
/// saved in its profile.
fn running_tunnel(expires: Option<u64>) -> Arc<FakeTunnel> {
    FakeTunnel::new(Knobs {
        preexisting: Some(TunnelHandle {
            certificate_expires: expires,
            ..FakeTunnel::handle("Velia CH#1", "wireguard", Some("velia0"))
        }),
        ..Knobs::default()
    })
}

/// The settings path of [`running_tunnel`].
const RUNNING_SETTINGS: &str = "/org/freedesktop/NetworkManager/Settings/900";

/// A daemon that takes over `tunnel` at start, with a saved session of
/// `fake`, and the key of that session.
async fn taking_over(fake: &FakeProton, tunnel: &Arc<FakeTunnel>) -> (TestDaemon, [u8; 32]) {
    let session = fake_session(fake).await;
    let key = VpnKeys::from_ed25519_seed(session.vpn_key_seed.clone()).x25519_public();
    let t = TestDaemon::new(fake)
        .store(MemoryStore::with_session(&session))
        .tunnel(tunnel.clone())
        .start()
        .await;
    (t, key)
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_is_renewed_without_dropping() {
    let fake = FakeProton::start(lasting(Duration::from_secs(8))).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = logged_in(TestDaemon::new(&fake).tunnel(tunnel.clone())).await;
    let mut changes = property_changes(&t.proxy).await;
    connect_and_wait(&t).await;
    let first = expires(&t).await;

    // Renewed at half its life.
    let renewed = renewed_after(&t, first, Duration::from_secs(7)).await;
    assert!(certificate_requests(&fake).await >= 2);
    wait_for("the new expiry in NetworkManager", async || {
        tunnel.expiry_updates().iter().any(|(_, e)| *e == renewed)
    })
    .await;
    for (settings, _) in tunnel.expiry_updates() {
        assert_eq!(settings, "/org/freedesktop/NetworkManager/Settings/1");
    }
    assert_eq!(tunnel.downs_started(), 0);
    assert_eq!(tunnel.ups_started(), 1);
    assert_eq!(
        connection_states(&mut changes).await,
        [connection_state::CONNECTING, connection_state::CONNECTED]
    );
    assert_eq!(last_error(&t).await, no_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn renewal_failure_retries_then_expires() {
    let fake = FakeProton::start(lasting(Duration::from_secs(8))).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = logged_in(TestDaemon::new(&fake).tunnel(tunnel.clone())).await;
    connect_and_wait(&t).await;
    let expires = expires(&t).await;
    fake.set_failure(CERTIFICATE, Some(500));

    wait_until_within::<String>(
        &t.proxy,
        "ConnectionState",
        Duration::from_secs(12),
        |state| state == connection_state::DISCONNECTED,
    )
    .await;
    assert_eq!(last_error(&t).await.0, last_error::CERTIFICATE_EXPIRED);
    assert!(unix_now() >= expires);
    // The first certificate, then two tries or more.
    let requests = certificate_requests(&fake).await;
    assert!(requests >= 3, "{requests} certificate requests");
    assert_eq!(tunnel.downs(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_after_expiry_renews() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let clock = ManualClock::new();
    let events = FakeEvents::new();
    let t = logged_in(
        TestDaemon::new(&fake)
            .tunnel(tunnel.clone())
            .clock(clock.clone())
            .events(events.clone()),
    )
    .await;
    connect_and_wait(&t).await;
    let first = expires(&t).await;
    events.subscribed().await;

    // Asleep for 25 hours: the certificate expired meanwhile.
    clock.advance(Duration::from_secs(25 * HOUR));
    fake.set_clock_offset(Duration::from_secs(25 * HOUR));
    events.send(SystemEvent::Resumed);

    let renewed = renewed_after(&t, first, WAIT).await;
    assert!(renewed >= first + 25 * HOUR, "{renewed} after {first}");
    // The renewal and the expiry woke together, and asked once.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(certificate_requests(&fake).await, 2);
    assert!(tunnel.expiry_updates().iter().any(|(_, e)| *e == renewed));
    assert_eq!(tunnel.downs_started(), 0);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(last_error(&t).await, no_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn resume_before_refresh_time_changes_nothing() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let clock = ManualClock::new();
    let events = FakeEvents::new();
    let t = logged_in(
        TestDaemon::new(&fake)
            .tunnel(tunnel.clone())
            .clock(clock.clone())
            .events(events.clone()),
    )
    .await;
    connect_and_wait(&t).await;
    let first = expires(&t).await;
    events.subscribed().await;

    clock.advance(Duration::from_secs(HOUR));
    fake.set_clock_offset(Duration::from_secs(HOUR));
    events.send(SystemEvent::Resumed);

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(certificate_requests(&fake).await, 1);
    assert_eq!(expires(&t).await, first);
    assert!(tunnel.expiry_updates().is_empty());
    assert_eq!(tunnel.downs_started(), 0);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn expiry_waits_for_the_renewal_in_flight() {
    let fake = FakeProton::start(lasting(Duration::from_secs(8))).await;
    // Each certificate comes 4 s after it was issued. The first, issued at
    // 0, comes at 4; the renewal at half the life left asks at 6, and its
    // reply comes at 10: the certificate expires at 8 with it in flight.
    fake.set_delay(CERTIFICATE, Some(Duration::from_secs(4)));
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = logged_in(TestDaemon::new(&fake).tunnel(tunnel.clone())).await;
    assert_eq!(t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");
    wait_until_within::<String>(
        &t.proxy,
        "ConnectionState",
        Duration::from_secs(8),
        |state| state == connection_state::CONNECTED,
    )
    .await;
    let first = expires(&t).await;

    // Past the expiry, the renewal still waits for its reply.
    wait_for_within("the expiry", Duration::from_secs(8), async || {
        unix_now() > first
    })
    .await;
    assert_eq!(expires(&t).await, first);
    assert_eq!(certificate_requests(&fake).await, 2);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );

    renewed_after(&t, first, Duration::from_secs(5)).await;
    // The expiry asked for no certificate of its own: the next renewal is
    // over a second away.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(certificate_requests(&fake).await, 2);
    assert_eq!(tunnel.downs_started(), 0);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(last_error(&t).await, no_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn adopted_tunnel_gets_a_certificate() {
    let fake = FakeProton::start(without_two_factor()).await;
    // Far off: the renewal does not wait for it, as no certificate is known.
    let saved = unix_now() + 18 * HOUR;
    let tunnel = running_tunnel(Some(saved));
    let (t, key) = taking_over(&fake, &tunnel).await;

    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    let renewed = renewed_after(&t, saved, WAIT).await;
    assert!(renewed > unix_now() + 23 * HOUR, "{renewed}");
    assert_eq!(certificate_requests(&fake).await, 1);
    // For the key of the restored session, which the tunnel uses.
    assert_eq!(fake.client_keys(), [key]);
    wait_for("the new expiry in NetworkManager", async || {
        !tunnel.expiry_updates().is_empty()
    })
    .await;
    assert_eq!(
        tunnel.expiry_updates(),
        [(RUNNING_SETTINGS.to_string(), renewed)]
    );
    // The agent connects with it.
    let certificate = t
        .daemon
        .certificate_changes()
        .borrow()
        .clone()
        .expect("the certificate of the tunnel");
    assert_eq!(u64::try_from(certificate.expiration_time), Ok(renewed));
    assert_eq!(tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn adopted_expired_tunnel_is_renewed() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = running_tunnel(Some(unix_now() - 60));
    let (t, _) = taking_over(&fake, &tunnel).await;

    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    let renewed = renewed_after(&t, unix_now(), WAIT).await;
    assert!(renewed > unix_now() + 23 * HOUR, "{renewed}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(last_error(&t).await, no_error());
    assert_eq!(certificate_requests(&fake).await, 1);
    assert_eq!(tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn adopted_expired_tunnel_without_api_is_taken_down() {
    let fake = FakeProton::start(without_two_factor()).await;
    fake.set_failure(CERTIFICATE, Some(500));
    let tunnel = running_tunnel(Some(unix_now() - 60));
    let (t, _) = taking_over(&fake, &tunnel).await;

    // `disconnected` shows during the take-over too: the error tells the end.
    wait_until::<(String, String)>(&t.proxy, "LastError", |e| {
        e.0 == last_error::CERTIFICATE_EXPIRED
    })
    .await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert!(t.proxy.connection().await.unwrap().is_empty());
    assert_eq!(certificate_requests(&fake).await, 1);
    assert_eq!(tunnel.downs(), 1);
    assert_eq!(tunnel.up_now(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn adopted_tunnel_without_expiry_is_renewed() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = running_tunnel(None);
    let (t, key) = taking_over(&fake, &tunnel).await;

    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    let renewed = renewed_after(&t, 0, WAIT).await;
    assert!(renewed > unix_now() + 23 * HOUR, "{renewed}");
    assert_eq!(fake.client_keys(), [key]);
    wait_for("the new expiry in NetworkManager", async || {
        tunnel.expiry_updates() == [(RUNNING_SETTINGS.to_string(), renewed)]
    })
    .await;
    assert_eq!(last_error(&t).await, no_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn session_expiry_keeps_the_tunnel_until_certificate_expiry() {
    let fake = FakeProton::start(lasting(Duration::from_secs(8))).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = logged_in(TestDaemon::new(&fake).tunnel(tunnel.clone())).await;
    connect_and_wait(&t).await;
    let expires = expires(&t).await;
    fake.expire_access_token();
    fake.set_failure("/auth/refresh", Some(422));

    // The renewal at half life finds the session expired.
    wait_until_within::<(String, String)>(&t.proxy, "LastError", Duration::from_secs(7), |e| {
        e.0 == last_error::SESSION_EXPIRED
    })
    .await;
    wait_for_session_state(&t.proxy, session_state::LOGGED_OUT).await;
    assert!(unix_now() < expires);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );

    // The tunnel stays until its certificate expires.
    wait_until_within::<String>(
        &t.proxy,
        "ConnectionState",
        Duration::from_secs(8),
        |state| state == connection_state::DISCONNECTED,
    )
    .await;
    assert!(unix_now() >= expires);
    assert_eq!(last_error(&t).await.0, last_error::CERTIFICATE_EXPIRED);
    assert_eq!(tunnel.downs(), 1);
    // No renewal after the session expired.
    assert_eq!(certificate_requests(&fake).await, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_during_certificate_request() {
    let fake = FakeProton::start(without_two_factor()).await;
    fake.set_delay(CERTIFICATE, Some(Duration::from_secs(2)));
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = logged_in(TestDaemon::new(&fake).tunnel(tunnel.clone())).await;

    assert_eq!(t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");
    tokio::time::sleep(Duration::from_millis(100)).await;
    t.proxy.disconnect().await.unwrap();

    wait_for_connection_state(&t.proxy, connection_state::DISCONNECTED).await;
    assert_eq!(certificate_requests(&fake).await, 1);
    // The certificate came, and no tunnel followed it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(tunnel.ups_started(), 0);
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert!(t.proxy.connection().await.unwrap().is_empty());
    assert_eq!(last_error(&t).await, no_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn country_fills_in_when_the_list_comes_late() {
    let fake = FakeProton::start(without_two_factor()).await;
    fake.set_delay("/vpn/v1/logicals", Some(Duration::from_secs(12)));
    let tunnel = running_tunnel(Some(unix_now() + 18 * HOUR));
    let started = Instant::now();
    let (t, _) = taking_over(&fake, &tunnel).await;

    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    let connection =
        wait_until_within::<Dict>(&t.proxy, "Connection", Duration::from_secs(20), |c| {
            c.contains_key(keys::COUNTRY)
        })
        .await;
    assert_eq!(text(&connection, keys::COUNTRY), "CH");
    assert_eq!(text(&connection, keys::ENTRY_IP), "198.18.77.2");
    assert!(
        started.elapsed() >= Duration::from_secs(10),
        "the list came after {:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn events_subscription_is_retried() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let clock = ManualClock::new();
    // Tried again after 1 s, then after 2 s.
    let events = FakeEvents::failing(2);
    let t = logged_in(
        TestDaemon::new(&fake)
            .tunnel(tunnel.clone())
            .clock(clock.clone())
            .events(events.clone()),
    )
    .await;
    connect_and_wait(&t).await;
    let first = expires(&t).await;
    events.subscribed().await;
    assert_eq!(events.attempts(), 3);

    // Past the renewal time: the resume is seen, and renews.
    clock.advance(Duration::from_secs(19 * HOUR));
    fake.set_clock_offset(Duration::from_secs(19 * HOUR));
    events.send(SystemEvent::Resumed);

    renewed_after(&t, first, WAIT).await;
    assert_eq!(certificate_requests(&fake).await, 2);
    assert_eq!(tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn restore_loading_at_take_over_then_renews() {
    let fake = FakeProton::start(without_two_factor()).await;
    let session = fake_session(&fake).await;
    let key = VpnKeys::from_ed25519_seed(session.vpn_key_seed.clone()).x25519_public();
    let store = MemoryStore::holding_load(&session);
    let saved = unix_now() + 18 * HOUR;
    let tunnel = running_tunnel(Some(saved));
    let t = TestDaemon::new(&fake)
        .store(store.clone())
        .tunnel(tunnel.clone())
        .start()
        .await;

    // Taken over while the Secret Service has not answered yet.
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    wait_for_session_state(&t.proxy, session_state::RESTORING).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(certificate_requests(&fake).await, 0);

    store.release_load();
    let renewed = renewed_after(&t, saved, WAIT).await;
    assert!(renewed > unix_now() + 23 * HOUR, "{renewed}");
    assert_eq!(fake.client_keys(), [key]);
    assert_eq!(tunnel.downs_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn restore_without_a_session_takes_down_an_expired_tunnel() {
    let fake = FakeProton::start(without_two_factor()).await;
    let store = MemoryStore::holding_empty_load();
    let tunnel = running_tunnel(Some(unix_now() - 60));
    let t = TestDaemon::new(&fake)
        .store(store.clone())
        .tunnel(tunnel.clone())
        .start()
        .await;

    // The last try waits for the session being restored.
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    wait_for_session_state(&t.proxy, session_state::RESTORING).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );

    // The store has none: the tunnel goes at once.
    store.release_load();
    wait_until::<(String, String)>(&t.proxy, "LastError", |e| {
        e.0 == last_error::CERTIFICATE_EXPIRED
    })
    .await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert_eq!(certificate_requests(&fake).await, 0);
    assert_eq!(tunnel.downs(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn fresh_login_never_renews_a_tunnel_taken_over() {
    let fake = FakeProton::start(without_two_factor()).await;
    let expires = unix_now() + 6;
    let tunnel = running_tunnel(Some(expires));
    // No saved session: the login after the take-over has keys of its own.
    let t = TestDaemon::new(&fake).tunnel(tunnel.clone()).start().await;
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;

    wait_until_within::<(String, String)>(&t.proxy, "LastError", Duration::from_secs(10), |e| {
        e.0 == last_error::CERTIFICATE_EXPIRED
    })
    .await;
    assert!(unix_now() >= expires);
    assert_eq!(certificate_requests(&fake).await, 0);
    assert!(tunnel.expiry_updates().is_empty());
    assert_eq!(tunnel.downs(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn fresh_login_never_renews_a_tunnel_found_later() {
    let fake = FakeProton::start(without_two_factor()).await;
    // NetworkManager does not answer the take-over, and the tunnel the
    // previous daemon left has an expired certificate.
    let tunnel = FakeTunnel::new(Knobs {
        preexisting: Some(TunnelHandle {
            certificate_expires: Some(unix_now() - 60),
            ..FakeTunnel::handle("Velia CH#1", "wireguard", Some("velia0"))
        }),
        find_failures: 5,
        ..Knobs::default()
    });
    let t = logged_in(TestDaemon::new(&fake).tunnel(tunnel.clone())).await;
    wait_until_within::<(String, String)>(&t.proxy, "LastError", Duration::from_secs(15), |e| {
        e.0 == last_error::NETWORK_MANAGER
    })
    .await;

    // The connection finds it before its `up`, and does not renew it with
    // the keys of this login.
    assert_eq!(t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");
    wait_until::<(String, String)>(&t.proxy, "LastError", |e| {
        e.0 == last_error::CERTIFICATE_EXPIRED
    })
    .await;
    assert_eq!(certificate_requests(&fake).await, 0);
    assert_eq!(tunnel.ups_started(), 0);
    assert_eq!(tunnel.downs(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn tunnel_left_by_a_timed_out_up_is_renewed() {
    let fake = FakeProton::start(without_two_factor()).await;
    // NetworkManager brings the tunnel up although `up` timed out.
    let tunnel = FakeTunnel::new(Knobs {
        fail_with: Some(|| velia_net::NetError::Timeout),
        up_anyway: true,
        ..Knobs::default()
    });
    let t = logged_in(TestDaemon::new(&fake).tunnel(tunnel.clone())).await;
    assert_eq!(t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");
    wait_until::<(String, String)>(&t.proxy, "LastError", |e| {
        e.0 == last_error::NETWORK_MANAGER
    })
    .await;
    wait_for_connection_state(&t.proxy, connection_state::DISCONNECTED).await;

    // The next connection finds it: it carries the keys of this session,
    // which renew its certificate at once, none being in memory.
    assert_eq!(t.proxy.connect(HashMap::new()).await.unwrap(), "CH#1");
    wait_for_connection_state(&t.proxy, connection_state::CONNECTED).await;
    wait_for("the renewal of the tunnel found", async || {
        tunnel.expiry_updates().len() == 1
    })
    .await;
    assert!(t.daemon.certificate_changes().borrow().is_some());
    assert_eq!(certificate_requests(&fake).await, 2);
    let keys = fake.client_keys();
    assert_eq!(keys[0], keys[1]);
    assert_eq!(tunnel.ups_started(), 1);
}
