//! The daemon skeleton on a private bus: initial properties, change signals
//! and one instance per bus.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::held_back::HeldBack;
use futures_util::{FutureExt, StreamExt};
use velia_api::{ApiClient, ClientIdentity};
use velia_core::{DAEMON_BUS_NAME, DAEMON_INTERFACE, DAEMON_OBJECT_PATH};
use velia_daemon::{Config, Daemon, DaemonBuilder, ServeError, serve};
use velia_dbus::{Daemon1Proxy, connection_state, session_state};
use velia_testkit::PrivateBus;
use zbus::fdo::{PropertiesChanged, PropertiesChangedStream};
use zbus::proxy::CacheProperties;

fn daemon() -> Arc<Daemon> {
    // The API at a closed port: the skeleton makes no API call, and writes
    // no file.
    let config = Config::for_tests(&std::env::temp_dir().join("velia-skeleton-test"));
    let api = ApiClient::new_insecure_for_tests(
        &config.api_base_url,
        ClientIdentity::new("0.1.0", "test", "1"),
    );
    DaemonBuilder::new(config, api).build()
}

async fn served(bus: &PrivateBus) -> (zbus::Connection, Arc<Daemon>) {
    let conn = bus.connect().await.expect("connection to the private bus");
    let daemon = daemon();
    serve(&conn, daemon.clone()).await.expect("serve");
    (conn, daemon)
}

#[tokio::test(flavor = "multi_thread")]
async fn properties_have_initial_values() {
    let bus = PrivateBus::start().expect("private bus");
    let (_service, _daemon) = served(&bus).await;
    let client = bus.connect().await.unwrap();
    let proxy = Daemon1Proxy::new(&client).await.unwrap();

    assert_eq!(proxy.version().await.unwrap(), env!("CARGO_PKG_VERSION"));
    assert_eq!(
        proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
    assert_eq!(proxy.account_name().await.unwrap(), "");
    assert!(!proxy.session_persistent().await.unwrap());
    assert_eq!(
        proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert!(proxy.connection().await.unwrap().is_empty());
    assert_eq!(
        proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
}

/// The PropertiesChanged signals of the daemon object, as seen by `client`.
async fn property_changes(client: &zbus::Connection) -> PropertiesChangedStream {
    let properties = zbus::fdo::PropertiesProxy::builder(client)
        .destination(DAEMON_BUS_NAME)
        .path(DAEMON_OBJECT_PATH)
        .build()
        .await
        .unwrap();
    properties.receive_properties_changed().await.unwrap()
}

async fn next_change(changes: &mut PropertiesChangedStream) -> PropertiesChanged {
    tokio::time::timeout(Duration::from_secs(5), changes.next())
        .await
        .expect("PropertiesChanged within 5 s")
        .expect("signal stream open")
}

fn changed_keys(signal: &PropertiesChanged) -> Vec<String> {
    let args = signal.args().unwrap();
    let mut keys: Vec<String> = args
        .changed_properties()
        .keys()
        .map(|k| k.to_string())
        .collect();
    keys.sort_unstable();
    keys
}

#[tokio::test(flavor = "multi_thread")]
async fn state_update_emits_one_properties_changed() {
    let bus = PrivateBus::start().expect("private bus");
    let (_service, daemon) = served(&bus).await;
    let client = bus.connect().await.unwrap();
    let mut changes = property_changes(&client).await;

    // Changes nothing, so it emits nothing: the first signal below must be
    // the one of the second update.
    daemon
        .state
        .update(|s| s.connection_state = connection_state::DISCONNECTED)
        .await;
    daemon
        .state
        .update(|s| s.connection_state = connection_state::CONNECTING)
        .await;

    let signal = next_change(&mut changes).await;
    let args = signal.args().unwrap();
    assert_eq!(args.interface_name().as_str(), DAEMON_INTERFACE);
    let changed = args.changed_properties();
    let keys: Vec<&str> = changed.keys().copied().collect();
    assert_eq!(keys, ["ConnectionState"]);
    assert_eq!(
        changed["ConnectionState"].downcast_ref::<&str>().unwrap(),
        connection_state::CONNECTING
    );
    assert!(args.invalidated_properties().is_empty());

    let more = tokio::time::timeout(Duration::from_millis(300), changes.next()).await;
    assert!(more.is_err(), "a second PropertiesChanged arrived");
}

/// On a current-thread runtime nothing else runs while `update` is polled,
/// so `now_or_never` drops it while its signal is still on the way.
#[tokio::test(flavor = "current_thread")]
async fn dropped_update_still_emits_in_order() {
    let bus = PrivateBus::start().expect("private bus");
    let (_service, daemon) = served(&bus).await;
    let client = bus.connect().await.unwrap();
    let mut changes = property_changes(&client).await;

    let finished = daemon
        .state
        .update(|s| s.connection_state = connection_state::CONNECTING)
        .now_or_never();
    assert!(finished.is_none(), "update was not dropped mid-emission");
    assert_eq!(
        daemon.state.snapshot().connection_state,
        connection_state::CONNECTING
    );
    daemon
        .state
        .update(|s| s.last_error = ("tunnel-lost".to_string(), "lost".to_string()))
        .await;

    let first = next_change(&mut changes).await;
    assert_eq!(changed_keys(&first), ["ConnectionState"]);
    let second = next_change(&mut changes).await;
    assert_eq!(changed_keys(&second), ["LastError"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn second_instance_cannot_own_the_name() {
    let bus = PrivateBus::start().expect("private bus");
    let (_first, _daemon) = served(&bus).await;
    let conn = bus.connect().await.unwrap();

    match serve(&conn, daemon()).await {
        Err(ServeError::AlreadyRunning) => {}
        other => panic!("expected AlreadyRunning, got {other:?}"),
    }

    // The first instance still answers on the name.
    let proxy = Daemon1Proxy::new(&conn).await.unwrap();
    assert_eq!(
        proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
}

/// zbus reads method calls for the object server in a task of its own, and
/// drops every call that arrives before that task listens. Here the task is
/// held back, as on a loaded machine: `serve` must leave the name free until
/// the object server answers, or a call made as soon as the name has an owner,
/// as a call queued by D-Bus activation is, never gets an answer.
#[tokio::test(flavor = "multi_thread")]
async fn name_is_taken_once_the_object_server_answers() {
    let bus = PrivateBus::start().expect("private bus");
    let runtime = HeldBack::new();
    let conn = zbus::connection::Builder::address(bus.address())
        .runtime(runtime.clone())
        .build()
        .await
        .expect("connection on the held-back runtime");
    let client = bus.connect().await.unwrap();
    let names = zbus::fdo::DBusProxy::new(&client).await.unwrap();
    let proxy = Daemon1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();

    let serving = tokio::spawn(async move { serve(&conn, daemon()).await.map(|()| conn) });
    let started = std::time::Instant::now();
    while runtime.held() == 0 {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "zbus started no object server task"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The name stays free while nothing reads method calls.
    let watched = std::time::Instant::now();
    while watched.elapsed() < Duration::from_secs(2) {
        let owned = names
            .name_has_owner(DAEMON_BUS_NAME.try_into().unwrap())
            .await
            .unwrap();
        if owned {
            let read = tokio::time::timeout(Duration::from_secs(1), proxy.version()).await;
            runtime.release();
            panic!(
                "the name was taken while nothing read method calls; \
                 a Version read then ended with {read:?}"
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    runtime.release();
    let _conn = tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .expect("serve returns once the object server answers")
        .unwrap()
        .expect("serve");
    let version = tokio::time::timeout(Duration::from_secs(5), proxy.version())
        .await
        .expect("Version answered within 5 s")
        .unwrap();
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
}
