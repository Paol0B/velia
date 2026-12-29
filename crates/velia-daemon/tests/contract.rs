//! The live service introspects as the contract, `velia_dbus::CONTRACT_XML`:
//! the same methods, arguments and properties, with the same names and types.

use tempfile::TempDir;
use velia_api::{ApiClient, ClientIdentity};
use velia_core::{DAEMON_BUS_NAME, DAEMON_INTERFACE, DAEMON_OBJECT_PATH};
use velia_daemon::{Config, DaemonBuilder, HelperBus, serve};
use velia_dbus::{Daemon1Proxy, DaemonError, helper_state};
use velia_testkit::PrivateBus;
use velia_testkit::introspection::members;

/// A daemon served on a private bus, with the API at a closed port, and a
/// client connection.
async fn served() -> (PrivateBus, TempDir, zbus::Connection) {
    served_with(None).await
}

/// [`served`] with `helper` in place of the tests' configuration's.
async fn served_with(helper: Option<HelperBus>) -> (PrivateBus, TempDir, zbus::Connection) {
    let bus = PrivateBus::start().expect("private bus");
    let service = bus.connect().await.expect("daemon connection");
    let dir = TempDir::new().expect("temporary directory");
    let mut config = Config::for_tests(dir.path());
    if let Some(helper) = helper {
        config.helper = helper;
    }
    let api = ApiClient::new_insecure_for_tests(
        &config.api_base_url,
        ClientIdentity::new("0.1.0", "test", "1"),
    );
    serve(&service, DaemonBuilder::new(config, api).build())
        .await
        .expect("serve");
    let client = bus.connect().await.expect("client connection");
    (bus, dir, client)
}

#[tokio::test(flavor = "multi_thread")]
async fn introspection_matches_contract() {
    // The API at a closed port: introspection makes no API call.
    let (_bus, _dir, client) = served().await;
    let live = zbus::fdo::IntrospectableProxy::builder(&client)
        .destination(DAEMON_BUS_NAME)
        .path(DAEMON_OBJECT_PATH)
        .build()
        .await
        .expect("Introspectable proxy")
        .introspect()
        .await
        .expect("introspection data");

    let contract = members(velia_dbus::CONTRACT_XML, DAEMON_INTERFACE);
    // The size of the whole contract.
    assert_eq!(contract.methods.len(), 18, "{contract:?}");
    assert_eq!(contract.properties.len(), 18, "{contract:?}");
    for method in [
        "SetSettings",
        "ListProfiles",
        "SaveProfile",
        "DeleteProfile",
        "Reconnect",
        "ChangeServer",
        "NetShieldStats",
    ] {
        assert!(contract.methods.contains_key(method), "{method}");
    }
    for property in ["Settings", "StealthAvailable", "MaxTier", "ChangeServerAt"] {
        assert!(contract.properties.contains_key(property), "{property}");
    }
    assert_eq!(contract.properties["MaxTier"].0, "i");
    assert_eq!(contract.methods["DisableKillSwitch"], []);
    assert_eq!(
        contract.properties["KillSwitchActive"],
        ("b".to_string(), "read".to_string())
    );
    assert_eq!(
        contract.properties["HelperState"],
        ("s".to_string(), "read".to_string())
    );
    // The location and the recents.
    let read = |kind: &str| (kind.to_string(), "read".to_string());
    assert_eq!(contract.properties["Location"], read("a{sv}"));
    assert_eq!(contract.properties["Recents"], read("aa{sv}"));
    let input = |name: &str, kind: &str| (name.to_string(), kind.to_string(), "in".to_string());
    assert_eq!(
        contract.methods["PinRecent"],
        [input("target", "a{sv}"), input("pinned", "b")]
    );
    assert_eq!(contract.methods["RemoveRecent"], [input("target", "a{sv}")]);
    // The protection applied, the pending settings, the Wi-Fi and the reset.
    assert_eq!(contract.properties["ProtectionApplied"], read("a{sv}"));
    assert_eq!(contract.properties["PendingSettings"], read("as"));
    assert_eq!(contract.properties["Wifi"], read("a{sv}"));
    assert_eq!(
        contract.methods["ResetSettings"],
        [("pending".to_string(), "as".to_string(), "out".to_string())]
    );
    assert_eq!(
        contract.signals.keys().collect::<Vec<_>>(),
        ["ProfilesChanged", "ServersChanged"]
    );
    assert_eq!(contract.signals["ServersChanged"], []);
    assert_eq!(
        members(&live, DAEMON_INTERFACE),
        contract,
        "live introspection:\n{live}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn helper_state_starts_unknown() {
    // No `velia-helper` at all: the read of its state at start fails
    // silently, so nothing is known.
    let (_bus, _dir, client) = served_with(Some(HelperBus::None)).await;
    let proxy = Daemon1Proxy::new(&client).await.expect("Daemon1 proxy");

    assert_eq!(proxy.helper_state().await.unwrap(), helper_state::UNKNOWN);
    assert!(!proxy.kill_switch_active().await.unwrap());
    assert_eq!(proxy.last_error().await.unwrap().0, "");
    // Without the service the call fails, and
    // the kill switch is not shown on.
    match proxy.disable_kill_switch().await {
        Err(DaemonError::Internal(_)) => {}
        other => panic!("expected Internal, got {other:?}"),
    }
    assert!(!proxy.kill_switch_active().await.unwrap());
}
