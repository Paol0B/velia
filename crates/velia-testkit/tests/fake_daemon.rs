//! The scriptable fake of `velia-daemon`: the same contract as the daemon,
//! the states of its scenarios, its signals, its knobs, and the binary that
//! never serves on the user's session bus.

use std::collections::{HashMap, HashSet};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use velia_core::{DAEMON_BUS_NAME, DAEMON_INTERFACE, DAEMON_OBJECT_PATH};
use velia_dbus::{Daemon1Proxy, DaemonError, connection_state, keys, session_state};
use velia_testkit::introspection::members;
use velia_testkit::{FakeDaemon, PrivateBus, Scenario, fake_servers};
use zbus::OwnedVariant;
use zbus::Variant;
use zbus::proxy::CacheProperties;

const WAIT: Duration = Duration::from_secs(5);

async fn served(scenario: Scenario) -> (PrivateBus, FakeDaemon, Daemon1Proxy<'static>) {
    let bus = PrivateBus::start().expect("private bus");
    let service = bus.connect().await.expect("service connection");
    let fake = FakeDaemon::serve(&service, scenario).await.expect("serve");
    let client = bus.connect().await.expect("client connection");
    let proxy = Daemon1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .expect("Daemon1 proxy");
    (bus, fake, proxy)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test(flavor = "multi_thread")]
async fn fake_daemon_matches_contract() {
    let (_bus, _fake, proxy) = served(Scenario::Disconnected).await;
    let live = zbus::fdo::IntrospectableProxy::builder(proxy.inner().connection())
        .destination(DAEMON_BUS_NAME)
        .path(DAEMON_OBJECT_PATH)
        .build()
        .await
        .unwrap()
        .introspect()
        .await
        .unwrap();
    assert_eq!(
        members(&live, DAEMON_INTERFACE),
        members(velia_dbus::CONTRACT_XML, DAEMON_INTERFACE),
        "live introspection:\n{live}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn scenarios_have_their_states() {
    use connection_state::{CONNECTED, CONNECTING, DISCONNECTED, RECONNECTING};
    use session_state::{LOGGED_IN, LOGGED_OUT, TWO_FACTOR_REQUIRED};

    let expected = [
        (Scenario::LoggedOut, LOGGED_OUT, DISCONNECTED),
        (Scenario::LoggedOutBlocking, LOGGED_OUT, DISCONNECTED),
        (Scenario::TwoFactor, TWO_FACTOR_REQUIRED, DISCONNECTED),
        (Scenario::Disconnected, LOGGED_IN, DISCONNECTED),
        (Scenario::DisconnectedAdvanced, LOGGED_IN, DISCONNECTED),
        (Scenario::Connecting, LOGGED_IN, CONNECTING),
        (Scenario::Connected, LOGGED_IN, CONNECTED),
        (Scenario::ConnectedFree, LOGGED_IN, CONNECTED),
        (Scenario::ConnectedKillSwitch, LOGGED_IN, CONNECTED),
        (Scenario::Reconnecting, LOGGED_IN, RECONNECTING),
        (Scenario::ErrorHelper, LOGGED_IN, DISCONNECTED),
        (Scenario::NoticeSettings, LOGGED_IN, DISCONNECTED),
        (Scenario::Empty, LOGGED_IN, DISCONNECTED),
    ];
    let names = [
        "logged-out",
        "logged-out-blocking",
        "two-factor",
        "disconnected",
        "disconnected-advanced",
        "connecting",
        "connected",
        "connected-free",
        "connected-kill-switch",
        "reconnecting",
        "error-helper",
        "notice-settings",
        "empty",
    ];
    for ((scenario, session, connection), name) in expected.into_iter().zip(names) {
        assert_eq!(scenario.name(), name);
        assert_eq!(Scenario::from_name(name), Some(scenario));
        let (_bus, _fake, proxy) = served(scenario).await;
        assert_eq!(proxy.session_state().await.unwrap(), session, "{name}");
        assert_eq!(
            proxy.connection_state().await.unwrap(),
            connection,
            "{name}"
        );
        // The kill switch rules stay in place while connected, as the real daemon.
        assert_eq!(
            proxy.kill_switch_active().await.unwrap(),
            matches!(
                scenario,
                Scenario::ConnectedKillSwitch
                    | Scenario::LoggedOutBlocking
                    | Scenario::DisconnectedAdvanced
            ),
            "{name}"
        );
        let logged_in = session == LOGGED_IN;
        let location = proxy.location().await.unwrap();
        assert_eq!(!location.is_empty(), logged_in, "{name}");
        if logged_in {
            let countries = proxy.list_countries().await.unwrap();
            let codes: Vec<String> = countries
                .iter()
                .map(|c| String::try_from(c[keys::CODE].clone()).unwrap())
                .collect();
            if scenario == Scenario::Empty {
                assert!(codes.is_empty(), "{codes:?}");
            } else {
                for code in ["CH", "IT", "SE", "US", "IS"] {
                    assert!(codes.iter().any(|c| c == code), "{name}: {codes:?}");
                }
            }
        } else {
            match proxy.list_countries().await {
                Err(DaemonError::InvalidState(_)) => {}
                other => panic!("{name}: {other:?}"),
            }
        }
    }
    assert_eq!(Scenario::from_name("nothing"), None);

    let (_bus, _fake, proxy) = served(Scenario::Connected).await;
    let connection = proxy.connection().await.unwrap();
    let text = |key: &str| String::try_from(connection[key].clone()).unwrap();
    assert_eq!(text(keys::SERVER), "CH#1");
    assert_eq!(text(keys::CITY), "Zurich");
    assert_eq!(text(keys::PROTOCOL), "wireguard");
    let since = u64::try_from(connection[keys::SINCE].clone()).unwrap();
    assert!(now().abs_diff(since + 3723) <= 2, "{since}");
    assert_eq!(proxy.max_tier().await.unwrap(), 2);
    let location = proxy.location().await.unwrap();
    assert_eq!(
        String::try_from(location[keys::LOCATION_IP].clone()).unwrap(),
        "203.0.113.7"
    );
    assert_eq!(
        String::try_from(location[keys::COUNTRY].clone()).unwrap(),
        "IT"
    );

    let (_bus, _fake, proxy) = served(Scenario::ConnectedFree).await;
    assert_eq!(proxy.max_tier().await.unwrap(), 0);
    assert!(proxy.change_server_at().await.unwrap() > now());

    let (_bus, _fake, proxy) = served(Scenario::LoggedOutBlocking).await;
    assert!(proxy.kill_switch_active().await.unwrap());
    let settings = proxy.settings().await.unwrap();
    assert_eq!(
        String::try_from(settings[keys::KILL_SWITCH].clone()).unwrap(),
        "advanced"
    );

    let (_bus, _fake, proxy) = served(Scenario::ErrorHelper).await;
    assert_eq!(proxy.last_error().await.unwrap().0, "helper");
    let (_bus, _fake, proxy) = served(Scenario::NoticeSettings).await;
    assert_eq!(proxy.last_error().await.unwrap().0, "settings");
}

#[tokio::test(flavor = "multi_thread")]
async fn set_scenario_emits_one_signal() {
    let (_bus, fake, proxy) = served(Scenario::Disconnected).await;
    let properties = zbus::fdo::PropertiesProxy::builder(proxy.inner().connection())
        .destination(DAEMON_BUS_NAME)
        .path(DAEMON_OBJECT_PATH)
        .build()
        .await
        .unwrap();
    let mut changes = properties.receive_properties_changed().await.unwrap();
    fake.set_scenario(Scenario::Connected).await.unwrap();
    let signal = tokio::time::timeout(WAIT, changes.next())
        .await
        .unwrap()
        .unwrap();
    let args = signal.args().unwrap();
    let changed: HashSet<&str> = args.changed_properties().keys().copied().collect();
    assert!(changed.contains("ConnectionState"), "{changed:?}");
    assert!(changed.contains("Connection"), "{changed:?}");
    // Only what changed: the session stays logged in.
    assert!(!changed.contains("SessionState"), "{changed:?}");
    assert!(
        tokio::time::timeout(Duration::from_millis(300), changes.next())
            .await
            .is_err()
    );
    assert_eq!(
        proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );

    fake.set_property("AccountName", OwnedVariant::from(zbus::Str::from("other")))
        .await
        .unwrap();
    tokio::time::timeout(WAIT, changes.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(proxy.account_name().await.unwrap(), "other");

    let mut servers = proxy.receive_servers_changed().await.unwrap();
    fake.emit_servers_changed().await.unwrap();
    tokio::time::timeout(WAIT, servers.next()).await.unwrap();
    let mut profiles = proxy.receive_profiles_changed().await.unwrap();
    fake.emit_profiles_changed().await.unwrap();
    tokio::time::timeout(WAIT, profiles.next()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn delay_and_fail_next_apply_once() {
    let (_bus, fake, proxy) = served(Scenario::Disconnected).await;
    fake.fail_next("Connect", "NoServer", "no server today");
    let target = || HashMap::from([(keys::COUNTRY, Variant::from("SE"))]);
    match proxy.connect(target()).await {
        Err(DaemonError::NoServer(message)) => assert_eq!(message, "no server today"),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    assert_eq!(proxy.connect(target()).await.unwrap(), "SE#1");

    fake.delay("ListCountries", Duration::from_millis(400));
    let started = Instant::now();
    proxy.list_countries().await.unwrap();
    assert!(started.elapsed() >= Duration::from_millis(400));
    let started = Instant::now();
    proxy.list_countries().await.unwrap();
    assert!(started.elapsed() < Duration::from_millis(400));

    let calls = fake.calls();
    let methods: Vec<&str> = calls.iter().map(|c| c.method.as_str()).collect();
    assert_eq!(
        methods,
        ["Connect", "Connect", "ListCountries", "ListCountries"]
    );
    assert!(calls[0].args.contains("SE"), "{:?}", calls[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn scripted_behaviour() {
    let (_bus, _fake, proxy) = served(Scenario::LoggedOut).await;
    let login = |password: &str| {
        let pipe = velia_dbus::client::password_pipe(&password.to_string().into()).unwrap();
        let proxy = proxy.clone();
        async move { proxy.login("someone", pipe.into(), HashMap::new()).await }
    };
    match login("bad").await {
        Err(DaemonError::WrongCredentials(_)) => {}
        other => panic!("{other:?}"),
    }
    let (result, details) = login("totp").await.unwrap();
    assert_eq!(result, "two-factor-required");
    let methods = Vec::<String>::try_from(details[keys::METHODS].clone()).unwrap();
    assert_eq!(methods, ["totp"]);
    assert_eq!(proxy.submit_totp("123456").await.unwrap().0, "logged-in");
    proxy.logout().await.unwrap();
    let (result, details) = login("fido").await.unwrap();
    assert_eq!(result, "two-factor-required");
    let methods = Vec::<String>::try_from(details[keys::METHODS].clone()).unwrap();
    assert_eq!(methods, ["fido2"]);
    proxy.logout().await.unwrap();
    assert_eq!(
        login("human").await.unwrap().0,
        "human-verification-required"
    );
    let (result, _) = login("totp").await.unwrap();
    assert_eq!(result, "two-factor-required");
    assert_eq!(proxy.submit_totp("123456").await.unwrap().0, "logged-in");
    assert_eq!(
        proxy.session_state().await.unwrap(),
        session_state::LOGGED_IN
    );

    let server = proxy
        .connect(HashMap::from([(keys::COUNTRY, Variant::from("CH"))]))
        .await
        .unwrap();
    assert_eq!(server, "CH#1");
    assert_eq!(
        proxy.connection_state().await.unwrap(),
        connection_state::CONNECTING
    );
    wait_state(&proxy, connection_state::CONNECTED).await;
    let mut switch = HashMap::from([(keys::COUNTRY, Variant::from("SE"))]);
    match proxy.connect(switch.clone()).await {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("{other:?}"),
    }
    switch.insert(keys::SWITCH, Variant::from(true));
    proxy.connect(switch).await.unwrap();
    assert_eq!(
        proxy.connection_state().await.unwrap(),
        connection_state::RECONNECTING
    );
    wait_state(&proxy, connection_state::CONNECTED).await;
    let connection = proxy.connection().await.unwrap();
    assert_eq!(
        String::try_from(connection[keys::SERVER].clone()).unwrap(),
        "SE#1"
    );
    proxy.disconnect().await.unwrap();
    assert_eq!(
        proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );

    let (_bus, _fake, proxy) = served(Scenario::LoggedOutBlocking).await;
    proxy.disable_kill_switch().await.unwrap();
    assert!(!proxy.kill_switch_active().await.unwrap());
}

fn mode(value: &str) -> HashMap<&'static str, Variant<'_>> {
    HashMap::from([(keys::KILL_SWITCH, Variant::from(value))])
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reconnection_ends_connected_and_keeps_the_error() {
    let (_bus, fake, proxy) = served(Scenario::Reconnecting).await;
    assert_eq!(
        proxy.connection_state().await.unwrap(),
        connection_state::RECONNECTING
    );
    fake.finish_reconnect().await.unwrap();
    assert_eq!(
        proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    // The contract: a successful reconnection leaves `LastError` as it is.
    let (kind, _) = proxy.last_error().await.unwrap();
    assert_eq!(kind, velia_dbus::last_error::TUNNEL_LOST);
    let connection = proxy.connection().await.unwrap();
    assert!(connection.contains_key(keys::SINCE));
    assert!(!connection.contains_key(keys::NEXT_ATTEMPT));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_kill_switch_follows_the_real_daemons_rule() {
    // Standard: engaged from connecting to the user's Disconnect.
    let (_bus, fake, proxy) = served(Scenario::Disconnected).await;
    proxy.set_settings(mode("standard")).await.unwrap();
    assert!(!proxy.kill_switch_active().await.unwrap());
    proxy
        .connect(HashMap::from([(keys::COUNTRY, Variant::from("CH"))]))
        .await
        .unwrap();
    assert!(proxy.kill_switch_active().await.unwrap(), "connecting");
    wait_state(&proxy, connection_state::CONNECTED).await;
    assert!(proxy.kill_switch_active().await.unwrap(), "connected");
    fake.set_scenario(Scenario::Reconnecting).await.unwrap();
    proxy.set_settings(mode("standard")).await.unwrap();
    assert!(proxy.kill_switch_active().await.unwrap(), "reconnecting");
    proxy.disconnect().await.unwrap();
    assert!(!proxy.kill_switch_active().await.unwrap(), "disconnected");
    // Turning it off while engaged releases it.
    let (_bus, _fake, proxy) = served(Scenario::ConnectedKillSwitch).await;
    assert!(proxy.kill_switch_active().await.unwrap());
    proxy.set_settings(mode("off")).await.unwrap();
    assert!(!proxy.kill_switch_active().await.unwrap());

    // Advanced: blocking whenever the setting is on.
    let (_bus, _fake, proxy) = served(Scenario::Connected).await;
    proxy.set_settings(mode("advanced")).await.unwrap();
    assert!(proxy.kill_switch_active().await.unwrap());
    proxy.disconnect().await.unwrap();
    assert!(proxy.kill_switch_active().await.unwrap(), "advanced, off");
    proxy.set_settings(mode("off")).await.unwrap();
    assert!(!proxy.kill_switch_active().await.unwrap());
}

fn text(dict: &HashMap<String, OwnedVariant>, key: &str) -> String {
    String::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key}: {e}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn new_scenarios_have_their_states() {
    let (_bus, _fake, proxy) = served(Scenario::ConnectedUs).await;
    assert_eq!(Scenario::ConnectedUs.name(), "connected-us");
    let connection = proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::SERVER), "US#5");
    assert_eq!(text(&connection, keys::CITY), "New York");
    assert_eq!(text(&connection, keys::STATE), "New York");

    let (_bus, _fake, proxy) = served(Scenario::ConnectedPending).await;
    assert_eq!(Scenario::ConnectedPending.name(), "connected-pending");
    assert_eq!(
        proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    assert_eq!(proxy.pending_settings().await.unwrap(), ["Ipv6"]);
    proxy.reconnect().await.unwrap();
    assert!(proxy.pending_settings().await.unwrap().is_empty());

    let (_bus, _fake, proxy) = served(Scenario::DisconnectedHelperRefused).await;
    assert_eq!(
        Scenario::DisconnectedHelperRefused.name(),
        "disconnected-helper-refused"
    );
    let settings = proxy.settings().await.unwrap();
    assert_eq!(text(&settings, keys::KILL_SWITCH), "standard");
    let applied = proxy.protection_applied().await.unwrap();
    assert_eq!(text(&applied, keys::KILL_SWITCH), "off");
    assert_eq!(proxy.helper_state().await.unwrap(), "not-authorized");
    assert_eq!(proxy.last_error().await.unwrap().0, "not-authorized");
    assert!(!proxy.kill_switch_active().await.unwrap());

    let (_bus, _fake, proxy) = served(Scenario::DisconnectedOpenWifi).await;
    assert_eq!(
        Scenario::DisconnectedOpenWifi.name(),
        "disconnected-open-wifi"
    );
    let wifi = proxy.wifi().await.unwrap();
    assert_eq!(text(&wifi, keys::SSID), "Cafe");
    assert!(!bool::try_from(wifi[keys::SECURE].clone()).unwrap());
    assert!(!bool::try_from(wifi[keys::TRUSTED].clone()).unwrap());
    proxy
        .set_settings(HashMap::from([(
            keys::TRUSTED_NETWORKS,
            Variant::from(vec!["Cafe"]),
        )]))
        .await
        .unwrap();
    let wifi = proxy.wifi().await.unwrap();
    assert!(bool::try_from(wifi[keys::TRUSTED].clone()).unwrap());

    // Every scenario: the new properties are there.
    for scenario in Scenario::all() {
        let (_bus, _fake, proxy) = served(scenario).await;
        let applied = proxy.protection_applied().await.unwrap();
        assert_eq!(applied.len(), 7, "{}", scenario.name());
        assert_eq!(proxy.settings().await.unwrap().len(), 24);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn helper_modes_drive_protection_applied() {
    use velia_testkit::FakeHelperMode;

    let (_bus, fake, proxy) = served(Scenario::Disconnected).await;
    let applied = |proxy: Daemon1Proxy<'static>| async move {
        text(
            &proxy.protection_applied().await.unwrap(),
            keys::KILL_SWITCH,
        )
    };
    // Ready: at once.
    proxy.set_settings(mode("standard")).await.unwrap();
    assert_eq!(applied(proxy.clone()).await, "standard");
    proxy.set_settings(mode("off")).await.unwrap();
    // Slow: after the delay; the reply waits for it up to 1 s.
    fake.set_helper(FakeHelperMode::Slow(Duration::from_millis(200)));
    let started = Instant::now();
    proxy.set_settings(mode("advanced")).await.unwrap();
    assert!(started.elapsed() >= Duration::from_millis(200));
    assert_eq!(applied(proxy.clone()).await, "advanced");
    assert!(proxy.kill_switch_active().await.unwrap());
    fake.set_helper(FakeHelperMode::Slow(Duration::from_secs(2)));
    let started = Instant::now();
    proxy.set_settings(mode("off")).await.unwrap();
    let waited = started.elapsed();
    assert!(waited < Duration::from_millis(1800), "{waited:?}");
    assert_eq!(applied(proxy.clone()).await, "advanced");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(applied(proxy.clone()).await, "off");
    // Refused: unchanged, with the state and the error.
    fake.set_helper(FakeHelperMode::Refuse("not-authorized"));
    proxy.set_settings(mode("standard")).await.unwrap();
    assert_eq!(applied(proxy.clone()).await, "off");
    assert_eq!(proxy.helper_state().await.unwrap(), "not-authorized");
    assert_eq!(proxy.last_error().await.unwrap().0, "not-authorized");
    match proxy.disable_kill_switch().await {
        Err(DaemonError::NotAuthorized(_)) => {}
        other => panic!("{other:?}"),
    }
    // A connection that needs the refused service never comes up.
    proxy
        .connect(HashMap::from([(keys::COUNTRY, Variant::from("CH"))]))
        .await
        .unwrap();
    wait_state(&proxy, connection_state::DISCONNECTED).await;
    // Missing.
    fake.set_helper(FakeHelperMode::Missing);
    proxy.set_settings(mode("advanced")).await.unwrap();
    assert_eq!(applied(proxy.clone()).await, "off");
    assert_eq!(proxy.helper_state().await.unwrap(), "unavailable");
    assert_eq!(proxy.last_error().await.unwrap().0, "helper");
    match proxy.disable_kill_switch().await {
        Err(DaemonError::Internal(_)) => {}
        other => panic!("{other:?}"),
    }
    // Ready again: the disable takes everything away.
    fake.set_helper(FakeHelperMode::Ready);
    proxy.disable_kill_switch().await.unwrap();
    assert_eq!(applied(proxy.clone()).await, "off");
    assert_eq!(
        text(&proxy.settings().await.unwrap(), keys::KILL_SWITCH),
        "off"
    );
    assert_eq!(proxy.helper_state().await.unwrap(), "ready");
    assert!(!proxy.kill_switch_active().await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn login_passwords_follow_the_rules() {
    let (_bus, _fake, proxy) = served(Scenario::LoggedOut).await;
    let login = |password: &str, token: Option<&str>| {
        let pipe = velia_dbus::client::password_pipe(&password.to_string().into()).unwrap();
        let proxy = proxy.clone();
        let options: HashMap<&str, Variant<'static>> = token
            .map(|token| {
                HashMap::from([
                    (
                        keys::HUMAN_VERIFICATION_TOKEN,
                        Variant::from(token.to_string()),
                    ),
                    (keys::HUMAN_VERIFICATION_TYPE, Variant::from("captcha")),
                ])
            })
            .unwrap_or_default();
        async move { proxy.login("someone", pipe.into(), options).await }
    };
    let methods = |details: &HashMap<String, OwnedVariant>| {
        Vec::<String>::try_from(details[keys::METHODS].clone()).unwrap()
    };
    let (result, details) = login("captcha", None).await.unwrap();
    assert_eq!(result, "human-verification-required");
    assert_eq!(text(&details, keys::TOKEN), "hv-token");
    assert_eq!(methods(&details), ["captcha"]);
    assert_eq!(
        proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
    let (result, _) = login("captcha", Some("solved")).await.unwrap();
    assert_eq!(result, "logged-in");
    assert!(proxy.recents().await.unwrap().is_empty(), "a new account");
    proxy.logout().await.unwrap();
    let (result, details) = login("fido2", None).await.unwrap();
    assert_eq!(result, "two-factor-required");
    assert_eq!(methods(&details), ["fido2"]);
    proxy.logout().await.unwrap();
    assert_eq!(
        proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
    let (result, details) = login("both", None).await.unwrap();
    assert_eq!(result, "two-factor-required");
    assert_eq!(methods(&details), ["totp", "fido2"]);
}

async fn wait_state(proxy: &Daemon1Proxy<'_>, expected: &str) {
    let deadline = Instant::now() + WAIT;
    while proxy.connection_state().await.unwrap() != expected {
        assert!(Instant::now() < deadline, "never {expected}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[test]
fn fake_daemon_binary_refuses_the_user_bus() {
    let dir = tempfile::tempdir().unwrap();
    for address in [
        "unix:path=/run/user/1000/bus".to_string(),
        format!("unix:path={}-other/bus", dir.path().display()),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_velia-fake-daemon"))
            .args(["--scenario", "connected"])
            .env("DBUS_SESSION_BUS_ADDRESS", &address)
            .env("VELIA_PRIVATE_BUS_DIR", dir.path())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{address}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("refusing to run on the user's session bus"),
            "{stderr}"
        );
    }
    // Without the folder of the private bus, nothing is private.
    let output = Command::new(env!("CARGO_BIN_EXE_velia-fake-daemon"))
        .args(["--scenario", "connected"])
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus")
        .env_remove("VELIA_PRIVATE_BUS_DIR")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));

    // Each way around the check. A real bus socket stands
    // for the user's own: one of a `PrivateBus` in another folder.
    let other = PrivateBus::start().unwrap();
    let socket = socket_of(other.address());
    let folder = tempfile::tempdir().unwrap();
    let folder_text = folder.path().display().to_string();
    let link = folder.path().join("bus");
    std::os::unix::fs::symlink(&socket, &link).unwrap();
    let real_runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/run/user/1000".into());
    let parent = other.directory().parent().unwrap().display().to_string();
    let cases: Vec<(&str, String, String, Option<String>)> = vec![
        (
            "traversal",
            format!(
                "unix:path={folder_text}/../../{}",
                socket.trim_start_matches('/')
            ),
            folder_text.clone(),
            None,
        ),
        (
            "traversal to the user's bus",
            format!("unix:path={folder_text}/../../{real_runtime}/bus"),
            folder_text.clone(),
            None,
        ),
        (
            "symlink in the folder",
            format!("unix:path={}", link.display()),
            folder_text.clone(),
            None,
        ),
        ("parent folder", format!("unix:path={socket}"), parent, None),
        (
            "the runtime folder",
            other.address().to_string(),
            other.directory().display().to_string(),
            Some(other.directory().display().to_string()),
        ),
        (
            "address list",
            format!("{};unix:path={real_runtime}/bus", other.address()),
            other.directory().display().to_string(),
            None,
        ),
        (
            "abstract socket",
            format!("unix:abstract={folder_text}/bus"),
            folder_text.clone(),
            None,
        ),
        (
            "another transport",
            "tcp:host=127.0.0.1,port=1".to_string(),
            folder_text.clone(),
            None,
        ),
        (
            "two paths",
            format!("unix:path={socket},path={}", link.display()),
            other.directory().display().to_string(),
            None,
        ),
    ];
    for (what, address, dir, runtime) in cases {
        let mut command = Command::new(env!("CARGO_BIN_EXE_velia-fake-daemon"));
        command
            .args(["--scenario", "connected"])
            .env("DBUS_SESSION_BUS_ADDRESS", &address)
            .env("VELIA_PRIVATE_BUS_DIR", &dir)
            .stdin(Stdio::null());
        if let Some(runtime) = runtime {
            command.env("XDG_RUNTIME_DIR", runtime);
        }
        let (code, stderr) = run_bounded(&mut command);
        assert_eq!(code, Some(2), "{what}: {address}: {stderr}");
        assert!(
            stderr.contains("refusing to run on the user's session bus"),
            "{what}: {stderr}"
        );
    }
}

/// Runs `command` for at most 5 s: a fake that got past the check serves
/// until killed, and shows as no exit code.
fn run_bounded(command: &mut Command) -> (Option<i32>, String) {
    let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
    let deadline = Instant::now() + WAIT;
    let code = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status.code();
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    (code, stderr)
}

/// The socket path of a `unix:path=` address.
fn socket_of(address: &str) -> String {
    let rest = address.split_once("path=").unwrap().1;
    rest.split(',').next().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn fake_daemon_binary_serves_a_private_bus() {
    let bus = PrivateBus::start().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_velia-fake-daemon"))
        .args(["--scenario", "connected", "--servers", "3"])
        .env("DBUS_SESSION_BUS_ADDRESS", bus.address())
        .env("VELIA_PRIVATE_BUS_DIR", bus.directory())
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let client = bus.connect().await.unwrap();
    let proxy = Daemon1Proxy::builder(&client)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    let deadline = Instant::now() + WAIT;
    let state = loop {
        if let Ok(state) = proxy.connection_state().await {
            break state;
        }
        assert!(Instant::now() < deadline, "the fake daemon never answered");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(state, connection_state::CONNECTED);
    let filter = HashMap::from([(keys::COUNTRY, Variant::from("CH"))]);
    assert_eq!(proxy.list_servers(filter).await.unwrap().len(), 3);
    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
}

#[test]
fn fake_servers_shape() {
    let rows = fake_servers(100, 130, 1);
    assert_eq!(rows.len(), 13_000);
    let names: HashSet<String> = rows
        .iter()
        .map(|row| String::try_from(row[keys::NAME].clone()).unwrap())
        .collect();
    assert_eq!(names.len(), 13_000);
    for row in &rows {
        for key in [
            keys::NAME,
            keys::EXIT_COUNTRY,
            keys::ENTRY_COUNTRY,
            keys::TIER,
            keys::FEATURES,
            keys::LOAD,
            keys::SCORE,
            keys::ENABLED,
            keys::AVAILABLE,
        ] {
            assert!(row.contains_key(key), "{key} missing");
        }
    }
    assert_eq!(
        fake_servers(100, 130, 1),
        rows,
        "the same seed, the same rows"
    );
}
