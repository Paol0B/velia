//! More of what `Daemon1` has for the app: further keys of `Settings`,
//! `ProtectionApplied`, `PendingSettings`, `ResetSettings`, the `Default`
//! and `State` of a `Connect` target, `State` and `CityName` of the servers
//! and of `Connection`, and the recents cleared at a session expiry, against
//! the fake Proton API, a fake tunnel and a fake helper on a private bus.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use serde_json::json;
use velia_dbus::helper::HelperError;
use velia_dbus::{DaemonError, connection_state, helper_state, keys, session_state};
use velia_testkit::{EventLog, FakeConfig, FakeHelper, FakeProton, located_logical};
use zbus::{OwnedVariant, Variant};

type Dict = HashMap<String, OwnedVariant>;
type Target = HashMap<&'static str, Variant<'static>>;

/// `CH#1` in Zurich (the fastest), `CH#2` in Geneva, `SE#1`, and three
/// servers of the United States: `US#5` in New York and `US#6` in Albany,
/// both in the state of New York, and `US#7` in Los Angeles, California.
fn located() -> Vec<serde_json::Value> {
    let ip = |last: u8| Ipv4Addr::new(198, 18, 77, last);
    vec![
        located_logical("CH#1", "CH", "Zurich", None, 0.5, ip(2)),
        located_logical("CH#2", "CH", "Geneva", None, 3.0, ip(3)),
        located_logical("SE#1", "SE", "Stockholm", None, 1.0, ip(4)),
        located_logical("US#5", "US", "New York", Some("New York"), 2.0, ip(5)),
        located_logical("US#6", "US", "Albany", Some("New York"), 1.5, ip(6)),
        located_logical("US#7", "US", "Los Angeles", Some("California"), 1.2, ip(7)),
    ]
}

fn fake_config() -> FakeConfig {
    FakeConfig {
        totp: None,
        servers: Vec::new(),
        extra_logicals: located(),
        ..FakeConfig::default()
    }
}

/// The same servers, all free, on the free plan.
fn free_config() -> FakeConfig {
    let mut servers = located();
    for server in &mut servers {
        server["Tier"] = json!(0);
    }
    FakeConfig {
        max_tier: 0,
        extra_logicals: servers,
        ..fake_config()
    }
}

struct Rig {
    t: TestDaemon,
    helper: Arc<FakeHelper>,
}

async fn rig_with(fake: &FakeProton, change: impl FnOnce(&mut velia_daemon::Config)) -> Rig {
    let helper = FakeHelper::new(EventLog::default());
    let tunnel = FakeTunnel::new(Knobs {
        log: Some(helper.log()),
        ..Knobs::default()
    });
    let t = TestDaemon::new(fake)
        .tunnel(tunnel)
        .helper(Arc::clone(&helper))
        .settings_file("protocol = \"wireguard\"\n")
        .config(change)
        .start()
        .await;
    Rig { t, helper }
}

async fn logged_in(fake: &FakeProton) -> Rig {
    let r = rig_with(fake, |_| {}).await;
    log_in(&r.t).await;
    r
}

async fn log_in(t: &TestDaemon) {
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
}

fn target(pairs: &[(&'static str, Variant<'static>)]) -> Target {
    pairs.iter().cloned().collect()
}

fn default_target() -> Target {
    target(&[(keys::DEFAULT, Variant::from(true))])
}

async fn wait_for_connection_state(t: &TestDaemon, expected: &str) {
    wait_until::<String>(&t.proxy, "ConnectionState", |state| state == expected).await;
}

async fn connect(t: &TestDaemon, to: Target) -> String {
    let server = t.proxy.connect(to).await.unwrap();
    wait_for_connection_state(t, connection_state::CONNECTED).await;
    server
}

async fn disconnect(t: &TestDaemon) {
    t.proxy.disconnect().await.unwrap();
    wait_for_connection_state(t, connection_state::DISCONNECTED).await;
}

fn text(dict: &Dict, key: &str) -> String {
    String::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

/// A `Settings` value in D-Bus text form, for comparisons.
fn shown(dict: &Dict) -> BTreeMap<String, String> {
    dict.iter()
        .map(|(key, value)| (key.clone(), value.to_string()))
        .collect()
}

fn invalid_arguments<T: std::fmt::Debug>(result: Result<T, DaemonError>) {
    match result {
        Err(DaemonError::InvalidArguments(_)) => {}
        other => panic!("expected InvalidArguments, got {other:?}"),
    }
}

async fn set(t: &TestDaemon, pairs: Vec<(&'static str, Variant<'static>)>) -> Vec<String> {
    t.proxy
        .set_settings(pairs.into_iter().collect())
        .await
        .unwrap()
}

fn dict_value(pairs: &[(&'static str, Variant<'static>)]) -> Variant<'static> {
    let dict: HashMap<String, Variant<'static>> = pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), value.clone()))
        .collect();
    Variant::from(dict)
}

fn protection_key(dict: &Dict, key: &str) -> String {
    text(dict, key)
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_have_every_new_key() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig_with(&fake, |_| {}).await;
    let settings = r.t.proxy.settings().await.unwrap();
    let get = |key: &str| {
        settings
            .get(key)
            .unwrap_or_else(|| panic!("no {key} in Settings"))
            .clone()
    };
    assert!(
        Dict::try_from(get(keys::DEFAULT_CONNECTION))
            .unwrap()
            .is_empty()
    );
    assert!(!bool::try_from(get(keys::AUTO_CONNECT)).unwrap());
    assert!(!bool::try_from(get(keys::OPEN_WINDOW_AT_LOGIN)).unwrap());
    assert!(bool::try_from(get(keys::NOTIFICATIONS)).unwrap());
    assert!(bool::try_from(get(keys::PORT_NOTIFICATIONS)).unwrap());
    assert!(bool::try_from(get(keys::OPEN_WIFI_WARNING)).unwrap());
    assert!(!bool::try_from(get(keys::CONNECT_ON_UNTRUSTED_WIFI)).unwrap());
    assert!(
        Vec::<String>::try_from(get(keys::TRUSTED_NETWORKS))
            .unwrap()
            .is_empty()
    );
    // None of them is ever pending, also while connected.
    log_in(&r.t).await;
    connect(&r.t, Target::new()).await;
    let pending = set(
        &r.t,
        vec![
            (keys::AUTO_CONNECT, Variant::from(true)),
            (keys::OPEN_WINDOW_AT_LOGIN, Variant::from(true)),
            (keys::NOTIFICATIONS, Variant::from(false)),
            (keys::PORT_NOTIFICATIONS, Variant::from(false)),
            (keys::OPEN_WIFI_WARNING, Variant::from(false)),
            (keys::CONNECT_ON_UNTRUSTED_WIFI, Variant::from(true)),
            (
                keys::TRUSTED_NETWORKS,
                Variant::from(vec!["Casa", "Ufficio", "Casa"]),
            ),
            (
                keys::DEFAULT_CONNECTION,
                dict_value(&[(keys::COUNTRY, Variant::from("se"))]),
            ),
        ],
    )
    .await;
    assert!(pending.is_empty(), "{pending:?}");
    let settings = r.t.proxy.settings().await.unwrap();
    assert_eq!(
        Vec::<String>::try_from(settings[keys::TRUSTED_NETWORKS].clone()).unwrap(),
        ["Casa", "Ufficio"]
    );
    let default = Dict::try_from(settings[keys::DEFAULT_CONNECTION].clone()).unwrap();
    assert_eq!(text(&default, keys::COUNTRY), "SE");
    assert!(r.t.proxy.pending_settings().await.unwrap().is_empty());
    // The file keeps them.
    let file = std::fs::read_to_string(r.t.daemon.config.config_dir.join("settings.toml")).unwrap();
    assert!(file.contains("auto_connect = true"), "{file}");
    assert!(file.contains("[default_connection]"), "{file}");
}

#[tokio::test(flavor = "multi_thread")]
async fn new_keys_validate() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig_with(&fake, |_| {}).await;
    let before = shown(&r.t.proxy.settings().await.unwrap());
    let too_long = "a".repeat(33);
    let many: Vec<String> = (0..101).map(|i| format!("net-{i}")).collect();
    let refused: Vec<(&'static str, Variant<'static>)> = vec![
        (
            keys::DEFAULT_CONNECTION,
            dict_value(&[(keys::PROTOCOL, Variant::from("wireguard"))]),
        ),
        (
            keys::DEFAULT_CONNECTION,
            dict_value(&[(keys::DEFAULT, Variant::from(true))]),
        ),
        (
            keys::DEFAULT_CONNECTION,
            dict_value(&[
                (keys::LAST, Variant::from(true)),
                (keys::COUNTRY, Variant::from("CH")),
            ]),
        ),
        (
            keys::DEFAULT_CONNECTION,
            dict_value(&[(keys::CITY, Variant::from("Zurich"))]),
        ),
        (keys::DEFAULT_CONNECTION, Variant::from("fastest")),
        (keys::AUTO_CONNECT, Variant::from("yes")),
        (keys::OPEN_WINDOW_AT_LOGIN, Variant::from(1_u32)),
        (keys::NOTIFICATIONS, Variant::from("off")),
        (keys::PORT_NOTIFICATIONS, Variant::from(0_i32)),
        (keys::OPEN_WIFI_WARNING, Variant::from("")),
        (keys::CONNECT_ON_UNTRUSTED_WIFI, Variant::from(1_u8)),
        (keys::TRUSTED_NETWORKS, Variant::from(vec![""])),
        (keys::TRUSTED_NETWORKS, Variant::from(vec![too_long])),
        (keys::TRUSTED_NETWORKS, Variant::from(vec!["a\nb"])),
        (keys::TRUSTED_NETWORKS, Variant::from(many)),
        (keys::TRUSTED_NETWORKS, Variant::from("Casa")),
    ];
    for (key, value) in refused {
        // With a valid key in the same call: nothing changes.
        let valid = if key == keys::NOTIFICATIONS {
            (keys::AUTO_CONNECT, Variant::from(true))
        } else {
            (keys::NOTIFICATIONS, Variant::from(false))
        };
        let changes = HashMap::from([(key, value), valid]);
        invalid_arguments(r.t.proxy.set_settings(changes).await);
        assert_eq!(shown(&r.t.proxy.settings().await.unwrap()), before, "{key}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn default_connection_free_plan_is_fastest() {
    let fake = FakeProton::start(free_config()).await;
    let r = logged_in(&fake).await;
    wait_until::<i32>(&r.t.proxy, "MaxTier", |tier| *tier == 0).await;
    set(
        &r.t,
        vec![(
            keys::DEFAULT_CONNECTION,
            dict_value(&[(keys::COUNTRY, Variant::from("SE"))]),
        )],
    )
    .await;
    // The saved value stays.
    let settings = r.t.proxy.settings().await.unwrap();
    let default = Dict::try_from(settings[keys::DEFAULT_CONNECTION].clone()).unwrap();
    assert_eq!(text(&default, keys::COUNTRY), "SE");
    assert_eq!(connect(&r.t, default_target()).await, "CH#1");
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_default_fastest_random_last_recent() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    // `{}`: the fastest server.
    assert_eq!(connect(&r.t, default_target()).await, "CH#1");
    disconnect(&r.t).await;
    // `{Random: true}`: any server.
    set(
        &r.t,
        vec![(
            keys::DEFAULT_CONNECTION,
            dict_value(&[(keys::RANDOM, Variant::from(true))]),
        )],
    )
    .await;
    let random = connect(&r.t, default_target()).await;
    assert!(
        ["CH#1", "CH#2", "SE#1", "US#5", "US#6", "US#7"].contains(&random.as_str()),
        "{random}"
    );
    disconnect(&r.t).await;
    // `{Last: true}`: the last connection.
    connect(&r.t, target(&[(keys::COUNTRY, Variant::from("SE"))])).await;
    disconnect(&r.t).await;
    set(
        &r.t,
        vec![(
            keys::DEFAULT_CONNECTION,
            dict_value(&[(keys::LAST, Variant::from(true))]),
        )],
    )
    .await;
    assert_eq!(connect(&r.t, default_target()).await, "SE#1");
    disconnect(&r.t).await;
    // A recent's target.
    set(
        &r.t,
        vec![(
            keys::DEFAULT_CONNECTION,
            dict_value(&[
                (keys::COUNTRY, Variant::from("US")),
                (keys::STATE, Variant::from("New York")),
            ]),
        )],
    )
    .await;
    assert_eq!(connect(&r.t, default_target()).await, "US#6");
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_default_with_switch_from_connected() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    connect(&r.t, target(&[(keys::COUNTRY, Variant::from("CH"))])).await;
    set(
        &r.t,
        vec![(
            keys::DEFAULT_CONNECTION,
            dict_value(&[(keys::COUNTRY, Variant::from("SE"))]),
        )],
    )
    .await;
    // Without `Switch` it stays `InvalidState`.
    match r.t.proxy.connect(default_target()).await {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("expected InvalidState, got {other:?}"),
    }
    let mut switch = default_target();
    switch.insert(keys::SWITCH, Variant::from(true));
    assert_eq!(r.t.proxy.connect(switch).await.unwrap(), "SE#1");
    wait_until::<Dict>(&r.t.proxy, "Connection", |c| {
        c.get(keys::SERVER)
            .is_some_and(|s| String::try_from(s.clone()).unwrap() == "SE#1")
            && r.t.daemon.state.snapshot().connection_state == connection_state::CONNECTED
    })
    .await;
    // `Default` goes alone or with `Switch` only.
    let mut both = default_target();
    both.insert(keys::COUNTRY, Variant::from("CH"));
    invalid_arguments(r.t.proxy.connect(both).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn default_is_never_recorded() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    set(
        &r.t,
        vec![(
            keys::DEFAULT_CONNECTION,
            dict_value(&[(keys::COUNTRY, Variant::from("SE"))]),
        )],
    )
    .await;
    connect(&r.t, default_target()).await;
    let recents = wait_until::<Vec<Dict>>(&r.t.proxy, "Recents", |list| !list.is_empty()).await;
    assert_eq!(recents.len(), 1);
    let recent = Dict::try_from(recents[0][keys::TARGET].clone()).unwrap();
    assert_eq!(recent.len(), 1, "{recent:?}");
    assert_eq!(text(&recent, keys::COUNTRY), "SE");
}

#[tokio::test(flavor = "multi_thread")]
async fn protection_applied_follows_settings() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig_with(&fake, |_| {}).await;
    let applied = r.t.proxy.protection_applied().await.unwrap();
    assert_eq!(protection_key(&applied, keys::KILL_SWITCH), "off");
    assert_eq!(applied.len(), 7, "{applied:?}");
    let applies = r.helper.applies().len();
    set(&r.t, vec![(keys::KILL_SWITCH, Variant::from("standard"))]).await;
    // `SetSettings` answers once the service has the change.
    assert!(r.helper.applies().len() > applies);
    let applied = r.t.proxy.protection_applied().await.unwrap();
    assert_eq!(protection_key(&applied, keys::KILL_SWITCH), "standard");
    // Keys that need no service follow the settings.
    set(&r.t, vec![(keys::KILL_SWITCH, Variant::from("off"))]).await;
    set(&r.t, vec![(keys::ALLOW_LAN, Variant::from(false))]).await;
    let applied = wait_until::<Dict>(&r.t.proxy, "ProtectionApplied", |applied| {
        applied
            .get(keys::ALLOW_LAN)
            .is_some_and(|v| !bool::try_from(v.clone()).unwrap())
    })
    .await;
    assert_eq!(protection_key(&applied, keys::KILL_SWITCH), "off");
}

#[tokio::test(flavor = "multi_thread")]
async fn protection_applied_unchanged_on_refusal() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig_with(&fake, |_| {}).await;
    // The start of the protection is over (it read `State`); before
    // it, the first `Apply` of the start would take the queued refusal
    // without reporting it, and the follower's `Apply` would work.
    wait_until::<String>(&r.t.proxy, "HelperState", |state| {
        state == helper_state::READY
    })
    .await;
    r.helper
        .fail_next_apply(HelperError::NotAuthorized("polkit said no".into()));
    set(&r.t, vec![(keys::KILL_SWITCH, Variant::from("standard"))]).await;
    wait_until::<String>(&r.t.proxy, "HelperState", |state| {
        state == helper_state::NOT_AUTHORIZED
    })
    .await;
    let settings = r.t.proxy.settings().await.unwrap();
    assert_eq!(text(&settings, keys::KILL_SWITCH), "standard");
    let applied = r.t.proxy.protection_applied().await.unwrap();
    assert_eq!(protection_key(&applied, keys::KILL_SWITCH), "off");
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_settings_follow_the_tunnel() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    assert!(r.t.proxy.pending_settings().await.unwrap().is_empty());
    connect(&r.t, Target::new()).await;
    assert!(r.t.proxy.pending_settings().await.unwrap().is_empty());
    let pending = set(&r.t, vec![(keys::IPV6, Variant::from(false))]).await;
    assert_eq!(pending, ["Ipv6"]);
    assert_eq!(r.t.proxy.pending_settings().await.unwrap(), ["Ipv6"]);
    // Back to the tunnel's value: nothing pending.
    set(&r.t, vec![(keys::IPV6, Variant::from(true))]).await;
    assert!(r.t.proxy.pending_settings().await.unwrap().is_empty());
    set(&r.t, vec![(keys::IPV6, Variant::from(false))]).await;
    r.t.proxy.reconnect().await.unwrap();
    wait_for_connection_state(&r.t, connection_state::CONNECTED).await;
    assert!(r.t.proxy.pending_settings().await.unwrap().is_empty());
    disconnect(&r.t).await;
    assert!(r.t.proxy.pending_settings().await.unwrap().is_empty());
    // A profile that sets `Protocol`: a change of the setting is not
    // pending.
    let profile = HashMap::from([
        (keys::NAME, Variant::from("Fixed")),
        (
            keys::SETTINGS,
            dict_value(&[(keys::PROTOCOL, Variant::from("wireguard"))]),
        ),
    ]);
    let id = r.t.proxy.save_profile(profile).await.unwrap();
    connect(&r.t, target(&[(keys::PROFILE, Variant::from(id))])).await;
    let pending = set(&r.t, vec![(keys::PROTOCOL, Variant::from("smart"))]).await;
    assert_eq!(pending, ["Protocol"], "the reply stays as it was");
    assert!(r.t.proxy.pending_settings().await.unwrap().is_empty());
    set(
        &r.t,
        vec![(keys::CUSTOM_DNS, Variant::from(vec!["9.9.9.9"]))],
    )
    .await;
    assert_eq!(r.t.proxy.pending_settings().await.unwrap(), ["CustomDns"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn reset_settings_restores_defaults() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    let defaults = {
        // A daemon without settings.toml.
        let fresh = FakeProton::start(fake_config()).await;
        let other = TestDaemon::new(&fresh).start().await;
        shown(&other.proxy.settings().await.unwrap())
    };
    connect(&r.t, target(&[(keys::COUNTRY, Variant::from("SE"))])).await;
    disconnect(&r.t).await;
    let recents = r.t.proxy.recents().await.unwrap();
    assert_eq!(recents.len(), 1);
    let id =
        r.t.proxy
            .save_profile(HashMap::from([(keys::NAME, Variant::from("Mine"))]))
            .await
            .unwrap();
    let profiles = r.t.proxy.list_profiles().await.unwrap();
    set(
        &r.t,
        vec![
            (keys::KILL_SWITCH, Variant::from("standard")),
            (keys::AUTO_CONNECT, Variant::from(true)),
            (keys::TRUSTED_NETWORKS, Variant::from(vec!["Casa"])),
            (keys::NET_SHIELD, Variant::from(1_u32)),
        ],
    )
    .await;
    let applied = r.t.proxy.protection_applied().await.unwrap();
    assert_eq!(protection_key(&applied, keys::KILL_SWITCH), "standard");

    let pending = r.t.proxy.reset_settings().await.unwrap();
    assert!(pending.is_empty(), "{pending:?}");
    assert_eq!(shown(&r.t.proxy.settings().await.unwrap()), defaults);
    let applied = r.t.proxy.protection_applied().await.unwrap();
    assert_eq!(protection_key(&applied, keys::KILL_SWITCH), "off");
    assert_eq!(r.t.proxy.list_profiles().await.unwrap(), profiles);
    assert!(
        profiles
            .iter()
            .any(|p| String::try_from(p[keys::ID].clone()).unwrap() == id)
    );
    assert_eq!(r.t.proxy.recents().await.unwrap(), recents);
    // While connected, the keys of the next connection are pending.
    connect(&r.t, Target::new()).await;
    set(&r.t, vec![(keys::IPV6, Variant::from(false))]).await;
    assert_eq!(r.t.proxy.reset_settings().await.unwrap(), ["Ipv6"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn state_in_servers_and_connection() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    let filter = target(&[(keys::COUNTRY, Variant::from("US"))]);
    let servers = r.t.proxy.list_servers(filter).await.unwrap();
    let us5 = servers
        .iter()
        .find(|s| text(s, keys::NAME) == "US#5")
        .expect("US#5 listed");
    assert_eq!(text(us5, keys::STATE), "New York");
    let ch =
        r.t.proxy
            .list_servers(target(&[(keys::COUNTRY, Variant::from("CH"))]))
            .await
            .unwrap();
    assert!(ch.iter().all(|s| !s.contains_key(keys::STATE)));
    // In English there is no `CityName`.
    assert!(ch.iter().all(|s| !s.contains_key(keys::CITY_NAME)));
    // `Query` finds the state.
    let found =
        r.t.proxy
            .list_servers(target(&[(keys::QUERY, Variant::from("new york"))]))
            .await
            .unwrap();
    let mut names: Vec<String> = found.iter().map(|s| text(s, keys::NAME)).collect();
    names.sort();
    assert_eq!(names, ["US#5", "US#6"]);

    connect(&r.t, target(&[(keys::SERVER, Variant::from("US#5"))])).await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::STATE), "New York");
    assert_eq!(text(&connection, keys::CITY), "New York");
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_by_state() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    let new_york = target(&[
        (keys::COUNTRY, Variant::from("US")),
        (keys::STATE, Variant::from("New York")),
    ]);
    assert_eq!(connect(&r.t, new_york).await, "US#6");
    disconnect(&r.t).await;
    let with_city = target(&[
        (keys::COUNTRY, Variant::from("US")),
        (keys::STATE, Variant::from("New York")),
        (keys::CITY, Variant::from("New York")),
    ]);
    assert_eq!(connect(&r.t, with_city).await, "US#5");
    disconnect(&r.t).await;
    let unknown = target(&[
        (keys::COUNTRY, Variant::from("CH")),
        (keys::STATE, Variant::from("X")),
    ]);
    match r.t.proxy.connect(unknown).await {
        Err(DaemonError::NoServer(_)) => {}
        other => panic!("expected NoServer, got {other:?}"),
    }
    invalid_arguments(
        r.t.proxy
            .connect(target(&[(keys::STATE, Variant::from("New York"))]))
            .await,
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn city_names_in_italian() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig_with(&fake, |config| config.language = "it-IT".to_string()).await;
    log_in(&r.t).await;
    let filter = || target(&[(keys::COUNTRY, Variant::from("CH"))]);
    wait_for("the Italian names", async || {
        r.t.proxy
            .list_servers(filter())
            .await
            .is_ok_and(|list| list.iter().any(|s| s.contains_key(keys::CITY_NAME)))
    })
    .await;
    let servers = r.t.proxy.list_servers(filter()).await.unwrap();
    let ch1 = servers
        .iter()
        .find(|s| text(s, keys::NAME) == "CH#1")
        .unwrap();
    assert_eq!(text(ch1, keys::CITY), "Zurich");
    assert_eq!(text(ch1, keys::CITY_NAME), "Zurigo");
    // The same name in Italian: no `CityName`.
    let us =
        r.t.proxy
            .list_servers(target(&[(keys::COUNTRY, Variant::from("US"))]))
            .await
            .unwrap();
    assert!(us.iter().all(|s| !s.contains_key(keys::CITY_NAME)));
    // `Query` finds the Italian name, and `Connection` has it.
    let found =
        r.t.proxy
            .list_servers(target(&[(keys::QUERY, Variant::from("zurigo"))]))
            .await
            .unwrap();
    assert_eq!(found.len(), 1);
    connect(&r.t, target(&[(keys::SERVER, Variant::from("CH#1"))])).await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::CITY_NAME), "Zurigo");
    let requests = requests_to(&fake, "GET", "/vpn/v1/cities/names").await;
    assert_eq!(requests.len(), 1);
    assert_eq!(header(&requests[0], "x-pm-locale"), Some("it-IT"));
    let cache = r.t.daemon.config.cache_dir.join("cities-it.json");
    let mode = std::fs::metadata(&cache).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // In English the call never goes.
    let english = FakeProton::start(fake_config()).await;
    let e = logged_in(&english).await;
    e.t.proxy
        .list_servers(target(&[(keys::COUNTRY, Variant::from("CH"))]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        requests_to(&english, "GET", "/vpn/v1/cities/names")
            .await
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn recents_cleared_on_session_expired() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    connect(&r.t, target(&[(keys::COUNTRY, Variant::from("SE"))])).await;
    disconnect(&r.t).await;
    wait_until::<Vec<Dict>>(&r.t.proxy, "Recents", |list| !list.is_empty()).await;
    let file = r.t.daemon.config.state_dir.join("recents.json");
    assert!(file.exists());
    // The API ends the session: the next request that needs it expires it.
    fake.expire_access_token();
    fake.set_failure("/auth/refresh", Some(422));
    r.t.daemon.refresh_location().await;
    wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| e.0 == "session-expired").await;
    wait_until::<Vec<Dict>>(&r.t.proxy, "Recents", Vec::is_empty).await;
    wait_for("recents.json deleted", async || !file.exists()).await;
}
