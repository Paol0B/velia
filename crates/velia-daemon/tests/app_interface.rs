//! What `Daemon1` has for the graphical app: `Location`, the new
//! keys of `Connection` and `ListCountries`, the `Query` of `ListServers`,
//! `ServersChanged`, the recents and the `Switch` of `Connect`, against the
//! fake Proton API, a fake tunnel and a fake helper on a private bus.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use futures_util::StreamExt;
use serde_json::json;
use velia_dbus::helper::Policy;
use velia_dbus::{DaemonError, connection_state, keys, session_state};
use velia_testkit::{Event, EventLog, FakeConfig, FakeHelper, FakeHelperCall, FakeProton};
use zbus::{OwnedVariant, Variant};

type Dict = HashMap<String, OwnedVariant>;
type Target = HashMap<&'static str, Variant<'static>>;

const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const CH1_ENTRY: Ipv4Addr = Ipv4Addr::new(198, 18, 77, 2);
const SE1_ENTRY: Ipv4Addr = Ipv4Addr::new(198, 18, 77, 6);

/// A raw logical server with one physical server.
#[expect(clippy::too_many_arguments, reason = "one row of the server table")]
fn raw(
    name: &str,
    exit: &str,
    entry: &str,
    city: Option<&str>,
    features: u32,
    entry_ip: Ipv4Addr,
    exit_ip: Ipv4Addr,
    location: Option<(f64, f64)>,
) -> serde_json::Value {
    let mut server = json!({
        "ID": format!("raw-{name}"),
        "Name": name,
        "EntryCountry": entry,
        "ExitCountry": exit,
        "City": city,
        "Tier": 0,
        "Features": features,
        "Load": 37,
        "Score": 1.0,
        "Status": 1,
        "Servers": [{
            "EntryIP": entry_ip.to_string(),
            "ExitIP": exit_ip.to_string(),
            "Domain": format!("{}.example.net", name.replace('#', "-").to_lowercase()),
            "Label": "",
            "X25519PublicKey": KEY,
            "Status": 1,
        }],
    });
    if let Some((lat, long)) = location {
        server["Location"] = json!({"Lat": lat, "Long": long});
    }
    server
}

/// `CH#1` and `CH#2` in Zurich, `CH#3` in Geneva, the Secure Core
/// `IS-CH#1`, and `SE#1` in Stockholm; `CH#1` is the fastest.
fn servers() -> Vec<serde_json::Value> {
    let mut ch1 = raw(
        "CH#1",
        "CH",
        "CH",
        Some("Zurich"),
        4,
        CH1_ENTRY,
        Ipv4Addr::new(198, 51, 100, 2),
        Some((47.0, 8.0)),
    );
    ch1["Score"] = json!(0.1);
    vec![
        ch1,
        raw(
            "CH#2",
            "CH",
            "CH",
            Some("Zurich"),
            8,
            Ipv4Addr::new(198, 18, 77, 3),
            Ipv4Addr::new(198, 51, 100, 3),
            Some((49.0, 10.0)),
        ),
        raw(
            "CH#3",
            "CH",
            "CH",
            Some("Geneva"),
            0,
            Ipv4Addr::new(198, 18, 77, 4),
            Ipv4Addr::new(198, 51, 100, 4),
            None,
        ),
        raw(
            "IS-CH#1",
            "CH",
            "IS",
            None,
            1,
            Ipv4Addr::new(198, 18, 77, 5),
            Ipv4Addr::new(198, 51, 100, 5),
            Some((48.0, 9.0)),
        ),
        raw(
            "SE#1",
            "SE",
            "SE",
            Some("Stockholm"),
            0,
            SE1_ENTRY,
            Ipv4Addr::new(198, 51, 100, 6),
            None,
        ),
    ]
}

/// The raw servers, and `NL#1`, the only one `/vpn/v1/loads` names.
fn fake_config() -> FakeConfig {
    let mut nl = FakeConfig::default().servers.remove(0);
    nl.name = "NL#1".into();
    nl.exit_country = "NL".into();
    nl.score = 5.0;
    FakeConfig {
        totp: None,
        servers: vec![nl],
        extra_logicals: servers(),
        ..FakeConfig::default()
    }
}

/// A daemon with a fake tunnel and a fake helper that share a log.
struct Rig {
    t: TestDaemon,
    tunnel: Arc<FakeTunnel>,
    log: EventLog,
}

async fn rig_with(fake: &FakeProton, settings: &str, knobs: Knobs, state: &[(&str, &str)]) -> Rig {
    let helper = FakeHelper::new(EventLog::default());
    let log = helper.log();
    let tunnel = FakeTunnel::new(Knobs {
        log: Some(log.clone()),
        ..knobs
    });
    let mut builder = TestDaemon::new(fake)
        .tunnel(tunnel.clone())
        .helper(helper)
        .settings_file(settings);
    for (name, text) in state {
        builder = builder.state_file(name, text);
    }
    Rig {
        t: builder.start().await,
        tunnel,
        log,
    }
}

async fn rig(fake: &FakeProton) -> Rig {
    rig_with(fake, "protocol = \"wireguard\"\n", Knobs::default(), &[]).await
}

async fn log_in(t: &TestDaemon) {
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
}

async fn logged_in(fake: &FakeProton) -> Rig {
    let r = rig(fake).await;
    log_in(&r.t).await;
    r
}

fn target(pairs: &[(&'static str, Variant<'static>)]) -> Target {
    pairs.iter().cloned().collect()
}

fn country(code: &'static str) -> Target {
    target(&[(keys::COUNTRY, Variant::from(code))])
}

async fn wait_for_connection_state(t: &TestDaemon, expected: &str) {
    wait_until::<String>(&t.proxy, "ConnectionState", |state| state == expected).await;
}

async fn connect(t: &TestDaemon, to: Target) {
    t.proxy.connect(to).await.unwrap();
    wait_for_connection_state(t, connection_state::CONNECTED).await;
}

fn text(dict: &Dict, key: &str) -> String {
    String::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

fn number(dict: &Dict, key: &str) -> u32 {
    u32::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key} is not u: {e}"))
}

fn real(dict: &Dict, key: &str) -> f64 {
    f64::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key} is not d: {e}"))
}

fn names(servers: &[Dict]) -> Vec<String> {
    servers.iter().map(|s| text(s, keys::NAME)).collect()
}

async fn query(t: &TestDaemon, filter: Target) -> Result<Vec<Dict>, DaemonError> {
    t.proxy.list_servers(filter).await
}

fn invalid_arguments<T: std::fmt::Debug>(result: Result<T, DaemonError>) {
    match result {
        Err(DaemonError::InvalidArguments(_)) => {}
        other => panic!("expected InvalidArguments, got {other:?}"),
    }
}

fn invalid_state<T: std::fmt::Debug>(result: Result<T, DaemonError>) {
    match result {
        Err(DaemonError::InvalidState(_)) => {}
        other => panic!("expected InvalidState, got {other:?}"),
    }
}

/// The targets and pins of `Recents`.
async fn recents(t: &TestDaemon) -> Vec<(BTreeMap<String, String>, bool)> {
    t.proxy
        .recents()
        .await
        .unwrap()
        .iter()
        .map(recent_of)
        .collect()
}

fn recent_of(dict: &Dict) -> (BTreeMap<String, String>, bool) {
    let target = Dict::try_from(dict[keys::TARGET].clone()).unwrap();
    let target = target
        .into_iter()
        .map(|(key, value)| {
            let shown = String::try_from(value.clone())
                .unwrap_or_else(|_| bool::try_from(value).unwrap().to_string());
            (key, shown)
        })
        .collect();
    let pinned = bool::try_from(dict[keys::PINNED].clone()).unwrap();
    (target, pinned)
}

fn shown(pairs: &[(&str, &str)], pinned: bool) -> (BTreeMap<String, String>, bool) {
    let target = pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    (target, pinned)
}

async fn wait_for_recents(t: &TestDaemon, expected: &[(BTreeMap<String, String>, bool)]) {
    wait_until::<Vec<Dict>>(&t.proxy, "Recents", |list| {
        list.iter().map(recent_of).collect::<Vec<_>>() == expected
    })
    .await;
}

fn recents_path(t: &TestDaemon) -> std::path::PathBuf {
    t.daemon.config.state_dir.join("recents.json")
}

#[tokio::test(flavor = "multi_thread")]
async fn location_property_after_login() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    let location =
        wait_until::<Dict>(&r.t.proxy, "Location", |location| !location.is_empty()).await;
    assert_eq!(text(&location, keys::LOCATION_IP), "203.0.113.7");
    assert_eq!(text(&location, keys::COUNTRY), "IT");
    assert_eq!(text(&location, keys::ISP), "Test ISP");
    assert!((real(&location, keys::LATITUDE) - 45.46).abs() < 1e-9);
    assert!((real(&location, keys::LONGITUDE) - 9.19).abs() < 1e-9);
}

#[tokio::test(flavor = "multi_thread")]
async fn location_empty_when_logged_out() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(&fake).await;
    assert!(r.t.proxy.location().await.unwrap().is_empty());
    log_in(&r.t).await;
    wait_until::<Dict>(&r.t.proxy, "Location", |location| !location.is_empty()).await;
    // The user's address never reaches a log.
    let state = format!("{:?}", r.t.daemon.state.snapshot());
    assert!(!state.contains("203.0.113"), "{state}");
    r.t.proxy.logout().await.unwrap();
    wait_until::<Dict>(&r.t.proxy, "Location", Dict::is_empty).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_has_exit_ip_city_features_load() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    connect(&r.t, target(&[(keys::SERVER, Variant::from("CH#1"))])).await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::EXIT_IP), "198.51.100.2");
    assert_eq!(text(&connection, keys::CITY), "Zurich");
    assert_eq!(number(&connection, keys::FEATURES), 4);
    assert_eq!(number(&connection, keys::LOAD), 37);
    assert!(!connection.contains_key(keys::ENTRY_COUNTRY));
}

#[tokio::test(flavor = "multi_thread")]
async fn secure_core_connection_has_entry_country() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    connect(&r.t, target(&[(keys::SERVER, Variant::from("IS-CH#1"))])).await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(text(&connection, keys::ENTRY_COUNTRY), "IS");
    assert_eq!(text(&connection, keys::COUNTRY), "CH");
    assert_eq!(text(&connection, keys::EXIT_IP), "198.51.100.5");
    assert!(!connection.contains_key(keys::CITY));
}

#[tokio::test(flavor = "multi_thread")]
async fn countries_have_features_and_coordinates() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    let countries = r.t.proxy.list_countries().await.unwrap();
    let ch = countries
        .iter()
        .find(|c| text(c, keys::CODE) == "CH")
        .unwrap();
    // CH#1 4, CH#2 8, IS-CH#1 1.
    assert_eq!(number(ch, keys::FEATURES), 13);
    assert!((real(ch, keys::LATITUDE) - 48.0).abs() < 1e-9);
    assert!((real(ch, keys::LONGITUDE) - 9.0).abs() < 1e-9);
    let se = countries
        .iter()
        .find(|c| text(c, keys::CODE) == "SE")
        .unwrap();
    assert_eq!(number(se, keys::FEATURES), 0);
    assert!(!se.contains_key(keys::LATITUDE));
    assert!(!se.contains_key(keys::LONGITUDE));
}

#[tokio::test(flavor = "multi_thread")]
async fn query_finds_servers_and_cities() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    let zurich = query(&r.t, target(&[(keys::QUERY, Variant::from("zur"))]))
        .await
        .unwrap();
    assert_eq!(names(&zurich), ["CH#1", "CH#2"]);
    // The same dictionaries as without `Query`.
    assert_eq!(text(&zurich[0], keys::CITY), "Zurich");
    assert_eq!(text(&zurich[0], keys::EXIT_COUNTRY), "CH");
    let ch1 = query(&r.t, target(&[(keys::QUERY, Variant::from("ch#1"))]))
        .await
        .unwrap();
    assert_eq!(names(&ch1), ["CH#1", "IS-CH#1"]);
    let everywhere = query(&r.t, target(&[(keys::QUERY, Variant::from("#1"))]))
        .await
        .unwrap();
    assert_eq!(names(&everywhere), ["CH#1", "IS-CH#1", "NL#1", "SE#1"]);
    let in_sweden = query(
        &r.t,
        target(&[
            (keys::QUERY, Variant::from("#1")),
            (keys::COUNTRY, Variant::from("SE")),
        ]),
    )
    .await
    .unwrap();
    assert_eq!(names(&in_sweden), ["SE#1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn query_rules() {
    let fake = FakeProton::start(FakeConfig {
        synthetic_servers: 250,
        ..fake_config()
    })
    .await;
    let r = logged_in(&fake).await;
    invalid_arguments(query(&r.t, target(&[(keys::QUERY, Variant::from(""))])).await);
    let long = "a".repeat(65);
    invalid_arguments(query(&r.t, target(&[(keys::QUERY, Variant::from(long))])).await);
    let longest = "a".repeat(64);
    query(&r.t, target(&[(keys::QUERY, Variant::from(longest))]))
        .await
        .unwrap();
    invalid_arguments(query(&r.t, Target::new()).await);
    invalid_arguments(query(&r.t, target(&[(keys::QUERY, Variant::from(7_u32))])).await);
    let all = query(&r.t, target(&[(keys::QUERY, Variant::from("#"))]))
        .await
        .unwrap();
    assert_eq!(all.len(), 200);
    // By country code: the synthetic servers of AT come first.
    assert_eq!(text(&all[0], keys::EXIT_COUNTRY), "AT");
}

#[tokio::test(flavor = "multi_thread")]
async fn servers_changed_after_loads_refresh() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig_with(&fake, "protocol = \"wireguard\"\n", Knobs::default(), &[]).await;
    let mut changes = r.t.proxy.receive_servers_changed().await.unwrap();
    log_in(&r.t).await;
    r.t.proxy.list_countries().await.unwrap();
    // The login, then the list.
    for _ in 0..2 {
        tokio::time::timeout(WAIT, changes.next()).await.unwrap();
    }
    // The loads say what the list says: nothing changes.
    r.t.daemon.refresh_loads_for_tests().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), changes.next())
            .await
            .is_err()
    );
    // A server out of service changes them.
    fake.set_server_status("NL#1", 0);
    r.t.daemon.refresh_loads_for_tests().await;
    tokio::time::timeout(WAIT, changes.next()).await.unwrap();
    let filter = target(&[(keys::COUNTRY, Variant::from("NL"))]);
    let nl = query(&r.t, filter).await.unwrap();
    assert!(!bool::try_from(nl[0][keys::ENABLED].clone()).unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn servers_changed_on_login_and_logout() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(&fake).await;
    let mut changes = r.t.proxy.receive_servers_changed().await.unwrap();
    log_in(&r.t).await;
    tokio::time::timeout(WAIT, changes.next()).await.unwrap();
    r.t.proxy.logout().await.unwrap();
    // One of them comes with `logged-out` shown already.
    loop {
        tokio::time::timeout(WAIT, changes.next()).await.unwrap();
        if r.t.proxy.session_state().await.unwrap() == session_state::LOGGED_OUT {
            break;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_records_a_recent() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    assert!(recents(&r.t).await.is_empty());
    connect(
        &r.t,
        target(&[
            (keys::COUNTRY, Variant::from("CH")),
            (keys::PROTOCOL, Variant::from("wireguard")),
        ]),
    )
    .await;
    wait_for_recents(&r.t, &[shown(&[("Country", "CH")], false)]).await;
    let path = recents_path(&r.t);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test(flavor = "multi_thread")]
async fn fastest_is_not_recorded() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    connect(&r.t, Target::new()).await;
    r.t.proxy.disconnect().await.unwrap();
    connect(&r.t, target(&[(keys::RANDOM, Variant::from(true))])).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(recents(&r.t).await.is_empty());
    // The file keeps the last connection, and no recent.
    wait_for("recents.json with the last connection", async || {
        std::fs::read_to_string(recents_path(&r.t)).is_ok_and(|text| {
            text.contains(r#""recents":[]"#) && text.contains(r#""last":{"Random":true}"#)
        })
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pin_and_remove_recent() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    connect(&r.t, country("CH")).await;
    r.t.proxy.disconnect().await.unwrap();
    connect(&r.t, country("SE")).await;
    wait_for_recents(
        &r.t,
        &[
            shown(&[("Country", "SE")], false),
            shown(&[("Country", "CH")], false),
        ],
    )
    .await;
    r.t.proxy.pin_recent(country("CH"), true).await.unwrap();
    // Written before the reply.
    let saved = std::fs::read_to_string(recents_path(&r.t)).unwrap();
    assert!(saved.contains("\"pinned\":true"), "{saved}");
    assert_eq!(
        recents(&r.t).await,
        [
            shown(&[("Country", "CH")], true),
            shown(&[("Country", "SE")], false),
        ]
    );
    invalid_arguments(r.t.proxy.pin_recent(country("IT"), true).await);
    invalid_arguments(r.t.proxy.remove_recent(country("IT")).await);
    r.t.proxy.remove_recent(country("CH")).await.unwrap();
    assert_eq!(recents(&r.t).await, [shown(&[("Country", "SE")], false)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn too_many_pins_are_refused() {
    let fake = FakeProton::start(fake_config()).await;
    let list: Vec<serde_json::Value> = (0..21)
        .map(|i| json!({"target": {"Server": format!("CH#{}", i + 100)}, "pinned": i < 20}))
        .collect();
    let text = serde_json::to_string(&list).unwrap();
    let r = rig_with(
        &fake,
        "protocol = \"wireguard\"\n",
        Knobs::default(),
        &[("recents.json", &text)],
    )
    .await;
    let last = target(&[(keys::SERVER, Variant::from("CH#120"))]);
    invalid_state(r.t.proxy.pin_recent(last, true).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_forgets_recents() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    connect(&r.t, country("CH")).await;
    wait_for_recents(&r.t, &[shown(&[("Country", "CH")], false)]).await;
    r.t.proxy.logout().await.unwrap();
    assert!(recents(&r.t).await.is_empty());
    assert!(!recents_path(&r.t).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_profile_forgets_its_recents() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    let profile = HashMap::from([
        (keys::NAME, Variant::from("Swiss")),
        (
            keys::TARGET,
            Variant::from(HashMap::from([(keys::COUNTRY, Variant::from("CH"))])),
        ),
    ]);
    let id = r.t.proxy.save_profile(profile).await.unwrap();
    let by_profile = target(&[(keys::PROFILE, Variant::from(id.clone()))]);
    connect(&r.t, by_profile).await;
    r.t.proxy.disconnect().await.unwrap();
    connect(&r.t, country("SE")).await;
    wait_for_recents(
        &r.t,
        &[
            shown(&[("Country", "SE")], false),
            shown(&[("Profile", &id)], false),
        ],
    )
    .await;
    r.t.proxy.delete_profile(&id).await.unwrap();
    assert_eq!(recents(&r.t).await, [shown(&[("Country", "SE")], false)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn recents_survive_restart() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    connect(&r.t, country("CH")).await;
    wait_for_recents(&r.t, &[shown(&[("Country", "CH")], false)]).await;
    r.t.proxy.pin_recent(country("CH"), true).await.unwrap();
    let saved = std::fs::read_to_string(recents_path(&r.t)).unwrap();

    let again = rig_with(
        &fake,
        "protocol = \"wireguard\"\n",
        Knobs::default(),
        &[("recents.json", &saved)],
    )
    .await;
    assert_eq!(recents(&again.t).await, [shown(&[("Country", "CH")], true)]);
}

/// Where in `events` the first event that `accept` takes is.
fn position(events: &[Event], accept: impl Fn(&Event) -> bool) -> Option<usize> {
    events.iter().position(accept)
}

fn applied(event: &Event, accept: impl Fn(&Policy) -> bool) -> bool {
    matches!(event, Event::Helper { call: FakeHelperCall::Apply(policy), ok: true } if accept(policy))
}

fn tunnel_event(event: &Event, text: &str) -> bool {
    matches!(event, Event::Tunnel(t) if t == text)
}

#[tokio::test(flavor = "multi_thread")]
async fn switch_keeps_engaged() {
    let fake = FakeProton::start(fake_config()).await;
    // The new tunnel takes a while, so that the reply finds `reconnecting`.
    let r = rig_with(
        &fake,
        "protocol = \"wireguard\"\nkill_switch = \"standard\"\n",
        Knobs {
            up_delay: Duration::from_millis(300),
            ..Knobs::default()
        },
        &[],
    )
    .await;
    log_in(&r.t).await;
    connect(&r.t, country("CH")).await;
    let before = r.log.events().len();

    let mut switch = country("SE");
    switch.insert(keys::SWITCH, Variant::from(true));
    let server = r.t.proxy.connect(switch).await.unwrap();
    assert_eq!(server, "SE#1");
    // The reply comes once the daemon is reconnecting.
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::RECONNECTING
    );
    wait_until::<Dict>(&r.t.proxy, "Connection", |c| {
        c.get(keys::SERVER)
            .is_some_and(|s| String::try_from(s.clone()).unwrap() == "SE#1")
            && r.t.daemon.state.snapshot().connection_state == connection_state::CONNECTED
    })
    .await;

    let events = r.log.events()[before..].to_vec();
    // Never released: no apply that is not engaged, so no instant without
    // the kill switch.
    assert!(
        !events.iter().any(|e| applied(e, |p| !p.engaged)),
        "{events:?}"
    );
    let new = position(&events, |e| {
        applied(e, |p| p.engaged && p.server.ips == [IpAddr::V4(SE1_ENTRY)])
    })
    .unwrap_or_else(|| panic!("no apply with the new server in {events:?}"));
    let up = position(&events, |e| tunnel_event(e, "up-start wireguard")).unwrap();
    assert!(new < up, "{events:?}");
    // The tunnel replaced goes down under the old server's engaged policy,
    // as for `ChangeServer`: one down, and nothing released
    // before or after it.
    let downs = events[..new]
        .iter()
        .filter(|e| tunnel_event(e, "down"))
        .count();
    assert!(downs <= 1, "{events:?}");
    assert!(r.t.proxy.kill_switch_active().await.unwrap());
    assert_eq!(r.tunnel.ups(), 2);
    wait_for_recents(
        &r.t,
        &[
            shown(&[("Country", "SE")], false),
            shown(&[("Country", "CH")], false),
        ],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn switch_refused_while_connecting() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig_with(
        &fake,
        "protocol = \"wireguard\"\n",
        Knobs {
            up_delay: Duration::from_secs(2),
            ..Knobs::default()
        },
        &[],
    )
    .await;
    log_in(&r.t).await;
    r.t.proxy.connect(country("CH")).await.unwrap();
    wait_for_connection_state(&r.t, connection_state::CONNECTING).await;
    let mut switch = country("SE");
    switch.insert(keys::SWITCH, Variant::from(true));
    invalid_state(r.t.proxy.connect(switch).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_without_switch_unchanged() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake).await;
    connect(&r.t, country("CH")).await;
    invalid_state(r.t.proxy.connect(country("SE")).await);
    let mut no_switch = country("SE");
    no_switch.insert(keys::SWITCH, Variant::from(false));
    invalid_state(r.t.proxy.connect(no_switch).await);
    invalid_arguments(
        r.t.proxy
            .connect(target(&[(keys::SWITCH, Variant::from("yes"))]))
            .await,
    );
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
}
