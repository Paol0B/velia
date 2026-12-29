//! The daemon client of the app against the fake daemon of the test kit, on a
//! private bus.

use std::collections::{BTreeMap, HashMap};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use secrecy::SecretString;
use velia_client::client::{
    Bus, CallError, Captcha, CaptchaFailure, CaptchaSolver, Client, Event, LoginOutcome,
    ProfileData, Reply, Request, SettingValue, Snapshot,
};
use velia_dbus::client::CallLimits;
use velia_testkit::{FakeDaemon, PrivateBus, Scenario};
use zbus::{OwnedVariant, Variant};

const WAIT: Duration = Duration::from_secs(5);

fn start(bus: &PrivateBus, limits: CallLimits) -> (Client, Receiver<Event>) {
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    let client = Client::start(
        Bus::Address(bus.address().to_string()),
        limits,
        Arc::new(move |event| {
            let _ = tx.lock().unwrap().send(event);
        }),
    );
    (client, rx)
}

/// The first event that `pick` takes within `within`; panics after it.
fn next<T>(rx: &Receiver<Event>, within: Duration, mut pick: impl FnMut(Event) -> Option<T>) -> T {
    let end = Instant::now() + within;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        let event = rx
            .recv_timeout(left)
            .unwrap_or_else(|_| panic!("no matching event within {within:?}"));
        if let Some(found) = pick(event) {
            return found;
        }
    }
}

fn appeared(rx: &Receiver<Event>) -> Snapshot {
    next(rx, WAIT, |event| match event {
        Event::Appeared(snapshot) => Some(snapshot),
        _ => None,
    })
}

fn reply(rx: &Receiver<Event>, id: velia_client::client::RequestId) -> Result<Reply, CallError> {
    next(rx, WAIT, |event| match event {
        Event::Reply(got, result) if got == id => Some(result),
        _ => None,
    })
}

fn text(value: &str) -> OwnedVariant {
    Variant::from(value).try_into_owned().unwrap()
}

async fn served(scenario: Scenario) -> (PrivateBus, zbus::Connection, FakeDaemon) {
    let bus = PrivateBus::start().unwrap();
    let conn = bus.connect().await.unwrap();
    let fake = FakeDaemon::serve(&conn, scenario).await.unwrap();
    (bus, conn, fake)
}

fn setting(snapshot: &Snapshot, key: &str) -> String {
    snapshot
        .settings
        .get(key)
        .and_then(SettingValue::as_text)
        .unwrap_or_default()
        .to_string()
}

fn calls_of(fake: &FakeDaemon, method: &str) -> usize {
    fake.calls().iter().filter(|c| c.method == method).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_after_appear() {
    let (bus, _conn, _fake) = served(Scenario::Connected).await;
    let (_client, rx) = start(&bus, CallLimits::default());
    let snapshot = appeared(&rx);
    assert_eq!(snapshot.connection_state, "connected");
    assert_eq!(snapshot.session_state, "logged-in");
    assert_eq!(snapshot.account_name, "velia-test");
    assert_eq!(snapshot.version, env!("CARGO_PKG_VERSION"));
    assert_eq!(snapshot.max_tier, 2);
    assert_eq!(setting(&snapshot, "KillSwitch"), "off");
    assert_eq!(setting(&snapshot, "Protocol"), "smart");
    assert_eq!(snapshot.connection.server.as_deref(), Some("CH#1"));
    assert_eq!(snapshot.connection.country.as_deref(), Some("CH"));
    assert_eq!(snapshot.connection.city.as_deref(), Some("Zurich"));
    assert_eq!(snapshot.connection.interface.as_deref(), Some("velia0"));
    // While connected the page shows the exit IP of the VPN, not Location.
    assert_eq!(snapshot.connection.exit_ip.as_deref(), Some("198.51.100.2"));
    let location = snapshot.location.clone().expect("a location");
    assert_eq!(location.country, "IT");
    assert_eq!(snapshot.recents.len(), 2);
    assert!(snapshot.recents[0].pinned);
    // Debug never shows an IP address or coordinates.
    let shown = format!("{snapshot:?}");
    for secret in [
        "198.51.100.2",
        "198.18.77.2",
        "203.0.113.7",
        "45.46",
        "9.19",
    ] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changes_follow_properties_changed() {
    let (bus, _conn, fake) = served(Scenario::Disconnected).await;
    let (_client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    fake.set_property("ConnectionState", text("connecting"))
        .await
        .unwrap();
    let (snapshot, names) = next(&rx, Duration::from_secs(1), |event| match event {
        Event::Changed(snapshot, names) => Some((snapshot, names)),
        _ => None,
    });
    assert_eq!(names, vec!["ConnectionState"]);
    assert_eq!(snapshot.connection_state, "connecting");
    assert_eq!(snapshot.session_state, "logged-in");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vanished_daemon_clears_state() {
    let (bus, _conn, fake) = served(Scenario::Connected).await;
    let (_client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    fake.stop().await.unwrap();
    next(&rx, WAIT, |event| {
        matches!(event, Event::Vanished).then_some(())
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absent_daemon_is_vanished() {
    let bus = PrivateBus::start().unwrap();
    let (client, rx) = start(&bus, CallLimits::default());
    next(&rx, WAIT, |event| {
        matches!(event, Event::Vanished).then_some(())
    });
    let id = client.request(Request::Disconnect).unwrap();
    let error = reply(&rx, id).unwrap_err();
    assert_eq!(error.name, "NoService");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_restart_rereads_everything() {
    let (bus, conn, fake) = served(Scenario::LoggedOut).await;
    let (_client, rx) = start(&bus, CallLimits::default());
    assert_eq!(appeared(&rx).session_state, "logged-out");
    fake.stop().await.unwrap();
    next(&rx, WAIT, |event| {
        matches!(event, Event::Vanished).then_some(())
    });
    let _fake = FakeDaemon::serve(&conn, Scenario::Connected).await.unwrap();
    let snapshot = appeared(&rx);
    assert_eq!(snapshot.session_state, "logged-in");
    assert_eq!(snapshot.connection_state, "connected");
    assert_eq!(snapshot.connection.server.as_deref(), Some("CH#1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn long_call_does_not_block_updates() {
    let (bus, _conn, fake) = served(Scenario::DisconnectedAdvanced).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    fake.delay("DisableKillSwitch", Duration::from_secs(3));
    let id = client.request(Request::DisableKillSwitch).unwrap();
    // Let the call reach the fake, then change a property meanwhile.
    while calls_of(&fake, "DisableKillSwitch") == 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    fake.set_property("ConnectionState", text("connecting"))
        .await
        .unwrap();
    let first = next(&rx, WAIT, |event| match event {
        Event::Changed(snapshot, _) if snapshot.connection_state == "connecting" => Some("changed"),
        Event::Reply(got, _) if got == id => Some("reply"),
        _ => None,
    });
    assert_eq!(first, "changed");
    assert!(matches!(reply(&rx, id), Ok(Reply::Done)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn second_click_is_ignored() {
    let (bus, _conn, fake) = served(Scenario::Disconnected).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    fake.delay("Connect", Duration::from_secs(1));
    let id = client.request(Request::Connect(BTreeMap::new())).unwrap();
    assert_eq!(client.request(Request::Connect(BTreeMap::new())), None);
    assert!(matches!(reply(&rx, id), Ok(Reply::Server(_))));
    assert_eq!(calls_of(&fake, "Connect"), 1);
    // Once the reply is in, the next click goes through.
    assert!(client.request(Request::Disconnect).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_goes_through_a_pipe() {
    let (bus, _conn, fake) = served(Scenario::LoggedOut).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    let id = client
        .request(Request::Login {
            username: "someone".to_string(),
            password: SecretString::from("good"),
        })
        .unwrap();
    assert!(matches!(
        reply(&rx, id),
        Ok(Reply::Login(LoginOutcome::LoggedIn))
    ));
    let login: Vec<_> = fake
        .calls()
        .into_iter()
        .filter(|c| c.method == "Login")
        .collect();
    assert_eq!(login.len(), 1);
    assert!(!login[0].args.contains("good"), "{}", login[0].args);
    assert!(login[0].args.contains("<fd>"), "{}", login[0].args);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_factor_lists_the_methods() {
    let (bus, _conn, _fake) = served(Scenario::LoggedOut).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    let id = client
        .request(Request::Login {
            username: "someone".to_string(),
            password: SecretString::from("totp"),
        })
        .unwrap();
    match reply(&rx, id) {
        Ok(Reply::Login(LoginOutcome::TwoFactor { methods })) => {
            assert_eq!(methods, vec!["totp".to_string()]);
        }
        other => panic!("unexpected {other:?}"),
    }
    let id = client
        .request(Request::SubmitTotp("123456".to_string()))
        .unwrap();
    assert!(matches!(
        reply(&rx, id),
        Ok(Reply::Login(LoginOutcome::LoggedIn))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn call_limit_gives_timeout() {
    let (bus, _conn, fake) = served(Scenario::Disconnected).await;
    let second = Duration::from_secs(1);
    let limits = CallLimits {
        call: second,
        login: second,
        net_shield_stats: second,
        connect: second,
        logout: second,
        disconnect: second,
        kill_switch_off: second,
    };
    let (client, rx) = start(&bus, limits);
    appeared(&rx);
    fake.delay("Disconnect", Duration::from_secs(2));
    let id = client.request(Request::Disconnect).unwrap();
    let error = reply(&rx, id).unwrap_err();
    assert_eq!(error.name, "Timeout");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_values_are_kept() {
    let (bus, _conn, fake) = served(Scenario::Disconnected).await;
    let (_client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    fake.set_property("ConnectionState", text("teleporting"))
        .await
        .unwrap();
    let snapshot = next(&rx, WAIT, |event| match event {
        Event::Changed(snapshot, _) => Some(snapshot),
        _ => None,
    });
    assert_eq!(snapshot.connection_state, "teleporting");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_credentials_error_name() {
    let (bus, _conn, _fake) = served(Scenario::LoggedOut).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    let id = client
        .request(Request::Login {
            username: "someone".to_string(),
            password: SecretString::from("bad"),
        })
        .unwrap();
    let error = reply(&rx, id).unwrap_err();
    assert_eq!(error.name, "WrongCredentials");
    assert!(!error.message.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lists_come_back_as_rows() {
    let (bus, _conn, fake) = served(Scenario::Disconnected).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    let id = client.request(Request::ListCountries).unwrap();
    let Ok(Reply::Countries(countries)) = reply(&rx, id) else {
        panic!("no countries");
    };
    let ch = countries.iter().find(|c| c.code == "CH").expect("CH");
    // Secure Core and Tor servers are not counted, as by the daemon.
    assert_eq!(ch.servers, 3);
    assert_eq!(ch.features & 1, 1);
    assert!(ch.latitude.is_some());
    let id = client
        .request(Request::ListServers {
            country: Some("CH".to_string()),
            query: None,
        })
        .unwrap();
    let Ok(Reply::Servers(servers)) = reply(&rx, id) else {
        panic!("no servers");
    };
    let sc = servers
        .iter()
        .find(|s| s.name == "IS-CH#1")
        .expect("IS-CH#1");
    assert_eq!(sc.entry_country, "IS");
    assert_eq!(sc.exit_country, "CH");
    let id = client
        .request(Request::ListServers {
            country: None,
            query: Some("zur".to_string()),
        })
        .unwrap();
    let Ok(Reply::Servers(found)) = reply(&rx, id) else {
        panic!("no servers");
    };
    assert!(found.iter().all(|s| s.city.as_deref() == Some("Zurich")));
    let id = client.request(Request::ListProfiles).unwrap();
    assert!(matches!(reply(&rx, id), Ok(Reply::Profiles(_))));
    // Servers and profiles changed: the signals arrive as events.
    fake.emit_servers_changed().await.unwrap();
    next(&rx, WAIT, |event| {
        matches!(event, Event::ServersChanged).then_some(())
    });
    fake.emit_profiles_changed().await.unwrap();
    next(&rx, WAIT, |event| {
        matches!(event, Event::ProfilesChanged).then_some(())
    });
}

/// A `Daemon1` as an older daemon served it: no `Location`, no `Recents`.
struct OldDaemon;

#[zbus::interface(name = "io.github.paol0b.Velia.Daemon1")]
impl OldDaemon {
    #[zbus(property)]
    fn version(&self) -> String {
        "0.0.3".to_string()
    }
    #[zbus(property)]
    fn session_state(&self) -> String {
        "logged-in".to_string()
    }
    #[zbus(property)]
    fn account_name(&self) -> String {
        "old".to_string()
    }
    #[zbus(property)]
    fn session_persistent(&self) -> bool {
        true
    }
    #[zbus(property)]
    fn connection_state(&self) -> String {
        "disconnected".to_string()
    }
    #[zbus(property)]
    fn connection(&self) -> HashMap<String, OwnedVariant> {
        HashMap::new()
    }
    #[zbus(property)]
    fn last_error(&self) -> (String, String) {
        (String::new(), String::new())
    }
    #[zbus(property)]
    fn settings(&self) -> HashMap<String, OwnedVariant> {
        HashMap::from([("KillSwitch".to_string(), text("standard"))])
    }
    #[zbus(property)]
    fn stealth_available(&self) -> bool {
        false
    }
    #[zbus(property)]
    fn max_tier(&self) -> i32 {
        2
    }
    #[zbus(property)]
    fn change_server_at(&self) -> u64 {
        0
    }
    #[zbus(property)]
    fn kill_switch_active(&self) -> bool {
        true
    }
    #[zbus(property)]
    fn helper_state(&self) -> String {
        "ready".to_string()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_daemon_without_the_newer_members_is_understood() {
    let bus = PrivateBus::start().unwrap();
    let conn = bus.connect().await.unwrap();
    conn.object_server()
        .at(velia_core::DAEMON_OBJECT_PATH, OldDaemon)
        .await
        .unwrap();
    conn.request_name(velia_core::DAEMON_BUS_NAME)
        .await
        .unwrap();
    let (_client, rx) = start(&bus, CallLimits::default());
    let snapshot = appeared(&rx);
    assert_eq!(snapshot.version, "0.0.3");
    assert_eq!(snapshot.session_state, "logged-in");
    assert_eq!(setting(&snapshot, "KillSwitch"), "standard");
    assert!(snapshot.kill_switch_active);
    assert_eq!(snapshot.location, None);
    assert!(snapshot.recents.is_empty());
}

/// A `Daemon1` whose first `GetAll` waits `slow` first; it records when
/// `Disconnect` arrives.
struct Flaky {
    slow: Mutex<Option<Duration>>,
    disconnected: Arc<Mutex<Option<Instant>>>,
}

impl Flaky {
    fn new(slow: Option<Duration>) -> (Flaky, Arc<Mutex<Option<Instant>>>) {
        let disconnected = Arc::new(Mutex::new(None));
        let flaky = Flaky {
            slow: Mutex::new(slow),
            disconnected: disconnected.clone(),
        };
        (flaky, disconnected)
    }
}

#[zbus::interface(name = "io.github.paol0b.Velia.Daemon1")]
impl Flaky {
    async fn disconnect(&self) {
        *self.disconnected.lock().unwrap() = Some(Instant::now());
    }

    #[zbus(property)]
    async fn version(&self) -> String {
        let slow = self.slow.lock().unwrap().take();
        if let Some(slow) = slow {
            tokio::time::sleep(slow).await;
        }
        "0.0.4".to_string()
    }

    #[zbus(property)]
    fn connection_state(&self) -> String {
        "connected".to_string()
    }
}

/// Serves `flaky` once `late` is over; the name is taken at once, so a
/// `GetAll` before that fails with `UnknownObject`.
async fn serve_flaky(flaky: Flaky, late: Duration) -> (PrivateBus, zbus::Connection) {
    let bus = PrivateBus::start().unwrap();
    let conn = bus.connect().await.unwrap();
    // The object server answers from now on, with UnknownObject meanwhile.
    conn.object_server();
    conn.request_name(velia_core::DAEMON_BUS_NAME)
        .await
        .unwrap();
    let server = conn.clone();
    tokio::spawn(async move {
        tokio::time::sleep(late).await;
        server
            .object_server()
            .at(velia_core::DAEMON_OBJECT_PATH, flaky)
            .await
            .unwrap();
    });
    (bus, conn)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_first_read_is_tried_again() {
    let (flaky, _) = Flaky::new(None);
    let (bus, _conn) = serve_flaky(flaky, Duration::from_millis(500)).await;
    let (_client, rx) = start(&bus, CallLimits::default());
    let snapshot = appeared(&rx);
    assert_eq!(snapshot.version, "0.0.4");
    assert_eq!(snapshot.connection_state, "connected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_go_out_while_the_first_read_waits() {
    let (flaky, disconnected) = Flaky::new(Some(Duration::from_secs(3)));
    let (bus, _conn) = serve_flaky(flaky, Duration::ZERO).await;
    let (client, rx) = start(&bus, CallLimits::default());
    // Let the client find the owner and start its read.
    std::thread::sleep(Duration::from_millis(300));
    let id = client.request(Request::Disconnect).unwrap();
    let first = next(&rx, WAIT, |event| match event {
        Event::Appeared(_) => Some("appeared"),
        Event::Reply(got, _) if got == id => Some("reply"),
        _ => None,
    });
    assert_eq!(first, "reply");
    assert!(disconnected.lock().unwrap().is_some());
    appeared(&rx);
}

fn changes(pairs: &[(&str, SettingValue)]) -> BTreeMap<String, SettingValue> {
    pairs
        .iter()
        .map(|(key, value)| (key.to_string(), value.clone()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_settings_returns_pending() {
    let (bus, _conn, _fake) = served(Scenario::Connected).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    let id = client
        .request(Request::SetSettings(changes(&[(
            "Ipv6",
            SettingValue::Bool(false),
        )])))
        .unwrap();
    assert_eq!(reply(&rx, id), Ok(Reply::Pending(vec!["Ipv6".to_string()])));
    let snapshot = next(&rx, WAIT, |event| match event {
        Event::Changed(snapshot, _) if snapshot.pending_settings == ["Ipv6"] => Some(snapshot),
        _ => None,
    });
    assert_eq!(
        snapshot.settings.get("Ipv6"),
        Some(&SettingValue::Bool(false))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_settings_change_is_ignored() {
    let (bus, _conn, fake) = served(Scenario::Disconnected).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    fake.delay("SetSettings", Duration::from_secs(1));
    let first = client
        .request(Request::SetSettings(changes(&[(
            "AllowLan",
            SettingValue::Bool(false),
        )])))
        .unwrap();
    let same = changes(&[
        ("AllowLan", SettingValue::Bool(true)),
        ("Ipv6", SettingValue::Bool(false)),
    ]);
    assert_eq!(client.request(Request::SetSettings(same)), None);
    let other = client
        .request(Request::SetSettings(changes(&[(
            "Ipv6",
            SettingValue::Bool(false),
        )])))
        .expect("another key goes through");
    assert!(matches!(reply(&rx, first), Ok(Reply::Pending(_))));
    assert!(matches!(reply(&rx, other), Ok(Reply::Pending(_))));
    assert_eq!(calls_of(&fake, "SetSettings"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_and_delete_profile() {
    let (bus, _conn, fake) = served(Scenario::Disconnected).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    let mut target = BTreeMap::new();
    target.insert(
        "Country".to_string(),
        velia_core::recents::TargetValue::Text("CH".into()),
    );
    let profile = ProfileData {
        id: None,
        name: "Work".into(),
        category: "business".into(),
        color: "green".into(),
        target,
        settings: changes(&[("NetShield", SettingValue::Uint(1))]),
        connect_and_go: [("Website".to_string(), "https://example.org/".to_string())].into(),
    };
    let id = client.request(Request::SaveProfile(profile)).unwrap();
    let Ok(Reply::ProfileId(profile_id)) = reply(&rx, id) else {
        panic!("no id");
    };
    assert!(!profile_id.is_empty());
    next(&rx, WAIT, |event| {
        matches!(event, Event::ProfilesChanged).then_some(())
    });
    let id = client.request(Request::ListProfiles).unwrap();
    let Ok(Reply::Profiles(rows)) = reply(&rx, id) else {
        panic!("no profiles");
    };
    let row = rows.iter().find(|r| r.id == profile_id).expect("saved");
    assert_eq!(row.name, "Work");
    assert_eq!(
        (row.category.as_str(), row.color.as_str()),
        ("business", "green")
    );
    assert_eq!(row.settings.get("NetShield"), Some(&SettingValue::Uint(1)));
    assert_eq!(
        row.connect_and_go.get("Website").map(String::as_str),
        Some("https://example.org/")
    );
    let id = client
        .request(Request::DeleteProfile(profile_id.clone()))
        .unwrap();
    assert_eq!(reply(&rx, id), Ok(Reply::Done));
    next(&rx, WAIT, |event| {
        matches!(event, Event::ProfilesChanged).then_some(())
    });
    assert_eq!(calls_of(&fake, "DeleteProfile"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netshield_stats_reply() {
    let (bus, _conn, _fake) = served(Scenario::Connected).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    let id = client.request(Request::NetShieldStats).unwrap();
    assert!(
        matches!(reply(&rx, id), Ok(Reply::Stats { .. })),
        "stats while connected"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_settings() {
    let (bus, _conn, _fake) = served(Scenario::Disconnected).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    let id = client
        .request(Request::SetSettings(changes(&[(
            "Protocol",
            SettingValue::Text("stealth".into()),
        )])))
        .unwrap();
    assert!(matches!(reply(&rx, id), Ok(Reply::Pending(_))));
    let id = client.request(Request::ResetSettings).unwrap();
    assert_eq!(reply(&rx, id), Ok(Reply::Pending(Vec::new())));
    next(&rx, WAIT, |event| match event {
        Event::Changed(snapshot, _) if setting(&snapshot, "Protocol") == "smart" => Some(()),
        _ => None,
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_has_every_settings_key() {
    let (bus, _conn, fake) = served(Scenario::Disconnected).await;
    let (_client, rx) = start(&bus, CallLimits::default());
    let snapshot = appeared(&rx);
    let sent: HashMap<String, OwnedVariant> =
        fake.property("Settings").unwrap().try_into().unwrap();
    assert_eq!(sent.len(), 24);
    let mut keys: Vec<&String> = sent.keys().collect();
    keys.sort();
    assert_eq!(snapshot.settings.keys().collect::<Vec<_>>(), keys);
    assert!(matches!(
        snapshot.settings.get("DefaultConnection"),
        Some(SettingValue::Dict(_))
    ));
    assert!(matches!(
        snapshot.settings.get("TrustedNetworks"),
        Some(SettingValue::List(_))
    ));
    assert_eq!(
        snapshot.protection_applied.get("KillSwitch"),
        Some(&SettingValue::Text("off".into()))
    );
}

/// A CAPTCHA window that answers at once, as told.
struct FakeSolver(Result<&'static str, CaptchaFailure>);

impl CaptchaSolver for FakeSolver {
    fn solve(&self, token: &str, methods: &[String]) -> Result<SecretString, CaptchaFailure> {
        assert_eq!(token, "hv-token");
        assert_eq!(methods, ["captcha"]);
        self.0.clone().map(SecretString::from)
    }
}

fn start_with_captcha(
    bus: &PrivateBus,
    solver: FakeSolver,
    deadline: Duration,
) -> (Client, Receiver<Event>) {
    let (tx, rx) = channel();
    let tx = Mutex::new(tx);
    let client = Client::start_with(
        Bus::Address(bus.address().to_string()),
        CallLimits::default(),
        Arc::new(move |event| {
            let _ = tx.lock().unwrap().send(event);
        }),
        Captcha {
            solver: Arc::new(solver),
            deadline,
        },
    );
    (client, rx)
}

fn login(client: &Client, rx: &Receiver<Event>, password: &str) -> Result<Reply, CallError> {
    let id = client
        .request(Request::Login {
            username: "someone".to_string(),
            password: SecretString::from(password.to_string()),
        })
        .unwrap();
    reply(rx, id)
}

fn solve(client: &Client, rx: &Receiver<Event>) -> Result<Reply, CallError> {
    let id = client.request(Request::SolveCaptcha).unwrap();
    reply(rx, id)
}

fn human() -> Result<Reply, CallError> {
    Ok(Reply::Login(LoginOutcome::HumanVerification))
}

fn expired(result: Result<Reply, CallError>) -> bool {
    matches!(result, Err(CallError { ref name, .. }) if name == "Expired")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captcha_retry_sends_the_password_once() {
    let (bus, _conn, fake) = served(Scenario::LoggedOut).await;
    let (client, rx) = start_with_captcha(&bus, FakeSolver(Ok("solved")), WAIT);
    appeared(&rx);
    assert_eq!(login(&client, &rx, "captcha"), human());
    // The fake logs in only with the same password and the token.
    assert_eq!(
        solve(&client, &rx),
        Ok(Reply::Login(LoginOutcome::LoggedIn))
    );
    let logins: Vec<_> = fake
        .calls()
        .into_iter()
        .filter(|c| c.method == "Login")
        .collect();
    assert_eq!(logins.len(), 2);
    assert!(!logins[0].args.contains("HumanVerificationToken"));
    assert!(
        logins[1].args.contains("HumanVerificationToken"),
        "{}",
        logins[1].args
    );
    assert!(logins[1].args.contains("\"captcha\""), "{}", logins[1].args);
    assert!(logins[1].args.contains("<fd>"), "{}", logins[1].args);
    // Nothing is held any more: a second solve has no login to repeat.
    assert!(expired(solve(&client, &rx)));
    assert_eq!(calls_of(&fake, "Login"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_dropped_after_solve_timeout() {
    let (bus, _conn, fake) = served(Scenario::LoggedOut).await;
    let (client, rx) = start_with_captcha(&bus, FakeSolver(Ok("solved")), Duration::from_secs(1));
    appeared(&rx);
    assert_eq!(login(&client, &rx, "captcha"), human());
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(expired(solve(&client, &rx)));
    assert_eq!(calls_of(&fake, "Login"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_captcha_drops_the_password() {
    let (bus, _conn, fake) = served(Scenario::LoggedOut).await;
    let (client, rx) = start_with_captcha(&bus, FakeSolver(Ok("solved")), WAIT);
    appeared(&rx);
    assert_eq!(login(&client, &rx, "captcha"), human());
    let id = client.request(Request::CancelCaptcha).unwrap();
    assert_eq!(reply(&rx, id), Ok(Reply::Done));
    assert!(expired(solve(&client, &rx)));
    assert_eq!(calls_of(&fake, "Login"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_login_drops_the_old_verification() {
    let (bus, _conn, fake) = served(Scenario::LoggedOut).await;
    let (client, rx) = start_with_captcha(&bus, FakeSolver(Ok("solved")), WAIT);
    appeared(&rx);
    assert_eq!(login(&client, &rx, "captcha"), human());
    assert!(login(&client, &rx, "bad").is_err());
    assert!(expired(solve(&client, &rx)));
    assert_eq!(calls_of(&fake, "Login"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_window_drops_the_password() {
    let (bus, _conn, fake) = served(Scenario::LoggedOut).await;
    let (client, rx) =
        start_with_captcha(&bus, FakeSolver(Err(CaptchaFailure::NotCompleted)), WAIT);
    appeared(&rx);
    assert_eq!(login(&client, &rx, "captcha"), human());
    let error = solve(&client, &rx).unwrap_err();
    assert_eq!(error.name, "CaptchaNotCompleted");
    assert!(expired(solve(&client, &rx)));
    assert_eq!(calls_of(&fake, "Login"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_shows_kill_switch_not_applied() {
    use velia_client::settings_view::{KeyStatus, key_status};
    let (bus, _conn, fake) = served(Scenario::Disconnected).await;
    let (client, rx) = start(&bus, CallLimits::default());
    appeared(&rx);
    let standard = SettingValue::Text("standard".into());
    let id = client
        .request(Request::SetSettings(changes(&[(
            "KillSwitch",
            standard.clone(),
        )])))
        .unwrap();
    assert!(matches!(reply(&rx, id), Ok(Reply::Pending(_))));
    let applied = next(&rx, WAIT, |event| match event {
        Event::Changed(s, _) if s.protection_applied.get("KillSwitch") == Some(&standard) => {
            Some(s)
        }
        _ => None,
    });
    let none = std::collections::BTreeSet::new();
    assert_eq!(
        key_status("KillSwitch", &applied, &none),
        KeyStatus::InEffect
    );
    // An administrator's --recover takes every rule away.
    fake.recover().await.unwrap();
    let recovered = next(&rx, WAIT, |event| match event {
        Event::Changed(s, _) if s.protection_applied.get("KillSwitch") != Some(&standard) => {
            Some(s)
        }
        _ => None,
    });
    assert_eq!(recovered.settings.get("KillSwitch"), Some(&standard));
    assert_eq!(recovered.helper_state, "ready");
    // Standard while disconnected holds nothing in the kernel anyway: it is
    // armed, and engages at the next Connect.
    assert_eq!(
        key_status("KillSwitch", &recovered, &none),
        KeyStatus::InEffect
    );
}

/// The snapshot of `scenario` after an administrator's --recover.
async fn recovered_in(scenario: Scenario) -> Snapshot {
    let (bus, _conn, fake) = served(scenario).await;
    let (_client, rx) = start(&bus, CallLimits::default());
    let before = appeared(&rx);
    let mode = before.settings.get("KillSwitch").cloned();
    assert_eq!(before.protection_applied.get("KillSwitch"), mode.as_ref());
    fake.recover().await.unwrap();
    next(&rx, WAIT, |event| match event {
        Event::Changed(s, _) if s.protection_applied.get("KillSwitch") != mode.as_ref() => Some(s),
        _ => None,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_while_the_kill_switch_must_block_is_not_in_effect() {
    use velia_client::settings_view::{KeyStatus, Reason, key_status};
    let none = std::collections::BTreeSet::new();
    // Advanced blocks whenever it is set; standard while connected.
    for (scenario, mode) in [
        (Scenario::DisconnectedAdvanced, "advanced"),
        (Scenario::ConnectedKillSwitch, "standard"),
    ] {
        let s = recovered_in(scenario).await;
        assert_eq!(setting(&s, "KillSwitch"), mode);
        assert_eq!(s.helper_state, "ready");
        assert_eq!(
            key_status("KillSwitch", &s, &none),
            KeyStatus::NotInEffect(Reason::NotApplied),
            "{mode}"
        );
    }
}
