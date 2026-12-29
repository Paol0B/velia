//! The server list: countries and servers, the disk cache, refreshes on
//! timers, failures and logout, against the fake Proton API on a private bus.

mod common;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use common::*;
use futures_util::FutureExt;
use serde_json::json;
use velia_dbus::{DaemonError, keys, last_error, session_state};
use velia_testkit::{FakeConfig, FakeProton, FakeServer};
use zbus::{OwnedVariant, Variant};

const EPOCH: &str = "Thu, 01 Jan 1970 00:00:00 GMT";
const LAST_MODIFIED: &str = "Sat, 07 Nov 2026 10:00:00 GMT";
const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

type Dict = HashMap<String, OwnedVariant>;

fn fake_server(name: &str, tier: u8) -> FakeServer {
    FakeServer {
        name: name.into(),
        tier,
        ..FakeConfig::default().servers.remove(0)
    }
}

fn config(max_tier: u8) -> FakeConfig {
    FakeConfig {
        totp: None,
        max_tier,
        servers: vec![
            fake_server("CH#1", 0),
            fake_server("CH#2", 2),
            fake_server("CH#10", 2),
        ],
        extra_logicals: vec![logical(
            "IS-CH#1",
            json!({"EntryCountry": "IS", "Tier": 2, "Features": 1}),
            json!("198.51.100.9"),
        )],
        ..FakeConfig::default()
    }
}

/// A raw logical server that exits in Switzerland.
fn logical(name: &str, extra: serde_json::Value, entry_ip: serde_json::Value) -> serde_json::Value {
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
            "X25519PublicKey": KEY,
            "Status": 1,
        }],
    });
    for (key, value) in extra.as_object().unwrap() {
        entry[key] = value.clone();
    }
    entry
}

async fn logged_in(t: &TestDaemon) {
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
}

fn text(dict: &Dict, key: &str) -> String {
    String::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

fn number(dict: &Dict, key: &str) -> u32 {
    u32::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key} is not u: {e}"))
}

fn flag(dict: &Dict, key: &str) -> bool {
    bool::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key} is not b: {e}"))
}

async fn swiss_servers(t: &TestDaemon) -> Vec<Dict> {
    let filter = HashMap::from([(keys::COUNTRY, Variant::from("CH"))]);
    t.proxy.list_servers(filter).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn countries_and_servers_after_login() {
    for (max_tier, countries_available) in [(0_u8, 1_u32), (2, 3)] {
        let fake = FakeProton::start(config(max_tier)).await;
        let t = TestDaemon::new(&fake).start().await;
        logged_in(&t).await;

        // Right after the login: the call waits for the first list.
        let countries = t.proxy.list_countries().await.unwrap();
        assert_eq!(countries.len(), 1);
        assert_eq!(text(&countries[0], keys::CODE), "CH");
        // Secure Core servers are chosen by name and not counted.
        assert_eq!(number(&countries[0], keys::SERVERS), 3);
        assert_eq!(number(&countries[0], keys::AVAILABLE), countries_available);

        let servers = swiss_servers(&t).await;
        let names: Vec<_> = servers.iter().map(|s| text(s, keys::NAME)).collect();
        assert_eq!(names, ["CH#1", "CH#2", "CH#10", "IS-CH#1"]);
        let available: Vec<_> = servers.iter().map(|s| flag(s, keys::AVAILABLE)).collect();
        let expected = match max_tier {
            0 => [true, false, false, false],
            _ => [true, true, true, true],
        };
        assert_eq!(available, expected);
        let first = &servers[0];
        assert_eq!(text(first, keys::EXIT_COUNTRY), "CH");
        assert_eq!(text(first, keys::ENTRY_COUNTRY), "CH");
        assert_eq!(number(first, keys::TIER), 0);
        assert_eq!(number(first, keys::FEATURES), 0);
        assert_eq!(number(first, keys::LOAD), 10);
        assert!(flag(first, keys::ENABLED));
        assert!(!first.contains_key(keys::CITY));
        let secure_core = &servers[3];
        assert_eq!(text(secure_core, keys::ENTRY_COUNTRY), "IS");
        assert_eq!(number(secure_core, keys::FEATURES), 1);
        assert_eq!(number(secure_core, keys::TIER), 2);

        let mut account = t.daemon.account();
        let info = account.wait_for(Option::is_some).await.unwrap().clone();
        assert_eq!(info.map(|i| i.max_tier), Some(max_tier));
        let view = t.daemon.catalog(WAIT).await.unwrap();
        assert_eq!(view.max_tier, max_tier);
        assert_eq!(view.wireguard_port, 51820);
        assert_eq!(view.list.servers.len(), 4);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn country_filter_is_required() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake).start().await;
    logged_in(&t).await;

    let error = t.proxy.list_servers(HashMap::new()).await.unwrap_err();
    assert!(
        matches!(error, DaemonError::InvalidArguments(_)),
        "{error:?}"
    );
    let wrong_type = HashMap::from([(keys::COUNTRY, Variant::from(7_u32))]);
    let error = t.proxy.list_servers(wrong_type).await.unwrap_err();
    assert!(
        matches!(error, DaemonError::InvalidArguments(_)),
        "{error:?}"
    );
    let bad_code = HashMap::from([(keys::COUNTRY, Variant::from("Switzerland"))]);
    let error = t.proxy.list_servers(bad_code).await.unwrap_err();
    assert!(
        matches!(error, DaemonError::InvalidArguments(_)),
        "{error:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn logged_out_lists_are_invalid_state() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake).start().await;

    let error = t.proxy.list_countries().await.unwrap_err();
    assert!(matches!(error, DaemonError::InvalidState(_)), "{error:?}");
    let filter = HashMap::from([(keys::COUNTRY, Variant::from("CH"))]);
    let error = t.proxy.list_servers(filter).await.unwrap_err();
    assert!(matches!(error, DaemonError::InvalidState(_)), "{error:?}");
    assert!(
        requests_to(&fake, "GET", "/vpn/v1/logicals")
            .await
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_is_used_and_revalidated() {
    let fake = FakeProton::start(config(2)).await;
    let first = TestDaemon::new(&fake).start().await;
    logged_in(&first).await;
    first.proxy.list_countries().await.unwrap();
    let cache_dir = first.daemon.config.cache_dir.clone();
    wait_for("the cache is written", async || {
        cache_dir.join("logicals.last-modified").exists()
    })
    .await;
    assert_eq!(
        std::fs::read_to_string(cache_dir.join("logicals.last-modified")).unwrap(),
        LAST_MODIFIED
    );
    let logicals = requests_to(&fake, "GET", "/vpn/v1/logicals").await;
    assert_eq!(header(&logicals[0], "if-modified-since"), Some(EPOCH));

    let session = fake_session(&fake).await;
    let second = TestDaemon::new(&fake)
        .store(MemoryStore::with_session(&session))
        .config(|c| c.cache_dir = cache_dir.clone())
        .start()
        .await;
    wait_for_session_state(&second.proxy, session_state::LOGGED_IN).await;
    let countries = second.proxy.list_countries().await.unwrap();
    assert_eq!(countries.len(), 1);
    wait_for("the cache is revalidated", async || {
        requests_to(&fake, "GET", "/vpn/v1/logicals").await.len() == 2
    })
    .await;
    let logicals = requests_to(&fake, "GET", "/vpn/v1/logicals").await;
    assert_eq!(
        header(&logicals[1], "if-modified-since"),
        Some(LAST_MODIFIED)
    );
    // The 304 left the list as it was.
    assert_eq!(swiss_servers(&second).await.len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn corrupt_cache_is_ignored() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake).start().await;
    let dir = t.daemon.config.cache_dir.clone();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("logicals.json"), b"\x00garbage, not json").unwrap();
    std::fs::write(dir.join("logicals.last-modified"), LAST_MODIFIED).unwrap();

    logged_in(&t).await;
    assert_eq!(swiss_servers(&t).await.len(), 4);
    let logicals = requests_to(&fake, "GET", "/vpn/v1/logicals").await;
    assert_eq!(header(&logicals[0], "if-modified-since"), Some(EPOCH));
    wait_for("the cache is replaced", async || {
        std::fs::read(dir.join("logicals.json"))
            .is_ok_and(|body| serde_json::from_slice::<serde_json::Value>(&body).is_ok())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn api_failure_keeps_last_list() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake)
        .config(|c| c.intervals.logicals = Duration::from_millis(200))
        .start()
        .await;
    logged_in(&t).await;
    assert_eq!(swiss_servers(&t).await.len(), 4);

    fake.set_failure("/vpn/v1/logicals", Some(500));
    let before = requests_to(&fake, "GET", "/vpn/v1/logicals").await.len();
    wait_for("failing refreshes", async || {
        requests_to(&fake, "GET", "/vpn/v1/logicals").await.len() >= before + 2
    })
    .await;
    assert_eq!(swiss_servers(&t).await.len(), 4);
    assert_eq!(
        t.proxy.session_state().await.unwrap(),
        session_state::LOGGED_IN
    );

    fake.set_failure("/vpn/v1/logicals", None);
    let before = requests_to(&fake, "GET", "/vpn/v1/logicals").await.len();
    wait_for("refreshes go on", async || {
        requests_to(&fake, "GET", "/vpn/v1/logicals").await.len() > before
    })
    .await;
    assert_eq!(swiss_servers(&t).await.len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_entries_are_skipped() {
    let mut fake_config = config(2);
    fake_config
        .extra_logicals
        .push(logical("CH#99", json!({}), json!("not an address")));
    let fake = FakeProton::start(fake_config).await;
    let t = TestDaemon::new(&fake).start().await;
    logged_in(&t).await;

    let servers = swiss_servers(&t).await;
    let broken = servers
        .iter()
        .find(|s| text(s, keys::NAME) == "CH#99")
        .expect("the server stays in the list");
    assert!(!flag(broken, keys::ENABLED));
    assert!(!flag(broken, keys::AVAILABLE));
    assert!(flag(&servers[0], keys::ENABLED));
}

#[tokio::test(flavor = "multi_thread")]
async fn loads_are_refreshed_on_their_timer() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake)
        .config(|c| c.intervals.loads = Duration::from_millis(100))
        .start()
        .await;
    logged_in(&t).await;
    t.proxy.list_countries().await.unwrap();

    wait_for("two loads requests", async || {
        requests_to(&fake, "GET", "/vpn/v1/loads").await.len() >= 2
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn netzone_header_is_sent() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake)
        .config(|c| c.intervals.loads = Duration::from_millis(100))
        .start()
        .await;
    logged_in(&t).await;
    wait_for("a loads request", async || {
        !requests_to(&fake, "GET", "/vpn/v1/loads").await.is_empty()
    })
    .await;

    for path in ["/vpn/v1/logicals", "/vpn/v1/loads"] {
        let requests = requests_to(&fake, "GET", path).await;
        assert_eq!(
            header(&requests[0], "x-pm-netzone"),
            Some("203.0.113.0"),
            "{path}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_deletes_cache_and_stops_timers() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake)
        .config(|c| {
            c.intervals.loads = Duration::from_millis(100);
            c.intervals.logicals = Duration::from_millis(100);
        })
        .start()
        .await;
    logged_in(&t).await;
    let dir = t.daemon.config.cache_dir.clone();
    wait_for("the cache is written", async || {
        dir.join("logicals.json").exists()
    })
    .await;

    t.proxy.logout().await.unwrap();
    wait_for("the cache is deleted", async || {
        !dir.join("logicals.json").exists() && !dir.join("logicals.last-modified").exists()
    })
    .await;
    // A request already on its way may still arrive.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let count = fake.requests().await.len();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(fake.requests().await.len(), count);
    assert!(!dir.join("logicals.json").exists());

    let error = t.proxy.list_countries().await.unwrap_err();
    assert!(matches!(error, DaemonError::InvalidState(_)), "{error:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn location_refresh_is_signalled_and_made_once() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake)
        .config(|c| c.intervals.location_max_age = Duration::from_secs(3600))
        .start()
        .await;
    logged_in(&t).await;
    wait_for("the first location request", async || {
        !requests_to(&fake, "GET", "/vpn/v1/location")
            .await
            .is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = requests_to(&fake, "GET", "/vpn/v1/location").await.len();

    // Each call finishes at its first poll, so dropping it loses nothing.
    t.daemon.refresh_location().now_or_never();
    t.daemon.refresh_location().now_or_never();
    wait_for("the location is read", async || {
        requests_to(&fake, "GET", "/vpn/v1/location").await.len() > before
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        requests_to(&fake, "GET", "/vpn/v1/location").await.len(),
        before + 1
    );

    // Fresh now: a call that asks only if stale asks for nothing.
    t.daemon.refresh_location_if_stale().now_or_never();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        requests_to(&fake, "GET", "/vpn/v1/location").await.len(),
        before + 1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn signal_does_not_cut_a_location_retry_short() {
    let fake = FakeProton::start(config(2)).await;
    fake.set_failure("/vpn/v1/location", Some(500));
    let t = TestDaemon::new(&fake)
        .config(|c| {
            c.intervals.location_max_age = Duration::from_secs(3600);
            c.intervals.retry_first = Duration::from_millis(1500);
        })
        .start()
        .await;
    logged_in(&t).await;
    wait_for("the first location request", async || {
        !requests_to(&fake, "GET", "/vpn/v1/location")
            .await
            .is_empty()
    })
    .await;
    let failed_at = Instant::now();
    fake.set_failure("/vpn/v1/location", None);

    // Inside the wait: neither signal reads the location.
    t.daemon.refresh_location_if_stale().now_or_never();
    t.daemon.refresh_location().now_or_never();
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(
        requests_to(&fake, "GET", "/vpn/v1/location").await.len(),
        1,
        "{:?} after the failure",
        failed_at.elapsed()
    );
    // The wait ends, and the read after it succeeds.
    wait_for("the retry", async || {
        requests_to(&fake, "GET", "/vpn/v1/location").await.len() == 2
    })
    .await;
    assert!(failed_at.elapsed() >= Duration::from_millis(1400));
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_location_is_retried() {
    let fake = FakeProton::start(config(2)).await;
    fake.set_failure("/vpn/v1/location", Some(500));
    let t = TestDaemon::new(&fake)
        .config(|c| {
            c.intervals.location_max_age = Duration::from_millis(200);
            c.intervals.loads = Duration::from_millis(100);
        })
        .start()
        .await;
    logged_in(&t).await;
    t.proxy.list_countries().await.unwrap();
    let logicals = requests_to(&fake, "GET", "/vpn/v1/logicals").await;
    assert_eq!(header(&logicals[0], "x-pm-netzone"), None);

    fake.set_failure("/vpn/v1/location", None);
    wait_for("the netzone reaches the loads requests", async || {
        requests_to(&fake, "GET", "/vpn/v1/loads")
            .await
            .last()
            .is_some_and(|r| header(r, "x-pm-netzone") == Some("203.0.113.0"))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn relogin_replaces_the_generation() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake)
        .config(|c| c.intervals.loads = Duration::from_millis(200))
        .start()
        .await;
    logged_in(&t).await;
    assert_eq!(swiss_servers(&t).await.len(), 4);
    let dir = t.daemon.config.cache_dir.clone();
    wait_for("the cache is written", async || {
        dir.join("logicals.json").exists()
    })
    .await;

    t.proxy.logout().await.unwrap();
    wait_for("the cache is deleted", async || {
        !dir.join("logicals.json").exists()
    })
    .await;
    logged_in(&t).await;
    assert_eq!(swiss_servers(&t).await.len(), 4);

    // The new session reads the list again, not the one of the old: the
    // cache was empty.
    let logicals = requests_to(&fake, "GET", "/vpn/v1/logicals").await;
    assert_eq!(logicals.len(), 2);
    assert_eq!(header(&logicals[1], "if-modified-since"), Some(EPOCH));
    // One task fetches the loads, not the old one too.
    let before = requests_to(&fake, "GET", "/vpn/v1/loads").await.len();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let made = requests_to(&fake, "GET", "/vpn/v1/loads").await.len() - before;
    assert!((3..=10).contains(&made), "{made} loads requests in 1.5 s");
}

#[tokio::test(flavor = "multi_thread")]
async fn retry_waits_double() {
    let fake = FakeProton::start(config(2)).await;
    fake.set_failure("/vpn/v1/logicals", Some(500));
    let t = TestDaemon::new(&fake)
        .config(|c| {
            c.intervals.logicals = Duration::from_secs(60);
            c.intervals.retry_first = Duration::from_millis(100);
        })
        .start()
        .await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();

    // The waits are 100, 200 and 400 ms after the failures: the time of
    // each request is read as soon as it arrives.
    let mut seen = 0;
    let mut times = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while times.len() < 4 {
        assert!(Instant::now() < deadline, "only {} requests", times.len());
        let count = requests_to(&fake, "GET", "/vpn/v1/logicals").await.len();
        if count > seen {
            seen = count;
            times.push(Instant::now());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let gaps: Vec<_> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(gaps[1] >= Duration::from_millis(180), "gaps {gaps:?}");
    assert!(gaps[2] >= Duration::from_millis(380), "gaps {gaps:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn session_expired_from_a_list_refresh() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake)
        .config(|c| c.intervals.logicals = Duration::from_millis(200))
        .start()
        .await;
    logged_in(&t).await;
    t.proxy.list_countries().await.unwrap();

    fake.expire_access_token();
    fake.set_failure("/auth/refresh", Some(422));
    let (code, _) =
        wait_until::<(String, String)>(&t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(code, last_error::SESSION_EXPIRED);
    wait_for_session_state(&t.proxy, session_state::LOGGED_OUT).await;
    let error = t.proxy.list_countries().await.unwrap_err();
    assert!(matches!(error, DaemonError::InvalidState(_)), "{error:?}");

    // The task of the session is over: no request goes on.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let count = fake.requests().await.len();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(fake.requests().await.len(), count);
}

#[tokio::test(flavor = "multi_thread")]
async fn netzone_on_later_requests() {
    let fake = FakeProton::start(config(2)).await;
    fake.set_failure("/vpn/v1/location", Some(500));
    let t = TestDaemon::new(&fake)
        .config(|c| {
            c.intervals.location_max_age = Duration::from_millis(200);
            c.intervals.logicals = Duration::from_millis(200);
        })
        .start()
        .await;
    logged_in(&t).await;
    t.proxy.list_countries().await.unwrap();
    let logicals = requests_to(&fake, "GET", "/vpn/v1/logicals").await;
    assert_eq!(header(&logicals[0], "x-pm-netzone"), None);

    fake.set_failure("/vpn/v1/location", None);
    wait_for("the netzone reaches the list requests", async || {
        requests_to(&fake, "GET", "/vpn/v1/logicals")
            .await
            .last()
            .is_some_and(|r| header(r, "x-pm-netzone") == Some("203.0.113.0"))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_clear_checks_generation() {
    let fake = FakeProton::start(config(2)).await;
    let t = TestDaemon::new(&fake).start().await;
    let dir = t.daemon.config.cache_dir.clone();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("logicals.json"), b"\x00garbage, not json").unwrap();
    std::fs::write(dir.join("logicals.last-modified"), LAST_MODIFIED).unwrap();

    // The task of a session that is over finds it invalid: the cache is not
    // its to delete.
    assert!(!t.daemon.load_cache_for_tests(false).await);
    assert!(dir.join("logicals.json").exists());
    assert!(dir.join("logicals.last-modified").exists());

    // The current session's own task deletes it.
    assert!(!t.daemon.load_cache_for_tests(true).await);
    assert!(!dir.join("logicals.json").exists());
    assert!(!dir.join("logicals.last-modified").exists());
}
