//! `settings.toml` behind `SetSettings` and the `Settings` property,
//! with `StealthAvailable` and `MaxTier`, against the fake Proton API on a
//! private bus. Every file lives in a temporary directory.

mod common;

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use futures_util::StreamExt;
use tempfile::TempDir;
use velia_core::settings::SettingsFile;
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_daemon::ConnectionDetails;
use velia_dbus::{
    Daemon1Proxy, DaemonError, connection_state, helper_state, keys, last_error, session_state,
};
use velia_testkit::{FakeConfig, FakeDoh, FakeProton};
use zbus::fdo::PropertiesChangedStream;
use zbus::proxy::CacheProperties;
use zbus::{OwnedVariant, Variant};

type Changes = HashMap<&'static str, Variant<'static>>;
type Dict = HashMap<String, OwnedVariant>;

fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

async fn fake() -> FakeProton {
    FakeProton::start(without_two_factor()).await
}

fn settings_path(t: &TestDaemon) -> PathBuf {
    t.daemon.config.config_dir.join("settings.toml")
}

fn bad_path(t: &TestDaemon) -> PathBuf {
    t.daemon.config.config_dir.join("settings.toml.bad")
}

/// Every copy kept aside in `dir`, by name, with its text.
fn bad_copies(dir: &Path) -> Vec<(String, String)> {
    let mut copies: Vec<(String, String)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter_map(|entry| {
            let name = entry.file_name().into_string().unwrap();
            name.starts_with("settings.toml.bad").then(|| {
                let text = std::fs::read_to_string(entry.path()).unwrap();
                (name, text)
            })
        })
        .collect();
    copies.sort();
    copies
}

/// Replaces `from` with `to` in the file, as a person with an editor would.
fn edit_by_hand(path: &Path, from: &str, to: &str) {
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains(from), "{text}");
    std::fs::write(path, text.replace(from, to)).unwrap();
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

/// The `Settings` property, or a file, as plain values.
#[derive(Debug, Clone, PartialEq)]
struct Shown {
    protocol: String,
    netshield: u32,
    vpn_accelerator: bool,
    moderate_nat: bool,
    port_forwarding: bool,
    ipv6: bool,
    custom_dns: Vec<String>,
    alternative_routing: bool,
    excluded_locations: Vec<String>,
    kill_switch: String,
    allow_lan: bool,
    split_tunneling: String,
    split_exclude_apps: Vec<String>,
    split_exclude_ips: Vec<String>,
    split_include_apps: Vec<String>,
    split_include_ips: Vec<String>,
}

impl Shown {
    fn defaults() -> Shown {
        Shown {
            protocol: "smart".into(),
            netshield: 2,
            vpn_accelerator: true,
            moderate_nat: false,
            port_forwarding: false,
            ipv6: true,
            custom_dns: Vec::new(),
            alternative_routing: true,
            excluded_locations: Vec::new(),
            kill_switch: "off".into(),
            allow_lan: true,
            split_tunneling: "off".into(),
            split_exclude_apps: Vec::new(),
            split_exclude_ips: Vec::new(),
            split_include_apps: Vec::new(),
            split_include_ips: Vec::new(),
        }
    }

    fn of_dict(dict: &Dict) -> Shown {
        // 24 keys; 8 of them are covered in `tests/app_settings.rs`.
        assert_eq!(dict.len(), 24, "{dict:?}");
        let get = |key: &str| {
            dict.get(key)
                .unwrap_or_else(|| panic!("no {key} in {dict:?}"))
                .clone()
        };
        let flag = |key: &str| bool::try_from(get(key)).unwrap_or_else(|e| panic!("{key}: {e}"));
        let list =
            |key: &str| Vec::<String>::try_from(get(key)).unwrap_or_else(|e| panic!("{key}: {e}"));
        Shown {
            protocol: String::try_from(get(keys::PROTOCOL)).unwrap(),
            netshield: u32::try_from(get(keys::NET_SHIELD)).unwrap(),
            vpn_accelerator: flag(keys::VPN_ACCELERATOR),
            moderate_nat: flag(keys::MODERATE_NAT),
            port_forwarding: flag(keys::PORT_FORWARDING),
            ipv6: flag(keys::IPV6),
            custom_dns: list(keys::CUSTOM_DNS),
            alternative_routing: flag(keys::ALTERNATIVE_ROUTING),
            excluded_locations: list(keys::EXCLUDED_LOCATIONS),
            kill_switch: String::try_from(get(keys::KILL_SWITCH)).unwrap(),
            allow_lan: flag(keys::ALLOW_LAN),
            split_tunneling: String::try_from(get(keys::SPLIT_TUNNELING)).unwrap(),
            split_exclude_apps: list(keys::SPLIT_EXCLUDE_APPS),
            split_exclude_ips: list(keys::SPLIT_EXCLUDE_IPS),
            split_include_apps: list(keys::SPLIT_INCLUDE_APPS),
            split_include_ips: list(keys::SPLIT_INCLUDE_IPS),
        }
    }

    fn of_file(path: &Path) -> Shown {
        let text =
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let file = SettingsFile::parse(&text).expect("the daemon writes TOML");
        assert!(file.warnings.is_empty(), "{:?}", file.warnings);
        let s = file.settings;
        Shown {
            protocol: s.protocol.as_str().into(),
            netshield: s.netshield.as_u8().into(),
            vpn_accelerator: s.vpn_accelerator,
            moderate_nat: s.moderate_nat,
            port_forwarding: s.port_forwarding,
            ipv6: s.ipv6,
            custom_dns: s.custom_dns.iter().map(ToString::to_string).collect(),
            alternative_routing: s.alternative_routing,
            excluded_locations: s
                .excluded_locations
                .iter()
                .map(ToString::to_string)
                .collect(),
            kill_switch: s.kill_switch.as_str().into(),
            allow_lan: s.allow_lan,
            split_tunneling: s.split_tunneling.as_str().into(),
            split_exclude_apps: texts(&s.split_exclude_apps),
            split_exclude_ips: texts(&s.split_exclude_ips),
            split_include_apps: texts(&s.split_include_apps),
            split_include_ips: texts(&s.split_include_ips),
        }
    }
}

fn texts<T: ToString>(items: &[T]) -> Vec<String> {
    items.iter().map(ToString::to_string).collect()
}

async fn shown(proxy: &Daemon1Proxy<'_>) -> Shown {
    Shown::of_dict(&proxy.settings().await.expect("Settings"))
}

fn invalid_arguments<T: std::fmt::Debug>(result: Result<T, DaemonError>) -> String {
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
        .expect("Properties proxy")
        .receive_properties_changed()
        .await
        .expect("PropertiesChanged stream")
}

/// The property names of every signal that arrives within `limit`.
async fn changes_within(
    changes: &mut PropertiesChangedStream,
    limit: Duration,
) -> Vec<Vec<String>> {
    let mut seen = Vec::new();
    let deadline = tokio::time::Instant::now() + limit;
    while let Ok(Some(signal)) = tokio::time::timeout_at(deadline, changes.next()).await {
        let args = signal.args().expect("PropertiesChanged arguments");
        let mut names: Vec<String> = args
            .changed_properties()
            .keys()
            .map(ToString::to_string)
            .collect();
        names.sort_unstable();
        seen.push(names);
    }
    seen
}

#[tokio::test(flavor = "multi_thread")]
async fn defaults_without_file() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;

    assert_eq!(shown(&t.proxy).await, Shown::defaults());
    assert_eq!(
        t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
    assert!(!t.daemon.config.config_dir.exists(), "no file is written");
}

#[tokio::test(flavor = "multi_thread")]
async fn set_settings_writes_the_file() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let mut changes = property_changes(&t.proxy).await;

    let pending = t
        .proxy
        .set_settings(Changes::from([
            (keys::NET_SHIELD, Variant::from(1_u32)),
            (keys::PORT_FORWARDING, Variant::from(true)),
        ]))
        .await
        .unwrap();

    assert!(pending.is_empty(), "{pending:?}");
    let path = settings_path(&t);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("netshield = 1"), "{text}");
    assert!(text.contains("port_forwarding = true"), "{text}");
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&t.daemon.config.config_dir), 0o700);
    let expected = Shown {
        netshield: 1,
        port_forwarding: true,
        ..Shown::defaults()
    };
    assert_eq!(shown(&t.proxy).await, expected);
    assert_eq!(Shown::of_file(&path), expected);

    let seen = changes_within(&mut changes, Duration::from_millis(500)).await;
    let with_settings: Vec<_> = seen
        .iter()
        .filter(|names| names.iter().any(|n| n == "Settings"))
        .collect();
    assert_eq!(with_settings, [&vec!["Settings".to_string()]], "{seen:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_value_changes_nothing() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    t.proxy
        .set_settings(Changes::from([(keys::MODERATE_NAT, Variant::from(true))]))
        .await
        .unwrap();
    let path = settings_path(&t);
    let before = std::fs::read_to_string(&path).unwrap();
    let shown_before = shown(&t.proxy).await;

    let five_dns: Vec<String> = (1..=4).map(|i| format!("10.0.0.{i}")).collect();
    let many_places: Vec<String> = (0..101).map(|_| "CH".to_string()).collect();
    let refused: Vec<Changes> = vec![
        Changes::from([(keys::NET_SHIELD, Variant::from(7_u32))]),
        Changes::from([(keys::PROTOCOL, Variant::from("ikev2"))]),
        Changes::from([(keys::CUSTOM_DNS, Variant::from(vec!["x"]))]),
        Changes::from([(keys::EXCLUDED_LOCATIONS, Variant::from(vec!["C"]))]),
        Changes::from([(keys::CUSTOM_DNS, Variant::from(five_dns))]),
        Changes::from([(keys::EXCLUDED_LOCATIONS, Variant::from(many_places))]),
        // Another type than the contract's.
        Changes::from([(keys::NET_SHIELD, Variant::from("1"))]),
        Changes::from([(keys::NET_SHIELD, Variant::from(1_u8))]),
        Changes::from([(keys::IPV6, Variant::from(1_u32))]),
        // A valid change goes only with the others.
        Changes::from([
            (keys::PORT_FORWARDING, Variant::from(true)),
            (keys::NET_SHIELD, Variant::from(7_u32)),
        ]),
    ];
    for changes in refused {
        let shown_changes = format!("{changes:?}");
        let message = invalid_arguments(t.proxy.set_settings(changes).await);
        assert!(!message.is_empty(), "{shown_changes}");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            before,
            "{shown_changes}"
        );
        assert_eq!(shown(&t.proxy).await, shown_before, "{shown_changes}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_key_is_refused() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;

    let message = invalid_arguments(
        t.proxy
            .set_settings(Changes::from([
                (keys::NET_SHIELD, Variant::from(1_u32)),
                ("NoSuchKey", Variant::from(true)),
            ]))
            .await,
    );
    assert!(message.contains("NoSuchKey"), "{message}");
    assert_eq!(shown(&t.proxy).await, Shown::defaults());
    assert!(!settings_path(&t).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_file_is_kept_aside() {
    let fake = fake().await;
    let garbage = "netshield = [\n\u{1}\u{2} this is not TOML";
    let t = TestDaemon::new(&fake).settings_file(garbage).start().await;

    assert_eq!(shown(&t.proxy).await, Shown::defaults());
    let (code, message) = t.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::SETTINGS, "{message}");
    assert!(message.contains("settings.toml.bad"), "{message}");
    assert_eq!(std::fs::read_to_string(bad_path(&t)).unwrap(), garbage);
    assert!(!settings_path(&t).exists());

    // The next change writes a good file and leaves the bad one alone.
    t.proxy
        .set_settings(Changes::from([(keys::IPV6, Variant::from(false))]))
        .await
        .unwrap();
    assert!(!Shown::of_file(&settings_path(&t)).ipv6);
    assert_eq!(std::fs::read_to_string(bad_path(&t)).unwrap(), garbage);
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_keys_survive_a_write() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake)
        .settings_file("future_option = 3\nnetshield = 1\n\n[future]\nname = \"x\"\n")
        .start()
        .await;
    assert_eq!(shown(&t.proxy).await.netshield, 1);

    t.proxy
        .set_settings(Changes::from([(
            keys::PORT_FORWARDING,
            Variant::from(true),
        )]))
        .await
        .unwrap();

    let text = std::fs::read_to_string(settings_path(&t)).unwrap();
    assert!(text.contains("future_option = 3"), "{text}");
    assert!(text.contains("[future]"), "{text}");
    let file = Shown::of_file(&settings_path(&t));
    assert_eq!(file.netshield, 1);
    assert!(file.port_forwarding);
}

#[tokio::test(flavor = "multi_thread")]
async fn deleted_file_is_written_again() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let path = settings_path(&t);
    t.proxy
        .set_settings(Changes::from([(keys::NET_SHIELD, Variant::from(1_u32))]))
        .await
        .unwrap();

    std::fs::remove_file(&path).unwrap();
    t.proxy
        .set_settings(Changes::from([(
            keys::PORT_FORWARDING,
            Variant::from(true),
        )]))
        .await
        .unwrap();
    let file = Shown::of_file(&path);
    assert_eq!(file.netshield, 1);
    assert!(file.port_forwarding);
    assert_eq!(mode(&path), 0o600);

    // So is a deleted folder.
    std::fs::remove_dir_all(&t.daemon.config.config_dir).unwrap();
    t.proxy
        .set_settings(Changes::from([(keys::MODERATE_NAT, Variant::from(true))]))
        .await
        .unwrap();
    let file = Shown::of_file(&path);
    assert!(file.port_forwarding && file.moderate_nat);
    assert_eq!(file.netshield, 1);
    assert_eq!(mode(&t.daemon.config.config_dir), 0o700);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_set_settings_are_serialized() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let other = t.bus.connect().await.expect("second client connection");
    let second = Daemon1Proxy::builder(&other)
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();

    let calls = (0..20_u32).map(|i| {
        let proxy = if i.is_multiple_of(2) {
            &t.proxy
        } else {
            &second
        };
        let places: Vec<String> = ["CH", "SE", "NL", "US/Miami", "IS"]
            .iter()
            .take(1 + (i % 5) as usize)
            .map(ToString::to_string)
            .collect();
        let changes = Changes::from([
            (keys::NET_SHIELD, Variant::from(i % 3)),
            (keys::CUSTOM_DNS, Variant::from(vec![format!("10.0.0.{i}")])),
            (keys::EXCLUDED_LOCATIONS, Variant::from(places)),
            (keys::VPN_ACCELERATOR, Variant::from(i.is_multiple_of(2))),
        ]);
        async move { proxy.set_settings(changes).await }
    });
    for result in futures_util::future::join_all(calls).await {
        assert!(result.unwrap().is_empty());
    }

    let property = shown(&t.proxy).await;
    assert_eq!(Shown::of_file(&settings_path(&t)), property);
    // One of the calls, whole.
    let i: u32 = property.custom_dns[0]
        .strip_prefix("10.0.0.")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(property.netshield, i % 3);
    assert_eq!(property.excluded_locations.len(), 1 + (i % 5) as usize);
    assert_eq!(property.vpn_accelerator, i.is_multiple_of(2));
    let leftovers: Vec<_> = std::fs::read_dir(&t.daemon.config.config_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, ["settings.toml"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_keys_while_connected() {
    let fake = fake().await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = TestDaemon::new(&fake).tunnel(tunnel.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;

    // Disconnected, every change applies to the next connection.
    let pending = t
        .proxy
        .set_settings(Changes::from([(keys::IPV6, Variant::from(false))]))
        .await
        .unwrap();
    assert!(pending.is_empty(), "{pending:?}");

    t.proxy.connect(HashMap::new()).await.unwrap();
    wait_until::<String>(&t.proxy, "ConnectionState", |state| {
        state == connection_state::CONNECTED
    })
    .await;
    // A tunnel this daemon brought up knows whether Smart chose it: Smart
    // is the default protocol.
    let connection = t.proxy.connection().await.unwrap();
    assert!(bool::try_from(connection[keys::SMART].clone()).unwrap());

    let pending = t
        .proxy
        .set_settings(Changes::from([
            (keys::PROTOCOL, Variant::from("stealth")),
            (keys::NET_SHIELD, Variant::from(1_u32)),
        ]))
        .await
        .unwrap();
    assert_eq!(pending, ["Protocol"]);

    let mut pending = t
        .proxy
        .set_settings(Changes::from([
            (keys::IPV6, Variant::from(true)),
            (keys::CUSTOM_DNS, Variant::from(vec!["9.9.9.9"])),
            (keys::EXCLUDED_LOCATIONS, Variant::from(vec!["SE"])),
            (keys::ALTERNATIVE_ROUTING, Variant::from(false)),
        ]))
        .await
        .unwrap();
    pending.sort_unstable();
    assert_eq!(pending, ["CustomDns", "Ipv6"]);

    // A value that does not change is not pending.
    let pending = t
        .proxy
        .set_settings(Changes::from([(keys::PROTOCOL, Variant::from("stealth"))]))
        .await
        .unwrap();
    assert!(pending.is_empty(), "{pending:?}");

    t.proxy.disconnect().await.unwrap();
    wait_until::<String>(&t.proxy, "ConnectionState", |state| {
        state == connection_state::DISCONNECTED
    })
    .await;
    let pending = t
        .proxy
        .set_settings(Changes::from([(
            keys::PROTOCOL,
            Variant::from("wireguard"),
        )]))
        .await
        .unwrap();
    assert!(pending.is_empty(), "{pending:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn pending_keys_while_connecting() {
    let fake = fake().await;
    // The attempt in flight has already chosen its settings.
    let tunnel = FakeTunnel::new(Knobs {
        up_delay: Duration::from_secs(3),
        ..Knobs::default()
    });
    let t = TestDaemon::new(&fake).tunnel(tunnel.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;

    t.proxy.connect(HashMap::new()).await.unwrap();
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTING
    );
    let pending = t
        .proxy
        .set_settings(Changes::from([
            (keys::PROTOCOL, Variant::from("wireguard")),
            (keys::MODERATE_NAT, Variant::from(true)),
        ]))
        .await
        .unwrap();
    assert_eq!(pending, ["Protocol"]);
    t.proxy.disconnect().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_copies_never_overwrite_each_other() {
    let fake = fake().await;
    let first = "first = [\n";
    let t = TestDaemon::new(&fake).settings_file(first).start().await;
    let config_dir = t.daemon.config.config_dir.clone();
    assert_eq!(
        bad_copies(&config_dir),
        [("settings.toml.bad".to_string(), first.to_string())]
    );

    // A second bad file at the next start.
    let second = "second = [\n";
    std::fs::write(config_dir.join("settings.toml"), second).unwrap();
    let again = TestDaemon::new(&fake)
        .config(|c| c.config_dir = config_dir.clone())
        .start()
        .await;
    let (code, message) = again.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::SETTINGS);
    let copies = bad_copies(&config_dir);
    assert_eq!(copies.len(), 2, "{copies:?}");
    assert_eq!(
        copies[0],
        ("settings.toml.bad".to_string(), first.to_string())
    );
    let (name, text) = &copies[1];
    assert_eq!(text, second);
    let suffix = name.strip_prefix("settings.toml.bad.").unwrap();
    assert!(
        suffix.split('.').all(|part| part.parse::<u64>().is_ok()),
        "{name}"
    );
    assert!(message.contains(name.as_str()), "{message}");

    // A third one, broken by hand while the daemon runs.
    again
        .proxy
        .set_settings(Changes::from([(keys::IPV6, Variant::from(false))]))
        .await
        .unwrap();
    let third = "third = [\n";
    std::fs::write(config_dir.join("settings.toml"), third).unwrap();
    again
        .proxy
        .set_settings(Changes::from([(keys::MODERATE_NAT, Variant::from(true))]))
        .await
        .unwrap();
    let copies = bad_copies(&config_dir);
    assert_eq!(copies.len(), 3, "{copies:?}");
    let texts: Vec<&str> = copies.iter().map(|(_, text)| text.as_str()).collect();
    for text in [first, second, third] {
        assert!(texts.contains(&text), "{copies:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn hand_edit_of_a_known_key_is_kept() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let path = settings_path(&t);
    t.proxy
        .set_settings(Changes::from([(keys::NET_SHIELD, Variant::from(1_u32))]))
        .await
        .unwrap();

    edit_by_hand(&path, "moderate_nat = false", "moderate_nat = true");
    t.proxy
        .set_settings(Changes::from([(keys::IPV6, Variant::from(false))]))
        .await
        .unwrap();

    let expected = Shown {
        netshield: 1,
        moderate_nat: true,
        ipv6: false,
        ..Shown::defaults()
    };
    assert_eq!(Shown::of_file(&path), expected);
    assert_eq!(shown(&t.proxy).await, expected);
    assert_eq!(
        t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
    assert!(bad_copies(&t.daemon.config.config_dir).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn hand_added_unknown_key_survives() {
    let fake = fake().await;
    // A file the daemon read at start, then changed by hand.
    let t = TestDaemon::new(&fake)
        .settings_file("netshield = 0\n")
        .start()
        .await;
    let path = settings_path(&t);
    std::fs::write(&path, "netshield = 0\nfuture_option = 7\n").unwrap();

    t.proxy
        .set_settings(Changes::from([(
            keys::PORT_FORWARDING,
            Variant::from(true),
        )]))
        .await
        .unwrap();

    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("future_option = 7"), "{text}");
    let file = Shown::of_file(&path);
    assert_eq!(file.netshield, 0);
    assert!(file.port_forwarding);

    // It stays at the following writes too.
    t.proxy
        .set_settings(Changes::from([(keys::IPV6, Variant::from(false))]))
        .await
        .unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("future_option = 7"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_hand_edit_is_kept_aside() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let path = settings_path(&t);
    t.proxy
        .set_settings(Changes::from([(keys::NET_SHIELD, Variant::from(1_u32))]))
        .await
        .unwrap();
    let broken = "netshield = [\n";
    std::fs::write(&path, broken).unwrap();

    t.proxy
        .set_settings(Changes::from([(
            keys::PORT_FORWARDING,
            Variant::from(true),
        )]))
        .await
        .unwrap();

    // The last good state, plus the change.
    let expected = Shown {
        netshield: 1,
        port_forwarding: true,
        ..Shown::defaults()
    };
    assert_eq!(Shown::of_file(&path), expected);
    assert_eq!(shown(&t.proxy).await, expected);
    let (code, message) = t.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::SETTINGS, "{message}");
    assert!(message.contains("settings.toml.bad"), "{message}");
    assert!(!message.contains('/'), "no path: {message}");
    assert_eq!(
        bad_copies(&t.daemon.config.config_dir),
        [("settings.toml.bad".to_string(), broken.to_string())]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_write_after_keep_aside_says_so() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let path = settings_path(&t);
    t.proxy
        .set_settings(Changes::from([(keys::NET_SHIELD, Variant::from(1_u32))]))
        .await
        .unwrap();
    let broken = "netshield = [\n";
    std::fs::write(&path, broken).unwrap();
    // The temporary file of the write cannot be made.
    let blocker = t.daemon.config.config_dir.join("settings.toml.tmp");
    std::fs::create_dir(&blocker).unwrap();

    match t
        .proxy
        .set_settings(Changes::from([(
            keys::PORT_FORWARDING,
            Variant::from(true),
        )]))
        .await
    {
        Err(DaemonError::Internal(_)) => {}
        other => panic!("expected Internal, got {other:?}"),
    }

    let (code, message) = t.proxy.last_error().await.unwrap();
    assert_eq!(code, last_error::SETTINGS, "{message}");
    assert!(message.contains("could not be written"), "{message}");
    assert!(message.contains("missing"), "{message}");
    assert!(!message.contains("went on top"), "{message}");
    assert!(!path.exists());
    assert_eq!(
        bad_copies(&t.daemon.config.config_dir),
        [("settings.toml.bad".to_string(), broken.to_string())]
    );
    // Nothing changed: the next write that works starts from there.
    assert!(!shown(&t.proxy).await.port_forwarding);
    std::fs::remove_dir(&blocker).unwrap();
    t.proxy
        .set_settings(Changes::from([(keys::IPV6, Variant::from(false))]))
        .await
        .unwrap();
    let file = Shown::of_file(&path);
    assert_eq!(file.netshield, 1);
    assert!(!file.ipv6 && !file.port_forwarding);
}

#[tokio::test(flavor = "multi_thread")]
async fn alternative_routing_setting_reaches_the_client() {
    let doh = FakeDoh::start("127.0.0.1:0".parse().unwrap(), "127.0.0.1:9".into()).await;
    let fake = fake().await;
    let t = TestDaemon::new(&fake)
        .config(|c| {
            // The API is down.
            c.api_base_url = "http://127.0.0.1:9".into();
            c.doh_url = Some(doh.url());
        })
        .start()
        .await;

    // On by default: the client looks for another route.
    assert!(login(&t.proxy, USERNAME, PASSWORD).await.is_err());
    let asked = doh.requests().len();
    assert!(asked > 0, "the DoH provider was not asked");

    t.proxy
        .set_settings(Changes::from([(
            keys::ALTERNATIVE_ROUTING,
            Variant::from(false),
        )]))
        .await
        .unwrap();
    assert!(login(&t.proxy, USERNAME, PASSWORD).await.is_err());
    assert_eq!(doh.requests().len(), asked, "{:?}", doh.requests());
}

#[tokio::test(flavor = "multi_thread")]
async fn alternative_routing_off_in_the_file_holds_from_the_start() {
    let doh = FakeDoh::start("127.0.0.1:0".parse().unwrap(), "127.0.0.1:9".into()).await;
    let fake = fake().await;
    let t = TestDaemon::new(&fake)
        .config(|c| {
            c.api_base_url = "http://127.0.0.1:9".into();
            c.doh_url = Some(doh.url());
        })
        .settings_file("alternative_routing = false\n")
        .start()
        .await;

    assert!(!shown(&t.proxy).await.alternative_routing);
    assert!(login(&t.proxy, USERNAME, PASSWORD).await.is_err());
    assert!(doh.requests().is_empty(), "{:?}", doh.requests());
}

/// A plugin description in `dir`, as `protun` installs it, with a fake
/// program.
fn install_plugin(dir: &Path) {
    let program = dir.join("nm-protun-service");
    std::fs::write(&program, "#!/bin/sh\nexit 1\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        dir.join("nm-protun.name"),
        format!(
            "[VPN Connection]\nname=protun\nservice={}\nprogram={}\n",
            velia_net::PROTUN_SERVICE,
            program.display()
        ),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn stealth_available_follows_the_plugin() {
    let fake = fake().await;
    // The test configuration has a fake plugin.
    let t = TestDaemon::new(&fake).start().await;
    assert!(t.proxy.stealth_available().await.unwrap());
    drop(t);

    let plugins = TempDir::new().unwrap();
    let t = TestDaemon::new(&fake)
        .config(|c| c.vpn_plugin_dirs = vec![plugins.path().to_path_buf()])
        .start()
        .await;
    assert!(!t.proxy.stealth_available().await.unwrap());

    install_plugin(plugins.path());
    assert!(t.daemon.stealth_available().await);
    wait_until::<bool>(&t.proxy, "StealthAvailable", |available| *available).await;

    std::fs::remove_file(plugins.path().join("nm-protun.name")).unwrap();
    assert!(!t.daemon.stealth_available().await);
    wait_until::<bool>(&t.proxy, "StealthAvailable", |available| !available).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn max_tier_property() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    // No plan read yet.
    assert_eq!(t.proxy.max_tier().await.unwrap(), -1);

    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_until::<i32>(&t.proxy, "MaxTier", |tier| *tier == 2).await;

    t.proxy.logout().await.unwrap();
    wait_until::<i32>(&t.proxy, "MaxTier", |tier| *tier == -1).await;
    assert_eq!(
        t.proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_reach_the_daemon_watchers() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let mut settings = t.daemon.settings();
    assert_eq!(settings.borrow_and_update().netshield.as_u8(), 2);

    t.proxy
        .set_settings(Changes::from([(keys::NET_SHIELD, Variant::from(0_u32))]))
        .await
        .unwrap();
    assert!(settings.has_changed().unwrap());
    assert_eq!(settings.borrow_and_update().netshield.as_u8(), 0);
}

// The kill switch and split tunneling.

#[tokio::test(flavor = "multi_thread")]
async fn protection_settings_defaults() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let defaults = shown(&t.proxy).await;
    assert_eq!(defaults.kill_switch, "off");
    assert!(defaults.allow_lan);
    assert_eq!(defaults.split_tunneling, "off");
    assert!(defaults.split_exclude_apps.is_empty());
    assert!(defaults.split_exclude_ips.is_empty());
    assert!(defaults.split_include_apps.is_empty());
    assert!(defaults.split_include_ips.is_empty());

    // A file of an older version, without the new keys.
    let old = "netshield = 1\nipv6 = false\n";
    let t = TestDaemon::new(&fake).settings_file(old).start().await;
    assert_eq!(
        shown(&t.proxy).await,
        Shown {
            netshield: 1,
            ipv6: false,
            ..Shown::defaults()
        }
    );
    assert_eq!(
        t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
    assert_eq!(std::fs::read_to_string(settings_path(&t)).unwrap(), old);
}

#[tokio::test(flavor = "multi_thread")]
async fn set_protection_settings_writes_the_file() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    let mut changes = property_changes(&t.proxy).await;

    let pending = t
        .proxy
        .set_settings(Changes::from([
            (keys::KILL_SWITCH, Variant::from("standard")),
            (
                keys::SPLIT_EXCLUDE_APPS,
                Variant::from(vec!["firefox.desktop"]),
            ),
        ]))
        .await
        .unwrap();

    assert!(pending.is_empty(), "{pending:?}");
    let path = settings_path(&t);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("kill_switch = \"standard\""), "{text}");
    assert!(
        text.contains("split_exclude_apps = [\"firefox\"]"),
        "{text}"
    );
    assert_eq!(mode(&path), 0o600);
    let expected = Shown {
        kill_switch: "standard".into(),
        split_exclude_apps: vec!["firefox".into()],
        ..Shown::defaults()
    };
    assert_eq!(shown(&t.proxy).await, expected);
    assert_eq!(Shown::of_file(&path), expected);
    let seen = changes_within(&mut changes, Duration::from_millis(500)).await;
    assert_eq!(seen[0], ["Settings".to_string()], "{seen:?}");
    // The kill switch applies at once, and `velia-helper` answering
    // shows in the protection's own properties only (`ProtectionApplied`).
    assert!(
        seen[1..].iter().flatten().all(|name| name == "HelperState"
            || name == "KillSwitchActive"
            || name == "ProtectionApplied"),
        "{seen:?}"
    );

    // Every key: repeats go after the `.desktop` is gone, the order stays,
    // the same entry may be in both modes, and a mode with empty lists is
    // allowed.
    let pending = t
        .proxy
        .set_settings(Changes::from([
            (keys::KILL_SWITCH, Variant::from("advanced")),
            (keys::ALLOW_LAN, Variant::from(false)),
            (keys::SPLIT_TUNNELING, Variant::from("include")),
            (
                keys::SPLIT_EXCLUDE_APPS,
                Variant::from(vec![
                    "org.kde.konsole",
                    "firefox.desktop",
                    "org.kde.konsole.desktop",
                    "firefox",
                ]),
            ),
            (
                keys::SPLIT_EXCLUDE_IPS,
                Variant::from(vec!["10.0.0.0/8", "2001:db8::/32", "10.0.0.0/8"]),
            ),
            (keys::SPLIT_INCLUDE_APPS, Variant::from(vec!["firefox"])),
            (keys::SPLIT_INCLUDE_IPS, Variant::from(Vec::<String>::new())),
        ]))
        .await
        .unwrap();
    assert!(pending.is_empty(), "{pending:?}");
    let expected = Shown {
        kill_switch: "advanced".into(),
        allow_lan: false,
        split_tunneling: "include".into(),
        split_exclude_apps: vec!["org.kde.konsole".into(), "firefox".into()],
        split_exclude_ips: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
        split_include_apps: vec!["firefox".into()],
        split_include_ips: Vec::new(),
        ..Shown::defaults()
    };
    assert_eq!(shown(&t.proxy).await, expected);
    assert_eq!(Shown::of_file(&path), expected);
    let leftovers: Vec<_> = std::fs::read_dir(&t.daemon.config.config_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, ["settings.toml"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_protection_values_change_nothing() {
    let fake = fake().await;
    let t = TestDaemon::new(&fake).start().await;
    t.proxy
        .set_settings(Changes::from([
            (keys::SPLIT_TUNNELING, Variant::from("exclude")),
            (keys::SPLIT_EXCLUDE_IPS, Variant::from(vec!["192.0.2.0/24"])),
        ]))
        .await
        .unwrap();
    let path = settings_path(&t);
    let before = std::fs::read_to_string(&path).unwrap();
    let shown_before = shown(&t.proxy).await;

    let many_apps: Vec<String> = (0..101).map(|i| format!("org.example.app{i}")).collect();
    let many_ips: Vec<String> = (0..101).map(|i| format!("10.{i}.0.0/16")).collect();
    let refused: Vec<Changes> = vec![
        Changes::from([(keys::KILL_SWITCH, Variant::from("on"))]),
        Changes::from([(keys::KILL_SWITCH, Variant::from(true))]),
        Changes::from([(keys::ALLOW_LAN, Variant::from("yes"))]),
        Changes::from([(keys::SPLIT_TUNNELING, Variant::from("both"))]),
        Changes::from([(keys::SPLIT_EXCLUDE_IPS, Variant::from(vec!["0.0.0.0/0"]))]),
        Changes::from([(keys::SPLIT_INCLUDE_IPS, Variant::from(vec!["::/0"]))]),
        Changes::from([(keys::SPLIT_EXCLUDE_IPS, Variant::from(vec!["10.0.0.1/8"]))]),
        Changes::from([(keys::SPLIT_EXCLUDE_IPS, Variant::from(vec!["10.0.0.1"]))]),
        Changes::from([(
            keys::SPLIT_INCLUDE_IPS,
            Variant::from(vec!["2001:DB8::/32"]),
        )]),
        Changes::from([(
            keys::SPLIT_INCLUDE_IPS,
            Variant::from(vec!["::ffff:10.0.0.0/104"]),
        )]),
        Changes::from([(keys::SPLIT_EXCLUDE_APPS, Variant::from(many_apps))]),
        Changes::from([(keys::SPLIT_INCLUDE_IPS, Variant::from(many_ips))]),
        Changes::from([(keys::SPLIT_INCLUDE_APPS, Variant::from(vec!["../secret"]))]),
        Changes::from([(keys::SPLIT_INCLUDE_APPS, Variant::from(vec![""]))]),
        Changes::from([(keys::SPLIT_EXCLUDE_APPS, Variant::from(vec!["a..b"]))]),
        Changes::from([(keys::SPLIT_EXCLUDE_APPS, Variant::from(vec![1_u32]))]),
        Changes::from([(keys::SPLIT_EXCLUDE_APPS, Variant::from("firefox"))]),
        Changes::from([("SplitApps", Variant::from(vec!["firefox"]))]),
        // A valid key is not applied next to an invalid value.
        Changes::from([
            (keys::NET_SHIELD, Variant::from(1_u32)),
            (keys::SPLIT_EXCLUDE_IPS, Variant::from(vec!["0.0.0.0/0"])),
        ]),
        // A valid change goes only with the others.
        Changes::from([
            (keys::KILL_SWITCH, Variant::from("standard")),
            (keys::SPLIT_EXCLUDE_APPS, Variant::from(vec!["firefox"])),
            (keys::SPLIT_EXCLUDE_IPS, Variant::from(vec!["0.0.0.0/0"])),
        ]),
    ];
    for changes in refused {
        let shown_changes = format!("{changes:?}");
        let message = invalid_arguments(t.proxy.set_settings(changes).await);
        assert!(!message.is_empty(), "{shown_changes}");
        // The lists are the user's: the message names the key and the
        // position, never the entry.
        for entry in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.1",
            "secret",
            "a..b",
            "DB8",
            "ffff",
        ] {
            assert!(!message.contains(entry), "{shown_changes}: {message}");
        }
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            before,
            "{shown_changes}"
        );
        assert_eq!(shown(&t.proxy).await, shown_before, "{shown_changes}");
        assert_eq!(
            t.daemon.settings().borrow().netshield.as_u8(),
            2,
            "{shown_changes}"
        );
    }
}

/// A file with kill switch or split tunneling values that are not valid: as
/// for the other keys, each takes its default, or drops the entry, with a warning,
/// and the file stays as it is.
#[tokio::test(flavor = "multi_thread")]
async fn invalid_protection_values_in_the_file_take_the_defaults() {
    let fake = fake().await;
    let text = "netshield = 1\nkill_switch = \"on\"\nallow_lan = 3\n\
                split_tunneling = \"include\"\n\
                split_exclude_ips = [\"0.0.0.0/0\", \"10.0.0.0/8\"]\n\
                split_include_apps = [\"../x\", \"firefox.desktop\"]\n";
    let t = TestDaemon::new(&fake).settings_file(text).start().await;

    assert_eq!(
        shown(&t.proxy).await,
        Shown {
            netshield: 1,
            split_tunneling: "include".into(),
            split_exclude_ips: vec!["10.0.0.0/8".into()],
            split_include_apps: vec!["firefox".into()],
            ..Shown::defaults()
        }
    );
    assert_eq!(
        t.proxy.last_error().await.unwrap(),
        (String::new(), String::new())
    );
    assert_eq!(std::fs::read_to_string(settings_path(&t)).unwrap(), text);
    assert!(bad_copies(&t.daemon.config.config_dir).is_empty());
}

/// The protection keys apply at once while connected. They are
/// never pending, and the daemon's protection watcher sees each change
/// without a reconnection.
#[tokio::test(flavor = "multi_thread")]
async fn protection_keys_are_never_pending() {
    let fake = fake().await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = TestDaemon::new(&fake).tunnel(tunnel.clone()).start().await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    t.proxy.connect(HashMap::new()).await.unwrap();
    wait_until::<String>(&t.proxy, "ConnectionState", |state| {
        state == connection_state::CONNECTED
    })
    .await;
    let since = t.proxy.connection().await.unwrap()[keys::SINCE].clone();
    let mut protection = t.daemon.protection_settings();
    protection.borrow_and_update();

    let steps: Vec<(&str, Variant<'static>, &str)> = vec![
        (keys::KILL_SWITCH, Variant::from("standard"), "standard"),
        (keys::ALLOW_LAN, Variant::from(false), "false"),
        (keys::SPLIT_TUNNELING, Variant::from("exclude"), "exclude"),
        (
            keys::SPLIT_EXCLUDE_APPS,
            Variant::from(vec!["firefox.desktop"]),
            "firefox",
        ),
        (
            keys::SPLIT_EXCLUDE_IPS,
            Variant::from(vec!["10.0.0.0/8"]),
            "10.0.0.0/8",
        ),
        (
            keys::SPLIT_INCLUDE_APPS,
            Variant::from(vec!["org.kde.konsole"]),
            "org.kde.konsole",
        ),
        (
            keys::SPLIT_INCLUDE_IPS,
            Variant::from(vec!["2001:db8::/32"]),
            "2001:db8::/32",
        ),
    ];
    for (key, value, expected) in steps {
        let pending = t
            .proxy
            .set_settings(Changes::from([(key, value)]))
            .await
            .unwrap();
        assert!(pending.is_empty(), "{key}: {pending:?}");
        assert!(protection.has_changed().unwrap(), "{key}");
        let seen = Arc::clone(&protection.borrow_and_update());
        let first = |items: &[String]| items.first().cloned().unwrap_or_default();
        let value = match key {
            keys::KILL_SWITCH => seen.kill_switch.as_str().to_string(),
            keys::ALLOW_LAN => seen.allow_lan.to_string(),
            keys::SPLIT_TUNNELING => seen.split_tunneling.as_str().to_string(),
            keys::SPLIT_EXCLUDE_APPS => first(&texts(&seen.split_exclude_apps)),
            keys::SPLIT_EXCLUDE_IPS => first(&texts(&seen.split_exclude_ips)),
            keys::SPLIT_INCLUDE_APPS => first(&texts(&seen.split_include_apps)),
            keys::SPLIT_INCLUDE_IPS => first(&texts(&seen.split_include_ips)),
            _ => unreachable!(),
        };
        assert_eq!(value, expected, "{key}");
        // The tunnel stays as it is: no reconnection.
        assert_eq!(
            t.proxy.connection_state().await.unwrap(),
            connection_state::CONNECTED,
            "{key}"
        );
        assert_eq!(
            t.proxy.connection().await.unwrap()[keys::SINCE],
            since,
            "{key}"
        );
    }

    // Another key, or a value that does not change, leaves the
    // watcher alone.
    t.proxy
        .set_settings(Changes::from([
            (keys::NET_SHIELD, Variant::from(1_u32)),
            (keys::KILL_SWITCH, Variant::from("standard")),
        ]))
        .await
        .unwrap();
    assert!(!protection.has_changed().unwrap());
    // The value is the saved settings all the same, never stale.
    assert_eq!(protection.borrow().netshield.as_u8(), 1);

    // A key that waits for the next connection stays pending
    // next to a protection key, which applies at once.
    let pending = t
        .proxy
        .set_settings(Changes::from([
            (keys::PROTOCOL, Variant::from("wireguard")),
            (keys::KILL_SWITCH, Variant::from("advanced")),
        ]))
        .await
        .unwrap();
    assert_eq!(pending, ["Protocol"]);
    assert!(protection.has_changed().unwrap());
    let seen = Arc::clone(&protection.borrow_and_update());
    assert_eq!(seen.kill_switch.as_str(), "advanced");
    assert_eq!(seen.protocol.as_str(), "wireguard");
    assert_eq!(t.proxy.connection().await.unwrap()[keys::SINCE], since);
    t.proxy.disconnect().await.unwrap();
}

/// The protection properties: one change of the state,
/// one signal, with exactly the properties that changed.
#[tokio::test(flavor = "multi_thread")]
async fn protection_state_changes_emit_one_signal() {
    let fake = fake().await;
    // No answer to the read of `State` at start: the
    // state below is driven by hand only.
    let helper = velia_testkit::FakeHelper::new(velia_testkit::EventLog::default());
    helper.fail_next_state(velia_dbus::helper::HelperError::Unavailable(
        "not installed".into(),
    ));
    let t = TestDaemon::new(&fake).helper(helper.clone()).start().await;
    wait_for("the read at start", async || !helper.calls().is_empty()).await;
    assert_eq!(t.proxy.helper_state().await.unwrap(), helper_state::UNKNOWN);
    assert!(!t.proxy.kill_switch_active().await.unwrap());
    let mut changes = property_changes(&t.proxy).await;
    let quiet = Duration::from_millis(300);

    t.daemon
        .state
        .update(|state| state.kill_switch_active = true)
        .await;
    assert_eq!(
        changes_within(&mut changes, quiet).await,
        [vec!["KillSwitchActive".to_string()]]
    );
    assert!(t.proxy.kill_switch_active().await.unwrap());

    t.daemon
        .state
        .update(|state| state.helper_state = helper_state::READY)
        .await;
    assert_eq!(
        changes_within(&mut changes, quiet).await,
        [vec!["HelperState".to_string()]]
    );
    assert_eq!(t.proxy.helper_state().await.unwrap(), helper_state::READY);

    t.daemon
        .state
        .update(|state| {
            state.helper_state = helper_state::NOT_AUTHORIZED;
            state.kill_switch_active = false;
            state.last_error = (last_error::NOT_AUTHORIZED.to_string(), "refused".into());
        })
        .await;
    assert_eq!(
        changes_within(&mut changes, quiet).await,
        [vec![
            "HelperState".to_string(),
            "KillSwitchActive".to_string(),
            "LastError".to_string()
        ]]
    );
    assert_eq!(
        t.proxy.last_error().await.unwrap().0,
        last_error::NOT_AUTHORIZED
    );

    // The same values again: no signal.
    t.daemon
        .state
        .update(|state| state.helper_state = helper_state::NOT_AUTHORIZED)
        .await;
    assert!(changes_within(&mut changes, quiet).await.is_empty());

    // `Ipv6Blocked` of `Connection`: missing while not known.
    let details = ConnectionDetails {
        server: "CH#1".into(),
        country: None,
        entry_ip: None,
        interface: "velia0".into(),
        protocol: "wireguard".into(),
        since: None,
        certificate_expires: None,
        smart: None,
        profile: None,
        agent_state: None,
        forwarded_port: None,
        netshield: None,
        next_attempt: None,
        attempt: None,
        ipv6_blocked: None,
        exit_ip: None,
        entry_country: None,
        city: None,
        features: None,
        load: None,
        state: None,
        city_name: None,
    };
    t.daemon
        .state
        .update(|state| state.connection = Some(details))
        .await;
    assert_eq!(
        changes_within(&mut changes, quiet).await,
        [vec!["Connection".to_string()]]
    );
    assert!(
        !t.proxy
            .connection()
            .await
            .unwrap()
            .contains_key(keys::IPV6_BLOCKED)
    );
    t.daemon
        .state
        .update(|state| {
            if let Some(connection) = state.connection.as_mut() {
                connection.ipv6_blocked = Some(true);
            }
        })
        .await;
    assert_eq!(
        changes_within(&mut changes, quiet).await,
        [vec!["Connection".to_string()]]
    );
    let connection = t.proxy.connection().await.unwrap();
    assert!(bool::try_from(connection[keys::IPV6_BLOCKED].clone()).unwrap());
    t.daemon.state.update(|state| state.connection = None).await;
}
