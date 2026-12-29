//! The protection in the daemon: the policy it gives
//! `velia-helper`, the order of the calls around the tunnel, the start and
//! the marker, `DisableKillSwitch`, and what `Daemon1` shows, against the
//! fake Proton API, a fake tunnel and a fake helper that share one event
//! log, on a private bus. The real service is tested in the VM.

mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use futures_util::StreamExt;
use velia_api::keys::VpnKeys;
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_dbus::helper::{HelperError, KillSwitch, Policy, Split};
use velia_dbus::{DaemonError, connection_state, helper_state, keys, last_error, session_state};
use velia_testkit::{
    Event, EventLog, FakeApplied, FakeConfig, FakeHelper, FakeHelperCall, FakeProton, FakeServer,
};
use zbus::fdo::PropertiesChangedStream;
use zbus::{OwnedVariant, Variant};

type Changes = HashMap<&'static str, Variant<'static>>;

const ENTRY: Ipv4Addr = Ipv4Addr::new(198, 18, 77, 2);
const EXITING: &str = "the service is exiting: call again";
/// The text of a call whose answer `SystemHelper` lost after sending it.
const LOST: &str = "the service went away before it answered; the change may have been made";

fn server(name: &str, tier: u8, features: u32, entry_ip: Ipv4Addr, score: f64) -> FakeServer {
    FakeServer {
        name: name.into(),
        exit_country: "CH".into(),
        tier,
        features,
        score,
        entry_ip,
        x25519_public_key: VpnKeys::generate().x25519_public(),
    }
}

fn fake_config() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

/// A daemon with a fake tunnel and a fake helper writing into one log.
struct Rig {
    t: TestDaemon,
    tunnel: Arc<FakeTunnel>,
    helper: Arc<FakeHelper>,
    log: EventLog,
}

struct Setup {
    settings: Option<String>,
    marker: Option<String>,
    knobs: Knobs,
    store: Option<Arc<MemoryStore>>,
    helper: Option<Arc<FakeHelper>>,
}

impl Default for Setup {
    fn default() -> Self {
        Setup {
            settings: Some("protocol = \"wireguard\"\n".into()),
            marker: None,
            knobs: Knobs::default(),
            store: None,
            helper: None,
        }
    }
}

async fn rig(fake: &FakeProton, setup: Setup) -> Rig {
    let helper = setup
        .helper
        .unwrap_or_else(|| FakeHelper::new(EventLog::default()));
    let log = helper.log();
    let tunnel = FakeTunnel::new(Knobs {
        log: Some(log.clone()),
        ..setup.knobs
    });
    let mut builder = TestDaemon::new(fake)
        .tunnel(tunnel.clone())
        .helper(helper.clone());
    if let Some(store) = setup.store {
        builder = builder.store(store);
    }
    if let Some(text) = &setup.settings {
        builder = builder.settings_file(text);
    }
    if let Some(marker) = &setup.marker {
        builder = builder.state_file("engaged.json", marker);
    }
    let t = builder.start().await;
    Rig {
        t,
        tunnel,
        helper,
        log,
    }
}

async fn logged_in(fake: &FakeProton, setup: Setup) -> Rig {
    let r = rig(fake, setup).await;
    login(&r.t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&r.t.proxy, session_state::LOGGED_IN).await;
    r
}

async fn wait_for_connection_state(r: &Rig, expected: &str) {
    wait_until::<String>(&r.t.proxy, "ConnectionState", |state| state == expected).await;
}

async fn connect(r: &Rig) {
    r.t.proxy.connect(HashMap::new()).await.unwrap();
    wait_for_connection_state(r, connection_state::CONNECTED).await;
}

async fn set(r: &Rig, changes: Changes) {
    r.t.proxy.set_settings(changes).await.unwrap();
}

async fn wait_for_helper_state(r: &Rig, expected: &str) {
    wait_until::<String>(&r.t.proxy, "HelperState", |state| state == expected).await;
}

async fn wait_for_active(r: &Rig, expected: bool) {
    wait_until::<bool>(&r.t.proxy, "KillSwitchActive", |active| *active == expected).await;
}

fn marker_path(r: &Rig) -> std::path::PathBuf {
    r.t.daemon.config.state_dir.join("engaged.json")
}

/// Where in the log the first event that `accept` takes is.
fn position(events: &[Event], accept: impl Fn(&Event) -> bool) -> Option<usize> {
    events.iter().position(accept)
}

fn applied(event: &Event, accept: impl Fn(&Policy) -> bool) -> bool {
    matches!(event, Event::Helper { call: FakeHelperCall::Apply(policy), ok: true } if accept(policy))
}

fn tunnel_event(event: &Event, text: &str) -> bool {
    matches!(event, Event::Tunnel(t) if t == text)
}

fn connection_bool(dict: &HashMap<String, OwnedVariant>, key: &str) -> Option<bool> {
    dict.get(key).map(|v| bool::try_from(v.clone()).unwrap())
}

/// The PropertiesChanged signals of the daemon from now on.
async fn property_changes(r: &Rig) -> PropertiesChangedStream {
    zbus::fdo::PropertiesProxy::builder(r.t.proxy.inner().connection())
        .destination(DAEMON_BUS_NAME)
        .path(DAEMON_OBJECT_PATH)
        .build()
        .await
        .unwrap()
        .receive_properties_changed()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_applies_before_activation() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake, Setup::default()).await;
    connect(&r).await;

    let events = r.log.events();
    let apply = position(&events, |e| {
        applied(e, |p| {
            p.engaged
                && p.server.ips == [IpAddr::V4(ENTRY)]
                && p.server.udp_ports == [51820]
                && p.server.tcp_ports.is_empty()
        })
    })
    .unwrap_or_else(|| panic!("no engaged apply in {events:?}"));
    let up = position(&events, |e| tunnel_event(e, "up-start wireguard")).unwrap();
    assert!(apply < up, "{events:?}");
    // The server has no IPv6: the IPv6 table blocks it outside the tunnel.
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(connection_bool(&connection, keys::IPV6_BLOCKED), Some(true));
    assert_eq!(r.t.proxy.helper_state().await.unwrap(), helper_state::READY);
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
    // Written before the tunnel came up.
    let marker = std::fs::read_to_string(marker_path(&r)).unwrap();
    let marker: serde_json::Value = serde_json::from_str(&marker).unwrap();
    assert_eq!(marker["server"], "CH#1");
    assert_eq!(marker["protocol"], "wireguard");
}

#[tokio::test(flavor = "multi_thread")]
async fn smart_allows_both_transports() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"smart\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    let policy = r.helper.applies().into_iter().find(|p| p.engaged).unwrap();
    assert_eq!(policy.server.udp_ports, [51820]);
    assert_eq!(policy.server.tcp_ports, [443]);
}

#[tokio::test(flavor = "multi_thread")]
async fn disconnect_releases_after_teardown() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake, Setup::default()).await;
    connect(&r).await;
    assert!(marker_path(&r).exists());
    r.t.proxy.disconnect().await.unwrap();
    wait_for_connection_state(&r, connection_state::DISCONNECTED).await;
    wait_for("the release", async || !marker_path(&r).exists()).await;

    let events = r.log.events();
    let down = position(&events, |e| tunnel_event(e, "down")).unwrap();
    let release = position(&events, |e| applied(e, |p| !p.engaged)).unwrap();
    assert!(down < release, "{events:?}");
    let last = r.helper.applies().pop().unwrap();
    assert!(!last.engaged && last.server.ips.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_releases() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake, Setup::default()).await;
    connect(&r).await;
    r.t.proxy.logout().await.unwrap();
    wait_for("the release", async || !marker_path(&r).exists()).await;
    let events = r.log.events();
    let down = position(&events, |e| tunnel_event(e, "down")).unwrap();
    let release = position(&events, |e| applied(e, |p| !p.engaged)).unwrap();
    assert!(down < release, "{events:?}");
}

/// An expired certificate is not a Disconnect: the standard kill switch
/// keeps blocking, without a server or a tunnel, until one.
#[tokio::test(flavor = "multi_thread")]
async fn expiry_keeps_the_standard_block_until_disconnect() {
    let fake = FakeProton::start(FakeConfig {
        certificate_lifetime: Duration::from_secs(6),
        ..fake_config()
    })
    .await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    wait_for_active(&r, true).await;
    fake.set_failure("/vpn/v1/certificate", Some(500));
    wait_until_within::<String>(
        &r.t.proxy,
        "ConnectionState",
        Duration::from_secs(15),
        |state| state == connection_state::DISCONNECTED,
    )
    .await;
    assert_eq!(
        r.t.proxy.last_error().await.unwrap().0,
        last_error::CERTIFICATE_EXPIRED
    );
    let last = r.helper.applies().pop().unwrap();
    assert_eq!(last.kill_switch, KillSwitch::Standard);
    assert!(last.engaged && last.wants_tables(), "{last:?}");
    assert!(
        last.server.ips.is_empty() && last.tunnel_index.is_none(),
        "{last:?}"
    );
    assert!(r.t.proxy.kill_switch_active().await.unwrap());

    r.t.proxy.disconnect().await.unwrap();
    wait_for("the release", async || !marker_path(&r).exists()).await;
    let last = r.helper.applies().pop().unwrap();
    assert!(!last.engaged && !last.wants_tables(), "{last:?}");
    wait_for_active(&r, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_helper_call_when_not_needed() {
    let fake = FakeProton::start(FakeConfig {
        servers: vec![server("CH#1", 0, 16, ENTRY, 0.1)],
        ..fake_config()
    })
    .await;
    let r = logged_in(&fake, Setup::default()).await;
    connect(&r).await;
    r.t.proxy.disconnect().await.unwrap();
    wait_for_connection_state(&r, connection_state::DISCONNECTED).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // One silent read of `State` at start, and no
    // other call.
    assert_eq!(r.helper.calls(), [FakeHelperCall::State]);
}

async fn refused_connect(error: HelperError, code: &str, state: &str) -> (String, String) {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake, Setup::default()).await;
    r.helper.fail_next(error);
    r.t.proxy.connect(HashMap::new()).await.unwrap();
    let error = wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(error.0, code, "{error:?}");
    wait_for_connection_state(&r, connection_state::DISCONNECTED).await;
    assert_eq!(r.t.proxy.helper_state().await.unwrap(), state);
    assert_eq!(r.tunnel.ups_started(), 0);
    assert!(!marker_path(&r).exists());
    error
}

#[tokio::test(flavor = "multi_thread")]
async fn helper_unavailable_refuses_connect() {
    let (_, message) = refused_connect(
        HelperError::Unavailable("not installed".into()),
        last_error::HELPER,
        helper_state::UNAVAILABLE,
    )
    .await;
    // Kill switch and split off, a server without IPv6.
    assert!(
        message.contains("velia-helper is not installed"),
        "{message}"
    );
    assert!(message.contains("needed to block IPv6"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn helper_not_authorized_refuses_connect() {
    refused_connect(
        HelperError::NotAuthorized("polkit said no".into()),
        last_error::NOT_AUTHORIZED,
        helper_state::NOT_AUTHORIZED,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_keeps_engaged() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            knobs: Knobs {
                up_delay: Duration::from_millis(400),
                ..Knobs::default()
            },
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    let before = r.helper.applies().len();
    // The next up fails once: the reconnection waits, then tries again.
    r.tunnel
        .fail_next_ups(1, || velia_net::NetError::ActivationFailed { reason: 1 });
    r.tunnel.drop_tunnel();
    wait_for_connection_state(&r, connection_state::RECONNECTING).await;
    // A change while reconnecting goes in engaged.
    set(&r, Changes::from([(keys::ALLOW_LAN, Variant::from(false))])).await;
    wait_until_within::<String>(
        &r.t.proxy,
        "ConnectionState",
        Duration::from_secs(10),
        |state| state == connection_state::CONNECTED,
    )
    .await;
    let since = &r.helper.applies()[before..];
    assert!(!since.is_empty());
    assert!(since.iter().all(|p| p.engaged), "{since:?}");
    assert!(r.helper.applies().last().unwrap().engaged);
    assert!(marker_path(&r).exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn server_change_applies_new_server_first() {
    let second = Ipv4Addr::new(198, 18, 77, 3);
    let fake = FakeProton::start(FakeConfig {
        max_tier: 0,
        servers: vec![
            server("CH#1", 0, 0, ENTRY, 0.1),
            server("CH#2", 0, 0, second, 0.5),
        ],
        ..fake_config()
    })
    .await;
    let r = logged_in(&fake, Setup::default()).await;
    connect(&r).await;
    let chosen = r.t.proxy.change_server().await.unwrap();
    assert_eq!(chosen, "CH#2");
    wait_until::<HashMap<String, OwnedVariant>>(&r.t.proxy, "Connection", |c| {
        c.get(keys::SERVER)
            .is_some_and(|s| String::try_from(s.clone()).unwrap() == "CH#2")
            && r.t.daemon.state.snapshot().connection_state == connection_state::CONNECTED
    })
    .await;

    let events = r.log.events();
    let ups: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| tunnel_event(e, "up-start wireguard"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(ups.len(), 2, "{events:?}");
    let new = position(&events, |e| {
        applied(e, |p| p.engaged && p.server.ips == [IpAddr::V4(second)])
    })
    .unwrap();
    assert!(ups[0] < new && new < ups[1], "{events:?}");
    // Engaged all along.
    assert!(r.helper.applies().iter().all(|p| p.engaged));
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_change_applies_while_connected() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake, Setup::default()).await;
    connect(&r).await;
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
    let mut changes = property_changes(&r).await;
    set(
        &r,
        Changes::from([(keys::KILL_SWITCH, Variant::from("standard"))]),
    )
    .await;
    wait_for_active(&r, true).await;
    let last = r.helper.applies().pop().unwrap();
    assert_eq!(last.kill_switch, KillSwitch::Standard);
    assert!(last.engaged);
    // This server has no IPv6, so the index went in at connect, for the
    // IPv6 table; a server with IPv6 is in
    // `kill_switch_turned_on_while_connected_keeps_the_tunnel`.
    assert_eq!(last.tunnel_index, Some(40 + r.tunnel.ups_started() as u32));
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    // `KillSwitchActive` and `Connection.Ipv6Blocked` (the tables
    // replace the IPv6 table) change in one signal.
    let mut together = false;
    while let Ok(Some(signal)) =
        tokio::time::timeout(Duration::from_millis(500), changes.next()).await
    {
        let args = signal.args().unwrap();
        let changed = args.changed_properties();
        if changed.contains_key("KillSwitchActive") {
            together = changed.contains_key("Connection");
            break;
        }
    }
    assert!(together, "KillSwitchActive and Connection in one signal");
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(
        connection_bool(&connection, keys::IPV6_BLOCKED),
        Some(false)
    );
}

// Kill switch and split off and a server with IPv6 need
// no service at connect, so no `Apply` goes then; the tunnel's index is
// still read and kept, and the kill switch turned on later accepts the
// tunnel instead of blocking it.
#[tokio::test(flavor = "multi_thread")]
async fn kill_switch_turned_on_while_connected_keeps_the_tunnel() {
    let fake = FakeProton::start(FakeConfig {
        servers: vec![server("CH#1", 0, 16, ENTRY, 0.1)],
        ..fake_config()
    })
    .await;
    let r = logged_in(&fake, Setup::default()).await;
    connect(&r).await;
    assert!(r.helper.applies().is_empty(), "{:?}", r.helper.applies());
    set(
        &r,
        Changes::from([(keys::KILL_SWITCH, Variant::from("standard"))]),
    )
    .await;
    wait_for_active(&r, true).await;
    let applies = r.helper.applies();
    assert_eq!(applies.len(), 1, "{applies:?}");
    assert_eq!(applies[0].kill_switch, KillSwitch::Standard);
    assert!(applies[0].engaged);
    assert_eq!(
        applies[0].tunnel_index,
        Some(40 + r.tunnel.ups_started() as u32),
        "{applies:?}"
    );
}

/// An advanced kill switch blocking at start, as before a `--recover`.
async fn advanced_blocking(fake: &FakeProton) -> Rig {
    let r = rig(
        fake,
        Setup {
            settings: Some("kill_switch = \"advanced\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    wait_for_active(&r, true).await;
    wait_for_helper_state(&r, helper_state::READY).await;
    r
}

// `--recover` removed everything and left the service
// masked; its hint makes the daemon read `State` again and show what the
// kernel has: nothing blocks, and the service cannot be reached. No new
// `Apply` goes because of the hint.
#[tokio::test(flavor = "multi_thread")]
async fn the_hint_of_recover_shows_what_the_kernel_has() {
    let fake = FakeProton::start(fake_config()).await;
    let r = advanced_blocking(&fake).await;
    let before = r.helper.calls().len();
    r.helper.set_state(FakeApplied::default());
    r.helper
        .fail_next_state(HelperError::Unavailable("masked".into()));
    r.helper.announce_recovery();
    wait_for_active(&r, false).await;
    wait_for_helper_state(&r, helper_state::UNAVAILABLE).await;
    let api = Arc::clone(&r.t.daemon.api);
    wait_for("the API client unblocked", async || !api.network_blocked()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(r.helper.calls()[before..], [FakeHelperCall::State]);
}

/// The text of `key` in `ProtectionApplied`.
async fn applied_key(r: &Rig, key: &str) -> String {
    let applied = r.t.proxy.protection_applied().await.unwrap();
    String::try_from(applied[key].clone()).unwrap()
}

// `--recover` removed every rule and the service still
// answers: `State` says nothing of Velia is in the kernel, so
// `ProtectionApplied` no longer claims a kill switch or split tunneling. The
// next accepted `Apply` sets it from its answer again.
#[tokio::test(flavor = "multi_thread")]
async fn protection_applied_follows_a_recovery() {
    let fake = FakeProton::start(fake_config()).await;
    let r = advanced_blocking(&fake).await;
    assert_eq!(applied_key(&r, keys::KILL_SWITCH).await, "advanced");
    r.helper.set_state(FakeApplied::default());
    r.helper.announce_recovery();
    wait_for_active(&r, false).await;
    let applied =
        wait_until::<HashMap<String, OwnedVariant>>(&r.t.proxy, "ProtectionApplied", |applied| {
            String::try_from(applied[keys::KILL_SWITCH].clone()).unwrap() == "off"
        })
        .await;
    assert_eq!(
        String::try_from(applied[keys::SPLIT_TUNNELING].clone()).unwrap(),
        "off"
    );
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
    assert_eq!(r.t.proxy.helper_state().await.unwrap(), helper_state::READY);
    set(
        &r,
        Changes::from([(keys::KILL_SWITCH, Variant::from("standard"))]),
    )
    .await;
    assert_eq!(applied_key(&r, keys::KILL_SWITCH).await, "standard");
}

// A hint anyone could fake only makes the daemon read `State` again:
// with the rules in place it still shows the block, and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_hint_while_the_rules_are_in_place_changes_nothing() {
    let fake = FakeProton::start(fake_config()).await;
    let r = advanced_blocking(&fake).await;
    let before = r.helper.calls().len();
    r.helper.announce_recovery();
    wait_for("the read of State", async || {
        r.helper.calls().len() > before
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(r.helper.calls()[before..], [FakeHelperCall::State]);
    assert!(r.t.proxy.kill_switch_active().await.unwrap());
    assert_eq!(r.t.proxy.helper_state().await.unwrap(), helper_state::READY);
    assert!(r.t.daemon.api.network_blocked());
}

#[tokio::test(flavor = "multi_thread")]
async fn advanced_applies_at_start() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"advanced\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    wait_for_within("an apply at start", Duration::from_secs(1), async || {
        r.helper
            .applies()
            .iter()
            .any(|p| p.kill_switch == KillSwitch::Advanced && !p.engaged)
    })
    .await;
    wait_for_active(&r, true).await;
    let api = Arc::clone(&r.t.daemon.api);
    wait_for("blocked while disconnected", async || api.network_blocked()).await;
}

async fn marker_session(fake: &FakeProton) -> Arc<MemoryStore> {
    MemoryStore::with_session(&fake_session(fake).await)
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_with_marker_and_dead_tunnel_reconnects() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            marker: Some(r#"{"server":"CH#1","protocol":"wireguard"}"#.into()),
            store: Some(marker_session(&fake).await),
            ..Setup::default()
        },
    )
    .await;
    wait_until_within::<String>(
        &r.t.proxy,
        "ConnectionState",
        Duration::from_secs(10),
        |state| state == connection_state::CONNECTED,
    )
    .await;
    let applies = r.helper.applies();
    assert!(applies.iter().all(|p| p.engaged), "{applies:?}");
    assert!(applies.iter().any(|p| p.server.ips == [IpAddr::V4(ENTRY)]));
    assert_eq!(r.tunnel.ups(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_with_marker_and_live_tunnel_reapplies_once() {
    let fake = FakeProton::start(fake_config()).await;
    let handle = velia_net::TunnelHandle {
        endpoint: Some(ENTRY),
        ..FakeTunnel::handle("Velia CH#1", "wireguard", Some("velia0"))
    };
    let r = rig(
        &fake,
        Setup {
            marker: Some(r#"{"server":"CH#1","protocol":"wireguard"}"#.into()),
            knobs: Knobs {
                preexisting: Some(handle),
                ..Knobs::default()
            },
            ..Setup::default()
        },
    )
    .await;
    wait_for_connection_state(&r, connection_state::CONNECTED).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let applies = r.helper.applies();
    assert_eq!(applies.len(), 1, "{applies:?}");
    assert!(applies[0].engaged);
    assert_eq!(r.tunnel.ups_started(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn disable_kill_switch_turns_setting_off() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    wait_for_helper_state(&r, helper_state::READY).await;
    r.t.proxy.disable_kill_switch().await.unwrap();
    assert!(
        r.helper
            .calls()
            .contains(&FakeHelperCall::DisableKillSwitch)
    );
    let file = std::fs::read_to_string(r.t.daemon.config.config_dir.join("settings.toml")).unwrap();
    assert!(file.contains("kill_switch = \"off\""), "{file}");
    let settings = r.t.proxy.settings().await.unwrap();
    assert_eq!(
        String::try_from(settings[keys::KILL_SWITCH].clone()).unwrap(),
        "off"
    );
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn disable_kill_switch_denied_changes_nothing() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    wait_for_helper_state(&r, helper_state::READY).await;
    let path = r.t.daemon.config.config_dir.join("settings.toml");
    let before = std::fs::read(&path).unwrap();
    r.helper
        .fail_next(HelperError::NotAuthorized("no password".into()));
    match r.t.proxy.disable_kill_switch().await {
        Err(DaemonError::NotAuthorized(_)) => {}
        other => panic!("expected NotAuthorized, got {other:?}"),
    }
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let settings = r.t.proxy.settings().await.unwrap();
    assert_eq!(
        String::try_from(settings[keys::KILL_SWITCH].clone()).unwrap(),
        "standard"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn free_plan_policy_has_no_split() {
    let fake = FakeProton::start(FakeConfig {
        max_tier: 0,
        ..fake_config()
    })
    .await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some(
                "protocol = \"wireguard\"\nsplit_tunneling = \"exclude\"\n\
                 split_exclude_apps = [\"firefox\"]\nsplit_exclude_ips = [\"10.0.0.0/8\"]\n"
                    .into(),
            ),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    let policy = r.helper.applies().into_iter().find(|p| p.engaged).unwrap();
    assert_eq!(policy.split_mode, Split::Off);
    assert!(policy.split_apps.is_empty() && policy.split_ips.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn paid_plan_policy_has_the_split() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some(
                "protocol = \"wireguard\"\nsplit_tunneling = \"exclude\"\n\
                 split_exclude_apps = [\"firefox\"]\nsplit_exclude_ips = [\"10.0.0.0/8\"]\n"
                    .into(),
            ),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    let policy = r.helper.applies().into_iter().find(|p| p.engaged).unwrap();
    assert_eq!(policy.split_mode, Split::Exclude);
    assert_eq!(policy.split_apps.len(), 1);
    assert_eq!(policy.split_apps[0].as_str(), "firefox");
    assert_eq!(policy.split_ips[0].to_string(), "10.0.0.0/8");
}

/// A key that applies at once is in `velia-helper` when `SetSettings`
/// answers: an app added to the exclusion list and launched right after the
/// call is excluded from its first connection.
#[tokio::test(flavor = "multi_thread")]
async fn a_split_change_is_applied_when_set_settings_answers() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nsplit_tunneling = \"exclude\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    // The service takes its time over every Apply.
    r.helper.set_delay(Duration::from_millis(300));
    let new_list = |p: &Policy| {
        p.engaged
            && p.split_mode == Split::Exclude
            && p.split_apps
                .iter()
                .any(|a| a.as_str() == "org.example.leakprobe")
    };
    set(
        &r,
        Changes::from([(
            keys::SPLIT_EXCLUDE_APPS,
            Variant::from(vec!["org.example.leakprobe"]),
        )]),
    )
    .await;
    let events = r.helper.log().events();
    assert!(
        events.iter().any(|e| applied(e, new_list)),
        "SetSettings answered before velia-helper had the new list"
    );
    // The change goes once, not again from the background.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let with_it = r
        .helper
        .applies()
        .into_iter()
        .filter(|p| new_list(p))
        .count();
    assert_eq!(with_it, 1, "{:?}", r.helper.applies());
}

#[tokio::test(flavor = "multi_thread")]
async fn network_blocked_follows_state() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"advanced\"\n".into()),
            knobs: Knobs {
                up_delay: Duration::from_millis(300),
                ..Knobs::default()
            },
            ..Setup::default()
        },
    )
    .await;
    wait_for_active(&r, true).await;
    let api = Arc::clone(&r.t.daemon.api);
    wait_for("blocked while disconnected", async || api.network_blocked()).await;
    connect(&r).await;
    wait_for("unblocked once connected", async || !api.network_blocked()).await;
    r.tunnel
        .fail_next_ups(1, || velia_net::NetError::ActivationFailed { reason: 1 });
    r.tunnel.drop_tunnel();
    wait_for_connection_state(&r, connection_state::RECONNECTING).await;
    wait_for("blocked while reconnecting", async || api.network_blocked()).await;
}

#[test]
fn fwmark_matches_helper() {
    assert_eq!(velia_net::VELIA_FWMARK, velia_helper::nft::FWMARK);
    // Every id `velia-core` takes, `velia-helper` takes.
    let mut cases: Vec<String> = [
        "firefox",
        "org.kde.konsole",
        "org.mozilla.firefox",
        "velia-split",
        "a",
        "7zip",
        "A9_b-c.d",
        "org.kde.dolphin_",
        "x.",
        "",
        ".",
        "..",
        "a..b",
        "org.x/../y",
        "../x",
        ".hidden",
        "-x",
        "_x",
        "a b",
        "a\nb",
        "firefox\n",
        " firefox",
        "a/b",
        "a\\b",
        "é",
        "velia0\"; flush ruleset",
        "a;b",
        "a\0b",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    cases.push("a".repeat(255));
    cases.push("a".repeat(256));
    for id in cases {
        for text in [id.clone(), format!("{id}.desktop")] {
            if let Ok(core) = text.parse::<velia_core::settings::AppId>() {
                assert!(
                    core.as_str().parse::<velia_helper::policy::AppId>().is_ok(),
                    "{text:?}"
                );
            }
        }
    }
}

// The API stops using the system resolver before the rules block,
// and uses it again only after they are gone.
#[tokio::test(flavor = "multi_thread")]
async fn api_blocked_before_the_block_and_unblocked_after_the_release() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    wait_for_helper_state(&r, helper_state::READY).await;
    let api = Arc::clone(&r.t.daemon.api);
    let log = r.log.clone();
    let seen = Arc::clone(&api);
    r.helper.on_call(move |call| {
        if let FakeHelperCall::Apply(policy) = call {
            log.note(format!(
                "engaged={} blocked={}",
                policy.engaged,
                seen.network_blocked()
            ));
        }
    });
    connect(&r).await;
    let events = r.log.events();
    assert!(
        events.contains(&Event::Note("engaged=true blocked=true".into())),
        "{events:?}"
    );
    assert!(!events.contains(&Event::Note("engaged=true blocked=false".into())));
    wait_for("unblocked once connected", async || !api.network_blocked()).await;

    r.helper.hold();
    let proxy = r.t.proxy.clone();
    let disconnect = tokio::spawn(async move { proxy.disconnect().await });
    wait_for("the release started", async || {
        r.helper.applies().last().is_some_and(|p| !p.engaged)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        api.network_blocked(),
        "still blocked while the rules are there"
    );
    r.helper.release();
    disconnect.await.unwrap().unwrap();
    wait_for("unblocked after the release", async || {
        !api.network_blocked()
    })
    .await;
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
}

// Under an active kill switch the first API request comes after the
// first Apply, which renews the daemon's API exception.
#[tokio::test(flavor = "multi_thread")]
async fn no_api_request_before_the_first_apply() {
    let fake = FakeProton::start(fake_config()).await;
    let store = marker_session(&fake).await;
    let before = fake.requests().await.len();
    let helper = FakeHelper::new(EventLog::default());
    helper.hold();
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"advanced\"\n".into()),
            store: Some(store),
            helper: Some(helper),
            ..Setup::default()
        },
    )
    .await;
    wait_for("the first apply", async || r.helper.started() == 1).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(fake.requests().await.len(), before);
    r.helper.release();
    wait_for_session_state(&r.t.proxy, session_state::LOGGED_IN).await;
    wait_for("an API request after the apply", async || {
        fake.requests().await.len() > before
    })
    .await;
}

// `velia-helper --boot` failed with the advanced
// kill switch saved, and the boot unit's static block held the network.
// The service says so in `State` and in every `Apply` reply until the next
// boot; the daemon shows it once, as `LastError`.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_boot_of_the_kill_switch_is_shown() {
    // The text says what nft did.
    for (blocked, says, never) in [
        (true, "the network stayed blocked", "was open"),
        (false, "the network was open", "stayed blocked"),
    ] {
        let fake = FakeProton::start(fake_config()).await;
        let helper = FakeHelper::new(EventLog::default());
        helper.set_state(FakeApplied {
            blocking: blocked,
            boot_failed: true,
            boot_blocked: blocked,
            ..FakeApplied::default()
        });
        let r = rig(
            &fake,
            Setup {
                settings: Some("kill_switch = \"advanced\"\n".into()),
                helper: Some(helper),
                ..Setup::default()
            },
        )
        .await;
        let error =
            wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| !e.0.is_empty()).await;
        assert_eq!(error.0, last_error::HELPER, "{error:?}");
        assert!(error.1.contains("at boot"), "{error:?}");
        assert!(error.1.contains(says), "{error:?}");
        assert!(!error.1.contains(never), "{error:?}");
        assert_eq!(r.t.proxy.helper_state().await.unwrap(), helper_state::READY);
    }
}

// What each refusal of the service shows.
#[tokio::test(flavor = "multi_thread")]
async fn helper_errors_map_to_state_and_last_error() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake, Setup::default()).await;
    connect(&r).await;
    let cases = [
        (
            HelperError::Unavailable("gone".into()),
            helper_state::UNAVAILABLE,
            last_error::HELPER,
        ),
        (
            HelperError::NotAuthorized("no".into()),
            helper_state::NOT_AUTHORIZED,
            last_error::NOT_AUTHORIZED,
        ),
        (
            HelperError::NotOwner("another user".into()),
            helper_state::NOT_AUTHORIZED,
            last_error::NOT_AUTHORIZED,
        ),
        (
            HelperError::InvalidArgs("KillSwitch: bad".into()),
            helper_state::FAILED,
            last_error::HELPER,
        ),
        (
            HelperError::Failed("nft failed".into()),
            helper_state::FAILED,
            last_error::HELPER,
        ),
    ];
    let mut allow_lan = false;
    for (error, state, code) in cases {
        let kind = format!("{error:?}");
        r.helper.fail_next(error);
        let before = r.helper.applies().len();
        set(
            &r,
            Changes::from([(keys::ALLOW_LAN, Variant::from(allow_lan))]),
        )
        .await;
        allow_lan = !allow_lan;
        wait_for_helper_state(&r, state).await;
        let error = r.t.proxy.last_error().await.unwrap();
        assert_eq!(error.0, code, "{kind}: {error:?}");
        if kind.starts_with("NotOwner") {
            assert!(error.1.contains("administrator"), "{error:?}");
        }
        // Refused once, not retried.
        assert_eq!(r.helper.applies().len(), before + 1, "{kind}");
        assert_eq!(
            r.t.proxy.connection_state().await.unwrap(),
            connection_state::CONNECTED
        );
        // Back to ready before the next case.
        set(
            &r,
            Changes::from([(keys::ALLOW_LAN, Variant::from(allow_lan))]),
        )
        .await;
        allow_lan = !allow_lan;
        wait_for_helper_state(&r, helper_state::READY).await;
    }

    // An exiting service is called again once.
    let before = r.helper.applies().len();
    r.helper.fail_next(HelperError::Failed(EXITING.into()));
    set(
        &r,
        Changes::from([(keys::ALLOW_LAN, Variant::from(allow_lan))]),
    )
    .await;
    allow_lan = !allow_lan;
    wait_for("the second try", async || {
        r.helper.applies().len() == before + 2
    })
    .await;
    wait_for_helper_state(&r, helper_state::READY).await;

    // A state that cannot be saved is not retried.
    let before = r.helper.applies().len();
    r.helper.fail_next(HelperError::Failed(
        "the saved state cannot be written, so nothing is changed until it can; an \
         administrator can remove everything with `velia-helper --recover`"
            .into(),
    ));
    set(
        &r,
        Changes::from([(keys::ALLOW_LAN, Variant::from(allow_lan))]),
    )
    .await;
    wait_for_helper_state(&r, helper_state::FAILED).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(r.helper.applies().len(), before + 1);
}

// `KillSwitchActive` is never false on a guess.
#[tokio::test(flavor = "multi_thread")]
async fn kill_switch_active_is_never_false_on_a_guess() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    wait_for_active(&r, true).await;

    // The call fails and the state cannot be read: the last value stays.
    r.helper.fail_next(HelperError::Unavailable("gone".into()));
    r.helper
        .fail_next_state(HelperError::Unavailable("gone".into()));
    set(
        &r,
        Changes::from([(keys::KILL_SWITCH, Variant::from("off"))]),
    )
    .await;
    wait_for_helper_state(&r, helper_state::UNAVAILABLE).await;
    assert!(r.t.proxy.kill_switch_active().await.unwrap());

    // The call fails halfway and the kernel still blocks: the state says so.
    r.helper.fail_next(HelperError::Failed("nft failed".into()));
    r.helper.set_state(FakeApplied {
        blocking: true,
        ..FakeApplied::default()
    });
    set(&r, Changes::from([(keys::ALLOW_LAN, Variant::from(false))])).await;
    wait_for_helper_state(&r, helper_state::FAILED).await;
    assert!(r.t.proxy.kill_switch_active().await.unwrap());

    // The next change sends the whole policy again, and it works.
    set(&r, Changes::from([(keys::ALLOW_LAN, Variant::from(true))])).await;
    wait_for_helper_state(&r, helper_state::READY).await;
    wait_for_active(&r, false).await;
    let last = r.helper.applies().pop().unwrap();
    assert_eq!(last.kill_switch, KillSwitch::Off);
    assert!(last.engaged && last.allow_lan);
}

// A `DisableKillSwitch` waiting for a password holds no other call.
#[tokio::test(flavor = "multi_thread")]
async fn pending_disable_does_not_block_other_calls() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    wait_for_helper_state(&r, helper_state::READY).await;
    r.helper.hold();
    let started = r.helper.started();
    let proxy = r.t.proxy.clone();
    let disable = tokio::spawn(async move { proxy.disable_kill_switch().await });
    wait_for("the disable started", async || r.helper.started() > started).await;
    let answered = tokio::time::timeout(Duration::from_secs(2), async {
        r.t.proxy.settings().await.unwrap();
        r.t.proxy.list_profiles().await.unwrap();
        set(&r, Changes::from([(keys::ALLOW_LAN, Variant::from(false))])).await;
    })
    .await;
    assert!(answered.is_ok(), "other calls wait for the disable");
    r.helper.release();
    disable.await.unwrap().unwrap();
    // The kernel ends as the settings say, and the daemon says so.
    wait_for("the last apply", async || {
        r.helper
            .applies()
            .last()
            .is_some_and(|p| p.kill_switch == KillSwitch::Off)
    })
    .await;
    assert!(!r.helper.state_now().blocking);
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
}

// A `Connect` that fails ends the engagement.
#[tokio::test(flavor = "multi_thread")]
async fn failed_connect_releases() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    wait_for_helper_state(&r, helper_state::READY).await;
    fake.set_failure("/vpn/v1/certificate", Some(500));
    r.t.proxy.connect(HashMap::new()).await.unwrap();
    wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| e.0 == last_error::CERTIFICATE)
        .await;
    wait_for_connection_state(&r, connection_state::DISCONNECTED).await;
    wait_for("the release", async || {
        r.helper.applies().last().is_some_and(|p| !p.engaged)
    })
    .await;
    assert!(r.helper.applies().iter().any(|p| p.engaged));
    assert!(!marker_path(&r).exists());
    wait_for_active(&r, false).await;
    assert_eq!(r.tunnel.ups_started(), 0);
}

// A marker that cannot be read keeps the block.
#[tokio::test(flavor = "multi_thread")]
async fn corrupt_marker_keeps_the_block() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\n".into()),
            marker: Some("{not json".into()),
            ..Setup::default()
        },
    )
    .await;
    wait_for_active(&r, true).await;
    let policy = r.helper.applies().pop().unwrap();
    assert!(policy.engaged && policy.server.ips.is_empty());
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
    let error = r.t.proxy.last_error().await.unwrap();
    assert_eq!(error.0, last_error::TUNNEL_LOST, "{error:?}");
    // A Disconnect ends it.
    r.t.proxy.disconnect().await.unwrap();
    wait_for_active(&r, false).await;
    assert!(!marker_path(&r).exists());
}

// A disable answered before an `Apply` the service queued: the daemon
// sends the current policy once more, so the kernel ends as the settings
// say and `KillSwitchActive` and `Ipv6Blocked` say what it holds.
#[tokio::test(flavor = "multi_thread")]
async fn disable_racing_an_apply_ends_as_the_settings_say() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"advanced\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    wait_for_active(&r, true).await;

    r.helper.hold();
    let started = r.helper.started();
    let proxy = r.t.proxy.clone();
    let disable = tokio::spawn(async move { proxy.disable_kill_switch().await });
    wait_for("the disable started", async || r.helper.started() > started).await;
    // An `Apply` of the kill switch still on, which answers after the
    // disable did: the race of a late `Apply`.
    r.helper.hold_applies();
    set(&r, Changes::from([(keys::ALLOW_LAN, Variant::from(false))])).await;
    wait_for("the apply started", async || {
        r.helper.started() > started + 1
    })
    .await;
    r.helper.release();
    wait_for("the disable answered", async || {
        r.helper.log().events().iter().any(|e| {
            matches!(
                e,
                Event::Helper {
                    call: FakeHelperCall::DisableKillSwitch,
                    ok: true
                }
            )
        })
    })
    .await;
    r.helper.release_applies();
    disable.await.unwrap().unwrap();

    wait_for("the policy of the settings", async || {
        r.helper
            .applies()
            .last()
            .is_some_and(|p| p.kill_switch == KillSwitch::Off && p.engaged)
    })
    .await;
    let kernel = r.helper.state_now();
    assert!(!kernel.blocking, "{kernel:?}");
    wait_for_active(&r, false).await;
    // Engaged on a server without IPv6: the IPv6 table is back, and shown.
    assert!(kernel.ipv6_blocked);
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(connection_bool(&connection, keys::IPV6_BLOCKED), Some(true));
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    let api = Arc::clone(&r.t.daemon.api);
    wait_for("unblocked", async || !api.network_blocked()).await;
}

// A blocking `Apply` that never reached the kernel leaves the API
// client unblocked.
#[tokio::test(flavor = "multi_thread")]
async fn api_unblocked_when_the_helper_is_missing() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake, Setup::default()).await;
    let api = Arc::clone(&r.t.daemon.api);
    r.helper
        .fail_next(HelperError::Unavailable("not installed".into()));
    set(
        &r,
        Changes::from([(keys::KILL_SWITCH, Variant::from("advanced"))]),
    )
    .await;
    wait_for_helper_state(&r, helper_state::UNAVAILABLE).await;
    assert!(!api.network_blocked());
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
    set(
        &r,
        Changes::from([(keys::KILL_SWITCH, Variant::from("off"))]),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!api.network_blocked());
    velia_api::vpn::get_vpn_info(&api).await.unwrap();
}

// Ruling: the kill switch with alternative routing off cannot fetch a
// certificate; the `Connect` fails with a text that names the setting.
#[tokio::test(flavor = "multi_thread")]
async fn kill_switch_without_alternative_routing_fails_connect_clearly() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some(
                "protocol = \"wireguard\"\nkill_switch = \"standard\"\nalternative_routing = \
                 false\n"
                    .into(),
            ),
            ..Setup::default()
        },
    )
    .await;
    r.t.proxy.connect(HashMap::new()).await.unwrap();
    let error =
        wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| e.0 == last_error::API).await;
    assert!(error.1.contains("blocked by the kill switch"), "{error:?}");
    assert!(error.1.contains("AlternativeRouting"), "{error:?}");
    wait_for_connection_state(&r, connection_state::DISCONNECTED).await;
    assert_eq!(r.tunnel.ups_started(), 0);
    // Released: the standard kill switch blocks only while engaged.
    wait_for_active(&r, false).await;
}

// Ruling: `SetSettings` that leaves the kill switch on with alternative
// routing off works, and leaves a warning.
#[tokio::test(flavor = "multi_thread")]
async fn set_settings_warns_when_the_kill_switch_needs_alternative_routing() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(&fake, Setup::default()).await;
    let pending =
        r.t.proxy
            .set_settings(Changes::from([
                (keys::KILL_SWITCH, Variant::from("standard")),
                (keys::ALTERNATIVE_ROUTING, Variant::from(false)),
            ]))
            .await
            .unwrap();
    assert!(pending.is_empty());
    let error = r.t.proxy.last_error().await.unwrap();
    assert_eq!(error.0, last_error::SETTINGS, "{error:?}");
    assert!(error.1.contains("AlternativeRouting is off"), "{error:?}");
    // Another key does not repeat it once cleared.
    r.t.daemon
        .state
        .update(|s| s.last_error = (String::new(), String::new()))
        .await;
    set(&r, Changes::from([(keys::ALLOW_LAN, Variant::from(false))])).await;
    assert_eq!(r.t.proxy.last_error().await.unwrap().0, "");
}

// Ruling: a reconnection that needs a new certificate while the kill
// switch blocks with alternative routing off stops, keeping the block of
// the mode, with the same text.
#[tokio::test(flavor = "multi_thread")]
async fn reconnection_stops_when_the_kill_switch_blocks_the_api() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"advanced\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    set(
        &r,
        Changes::from([(keys::ALTERNATIVE_ROUTING, Variant::from(false))]),
    )
    .await;
    // The first attempt fails at `up` (its certificate is cached), then
    // waits; meanwhile another NetShield level asks for another
    // certificate, which the blocked API cannot give.
    r.tunnel
        .fail_next_ups(1, || velia_net::NetError::ActivationFailed { reason: 1 });
    r.tunnel.drop_tunnel();
    wait_for_connection_state(&r, connection_state::RECONNECTING).await;
    wait_for("the first attempt failed", async || {
        r.tunnel.ups_started() == 2
    })
    .await;
    set(
        &r,
        Changes::from([(keys::NET_SHIELD, Variant::from(0_u32))]),
    )
    .await;
    let error = wait_until_within::<(String, String)>(
        &r.t.proxy,
        "LastError",
        Duration::from_secs(10),
        |e| e.0 == last_error::API,
    )
    .await;
    assert!(error.1.contains("blocked by the kill switch"), "{error:?}");
    assert!(error.1.contains("AlternativeRouting"), "{error:?}");
    wait_for_connection_state(&r, connection_state::DISCONNECTED).await;
    // Advanced keeps blocking.
    assert!(r.t.proxy.kill_switch_active().await.unwrap());
    assert!(r.helper.state_now().blocking);
    assert_eq!(r.tunnel.ups(), 1);
}

// A `Login` in the first-apply window waits for it.
#[tokio::test(flavor = "multi_thread")]
async fn login_waits_for_the_first_apply() {
    let fake = FakeProton::start(fake_config()).await;
    let before = fake.requests().await.len();
    let helper = FakeHelper::new(EventLog::default());
    helper.hold();
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"advanced\"\n".into()),
            helper: Some(helper),
            ..Setup::default()
        },
    )
    .await;
    wait_for("the first apply", async || r.helper.started() == 1).await;
    let proxy = r.t.proxy.clone();
    let login = tokio::spawn(async move { login(&proxy, USERNAME, PASSWORD).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(fake.requests().await.len(), before);
    r.helper.release();
    login.await.unwrap().unwrap();
}

// No marker, no tunnel.
#[tokio::test(flavor = "multi_thread")]
async fn marker_that_cannot_be_written_fails_connect() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake, Setup::default()).await;
    // `engaged.json` is written through `engaged.json.tmp`.
    std::fs::create_dir_all(r.t.daemon.config.state_dir.join("engaged.json.tmp")).unwrap();
    r.t.proxy.connect(HashMap::new()).await.unwrap();
    let error = wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(error.0, last_error::HELPER, "{error:?}");
    assert!(error.1.contains("engaged.json"), "{error:?}");
    wait_for_connection_state(&r, connection_state::DISCONNECTED).await;
    assert_eq!(r.tunnel.ups_started(), 0);
    wait_for("the release", async || {
        r.helper.applies().last().is_some_and(|p| !p.engaged)
    })
    .await;
}

// With the kill switch off, the corrupt marker blocks nothing, and the
// text does not say it does.
#[tokio::test(flavor = "multi_thread")]
async fn corrupt_marker_with_the_kill_switch_off() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            marker: Some("{not json".into()),
            ..Setup::default()
        },
    )
    .await;
    let error = wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| !e.0.is_empty()).await;
    assert_eq!(error.0, last_error::TUNNEL_LOST);
    assert!(error.1.contains("not resumed"), "{error:?}");
    assert!(!error.1.contains("blocking"), "{error:?}");
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
}

// A take-over that never settles: the engagement is not resumed and
// not silent.
#[tokio::test(flavor = "multi_thread")]
async fn take_over_timeout_with_a_marker_is_shown() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\n".into()),
            marker: Some(r#"{"server":"CH#1","protocol":"wireguard"}"#.into()),
            knobs: Knobs {
                find_delay: Duration::from_secs(32),
                ..Knobs::default()
            },
            ..Setup::default()
        },
    )
    .await;
    let error = wait_until_within::<(String, String)>(
        &r.t.proxy,
        "LastError",
        Duration::from_secs(40),
        |e| e.0 == last_error::NETWORK_MANAGER && e.1.contains("not resumed"),
    )
    .await;
    assert!(error.1.contains("keeps blocking"), "{error:?}");
    assert!(r.t.proxy.kill_switch_active().await.unwrap());
    let policy = r.helper.applies().pop().unwrap();
    assert!(policy.engaged && policy.server.ips.is_empty());
    assert_eq!(r.tunnel.ups_started(), 0);
}

// A Stealth tunnel adopted at start keeps its TLS ports.
#[tokio::test(flavor = "multi_thread")]
async fn adopted_stealth_tunnel_gets_its_tls_ports() {
    let fake = FakeProton::start(FakeConfig {
        wireguard_tls_ports: vec![8443],
        ..fake_config()
    })
    .await;
    let handle = velia_net::TunnelHandle {
        endpoint: Some(ENTRY),
        vpn_service: Some(velia_net::PROTUN_SERVICE.to_string()),
        ..FakeTunnel::handle("Velia CH#1", "vpn", Some("velia0"))
    };
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\n".into()),
            marker: Some(r#"{"server":"CH#1","protocol":"stealth"}"#.into()),
            store: Some(marker_session(&fake).await),
            knobs: Knobs {
                preexisting: Some(handle),
                ..Knobs::default()
            },
            ..Setup::default()
        },
    )
    .await;
    wait_for_connection_state(&r, connection_state::CONNECTED).await;
    wait_for("the real TLS ports", async || {
        r.helper.applies().iter().any(|p| {
            p.engaged && p.server.ips == [IpAddr::V4(ENTRY)] && p.server.tcp_ports == [8443]
        })
    })
    .await;
    assert_eq!(r.tunnel.ups_started(), 0);
}

// The kill switch lets Velia's fwmark pass only
// towards the engaged server, so a WireGuard tunnel adopted at start must
// name its server: its address and the WireGuard ports of `clientconfig`.
#[tokio::test(flavor = "multi_thread")]
async fn adopted_wireguard_tunnel_names_its_server() {
    let fake = FakeProton::start(FakeConfig {
        wireguard_port: 1224,
        ..fake_config()
    })
    .await;
    let handle = velia_net::TunnelHandle {
        endpoint: Some(ENTRY),
        ..FakeTunnel::handle("Velia CH#1", "wireguard", Some("velia0"))
    };
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\n".into()),
            marker: Some(r#"{"server":"CH#1","protocol":"wireguard"}"#.into()),
            store: Some(marker_session(&fake).await),
            knobs: Knobs {
                preexisting: Some(handle),
                ..Knobs::default()
            },
            ..Setup::default()
        },
    )
    .await;
    wait_for_connection_state(&r, connection_state::CONNECTED).await;
    let applies = r.helper.applies();
    assert!(!applies.is_empty());
    // Before `clientconfig`, the default WireGuard ports; then its own.
    for p in applies.iter().filter(|p| p.engaged) {
        assert_eq!(p.server.ips, [IpAddr::V4(ENTRY)], "{applies:?}");
        assert!(!p.server.udp_ports.is_empty(), "{applies:?}");
        assert!(p.server.tcp_ports.is_empty(), "{applies:?}");
    }
    wait_for("the port of clientconfig", async || {
        r.helper
            .applies()
            .iter()
            .any(|p| p.engaged && p.server.udp_ports == [1224])
    })
    .await;
    // The adopted tunnel's index goes in too.
    wait_for("the adopted tunnel's index", async || {
        r.helper
            .applies()
            .iter()
            .any(|p| p.engaged && p.tunnel_index.is_some())
    })
    .await;
}

// A tunnel adopted at start keeps split tunneling: the
// saved settings and the account's plan stand in for what it was brought
// up with. Until the plan is read, it counts as free (no split).
#[tokio::test(flavor = "multi_thread")]
async fn adopted_tunnel_keeps_the_split() {
    let fake = FakeProton::start(fake_config()).await;
    // The plan is read after `clientconfig`: its own change sends the split.
    fake.set_delay("/vpn/v2", Some(Duration::from_secs(2)));
    let handle = velia_net::TunnelHandle {
        endpoint: Some(ENTRY),
        ..FakeTunnel::handle("Velia CH#1", "wireguard", Some("velia0"))
    };
    let r = rig(
        &fake,
        Setup {
            settings: Some(
                "protocol = \"wireguard\"\nsplit_tunneling = \"exclude\"\n\
                 split_exclude_apps = [\"firefox\"]\nsplit_exclude_ips = [\"10.0.0.0/8\"]\n"
                    .into(),
            ),
            marker: Some(r#"{"server":"CH#1","protocol":"wireguard"}"#.into()),
            store: Some(marker_session(&fake).await),
            knobs: Knobs {
                preexisting: Some(handle),
                ..Knobs::default()
            },
            ..Setup::default()
        },
    )
    .await;
    wait_for_connection_state(&r, connection_state::CONNECTED).await;
    let split = |p: &Policy| {
        p.engaged
            && p.split_mode == Split::Exclude
            && p.split_apps.len() == 1
            && p.split_ips.len() == 1
    };
    wait_for("the split of the adopted tunnel", async || {
        r.helper.applies().last().is_some_and(split)
    })
    .await;
    let applies = r.helper.applies();
    let first = applies.iter().position(split).unwrap();
    // Every policy since then keeps it, with the tunnel's index.
    assert!(
        applies[first..]
            .iter()
            .all(|p| split(p) && p.tunnel_index.is_some()),
        "{applies:?}"
    );
    assert_eq!(r.tunnel.ups_started(), 0);
}

// The kill switch accepts the tunnel's device by
// its interface index only. The first `Apply` engages before the tunnel is
// up (no index); once `up` has brought it up, the index goes in, exactly
// once; the end of the engagement takes it out again.
#[tokio::test(flavor = "multi_thread")]
async fn the_tunnel_index_follows_the_tunnel() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    let applies = r.helper.applies();
    let first = applies.iter().position(|p| p.engaged).expect("engaged");
    assert_eq!(applies[first].tunnel_index, None, "before up: {applies:?}");
    let index = 40 + r.tunnel.ups_started() as u32;
    assert_eq!(
        applies
            .iter()
            .filter(|p| p.engaged && p.tunnel_index == Some(index))
            .count(),
        1,
        "{applies:?}"
    );
    r.t.proxy.disconnect().await.unwrap();
    wait_for_connection_state(&r, connection_state::DISCONNECTED).await;
    wait_for("the release", async || {
        r.helper
            .applies()
            .last()
            .is_some_and(|p| !p.engaged && p.tunnel_index.is_none())
    })
    .await;
}

/// A login with the kill switch standard and plain WireGuard (not probed:
/// only the index step can tell a dead tunnel), with these fakes.
async fn index_rig(fake: &FakeProton, helper: Arc<FakeHelper>, knobs: Knobs) -> Rig {
    logged_in(
        fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\nprotocol = \"wireguard\"\n".into()),
            helper: Some(helper),
            knobs,
            ..Setup::default()
        },
    )
    .await
}

// The index step is part of the attempt. Refused
// once, it is read again and sent again, and the connection comes up.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_index_is_sent_once_more() {
    let fake = FakeProton::start(fake_config()).await;
    let helper = FakeHelper::new(EventLog::default());
    helper.fail_next_index_apply(HelperError::Failed(
        "TunnelIndex does not name the interface velia0 now".into(),
    ));
    let r = index_rig(&fake, helper, Knobs::default()).await;
    connect(&r).await;
    let applies = r.helper.applies();
    assert_eq!(
        applies.iter().filter(|p| p.tunnel_index.is_some()).count(),
        2,
        "{applies:?}"
    );
}

/// After a `Connect` whose index step fails: the `LastError` it gave, and
/// that the connection never showed `Connected`.
async fn index_failure(r: &Rig) -> (String, String) {
    let mut states = r.t.proxy.receive_connection_state_changed().await;
    r.t.proxy.connect(HashMap::new()).await.unwrap();
    let error = wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| !e.0.is_empty()).await;
    let state = r.t.proxy.connection_state().await.unwrap();
    assert_ne!(state, connection_state::CONNECTED, "{error:?}");
    while let Some(Some(change)) =
        futures_util::FutureExt::now_or_never(futures_util::StreamExt::next(&mut states))
    {
        let seen = change.get().await.unwrap();
        assert_ne!(
            seen,
            connection_state::CONNECTED,
            "shown Connected: {error:?}"
        );
    }
    assert!(r.tunnel.downs_started() >= 1, "the dead tunnel stayed up");
    error
}

// Refused twice, the attempt fails with the service's own cause as
// `LastError` `helper`, the tunnel goes down, and it never shows Connected.
#[tokio::test(flavor = "multi_thread")]
async fn an_index_refused_twice_fails_the_attempt() {
    let fake = FakeProton::start(fake_config()).await;
    let helper = FakeHelper::new(EventLog::default());
    for _ in 0..2 {
        helper.fail_next_index_apply(HelperError::Failed(
            "TunnelIndex does not name the interface velia0 now".into(),
        ));
    }
    let r = index_rig(&fake, helper, Knobs::default()).await;
    let (code, text) = index_failure(&r).await;
    assert_eq!(code, last_error::HELPER);
    assert!(
        text.contains("does not name the interface velia0"),
        "{text}"
    );
}

// An index that cannot be read at all fails the attempt the same way.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_index_fails_the_attempt() {
    let fake = FakeProton::start(fake_config()).await;
    let helper = FakeHelper::new(EventLog::default());
    let knobs = Knobs {
        index_unreadable: true,
        ..Knobs::default()
    };
    let r = index_rig(&fake, helper, knobs).await;
    let (code, text) = index_failure(&r).await;
    assert_eq!(code, last_error::HELPER);
    assert!(text.contains("cannot be read"), "{text}");
}

// With the kill switch off, only the IPv6 block uses the index, and
// this tunnel carries no IPv6: an index that cannot be read leaves IPv4
// working, so the connection goes on.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_index_with_the_ipv6_block_only_still_connects() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\n".into()),
            knobs: Knobs {
                index_unreadable: true,
                ..Knobs::default()
            },
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    assert!(
        r.helper
            .applies()
            .iter()
            .any(|p| p.engaged && p.wants_ipv6_table()),
        "{:?}",
        r.helper.applies()
    );
}

// The block stays while a restart resumes the connection.
#[tokio::test(flavor = "multi_thread")]
async fn restart_with_marker_keeps_the_block_while_reconnecting() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"standard\"\n".into()),
            marker: Some(r#"{"server":"CH#1","protocol":"wireguard"}"#.into()),
            store: Some(marker_session(&fake).await),
            knobs: Knobs {
                up_delay: Duration::from_millis(500),
                ..Knobs::default()
            },
            ..Setup::default()
        },
    )
    .await;
    wait_for_connection_state(&r, connection_state::RECONNECTING).await;
    wait_for_active(&r, true).await;
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::RECONNECTING
    );
    wait_until_within::<String>(
        &r.t.proxy,
        "ConnectionState",
        Duration::from_secs(10),
        |state| state == connection_state::CONNECTED,
    )
    .await;
    let applies = r.helper.applies();
    assert!(
        applies
            .iter()
            .all(|p| p.engaged && p.kill_switch == KillSwitch::Standard),
        "{applies:?}"
    );
    assert!(r.t.proxy.kill_switch_active().await.unwrap());
}

// A disable whose answer is lost after the service did it: the
// policy goes again, and the kernel and the property agree with the
// settings, which still say standard.
#[tokio::test(flavor = "multi_thread")]
async fn lost_disable_answer_sends_the_policy_again() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    wait_for_active(&r, true).await;
    let before = r.helper.applies().len();
    // As `SystemHelper` reports a call whose answer was lost after it was
    // sent (`Unavailable` means never reached).
    r.helper.lose_next_answer(HelperError::Failed(LOST.into()));
    match r.t.proxy.disable_kill_switch().await {
        // Not "not installed".
        Err(DaemonError::Internal(message)) => {
            assert!(!message.contains("not installed"), "{message}");
        }
        other => panic!("expected Internal, got {other:?}"),
    }
    let applies = r.helper.applies();
    assert_eq!(applies.len(), before + 1, "{applies:?}");
    let last = applies.last().unwrap();
    assert!(last.engaged && last.kill_switch == KillSwitch::Standard);
    assert!(r.helper.state_now().blocking);
    assert!(r.t.proxy.kill_switch_active().await.unwrap());
    let settings = r.t.proxy.settings().await.unwrap();
    assert_eq!(
        String::try_from(settings[keys::KILL_SWITCH].clone()).unwrap(),
        "standard"
    );
}

// A refusal of `velia-helper` wins over the settings warning.
#[tokio::test(flavor = "multi_thread")]
async fn helper_refusal_wins_over_the_settings_warning() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(&fake, Setup::default()).await;
    // The start of the protection is over: it read the service's `State`
    // (nothing to send with the kill switch off). Before it, a change of the
    // settings goes with the first `Apply` of the start, which does not
    // report a refusal and is followed at once by the follower's: the one
    // failure the test queues would go to the start, and the follower's
    // `Apply` would work (in every failed run the calls began
    // `Apply, Apply` instead of `State, Apply`).
    wait_for_helper_state(&r, helper_state::READY).await;
    for mode in ["standard", "advanced", "standard"] {
        let started = r.helper.started();
        r.helper
            .fail_next(HelperError::Unavailable("not installed".into()));
        r.t.daemon
            .state
            .update(|s| s.last_error = (String::new(), String::new()))
            .await;
        r.t.proxy
            .set_settings(Changes::from([
                (keys::KILL_SWITCH, Variant::from(mode)),
                (keys::ALTERNATIVE_ROUTING, Variant::from(false)),
            ]))
            .await
            .unwrap();
        wait_for("the refused apply", async || r.helper.started() > started).await;
        wait_for_helper_state(&r, helper_state::UNAVAILABLE).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let error = r.t.proxy.last_error().await.unwrap();
        assert_eq!(error.0, last_error::HELPER, "{mode}: {error:?}");
        // Back on, for the next round.
        r.t.proxy
            .set_settings(Changes::from([(
                keys::ALTERNATIVE_ROUTING,
                Variant::from(true),
            )]))
            .await
            .unwrap();
    }
}

// With alternative routing on, a passing `KillSwitchBlocked` is an
// ordinary failure: the reconnection tries again and gets through.
#[tokio::test(flavor = "multi_thread")]
async fn kill_switch_blocked_with_alternative_routing_on_is_retried() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"advanced\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    r.tunnel
        .fail_next_ups(1, || velia_net::NetError::ActivationFailed { reason: 1 });
    r.tunnel.drop_tunnel();
    wait_for_connection_state(&r, connection_state::RECONNECTING).await;
    wait_for("the first attempt failed", async || {
        r.tunnel.ups_started() == 2
    })
    .await;
    // Another certificate is needed, and the API client still has the
    // alternative route off for a moment while the setting is on.
    set(
        &r,
        Changes::from([(keys::NET_SHIELD, Variant::from(0_u32))]),
    )
    .await;
    r.t.daemon.api.set_alternative_routing(false);
    let error = wait_until_within::<(String, String)>(
        &r.t.proxy,
        "LastError",
        Duration::from_secs(10),
        |e| e.0 == last_error::CERTIFICATE,
    )
    .await;
    assert!(error.1.contains("blocked by the kill switch"), "{error:?}");
    assert_eq!(
        r.t.proxy.connection_state().await.unwrap(),
        connection_state::RECONNECTING
    );
    r.t.daemon.api.set_alternative_routing(true);
    wait_until_within::<String>(
        &r.t.proxy,
        "ConnectionState",
        Duration::from_secs(15),
        |state| state == connection_state::CONNECTED,
    )
    .await;
}

// With nothing to send at start, the service's state is read once;
// rules already in the kernel show.
#[tokio::test(flavor = "multi_thread")]
async fn start_reads_the_helper_state_once() {
    let fake = FakeProton::start(fake_config()).await;
    let helper = FakeHelper::new(EventLog::default());
    helper.set_state(FakeApplied {
        blocking: true,
        ..FakeApplied::default()
    });
    let r = rig(
        &fake,
        Setup {
            helper: Some(helper),
            ..Setup::default()
        },
    )
    .await;
    wait_for_active(&r, true).await;
    assert_eq!(r.t.proxy.helper_state().await.unwrap(), helper_state::READY);
    assert_eq!(r.helper.calls(), [FakeHelperCall::State]);
    assert_eq!(r.t.proxy.last_error().await.unwrap().0, "");
}

// A service that is not there changes nothing and shows no error.
#[tokio::test(flavor = "multi_thread")]
async fn start_without_the_helper_stays_silent() {
    let fake = FakeProton::start(fake_config()).await;
    let helper = FakeHelper::new(EventLog::default());
    helper.fail_next_state(HelperError::Unavailable("not installed".into()));
    let r = rig(
        &fake,
        Setup {
            helper: Some(helper),
            ..Setup::default()
        },
    )
    .await;
    wait_for("the read", async || {
        r.helper.calls() == [FakeHelperCall::State]
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        r.t.proxy.helper_state().await.unwrap(),
        helper_state::UNKNOWN
    );
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
    assert_eq!(r.t.proxy.last_error().await.unwrap().0, "");
}

// A release that cannot reach the service names no server.
#[tokio::test(flavor = "multi_thread")]
async fn release_without_the_helper_names_no_server() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(&fake, Setup::default()).await;
    connect(&r).await;
    // Both releases of a `Disconnect` (after the teardown, and at its
    // end) cannot reach the service.
    for _ in 0..2 {
        r.helper.fail_next(HelperError::Unavailable("gone".into()));
    }
    // A change while disconnected reports, and the IPv6 table of the old
    // tunnel is still ours: the text is the one of the cleanup.
    r.t.proxy.disconnect().await.unwrap();
    wait_for_connection_state(&r, connection_state::DISCONNECTED).await;
    r.helper.fail_next(HelperError::Unavailable("gone".into()));
    set(&r, Changes::from([(keys::ALLOW_LAN, Variant::from(false))])).await;
    let error =
        wait_until::<(String, String)>(&r.t.proxy, "LastError", |e| e.0 == last_error::HELPER)
            .await;
    assert!(!error.1.contains("this server"), "{error:?}");
    assert!(error.1.contains("cannot be removed"), "{error:?}");
}

// A call with no answer in time is not "not installed".
#[tokio::test(flavor = "multi_thread")]
async fn late_answer_is_not_shown_as_a_missing_helper() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(
        &fake,
        Setup {
            settings: Some("kill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    wait_for_helper_state(&r, helper_state::READY).await;
    r.helper.set_delay(Duration::from_secs(11));
    set(&r, Changes::from([(keys::ALLOW_LAN, Variant::from(false))])).await;
    let error = wait_until_within::<(String, String)>(
        &r.t.proxy,
        "LastError",
        Duration::from_secs(15),
        |e| e.0 == last_error::HELPER,
    )
    .await;
    assert!(error.1.contains("did not answer in time"), "{error:?}");
    assert!(!error.1.contains("not installed"), "{error:?}");
    assert_eq!(
        r.t.proxy.helper_state().await.unwrap(),
        helper_state::FAILED
    );
}

// The disable's answer is lost and the re-send fails too: the kill
// switch is not claimed, and the next occasion (the service's name
// appearing) puts the true state back.
#[tokio::test(flavor = "multi_thread")]
async fn failed_resend_after_a_lost_disable_claims_nothing() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    wait_for_active(&r, true).await;
    r.helper.lose_next_answer(HelperError::Failed(LOST.into()));
    r.helper
        .fail_next_apply(HelperError::Unavailable("the activation failed".into()));
    r.helper
        .fail_next_state(HelperError::Unavailable("the activation failed".into()));
    match r.t.proxy.disable_kill_switch().await {
        Err(DaemonError::Internal(_)) => {}
        other => panic!("expected Internal, got {other:?}"),
    }
    assert!(!r.t.proxy.kill_switch_active().await.unwrap());
    assert_eq!(r.t.proxy.last_error().await.unwrap().0, last_error::HELPER);
    // The disable removed everything; nothing was put back yet.
    assert!(!r.helper.state_now().blocking);

    let before = r.helper.applies().len();
    r.helper.announce();
    wait_for_active(&r, true).await;
    let applies = r.helper.applies();
    assert_eq!(applies.len(), before + 1, "{applies:?}");
    let last = applies.last().unwrap();
    assert!(last.engaged && last.kill_switch == KillSwitch::Standard);
    assert!(r.helper.state_now().blocking);
    wait_for_helper_state(&r, helper_state::READY).await;
}

// After a lost disable, a re-send that fails with no
// `State` answer must not leave a stale `Ipv6Blocked` true: nothing is
// known, so it is false.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_resend_with_no_state_drops_a_stale_ipv6_block() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_eq!(connection_bool(&connection, keys::IPV6_BLOCKED), Some(true));
    r.helper.lose_next_answer(HelperError::Failed(LOST.into()));
    r.helper
        .fail_next_apply(HelperError::Unavailable("the activation failed".into()));
    r.helper
        .fail_next_state(HelperError::Unavailable("the activation failed".into()));
    let _ = r.t.proxy.disable_kill_switch().await;
    let connection = r.t.proxy.connection().await.unwrap();
    assert_ne!(
        connection_bool(&connection, keys::IPV6_BLOCKED),
        Some(true),
        "{connection:?}"
    );
}

// The failed re-send's own `State` read said the kernel
// blocks; a second read that fails must not turn that into "not blocking".
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_second_state_read_keeps_the_first() {
    let fake = FakeProton::start(fake_config()).await;
    let r = logged_in(
        &fake,
        Setup {
            settings: Some("protocol = \"wireguard\"\nkill_switch = \"standard\"\n".into()),
            ..Setup::default()
        },
    )
    .await;
    connect(&r).await;
    wait_for_active(&r, true).await;
    r.helper.lose_next_answer(HelperError::Failed(LOST.into()));
    r.helper
        .fail_next_apply(HelperError::Failed("nft failed".into()));
    // The re-send's failure reads `State`: the kernel blocks. The read
    // after it fails.
    let helper = Arc::clone(&r.helper);
    let states = std::sync::atomic::AtomicUsize::new(0);
    r.helper.on_call(move |call| match call {
        FakeHelperCall::Apply(_) => helper.set_state(FakeApplied {
            blocking: true,
            ..FakeApplied::default()
        }),
        FakeHelperCall::State if states.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 => {
            helper.fail_next_state(HelperError::Unavailable("gone".into()));
        }
        _ => {}
    });
    let _ = r.t.proxy.disable_kill_switch().await;
    assert!(r.t.proxy.kill_switch_active().await.unwrap());
}

// A `DisableKillSwitch` that never reached a service changes nothing:
// a connection that needs nothing from the service still works, and a
// settings change shows no error about rules.
#[tokio::test(flavor = "multi_thread")]
async fn absent_helper_disable_changes_nothing() {
    let fake = FakeProton::start(FakeConfig {
        servers: vec![server("CH#1", 0, 16, ENTRY, 0.1)],
        ..fake_config()
    })
    .await;
    let r = logged_in(&fake, Setup::default()).await;
    r.helper
        .fail_next(HelperError::Unavailable("not installed".into()));
    match r.t.proxy.disable_kill_switch().await {
        Err(DaemonError::Internal(_)) => {}
        other => panic!("expected Internal, got {other:?}"),
    }
    assert!(r.helper.applies().is_empty());
    r.t.daemon
        .state
        .update(|s| s.last_error = (String::new(), String::new()))
        .await;
    connect(&r).await;
    set(&r, Changes::from([(keys::ALLOW_LAN, Variant::from(false))])).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(r.t.proxy.last_error().await.unwrap().0, "");
    assert!(r.helper.applies().is_empty());
}

// A `helper` error of an earlier operation does not hide the warning.
#[tokio::test(flavor = "multi_thread")]
async fn earlier_helper_error_does_not_hide_the_settings_warning() {
    let fake = FakeProton::start(fake_config()).await;
    let r = rig(&fake, Setup::default()).await;
    r.t.daemon
        .state
        .update(|s| {
            s.last_error = (last_error::HELPER.to_string(), "an earlier failure".into());
        })
        .await;
    r.t.proxy
        .set_settings(Changes::from([
            (keys::KILL_SWITCH, Variant::from("standard")),
            (keys::ALTERNATIVE_ROUTING, Variant::from(false)),
        ]))
        .await
        .unwrap();
    let error = r.t.proxy.last_error().await.unwrap();
    assert_eq!(error.0, last_error::SETTINGS, "{error:?}");
    wait_for_helper_state(&r, helper_state::READY).await;
    assert_eq!(
        r.t.proxy.last_error().await.unwrap().0,
        last_error::SETTINGS
    );
}
