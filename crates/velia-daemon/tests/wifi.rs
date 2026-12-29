//! The `Wifi` property, against a fake NetworkManager on a
//! private bus. A test binary of its own: it installs the global subscriber
//! that catches the logs.

mod common;

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

use common::fake_desktop::{FakeNotifications, QUIET};
use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use tracing_subscriber::fmt::MakeWriter;
use velia_dbus::{connection_state, keys, session_state};
use velia_testkit::{FakeConfig, FakeNmWifi, FakeProton};
use zbus::{OwnedVariant, Variant};

type Dict = HashMap<String, OwnedVariant>;

/// A name no other part of the tests uses, to look for in the logs.
const SSID: &str = "Velia-Wifi-Zq9";

fn text(dict: &Dict, key: &str) -> String {
    String::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key} is not s: {e}"))
}

fn flag(dict: &Dict, key: &str) -> bool {
    bool::try_from(dict[key].clone()).unwrap_or_else(|e| panic!("{key} is not b: {e}"))
}

/// A daemon that follows the fake NetworkManager on its own bus.
async fn daemon_with_wifi(fake: &FakeProton) -> (TestDaemon, FakeNmWifi) {
    let bus = velia_testkit::PrivateBus::start().expect("private bus");
    let nm_conn = bus.connect().await.expect("fake NetworkManager connection");
    let nm = FakeNmWifi::serve(&nm_conn)
        .await
        .expect("fake NetworkManager");
    let system = bus.connect().await.expect("the daemon's system connection");
    let t = TestDaemon::new(fake).bus(bus).wifi(system).start().await;
    (t, nm)
}

async fn trust(t: &TestDaemon, names: Vec<&str>) {
    t.proxy
        .set_settings(HashMap::from([(
            keys::TRUSTED_NETWORKS,
            Variant::from(names),
        )]))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn wifi_property_follows_nm() {
    follow_wifi().await;
}

/// `Ssid`, `Secure` and `Trusted` follow the fake NetworkManager and
/// `TrustedNetworks`.
async fn follow_wifi() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let (t, nm) = daemon_with_wifi(&fake).await;
    assert!(t.proxy.wifi().await.unwrap().is_empty());

    nm.set_wifi(SSID.as_bytes(), true).await.unwrap();
    let wifi = wait_until::<Dict>(&t.proxy, "Wifi", |wifi| !wifi.is_empty()).await;
    assert_eq!(text(&wifi, keys::SSID), SSID);
    assert!(flag(&wifi, keys::SECURE));
    assert!(!flag(&wifi, keys::TRUSTED));

    // `Trusted` follows `TrustedNetworks`.
    trust(&t, vec!["Casa", SSID]).await;
    wait_until::<Dict>(&t.proxy, "Wifi", |wifi| flag(wifi, keys::TRUSTED)).await;
    trust(&t, vec!["Casa"]).await;
    wait_until::<Dict>(&t.proxy, "Wifi", |wifi| !flag(wifi, keys::TRUSTED)).await;

    // Another access point, open, with a name that is not UTF-8.
    nm.set_access_point(b"Caf\xe9", false).await.unwrap();
    let wifi = wait_until::<Dict>(&t.proxy, "Wifi", |wifi| {
        wifi.get(keys::SECURE)
            .is_some_and(|v| !bool::try_from(v.clone()).unwrap())
    })
    .await;
    assert_eq!(text(&wifi, keys::SSID), "Caf\u{fffd}");

    // Not Wi-Fi: empty.
    nm.set_wired().await.unwrap();
    wait_until::<Dict>(&t.proxy, "Wifi", Dict::is_empty).await;
    nm.set_wifi(SSID.as_bytes(), false).await.unwrap();
    wait_until::<Dict>(&t.proxy, "Wifi", |wifi| !wifi.is_empty()).await;
    nm.set_offline().await.unwrap();
    wait_until::<Dict>(&t.proxy, "Wifi", Dict::is_empty).await;
}

/// Collects every log line in memory.
#[derive(Clone, Default)]
struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Buffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buffer {
    type Writer = Buffer;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// The global subscriber catches the logs of a run of [`follow_wifi`], and
/// of a start with `TrustedNetworks` written to the file and read back.
#[tokio::test(flavor = "multi_thread")]
async fn ssid_never_logged() {
    let buffer = Buffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(buffer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("global subscriber");

    follow_wifi().await;

    // A trusted network written to settings.toml, read again at start.
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake)
        .settings_file(&format!("trusted_networks = [\"{SSID}\", \"\"]\n"))
        .start()
        .await;
    let settings = t.proxy.settings().await.unwrap();
    assert_eq!(
        Vec::<String>::try_from(settings[keys::TRUSTED_NETWORKS].clone()).unwrap(),
        [SSID]
    );

    let logs = buffer.text();
    assert!(logs.contains("velia_daemon"), "no log of the daemon caught");
    // zbus may trace the bytes of D-Bus messages; the daemon's own lines
    // never hold the name.
    let ours: Vec<&str> = logs
        .lines()
        .filter(|line| line.contains("velia_"))
        .filter(|line| line.contains(SSID))
        .collect();
    assert!(ours.is_empty(), "{ours:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn wifi_empty_without_network_manager() {
    // `Config::wifi` on, but nothing owns NetworkManager's name on the bus.
    let fake = FakeProton::start(FakeConfig::default()).await;
    let bus = velia_testkit::PrivateBus::start().expect("private bus");
    let system = bus.connect().await.expect("system connection");
    let t = TestDaemon::new(&fake).bus(bus).wifi(system).start().await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(t.proxy.wifi().await.unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// What the daemon does with the network.

/// A daemon that follows a fake NetworkManager, with a fake tunnel and a
/// notification server on the same private bus.
struct Bench {
    t: TestDaemon,
    nm: FakeNmWifi,
    notifications: FakeNotifications,
    tunnel: Arc<FakeTunnel>,
    _fake: FakeProton,
}

async fn bench(settings: &str) -> Bench {
    let fake = FakeProton::start(FakeConfig {
        totp: None,
        ..FakeConfig::default()
    })
    .await;
    let bus = velia_testkit::PrivateBus::start().expect("private bus");
    let nm_conn = bus.connect().await.expect("fake NetworkManager connection");
    let nm = FakeNmWifi::serve(&nm_conn)
        .await
        .expect("fake NetworkManager");
    let notifications = FakeNotifications::start(&bus).await;
    let system = bus.connect().await.expect("the daemon's system connection");
    let tunnel = FakeTunnel::new(Knobs::default());
    let t = TestDaemon::new(&fake)
        .bus(bus)
        .wifi(system)
        .tunnel(tunnel.clone())
        .settings_file(settings)
        .config(|c| c.notifications = true)
        .start()
        .await;
    Bench {
        t,
        nm,
        notifications,
        tunnel,
        _fake: fake,
    }
}

impl Bench {
    async fn log_in(&self) {
        login(&self.t.proxy, USERNAME, PASSWORD).await.unwrap();
        wait_for_session_state(&self.t.proxy, session_state::LOGGED_IN).await;
    }

    async fn network(&self, ssid: &str, secure: bool) {
        self.nm.set_wifi(ssid.as_bytes(), secure).await.unwrap();
        let ssid = ssid.to_string();
        wait_until::<Dict>(&self.t.proxy, "Wifi", move |wifi| {
            wifi.get(keys::SSID).is_some_and(|v| {
                String::try_from(v.clone()).unwrap() == ssid
                    && bool::try_from(wifi[keys::SECURE].clone()).unwrap() == secure
            })
        })
        .await;
    }

    async fn connected(&self) {
        wait_until::<String>(&self.t.proxy, "ConnectionState", |s| {
            s == connection_state::CONNECTED
        })
        .await;
    }

    /// Nothing starts a connection within a short time.
    async fn stays_disconnected(&self) {
        self.stays_disconnected_after(0).await;
    }

    async fn stays_disconnected_after(&self, ups: usize) {
        tokio::time::sleep(QUIET).await;
        assert_eq!(self.tunnel.ups_started(), ups);
        assert_eq!(
            self.t.proxy.connection_state().await.unwrap(),
            connection_state::DISCONNECTED
        );
    }
}

const UNTRUSTED: &str = "connect_on_untrusted_wifi = true\n";

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_wifi_connects_default() {
    let b = bench(UNTRUSTED).await;
    b.log_in().await;
    b.network("Cafe-Zq9", true).await;
    b.connected().await;
    assert_eq!(b.tunnel.ups_started(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_on_untrusted_wifi_needs_the_setting() {
    let b = bench("").await;
    b.log_in().await;
    b.network("Cafe-Zq9", false).await;
    b.stays_disconnected().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn trusted_wifi_does_nothing() {
    let b = bench(&format!("{UNTRUSTED}trusted_networks = [\"Casa\"]\n")).await;
    b.log_in().await;
    b.network("Casa", true).await;
    b.stays_disconnected().await;
    // A network that is not in the list does connect.
    b.network("Cafe-Zq9", true).await;
    b.connected().await;
}

// Untrusted is a network outside `TrustedNetworks`; an open one the
// user listed is trusted. Its warning still stands.
#[tokio::test(flavor = "multi_thread")]
async fn a_listed_open_network_is_trusted() {
    let b = bench(&format!("{UNTRUSTED}trusted_networks = [\"Casa\"]\n")).await;
    b.log_in().await;
    b.network("Casa", false).await;
    let told = b.notifications.wait_for_count(1).await;
    assert_eq!(told[0].summary, "Unsecured Wi-Fi");
    b.stays_disconnected().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_wifi_respects_a_manual_disconnect() {
    let b = bench(UNTRUSTED).await;
    b.log_in().await;
    b.network("Cafe-Zq9", true).await;
    b.connected().await;
    b.t.proxy.disconnect().await.unwrap();
    wait_until::<String>(&b.t.proxy, "ConnectionState", |s| {
        s == connection_state::DISCONNECTED
    })
    .await;
    // The same network again (here it turns open): held back.
    b.network("Cafe-Zq9", false).await;
    b.stays_disconnected_after(1).await;
    // Another network: connects.
    b.network("Hotel-Zq9", true).await;
    wait_for("the second connection", async || {
        b.tunnel.ups_started() == 2
    })
    .await;
    b.connected().await;
    // The user disconnects again. No Wi-Fi for a while (another primary
    // connection, or NetworkManager not answering) and back to the same
    // network is not another network: still held.
    b.t.proxy.disconnect().await.unwrap();
    wait_until::<String>(&b.t.proxy, "ConnectionState", |s| {
        s == connection_state::DISCONNECTED
    })
    .await;
    b.nm.set_wired().await.unwrap();
    wait_until::<Dict>(&b.t.proxy, "Wifi", Dict::is_empty).await;
    b.network("Hotel-Zq9", true).await;
    b.stays_disconnected_after(2).await;
    b.network("Bar-Zq9", true).await;
    wait_for("the third connection", async || b.tunnel.ups_started() == 3).await;
}

// A user's `Disconnect` while the Wi-Fi is not shown (the tunnel may be the
// primary connection while it runs): the network seen last is held, and
// its return is no reason to connect.
#[tokio::test(flavor = "multi_thread")]
async fn a_disconnect_while_the_wifi_is_hidden_holds_the_last_network() {
    let b = bench(UNTRUSTED).await;
    b.log_in().await;
    b.network("Cafe-Zq9", true).await;
    b.connected().await;
    b.nm.set_wired().await.unwrap();
    wait_until::<Dict>(&b.t.proxy, "Wifi", Dict::is_empty).await;
    b.t.proxy.disconnect().await.unwrap();
    wait_until::<String>(&b.t.proxy, "ConnectionState", |s| {
        s == connection_state::DISCONNECTED
    })
    .await;
    b.network("Cafe-Zq9", true).await;
    b.stays_disconnected_after(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn logged_out_does_nothing() {
    let b = bench(&format!("{UNTRUSTED}open_wifi_warning = true\n")).await;
    b.network("Cafe-Zq9", false).await;
    b.stays_disconnected().await;
    assert!(b.notifications.notified().is_empty());
    // Signing in on that network is the moment it counts.
    b.log_in().await;
    b.connected().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn open_wifi_warns_once() {
    let b = bench("").await;
    b.log_in().await;
    b.network("Cafe-Zq9", false).await;
    let told = b.notifications.wait_for_count(1).await;
    assert_eq!(told[0].summary, "Unsecured Wi-Fi");
    assert_eq!(
        told[0].body,
        "\"Cafe-Zq9\" is an open network. Connect to VPN to protect your traffic."
    );
    assert_eq!(told[0].actions, ["connect", "Connect"]);
    // Another access point of the same network is not a new entry.
    b.nm.set_access_point(b"Cafe-Zq9", false).await.unwrap();
    tokio::time::sleep(QUIET).await;
    assert_eq!(b.notifications.notified().len(), 1);
    // A secure network: nothing. Back to an open one: told again.
    b.network("Casa", true).await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(b.notifications.notified().len(), 1);
    b.network("Hotel-Zq9", false).await;
    let told = b.notifications.wait_for_count(2).await;
    assert!(told[1].body.starts_with("\"Hotel-Zq9\""));
    assert_eq!(told[1].replaces_id, told[0].id);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_connect_action_of_the_warning_connects() {
    let b = bench("").await;
    b.log_in().await;
    b.network("Cafe-Zq9", false).await;
    let told = b.notifications.wait_for_count(1).await;
    b.notifications.invoke(told[0].id, "connect").await;
    b.connected().await;
    assert_eq!(b.tunnel.ups_started(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_warning_has_its_own_setting() {
    let b = bench("open_wifi_warning = false\n").await;
    b.log_in().await;
    b.network("Cafe-Zq9", false).await;
    tokio::time::sleep(QUIET).await;
    assert!(b.notifications.notified().is_empty());
}
