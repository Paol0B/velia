//! The desktop notifications of the daemon against a fake notification
//! server, a fake Klipper and a fake app on a private bus.

mod common;

use std::sync::Arc;

use common::fake_desktop::{FakeApp, FakeKlipper, FakeNotifications, QUIET};
use common::*;
use velia_core::settings::{KillSwitchMode, Settings};
use velia_daemon::{ConnectionDetails, DaemonState, SystemGuiLauncher};
use velia_dbus::{connection_state, last_error, session_state};
use velia_testkit::{FakeConfig, FakeProton, PrivateBus};

struct Bench {
    t: TestDaemon,
    notifications: FakeNotifications,
    _fake: FakeProton,
}

async fn bench_on(bus: PrivateBus) -> Bench {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let notifications = FakeNotifications::start(&bus).await;
    let gui_conn = bus.connect().await.unwrap();
    let t = TestDaemon::new(&fake)
        .bus(bus)
        .gui(Arc::new(SystemGuiLauncher::new(gui_conn)))
        .config(|c| {
            c.notifications = true;
            c.gui = true;
        })
        .start()
        .await;
    // Give the notifier the state as a logged in account has it.
    // And its protection known, as at any time after the start.
    t.daemon
        .state
        .update(|s| {
            s.session_state = session_state::LOGGED_IN;
            s.helper_state = velia_dbus::helper_state::READY;
        })
        .await;
    Bench {
        t,
        notifications,
        _fake: fake,
    }
}

async fn bench() -> Bench {
    bench_on(PrivateBus::start().unwrap()).await
}

fn details(server: &str, port: Option<u16>) -> ConnectionDetails {
    ConnectionDetails {
        server: server.to_string(),
        country: None,
        entry_ip: None,
        interface: "velia0".to_string(),
        protocol: "wireguard".to_string(),
        since: None,
        certificate_expires: None,
        smart: None,
        profile: None,
        agent_state: None,
        forwarded_port: port,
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
    }
}

impl Bench {
    async fn state(&self, change: impl FnOnce(&mut DaemonState)) {
        self.t.daemon.state.update(change).await;
    }

    async fn connected(&self, server: &str) {
        let connection = details(server, None);
        self.state(|s| {
            s.connection_state = connection_state::CONNECTED;
            s.connection = Some(connection);
        })
        .await;
    }

    async fn disconnected(&self) {
        self.state(|s| {
            s.connection_state = connection_state::DISCONNECTED;
            s.connection = None;
        })
        .await;
    }

    /// Nothing more arrives within a short time.
    async fn assert_no_more(&self, count: usize) {
        tokio::time::sleep(QUIET).await;
        assert_eq!(self.notifications.notified().len(), count);
    }
}

#[tokio::test]
async fn connected_notice() {
    let b = bench().await;
    b.connected("CH#1").await;
    let notified = b.notifications.wait_for_count(1).await;
    let n = &notified[0];
    assert_eq!(n.app_name, "Velia");
    assert_eq!(n.app_icon, "io.github.paol0b.Velia");
    assert_eq!(n.desktop_entry.as_deref(), Some("io.github.paol0b.Velia"));
    assert_eq!(n.summary, "Protected");
    assert_eq!(n.body, "Connected to CH#1.");
    assert!(n.actions.is_empty());
    assert_eq!(n.replaces_id, 0);
}

#[tokio::test]
async fn tunnel_lost_error_and_kill_switch_notices() {
    let b = bench().await;
    b.connected("CH#1").await;
    b.state(|s| {
        s.connection_state = connection_state::RECONNECTING;
        s.last_error = (
            last_error::TUNNEL_LOST.into(),
            "The tunnel went down.".into(),
        );
    })
    .await;
    let n = b.notifications.wait_for_count(2).await[1].clone();
    assert_eq!(
        (n.summary.as_str(), n.body.as_str()),
        ("Connection lost", "Velia is reconnecting.")
    );

    b.disconnected().await;
    b.state(|s| s.last_error = (last_error::NO_SERVER.into(), "No server for you.".into()))
        .await;
    let n = b.notifications.wait_for_count(3).await[2].clone();
    assert_eq!(
        (n.summary.as_str(), n.body.as_str()),
        ("Velia", "No server for you.")
    );

    b.state(|s| {
        s.last_error = (String::new(), String::new());
        s.settings = Arc::new(Settings {
            kill_switch: KillSwitchMode::Advanced,
            ..Settings::default()
        });
        s.kill_switch_active = true;
    })
    .await;
    let n = b.notifications.wait_for_count(4).await[3].clone();
    assert_eq!(n.summary, "Advanced kill switch activated");
    assert_eq!(
        n.body,
        "Connect to VPN to restore your internet connection."
    );
}

#[tokio::test]
async fn markup_reaches_the_notification_server_escaped() {
    let b = bench().await;
    b.connected("<b>CH</b>&1").await;
    b.state(|s| s.last_error = (last_error::API.into(), "<a href=x>bad</a>".into()))
        .await;
    let notified = b.notifications.wait_for_count(2).await;
    assert_eq!(
        notified[0].body,
        "Connected to &lt;b&gt;CH&lt;/b&gt;&amp;1."
    );
    assert_eq!(notified[1].body, "&lt;a href=x&gt;bad&lt;/a&gt;");
}

#[tokio::test]
async fn a_disconnect_under_the_advanced_kill_switch_is_announced() {
    let b = bench().await;
    let advanced = Arc::new(Settings {
        kill_switch: KillSwitchMode::Advanced,
        ..Settings::default()
    });
    let connection = details("CH#1", None);
    b.state(|s| {
        s.settings = Arc::clone(&advanced);
        s.kill_switch_active = true;
        s.connection_state = connection_state::CONNECTED;
        s.connection = Some(connection);
    })
    .await;
    // Connected.
    b.notifications.wait_for_count(1).await;
    b.disconnected().await;
    let n = b.notifications.wait_for_count(2).await[1].clone();
    assert_eq!(n.summary, "Advanced kill switch activated");
    // Connect again, then a Disconnect that blocks nothing: not told.
    b.connected("CH#1").await;
    b.notifications.wait_for_count(3).await;
    b.state(|s| {
        s.kill_switch_active = false;
        s.connection_state = connection_state::DISCONNECTED;
        s.connection = None;
    })
    .await;
    b.assert_no_more(3).await;
}

#[tokio::test]
async fn the_standard_kill_switch_is_not_announced() {
    let b = bench().await;
    b.state(|s| {
        s.settings = Arc::new(Settings {
            kill_switch: KillSwitchMode::Standard,
            ..Settings::default()
        });
        s.kill_switch_active = true;
    })
    .await;
    b.assert_no_more(0).await;
}

#[tokio::test]
async fn status_notices_only_without_the_app() {
    let bus = PrivateBus::start().unwrap();
    let app = FakeApp::start(&bus).await;
    let b = bench_on(bus).await;
    // The app is open: no status notice, no error notice.
    b.connected("CH#1").await;
    b.state(|s| s.last_error = (last_error::NO_SERVER.into(), "No server.".into()))
        .await;
    b.assert_no_more(0).await;
    // The app closes: the next change is told.
    app.stop().await;
    wait_for("the app is gone", async || {
        !common::fake_desktop::has_owner(&b.t.service, "io.github.paol0b.Velia").await
    })
    .await;
    b.disconnected().await;
    b.connected("CH#2").await;
    let notified = b.notifications.wait_for_count(1).await;
    assert_eq!(notified[0].body, "Connected to CH#2.");
}

#[tokio::test]
async fn one_replaces_id_per_kind() {
    let b = bench().await;
    b.connected("CH#1").await;
    b.state(|s| s.last_error = (last_error::NO_SERVER.into(), "First.".into()))
        .await;
    b.disconnected().await;
    b.connected("CH#2").await;
    b.state(|s| s.last_error = (last_error::API.into(), "Second.".into()))
        .await;
    let notified = b.notifications.wait_for_count(4).await;
    // Connected, Error, Connected, Error.
    assert_eq!(notified[0].replaces_id, 0);
    assert_eq!(notified[1].replaces_id, 0);
    assert_ne!(notified[0].id, notified[1].id);
    assert_eq!(notified[2].replaces_id, notified[0].id);
    assert_eq!(notified[3].replaces_id, notified[1].id);
}

#[tokio::test]
async fn port_notice_with_copy_action() {
    let bus = PrivateBus::start().unwrap();
    let klipper = FakeKlipper::start(&bus).await;
    // The app is open: the port is told all the same.
    let _app = FakeApp::start(&bus).await;
    let b = bench_on(bus).await;
    let connection = details("CH#1", Some(51820));
    b.state(|s| {
        s.connection_state = connection_state::CONNECTED;
        s.connection = Some(connection);
    })
    .await;
    let n = b.notifications.wait_for_count(1).await[0].clone();
    assert_eq!(n.summary, "Port forwarding");
    assert_eq!(n.body, "Port 51820 is forwarded to this computer.");
    assert_eq!(n.actions, ["copy-port", "Copy port number"]);

    b.notifications.invoke(n.id, "copy-port").await;
    wait_for("the port is copied", async || klipper.copied() == ["51820"]).await;
    // Another action, or another notification, copies nothing.
    b.notifications.invoke(n.id, "other").await;
    b.notifications.invoke(n.id + 100, "copy-port").await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(klipper.copied(), ["51820"]);

    // A new port replaces the notice.
    let connection = details("CH#1", Some(40000));
    b.state(|s| s.connection = Some(connection)).await;
    let notified = b.notifications.wait_for_count(2).await;
    assert_eq!(notified[1].replaces_id, n.id);
    assert_eq!(
        notified[1].body,
        "Port 40000 is forwarded to this computer."
    );
}

#[tokio::test]
async fn copy_without_klipper_is_quiet() {
    let b = bench().await;
    let connection = details("CH#1", Some(51820));
    b.state(|s| {
        s.connection_state = connection_state::CONNECTED;
        s.connection = Some(connection);
    })
    .await;
    let notified = b.notifications.wait_for_count(2).await;
    let port = notified
        .iter()
        .find(|n| n.summary == "Port forwarding")
        .unwrap();
    b.notifications.invoke(port.id, "copy-port").await;
    tokio::time::sleep(QUIET).await;
    // Still serving: a later change is still told.
    b.disconnected().await;
    b.connected("CH#2").await;
    b.notifications.wait_for_count(3).await;
    assert_eq!(
        b.t.proxy.session_state().await.unwrap(),
        session_state::LOGGED_IN
    );
}

#[tokio::test]
async fn settings_code_is_not_notified() {
    let b = bench().await;
    b.state(|s| s.last_error = (last_error::SETTINGS.into(), "A setting is off.".into()))
        .await;
    b.state(|s| s.last_error = (String::new(), String::new()))
        .await;
    b.assert_no_more(0).await;
}

#[tokio::test]
async fn without_a_notification_server_nothing_breaks() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let t = TestDaemon::new(&fake)
        .config(|c| c.notifications = true)
        .start()
        .await;
    t.daemon
        .state
        .update(|s| {
            s.connection_state = connection_state::CONNECTED;
            s.connection = Some(details("CH#1", Some(1234)));
        })
        .await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
}

#[tokio::test]
async fn a_hung_klipper_does_not_stop_the_notices() {
    let bus = PrivateBus::start().unwrap();
    let klipper = FakeKlipper::start_hanging(&bus).await;
    let b = bench_on(bus).await;
    let connection = details("CH#1", Some(51820));
    b.state(|s| {
        s.connection_state = connection_state::CONNECTED;
        s.connection = Some(connection);
    })
    .await;
    let notified = b.notifications.wait_for_count(2).await;
    let port = notified
        .iter()
        .find(|n| n.summary == "Port forwarding")
        .unwrap();
    b.notifications.invoke(port.id, "copy-port").await;
    wait_for("Klipper has the call", async || {
        klipper.copied() == ["51820"]
    })
    .await;
    // Klipper never answers; the next failure is still told.
    b.state(|s| s.last_error = (last_error::NO_SERVER.into(), "Still told.".into()))
        .await;
    let notified = b.notifications.wait_for_count(3).await;
    assert_eq!(notified[2].body, "Still told.");
}

#[tokio::test]
async fn after_a_lag_the_notices_follow_the_current_state() {
    let b = bench().await;
    // Far more changes than the channel keeps, then a last one.
    for round in 0..200 {
        b.state(|s| s.account_name = format!("account {round}"))
            .await;
    }
    b.connected("CH#9").await;
    let notified = b.notifications.wait_for_count(1).await;
    assert_eq!(notified[0].body, "Connected to CH#9.");
    b.assert_no_more(1).await;
}

fn settings(change: impl FnOnce(&mut Settings)) -> Arc<Settings> {
    let mut settings = Settings::default();
    change(&mut settings);
    Arc::new(settings)
}

#[tokio::test]
async fn notifications_setting_silences_status() {
    let b = bench().await;
    b.state(|s| s.settings = settings(|s| s.notifications = false))
        .await;
    // Connected, lost and an error: nothing.
    b.connected("CH#1").await;
    b.state(|s| {
        s.connection_state = connection_state::RECONNECTING;
        s.last_error = (last_error::TUNNEL_LOST.into(), "gone".into());
    })
    .await;
    b.state(|s| s.last_error = (last_error::NO_SERVER.into(), "No server.".into()))
        .await;
    b.assert_no_more(0).await;
    // The port is a setting of its own: still told.
    let connection = details("CH#1", Some(51820));
    b.state(|s| {
        s.connection_state = connection_state::CONNECTED;
        s.connection = Some(connection);
    })
    .await;
    let notified = b.notifications.wait_for_count(1).await;
    assert_eq!(notified[0].summary, "Port forwarding");
    // The kill switch is a warning: told with the setting off.
    b.state(|s| {
        s.settings = settings(|s| {
            s.notifications = false;
            s.kill_switch = KillSwitchMode::Advanced;
        });
        s.kill_switch_active = true;
        s.connection_state = connection_state::DISCONNECTED;
        s.connection = None;
    })
    .await;
    let notified = b.notifications.wait_for_count(2).await;
    assert_eq!(notified[1].summary, "Advanced kill switch activated");
    // On again: told.
    b.state(|s| s.settings = settings(|_| {})).await;
    b.connected("CH#2").await;
    let notified = b.notifications.wait_for_count(3).await;
    assert_eq!(notified[2].body, "Connected to CH#2.");
}

#[tokio::test]
async fn port_notifications_setting() {
    let b = bench().await;
    b.state(|s| s.settings = settings(|s| s.port_notifications = false))
        .await;
    let connection = details("CH#1", Some(51820));
    b.state(|s| {
        s.connection_state = connection_state::CONNECTED;
        s.connection = Some(connection);
    })
    .await;
    // Only the status notice: the port stays quiet.
    let notified = b.notifications.wait_for_count(1).await;
    assert_eq!(notified[0].summary, "Protected");
    b.assert_no_more(1).await;
}

#[tokio::test]
async fn body_markup_is_escaped() {
    let b = bench().await;
    b.state(|s| s.last_error = (last_error::API.into(), "a & <b>".into()))
        .await;
    let notified = b.notifications.wait_for_count(1).await;
    assert_eq!(notified[0].body, "a &amp; &lt;b&gt;");
    // The name of a Wi-Fi network too.
    b.state(|s| {
        s.wifi = Some(velia_daemon::WifiShown {
            ssid: "a & <b>".into(),
            secure: false,
        });
    })
    .await;
    let notified = b.notifications.wait_for_count(2).await;
    assert_eq!(
        notified[1].body,
        "\"a &amp; &lt;b&gt;\" is an open network. Connect to VPN to protect your traffic."
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn kill_switch_notice_not_at_start() {
    // An advanced kill switch that blocks from the start of the daemon.
    let fake = FakeProton::start(FakeConfig::default()).await;
    let bus = PrivateBus::start().unwrap();
    let notifications = FakeNotifications::start(&bus).await;
    let t = TestDaemon::new(&fake)
        .bus(bus)
        .settings_file("kill_switch = \"advanced\"\n")
        .config(|c| c.notifications = true)
        .start()
        .await;
    wait_for("the block at start", async || {
        t.proxy.kill_switch_active().await.unwrap()
            && t.proxy.helper_state().await.unwrap() == velia_dbus::helper_state::READY
    })
    .await;
    tokio::time::sleep(QUIET).await;
    assert!(notifications.notified().is_empty());
    // A pass seen while it runs: a connection that ends under the block.
    t.daemon
        .state
        .update(|s| {
            s.session_state = session_state::LOGGED_IN;
            s.connection_state = connection_state::CONNECTED;
            s.connection = Some(details("CH#1", None));
        })
        .await;
    notifications.wait_for_count(1).await;
    t.daemon
        .state
        .update(|s| {
            s.connection_state = connection_state::DISCONNECTED;
            s.connection = None;
        })
        .await;
    let notified = notifications.wait_for_count(2).await;
    assert_eq!(notified[1].summary, "Advanced kill switch activated");
}

#[tokio::test]
async fn open_wifi_notice_with_connect_action() {
    // With the app open: the warning is told in any case.
    let bus = PrivateBus::start().unwrap();
    let _app = FakeApp::start(&bus).await;
    let b = bench_on(bus).await;
    b.state(|s| {
        s.wifi = Some(velia_daemon::WifiShown {
            ssid: "Cafe-Zq9".into(),
            secure: false,
        });
    })
    .await;
    let notified = b.notifications.wait_for_count(1).await;
    let n = &notified[0];
    assert_eq!(n.summary, "Unsecured Wi-Fi");
    assert_eq!(
        n.body,
        "\"Cafe-Zq9\" is an open network. Connect to VPN to protect your traffic."
    );
    assert_eq!(n.actions, ["connect", "Connect"]);
    assert_eq!(n.app_icon, "io.github.paol0b.Velia");
    // A secure network, or a connected tunnel: nothing.
    b.state(|s| {
        s.wifi = Some(velia_daemon::WifiShown {
            ssid: "Casa".into(),
            secure: true,
        });
    })
    .await;
    b.connected("CH#1").await;
    b.state(|s| {
        s.wifi = Some(velia_daemon::WifiShown {
            ssid: "Hotel".into(),
            secure: false,
        });
    })
    .await;
    b.assert_no_more(1).await;
}
