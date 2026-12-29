//! "Connect and go" websites through the desktop portal, against a
//! fake portal and a fake user service manager on a private bus.

mod common;

use std::collections::HashMap;
use std::time::Duration;

use common::fake_desktop::{FakeSystemd, QUIET};
use common::*;
use velia_core::profiles::ConnectAndGo;
use velia_daemon::{Launcher, SystemLauncher};
use velia_dbus::keys;
use velia_testkit::{FakePortal, PrivateBus};
use zbus::Variant;

fn website(url: &str) -> ConnectAndGo {
    ConnectAndGo::Website(url.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn website_through_the_portal_unchanged() {
    let bus = PrivateBus::start().unwrap();
    let portal = FakePortal::start(&bus).await;
    let systemd = FakeSystemd::start(&bus).await;
    let launcher = SystemLauncher::new(bus.connect().await.unwrap());

    let url = "https://example.org/a%20b?q=%2F";
    launcher.open(&website(url)).await.unwrap();
    let opened = portal.opened();
    assert_eq!(opened.len(), 1);
    // The address as it is, without a parent window.
    assert_eq!(opened[0].uri, url);
    assert_eq!(opened[0].parent_window, "");
    // `xdg-open` is not started as well.
    tokio::time::sleep(QUIET).await;
    assert!(systemd.started().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_http_and_https_reach_the_portal() {
    let bus = PrivateBus::start().unwrap();
    let portal = FakePortal::start(&bus).await;
    let systemd = FakeSystemd::start(&bus).await;
    let launcher = SystemLauncher::new(bus.connect().await.unwrap());

    for url in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://example.org/",
        "https://",
        "https://example.org/a b",
        "https://example.org/\nx",
    ] {
        assert!(launcher.open(&website(url)).await.is_err(), "{url}");
    }
    // Nothing was opened, by the portal or by the fallback.
    tokio::time::sleep(QUIET).await;
    assert!(portal.opened().is_empty());
    assert!(systemd.started().is_empty());
    // Both schemes, in any case, are opened.
    launcher
        .open(&website("HTTP://example.org/"))
        .await
        .unwrap();
    launcher
        .open(&website("https://example.org/"))
        .await
        .unwrap();
    assert_eq!(portal.opened().len(), 2);
}

/// `launcher.open` in a task: the fallback waits for the opener to end,
/// which the fake manager never says.
async fn started_by_the_fallback(bus: &PrivateBus, url: &str) -> Vec<String> {
    let systemd = FakeSystemd::start(bus).await;
    let launcher = SystemLauncher::new(bus.connect().await.unwrap());
    let target = website(url);
    let task = tokio::spawn(async move { launcher.open(&target).await });
    let started = systemd.wait_for_count(1).await;
    task.abort();
    let (program, argv, _) = started[0].exec_start_ex().remove(0);
    assert_eq!(program, "xdg-open");
    argv
}

#[tokio::test(flavor = "multi_thread")]
async fn no_portal_falls_back_to_xdg_open() {
    let bus = PrivateBus::start().unwrap();
    let argv = started_by_the_fallback(&bus, "https://example.org/a%20b?q=%2F").await;
    assert_eq!(argv, ["xdg-open", "https://example.org/a%20b?q=%2F"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_portal_that_fails_falls_back_to_xdg_open() {
    let bus = PrivateBus::start().unwrap();
    let portal = FakePortal::start_failing(&bus).await;
    let argv = started_by_the_fallback(&bus, "https://example.org/").await;
    assert_eq!(argv, ["xdg-open", "https://example.org/"]);
    // The portal was asked first.
    assert_eq!(portal.opened().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_profile_opens_its_website_through_the_portal_once_connected() {
    let fake = velia_testkit::FakeProton::start(velia_testkit::FakeConfig {
        totp: None,
        ..velia_testkit::FakeConfig::default()
    })
    .await;
    let bus = PrivateBus::start().unwrap();
    let portal = FakePortal::start(&bus).await;
    let launcher = std::sync::Arc::new(SystemLauncher::new(bus.connect().await.unwrap()));
    // The tunnel takes a while to come up.
    let tunnel = common::fake_tunnel::FakeTunnel::new(common::fake_tunnel::Knobs {
        up_delay: Duration::from_millis(800),
        ..common::fake_tunnel::Knobs::default()
    });
    let t = TestDaemon::new(&fake)
        .bus(bus)
        .tunnel(tunnel)
        .launcher(launcher)
        .start()
        .await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, velia_dbus::session_state::LOGGED_IN).await;

    let go = HashMap::from([(keys::WEBSITE, Variant::from("https://example.org/go?x=%20"))]);
    let id = t
        .proxy
        .save_profile(HashMap::from([
            (keys::NAME, Variant::from("Go")),
            (
                keys::TARGET,
                Variant::from(HashMap::from([(keys::COUNTRY, Variant::from("CH"))])),
            ),
            (keys::CONNECT_AND_GO, Variant::from(go)),
        ]))
        .await
        .unwrap();
    t.proxy
        .connect(HashMap::from([(keys::PROFILE, Variant::from(id.as_str()))]))
        .await
        .unwrap();
    // While the tunnel comes up, nothing is opened.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        velia_dbus::connection_state::CONNECTING
    );
    assert!(portal.opened().is_empty());
    wait_for("the website", async || !portal.opened().is_empty()).await;
    assert_eq!(
        t.proxy.connection_state().await.unwrap(),
        velia_dbus::connection_state::CONNECTED
    );
    assert_eq!(portal.opened()[0].uri, "https://example.org/go?x=%20");
}
