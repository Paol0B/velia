//! The program against the fake daemon, on a private bus and a private
//! display: it starts in every state, GTK finds nothing to complain about,
//! and it answers to the daemon.

use std::io::BufRead;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use velia_core::APP_BUS_NAME;
use velia_dbus::app::{App1Proxy, mode};
use velia_testkit::{FakeDaemon, PrivateBus, Scenario};

const WAIT: Duration = Duration::from_secs(20);
/// Long enough for the daemon's answers to be on screen.
const SHOWN: Duration = Duration::from_millis(1500);

/// A child that ends with the test.
struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A private X server and its display; `None` without Xvfb.
fn display() -> Option<(Guard, String)> {
    let mut server = Command::new("Xvfb")
        .args(["-displayfd", "1", "-nolisten", "tcp"])
        .args(["-screen", "0", "1280x1024x24"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = server.stdout.take().expect("piped stdout");
    let server = Guard(server);
    let mut number = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut number)
        .expect("the number of the display");
    Some((server, format!(":{}", number.trim())))
}

fn start(display: &str, bus: &PrivateBus, state: &std::path::Path) -> Guard {
    let child = Command::new(env!("CARGO_BIN_EXE_velia-gtk"))
        .env("DISPLAY", display)
        .env("DBUS_SESSION_BUS_ADDRESS", bus.address())
        .env("XDG_STATE_HOME", state)
        .env("XDG_CONFIG_HOME", state)
        .env("GDK_BACKEND", "x11")
        .env("GSK_RENDERER", "cairo")
        // The names and roles of the widgets are checked, without a bus.
        .env("GTK_A11Y", "test")
        .env("ADW_DISABLE_PORTAL", "1")
        // A warning of GTK or libadwaita is a mistake of the app.
        .env("G_DEBUG", "fatal-criticals")
        .env("LC_ALL", "C.UTF-8")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::null())
        .spawn()
        .expect("velia-gtk starts");
    Guard(child)
}

/// Waits until the app owns its name.
async fn app(conn: &zbus::Connection, child: &mut Guard) -> App1Proxy<'static> {
    let dbus = zbus::fdo::DBusProxy::new(conn).await.unwrap();
    let limit = Instant::now() + WAIT;
    while !dbus
        .name_has_owner(APP_BUS_NAME.try_into().unwrap())
        .await
        .unwrap()
    {
        assert_eq!(child.0.try_wait().unwrap(), None, "the app ended");
        assert!(Instant::now() < limit, "the app never took its name");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    App1Proxy::new(conn).await.unwrap()
}

/// Asks for an action of the menu, as the desktop does.
async fn act(conn: &zbus::Connection, action: &str) {
    conn.call_method(
        Some("io.github.paol0b.Velia.Gtk"),
        "/io/github/paol0b/Velia/Gtk",
        Some("org.gtk.Actions"),
        "Activate",
        &(
            action,
            Vec::<zbus::Variant>::new(),
            std::collections::HashMap::<&str, zbus::Variant>::new(),
        ),
    )
    .await
    .unwrap();
}

async fn called(daemon: &FakeDaemon, method: &str) -> String {
    let limit = Instant::now() + WAIT;
    loop {
        if let Some(call) = daemon.calls().iter().find(|call| call.method == method) {
            return call.args.clone();
        }
        assert!(Instant::now() < limit, "{method} was never called");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn ends_well(child: &mut Guard) {
    let limit = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success(), "{status}");
            return;
        }
        assert!(Instant::now() < limit, "the app did not quit");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_scenario_starts_shows_and_quits() {
    let Some((_server, display)) = display() else {
        eprintln!("skipped: Xvfb is not installed");
        return;
    };
    let runs = Scenario::all().map(|scenario| {
        let display = display.clone();
        tokio::spawn(async move {
            let state = tempfile::tempdir().unwrap();
            let bus = PrivateBus::start().unwrap();
            let conn = bus.connect().await.unwrap();
            let daemon = FakeDaemon::serve(&conn, scenario).await.unwrap();
            let mut child = start(&display, &bus, state.path());
            let app = app(&bus.connect().await.unwrap(), &mut child).await;
            tokio::time::sleep(SHOWN).await;
            assert_eq!(
                child.0.try_wait().unwrap(),
                None,
                "the app ended in {}",
                scenario.name()
            );
            // Every dialog opens in every state that has it.
            for dialog in ["about", "shortcuts", "preferences"] {
                act(&conn, dialog).await;
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            // The lists of the locations are made when they are shown.
            act(&conn, "search").await;
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert_eq!(child.0.try_wait().unwrap(), None, "{}", scenario.name());
            // The tray asks for either window: the app has one.
            app.activate(mode::MAIN).await.unwrap();
            app.activate(mode::COMPACT).await.unwrap();
            app.quit().await.unwrap();
            ends_well(&mut child).await;
            // Only reads: looking changes nothing.
            for call in daemon.calls() {
                assert!(
                    call.method.starts_with("List") || call.method == "NetShieldStats",
                    "{} called {}",
                    scenario.name(),
                    call.method
                );
            }
        })
    });
    for run in runs.collect::<Vec<_>>() {
        run.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_start_shows_the_first_and_ends() {
    let Some((_server, display)) = display() else {
        eprintln!("skipped: Xvfb is not installed");
        return;
    };
    let state = tempfile::tempdir().unwrap();
    let bus = PrivateBus::start().unwrap();
    let mut first = start(&display, &bus, state.path());
    let app = app(&bus.connect().await.unwrap(), &mut first).await;
    let mut second = start(&display, &bus, state.path());
    ends_well(&mut second).await;
    assert_eq!(first.0.try_wait().unwrap(), None);
    app.quit().await.unwrap();
    ends_well(&mut first).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_shortcut_connects_to_the_default_and_disconnects() {
    let Some((_server, display)) = display() else {
        eprintln!("skipped: Xvfb is not installed");
        return;
    };
    let state = tempfile::tempdir().unwrap();
    let bus = PrivateBus::start().unwrap();
    let conn = bus.connect().await.unwrap();
    let scenario = Scenario::from_name("disconnected").unwrap();
    let daemon = FakeDaemon::serve(&conn, scenario).await.unwrap();
    let mut child = start(&display, &bus, state.path());
    let app = app(&bus.connect().await.unwrap(), &mut child).await;
    tokio::time::sleep(SHOWN).await;
    act(&conn, "toggle-connection").await;
    let target = called(&daemon, "Connect").await;
    assert!(target.contains("Default"), "{target}");
    assert!(!target.contains("Switch"), "{target}");
    tokio::time::sleep(SHOWN).await;
    act(&conn, "toggle-connection").await;
    called(&daemon, "Disconnect").await;
    app.quit().await.unwrap();
    ends_well(&mut child).await;
}
