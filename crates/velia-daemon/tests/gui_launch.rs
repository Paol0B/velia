//! Opening the app from the tray: `App1.Activate` when the app runs, a
//! transient unit of the user service manager when it does not.

mod common;

use std::sync::Arc;

use common::fake_desktop::{FakeApp, FakeSystemd, FakeWatcher, item_name, wait_for_owner};
use common::*;
use velia_daemon::{GuiLauncher, GuiMode, SystemGuiLauncher};
use velia_testkit::{FakeConfig, FakeProton, PrivateBus};
use zbus::proxy::CacheProperties;

#[zbus::proxy(
    interface = "org.kde.StatusNotifierItem",
    default_path = "/StatusNotifierItem"
)]
trait Item {
    fn activate(&self, x: i32, y: i32) -> zbus::Result<()>;

    fn secondary_activate(&self, x: i32, y: i32) -> zbus::Result<()>;
}

struct Bench {
    item: ItemProxy<'static>,
    gui: Arc<SystemGuiLauncher>,
    systemd: FakeSystemd,
    t: TestDaemon,
    _watcher: FakeWatcher,
    _fake: FakeProton,
}

async fn bench() -> Bench {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let bus = PrivateBus::start().unwrap();
    let watcher = FakeWatcher::start(&bus).await;
    let systemd = FakeSystemd::start(&bus).await;
    let gui = Arc::new(SystemGuiLauncher::new(bus.connect().await.unwrap()));
    let t = TestDaemon::new(&fake)
        .bus(bus)
        .gui(gui.clone())
        .config(|c| {
            c.tray = true;
            c.gui = true;
        })
        .start()
        .await;
    let client = t.bus.connect().await.unwrap();
    wait_for_owner(&client, &item_name(), true).await;
    let item = ItemProxy::builder(&client)
        .destination(item_name())
        .cache_properties(CacheProperties::No)
        .build()
        .await
        .unwrap();
    Bench {
        item,
        gui,
        systemd,
        t,
        _watcher: watcher,
        _fake: fake,
    }
}

fn velia_program() -> String {
    std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("velia")
        .into_os_string()
        .into_string()
        .unwrap()
}

#[tokio::test]
async fn activate_uses_app1_when_running() {
    let b = bench().await;
    let app = FakeApp::start(&b.t.bus).await;
    b.item.activate(0, 0).await.unwrap();
    app.wait_for_activation("compact").await;
    assert!(b.systemd.started().is_empty());
    assert!(b.gui.is_running().await);
}

#[tokio::test]
async fn activate_starts_a_transient_unit() {
    let b = bench().await;
    assert!(!b.gui.is_running().await);
    b.item.activate(0, 0).await.unwrap();
    let started = b.systemd.wait_for_count(1).await;
    let unit = &started[0];
    let name = &unit.name;
    let random = name
        .strip_prefix("app-io.github.paol0b.Velia@")
        .and_then(|rest| rest.strip_suffix(".service"))
        .unwrap_or_else(|| panic!("{name}"));
    assert!(
        random.len() == 16
            && random
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "{name}"
    );
    assert_eq!(unit.string("Slice"), "app.slice");
    assert_eq!(unit.string("ExitType"), "cgroup");
    assert_eq!(unit.string("CollectMode"), "inactive-or-failed");
    assert_eq!(unit.string("Type"), "exec");
    let exec = unit.exec_start_ex();
    assert_eq!(exec.len(), 1);
    assert_eq!(exec[0].0, velia_program());
    assert_eq!(exec[0].1, [velia_program(), "--compact".to_string()]);
    assert_eq!(exec[0].2, ["no-env-expand"]);
}

#[tokio::test]
async fn secondary_activate_opens_main() {
    let b = bench().await;
    // Not running: the main window is the program without arguments.
    b.item.secondary_activate(0, 0).await.unwrap();
    let started = b.systemd.wait_for_count(1).await;
    assert_eq!(started[0].exec_start_ex()[0].1, [velia_program()]);
    // Running: App1.Activate("main").
    let app = FakeApp::start(&b.t.bus).await;
    b.item.secondary_activate(0, 0).await.unwrap();
    app.wait_for_activation("main").await;
    assert_eq!(b.systemd.started().len(), 1);
}

#[tokio::test]
async fn the_launcher_follows_the_app() {
    let b = bench().await;
    let app = FakeApp::start(&b.t.bus).await;
    assert!(b.gui.is_running().await);
    b.gui.open(GuiMode::Compact).await.unwrap();
    b.gui.open(GuiMode::Main).await.unwrap();
    assert_eq!(app.activated(), ["compact", "main"]);
    b.gui.quit().await;
    assert_eq!(app.quits(), 1);
    app.stop().await;
    wait_for("the app is gone", async || !b.gui.is_running().await).await;
    // Quit without the app is quiet.
    b.gui.quit().await;
}

#[tokio::test]
async fn without_a_graphical_session_nothing_starts() {
    let bus = PrivateBus::start().unwrap();
    let gui = SystemGuiLauncher::new(bus.connect().await.unwrap());
    // No user service manager on this bus.
    let error = gui.open(GuiMode::Main).await.unwrap_err();
    assert!(error.contains("user service manager"), "{error}");
}

#[tokio::test]
async fn gui_off_launches_nothing() {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let bus = PrivateBus::start().unwrap();
    let watcher = FakeWatcher::start(&bus).await;
    let systemd = FakeSystemd::start(&bus).await;
    let gui = Arc::new(SystemGuiLauncher::new(bus.connect().await.unwrap()));
    let t = TestDaemon::new(&fake)
        .bus(bus)
        .gui(gui)
        .config(|c| c.tray = true)
        .start()
        .await;
    let client = t.bus.connect().await.unwrap();
    wait_for_owner(&client, &item_name(), true).await;
    let item = ItemProxy::builder(&client)
        .destination(item_name())
        .build()
        .await
        .unwrap();
    item.activate(0, 0).await.unwrap();
    tokio::time::sleep(common::fake_desktop::QUIET).await;
    assert!(systemd.started().is_empty());
    drop(watcher);
}

#[tokio::test]
async fn quit_hides_the_icon_even_if_the_app_hangs() {
    let b = bench().await;
    let _app = FakeApp::start_hanging(&b.t.bus).await;
    let client = b.t.bus.connect().await.unwrap();
    let menu = zbus::Proxy::new(&client, item_name(), "/MenuBar", "com.canonical.dbusmenu")
        .await
        .unwrap();
    menu.call_method(
        "Event",
        &(5_i32, "clicked", zbus::Variant::from(0_i32), 0_u32),
    )
    .await
    .unwrap();
    wait_for_owner(&client, &item_name(), false).await;
}

#[tokio::test]
async fn a_hung_app_does_not_leave_an_open_waiting_for_good() {
    let b = bench().await;
    let _app = FakeApp::start_hanging(&b.t.bus).await;
    // The launcher answers within a bounded time, with the error.
    let started = std::time::Instant::now();
    // The app took the call but did not answer: the launcher starts the app
    // as a unit instead.
    b.gui.open(GuiMode::Compact).await.unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(8));
    assert_eq!(b.systemd.started().len(), 1);
}
