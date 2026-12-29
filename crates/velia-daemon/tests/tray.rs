//! The tray icon (StatusNotifierItem) and its menu (`com.canonical.dbusmenu`)
//! against a fake StatusNotifierWatcher, the fake Proton API and a fake
//! tunnel, all on a private bus.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::fake_desktop::{FakeApp, FakeWatcher, QUIET, has_owner, item_name, wait_for_owner};
use common::fake_tunnel::{FakeTunnel, Knobs};
use common::*;
use futures_util::StreamExt;
use velia_core::TRAY_ICON_PREFIX;
use velia_dbus::{connection_state, last_error, session_state};
use velia_testkit::{FakeConfig, FakeProton, PrivateBus};
use zbus::OwnedObjectPath;
use zbus::proxy::CacheProperties;
use zbus::{OwnedVariant, Variant};

type Layout = (u32, (i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>));
/// A state change, the icon and the tooltip that follow.
type Case = (
    &'static str,
    Box<dyn Fn(&mut velia_daemon::DaemonState)>,
    &'static str,
    String,
);
type ToolTip = (String, Vec<(i32, i32, Vec<u8>)>, String, String);

#[zbus::proxy(
    interface = "org.kde.StatusNotifierItem",
    default_path = "/StatusNotifierItem"
)]
trait Item {
    fn activate(&self, x: i32, y: i32) -> zbus::Result<()>;

    fn secondary_activate(&self, x: i32, y: i32) -> zbus::Result<()>;

    #[zbus(signal)]
    fn new_icon(&self) -> zbus::Result<()>;

    #[zbus(signal)]
    fn new_tool_tip(&self) -> zbus::Result<()>;

    #[zbus(property)]
    fn category(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn title(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn status(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn icon_name(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn tool_tip(&self) -> zbus::Result<ToolTip>;

    #[zbus(property)]
    fn item_is_menu(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn menu(&self) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(interface = "com.canonical.dbusmenu", default_path = "/MenuBar")]
trait Menu {
    fn get_layout(
        &self,
        parent_id: i32,
        recursion_depth: i32,
        property_names: &[&str],
    ) -> zbus::Result<Layout>;

    fn event(
        &self,
        id: i32,
        event_id: &str,
        data: &Variant<'_>,
        timestamp: u32,
    ) -> zbus::Result<()>;

    fn about_to_show(&self, id: i32) -> zbus::Result<bool>;

    #[zbus(signal)]
    fn layout_updated(&self, revision: u32, parent: i32) -> zbus::Result<()>;

    #[zbus(property)]
    fn version(&self) -> zbus::Result<u32>;
}

struct Bench {
    t: TestDaemon,
    client: zbus::Connection,
    item: ItemProxy<'static>,
    menu: MenuProxy<'static>,
}

impl Bench {
    async fn item(t: TestDaemon) -> Self {
        let client = t.bus.connect().await.unwrap();
        wait_for_owner(&client, &item_name(), true).await;
        let item = ItemProxy::builder(&client)
            .destination(item_name())
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .unwrap();
        let menu = MenuProxy::builder(&client)
            .destination(item_name())
            .cache_properties(CacheProperties::No)
            .build()
            .await
            .unwrap();
        Self {
            t,
            client,
            item,
            menu,
        }
    }

    async fn state(&self, change: impl FnOnce(&mut velia_daemon::DaemonState)) {
        self.t.daemon.state.update(change).await;
    }

    async fn wait_for_icon(&self, state: &str) {
        let wanted = format!("{TRAY_ICON_PREFIX}{state}");
        wait_for(&format!("icon {wanted}"), async || {
            self.item.icon_name().await.unwrap() == wanted
        })
        .await;
    }

    async fn tooltip(&self) -> String {
        self.item.tool_tip().await.unwrap().3
    }

    async fn menu_items(&self) -> Vec<(i32, HashMap<String, OwnedVariant>)> {
        let (_, (root, _, children)) = self.menu.get_layout(0, -1, &[]).await.unwrap();
        assert_eq!(root, 0);
        children
            .into_iter()
            .map(|child| {
                let (id, props, grandchildren) =
                    <(i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>)>::try_from(child)
                        .expect("a menu item");
                // Only the recent connections have items of their own.
                assert!(grandchildren.is_empty() || id == 6);
                (id, props)
            })
            .collect()
    }

    /// The `(id, label, enabled)` of the recent connections' submenu.
    async fn recent_items(&self) -> Vec<(i32, String, bool)> {
        let (_, (_, _, children)) = self.menu.get_layout(0, -1, &[]).await.unwrap();
        let submenu = children
            .into_iter()
            .map(|child| {
                <(i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>)>::try_from(child).unwrap()
            })
            .find(|(id, _, _)| *id == 6)
            .expect("the submenu of the recent connections");
        submenu
            .2
            .into_iter()
            .map(|item| {
                let (id, props, below) =
                    <(i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>)>::try_from(item)
                        .unwrap();
                assert!(below.is_empty());
                (
                    id,
                    String::try_from(props["label"].clone()).unwrap(),
                    bool::try_from(props["enabled"].clone()).unwrap(),
                )
            })
            .collect()
    }

    async fn enabled(&self) -> Vec<(i32, bool)> {
        self.menu_items()
            .await
            .into_iter()
            .filter(|(_, props)| !props.contains_key("type"))
            .map(|(id, props)| {
                let enabled = props
                    .get("enabled")
                    .map(|v| bool::try_from(v.clone()).unwrap())
                    .unwrap_or(true);
                (id, enabled)
            })
            .collect()
    }

    async fn click(&self, id: i32) {
        self.menu
            .event(id, "clicked", &Variant::from(0_i32), 0)
            .await
            .unwrap();
    }
}

async fn daemon_on(
    bus: PrivateBus,
    fake: &FakeProton,
    tunnel: Option<&Arc<FakeTunnel>>,
) -> TestDaemon {
    let mut builder = TestDaemon::new(fake).bus(bus).config(|c| c.tray = true);
    if let Some(tunnel) = tunnel {
        builder = builder.tunnel(tunnel.clone());
    }
    builder.start().await
}

fn without_two_factor() -> FakeConfig {
    FakeConfig {
        totp: None,
        ..FakeConfig::default()
    }
}

/// Servers in many countries besides CH#1.
fn many_countries() -> FakeConfig {
    FakeConfig {
        synthetic_servers: 60,
        ..without_two_factor()
    }
}

/// A tray on a bus with a watcher, a daemon that is not logged in.
async fn bench() -> (FakeWatcher, Bench, FakeProton) {
    let fake = FakeProton::start(without_two_factor()).await;
    let bus = PrivateBus::start().unwrap();
    let watcher = FakeWatcher::start(&bus).await;
    let t = daemon_on(bus, &fake, None).await;
    (watcher, Bench::item(t).await, fake)
}

#[tokio::test]
async fn registers_with_the_watcher() {
    let (watcher, b, _fake) = bench().await;
    wait_for("the registration", async || {
        watcher.registered() == [item_name()]
    })
    .await;
    assert_eq!(b.item.category().await.unwrap(), "ApplicationStatus");
    assert_eq!(b.item.id().await.unwrap(), "io.github.paol0b.Velia");
    assert_eq!(b.item.title().await.unwrap(), "Velia");
    assert_eq!(b.item.status().await.unwrap(), "Active");
    assert!(!b.item.item_is_menu().await.unwrap());
    assert_eq!(b.item.menu().await.unwrap().as_str(), "/MenuBar");
    assert_eq!(b.menu.version().await.unwrap(), 3);
}

#[tokio::test]
async fn registers_again_when_the_watcher_restarts() {
    let fake = FakeProton::start(without_two_factor()).await;
    let bus = PrivateBus::start().unwrap();
    let watcher = FakeWatcher::start(&bus).await;
    let t = daemon_on(bus, &fake, None).await;
    let b = Bench::item(t).await;
    wait_for("the first registration", async || {
        watcher.registered() == [item_name()]
    })
    .await;

    watcher.stop().await;
    let restarted = FakeWatcher::start(&b.t.bus).await;
    wait_for("the second registration", async || {
        restarted.registered() == [item_name()]
    })
    .await;
}

#[tokio::test]
async fn no_watcher_no_icon_and_no_error() {
    let fake = FakeProton::start(without_two_factor()).await;
    let bus = PrivateBus::start().unwrap();
    let t = daemon_on(bus, &fake, None).await;
    // The daemon serves as usual and keeps running.
    assert_eq!(t.proxy.version().await.unwrap(), velia_daemon::VERSION);
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        t.proxy.session_state().await.unwrap(),
        session_state::LOGGED_OUT
    );
    // A watcher that appears later gets the icon.
    let watcher = FakeWatcher::start(&t.bus).await;
    wait_for("the registration", async || {
        watcher.registered() == [item_name()]
    })
    .await;
}

#[tokio::test]
async fn look_follows_state() {
    let (_watcher, b, _fake) = bench().await;
    b.wait_for_icon("logged-out").await;
    assert_eq!(b.tooltip().await, "Velia: signed out");
    let tip = b.item.tool_tip().await.unwrap();
    assert_eq!(
        (tip.0.as_str(), tip.1.len(), tip.2.as_str()),
        ("", 0, "Velia")
    );

    let connection = |server: &str| velia_daemon::ConnectionDetails {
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
    let cases: [Case; 8] = [
        (
            "disconnected",
            Box::new(|s| s.session_state = session_state::LOGGED_IN),
            "disconnected",
            "Velia: unprotected".into(),
        ),
        (
            "connected",
            Box::new({
                let connection = connection("CH#1");
                move |s| {
                    s.connection_state = connection_state::CONNECTED;
                    s.connection = Some(connection.clone());
                }
            }),
            "connected",
            "Velia: protected, CH#1".into(),
        ),
        (
            "warning",
            Box::new(|s| s.connection_state = connection_state::RECONNECTING),
            "warning",
            "Velia: reconnecting".into(),
        ),
        (
            "warning",
            Box::new(|s| s.connection_state = connection_state::CONNECTING),
            "warning",
            "Velia: connecting".into(),
        ),
        (
            "warning",
            Box::new(|s| s.connection_state = connection_state::DISCONNECTING),
            "warning",
            "Velia: disconnecting".into(),
        ),
        (
            "error",
            Box::new(|s| {
                s.connection_state = connection_state::DISCONNECTED;
                s.connection = None;
                s.last_error = (last_error::NO_SERVER.into(), "No server here.".into());
            }),
            "error",
            "Velia: unprotected, No server here.".into(),
        ),
        (
            "warning",
            Box::new(|s| {
                s.last_error = (last_error::SETTINGS.into(), "A setting.".into());
                s.kill_switch_active = true;
            }),
            "warning",
            "Velia: kill switch active".into(),
        ),
        (
            "disconnected",
            Box::new(|s| {
                s.last_error = (String::new(), String::new());
                s.kill_switch_active = false;
            }),
            "disconnected",
            "Velia: unprotected".into(),
        ),
    ];
    for (name, change, icon, tip) in cases {
        b.state(|s| change(s)).await;
        b.wait_for_icon(icon).await;
        wait_for(name, async || b.tooltip().await == tip).await;
    }
    // Logged out wins over everything.
    b.state(|s| {
        s.session_state = session_state::LOGGED_OUT;
        s.last_error = (last_error::NO_SERVER.into(), "x".into());
    })
    .await;
    b.wait_for_icon("logged-out").await;
    assert_eq!(b.tooltip().await, "Velia: signed out");
}

#[tokio::test]
async fn new_icon_only_on_change() {
    let (_watcher, b, _fake) = bench().await;
    b.wait_for_icon("logged-out").await;
    let mut icons = b.item.receive_new_icon().await.unwrap();
    let mut tips = b.item.receive_new_tool_tip().await.unwrap();

    // Something the tray does not show.
    b.state(|s| s.account_name = "someone".to_string()).await;
    b.state(|s| s.max_tier = Some(2)).await;
    assert!(
        tokio::time::timeout(QUIET, icons.next()).await.is_err(),
        "NewIcon without a change of look"
    );

    // The same look again, the same tooltip.
    b.state(|s| s.session_state = session_state::RESTORING)
        .await;
    assert!(tokio::time::timeout(QUIET, icons.next()).await.is_err());

    // A change: both signals, once.
    b.state(|s| s.session_state = session_state::LOGGED_IN)
        .await;
    tokio::time::timeout(WAIT, icons.next())
        .await
        .expect("NewIcon")
        .unwrap();
    tokio::time::timeout(WAIT, tips.next())
        .await
        .expect("NewToolTip")
        .unwrap();
    assert!(tokio::time::timeout(QUIET, icons.next()).await.is_err());
    assert!(tokio::time::timeout(QUIET, tips.next()).await.is_err());
    b.wait_for_icon("disconnected").await;
}

#[tokio::test]
async fn menu_layout() {
    let (_watcher, b, _fake) = bench().await;
    let items = b.menu_items().await;
    let ids: Vec<i32> = items.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, [1, 2, 6, 3, 4, 5]);
    let label =
        |props: &HashMap<String, OwnedVariant>| String::try_from(props["label"].clone()).unwrap();
    assert_eq!(label(&items[0].1), "Open Velia");
    assert_eq!(label(&items[1].1), "Connect");
    assert_eq!(label(&items[2].1), "Recent connections");
    assert_eq!(
        String::try_from(items[2].1["children-display"].clone()).unwrap(),
        "submenu"
    );
    assert_eq!(label(&items[3].1), "Disconnect");
    assert_eq!(label(&items[5].1), "Quit");
    assert_eq!(
        String::try_from(items[4].1["type"].clone()).unwrap(),
        "separator"
    );
    assert!(!items[4].1.contains_key("label"));
    for (id, props) in &items {
        if *id != 4 {
            assert!(bool::try_from(props["enabled"].clone()).is_ok(), "{id}");
        }
    }
    // Only the children of the root, one level deep.
    let (_, (root, props, children)) = b.menu.get_layout(0, 1, &["label"]).await.unwrap();
    assert_eq!(root, 0);
    // Only the property asked for.
    assert!(props.is_empty());
    assert_eq!(children.len(), 6);
    let (_, (_, _, labelled)) = b.menu.get_layout(0, 1, &["label"]).await.unwrap();
    let (_, first, _) =
        <(i32, HashMap<String, OwnedVariant>, Vec<OwnedVariant>)>::try_from(labelled[0].clone())
            .unwrap();
    assert_eq!(first.keys().collect::<Vec<_>>(), ["label"]);
    // The root alone, without its children.
    let (_, (_, root_props, alone)) = b.menu.get_layout(0, 0, &[]).await.unwrap();
    assert!(root_props.contains_key("children-display"));
    assert!(alone.is_empty());
    // A leaf has no children.
    let (_, (leaf, _, below)) = b.menu.get_layout(5, -1, &[]).await.unwrap();
    assert_eq!((leaf, below.len()), (5, 0));
    assert!(!b.menu.about_to_show(0).await.unwrap());
}

#[tokio::test]
async fn menu_enabled_follows_state() {
    let (_watcher, b, _fake) = bench().await;
    assert_eq!(
        b.enabled().await,
        [(1, true), (2, false), (6, false), (3, false), (5, true)]
    );
    let mut updates = b.menu.receive_layout_updated().await.unwrap();

    let cases: [(&str, &str, [bool; 3]); 6] = [
        (
            session_state::LOGGED_IN,
            connection_state::DISCONNECTED,
            [true, false, true],
        ),
        (
            session_state::LOGGED_IN,
            connection_state::CONNECTING,
            [false, true, false],
        ),
        (
            session_state::LOGGED_IN,
            connection_state::CONNECTED,
            [false, true, true],
        ),
        (
            session_state::LOGGED_IN,
            connection_state::RECONNECTING,
            [false, true, true],
        ),
        (
            session_state::LOGGED_IN,
            connection_state::DISCONNECTING,
            [false, false, false],
        ),
        (
            session_state::LOGGED_OUT,
            connection_state::DISCONNECTED,
            [false, false, false],
        ),
    ];
    let mut shown = [false, false, false];
    for (session, connection, [connect, disconnect, recent]) in cases {
        b.state(|s| {
            s.session_state = session;
            s.connection_state = connection;
        })
        .await;
        wait_for(&format!("{session} {connection}"), async || {
            b.enabled().await
                == [
                    (1, true),
                    (2, connect),
                    (6, recent),
                    (3, disconnect),
                    (5, true),
                ]
        })
        .await;
        // The clients are told to read the menu again, when it changed and
        // only then.
        if shown != [connect, disconnect, recent] {
            tokio::time::timeout(WAIT, updates.next())
                .await
                .expect("LayoutUpdated")
                .unwrap();
            shown = [connect, disconnect, recent];
        } else {
            assert!(tokio::time::timeout(QUIET, updates.next()).await.is_err());
        }
    }
}

async fn logged_in(fake: &FakeProton, tunnel: &Arc<FakeTunnel>) -> (FakeWatcher, Bench) {
    let bus = PrivateBus::start().unwrap();
    let watcher = FakeWatcher::start(&bus).await;
    let t = daemon_on(bus, fake, Some(tunnel)).await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    (watcher, Bench::item(t).await)
}

#[tokio::test]
async fn menu_connect_connects_fastest() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let (_watcher, b) = logged_in(&fake, &tunnel).await;
    wait_for("Connect enabled", async || {
        b.enabled().await.contains(&(2, true))
    })
    .await;
    b.click(2).await;
    wait_until::<String>(&b.t.proxy, "ConnectionState", |s| {
        s == connection_state::CONNECTED
    })
    .await;
    let connection = b.t.proxy.connection().await.unwrap();
    assert_eq!(string(&connection, "Server"), "CH#1");
    b.wait_for_icon("connected").await;
    assert_eq!(b.tooltip().await, "Velia: protected, CH#1");
}

#[tokio::test]
async fn menu_connect_uses_default() {
    let fake = FakeProton::start(many_countries()).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let (_watcher, b) = logged_in(&fake, &tunnel).await;
    // `DefaultConnection` is a country other than the fastest server's.
    b.t.proxy
        .set_settings(HashMap::from([(
            "DefaultConnection",
            Variant::from(HashMap::from([("Country", Variant::from("SE"))])),
        )]))
        .await
        .unwrap();
    wait_for("Connect enabled", async || {
        b.enabled().await.contains(&(2, true))
    })
    .await;
    b.click(2).await;
    wait_until::<String>(&b.t.proxy, "ConnectionState", |s| {
        s == connection_state::CONNECTED
    })
    .await;
    let connection = b.t.proxy.connection().await.unwrap();
    assert_eq!(string(&connection, "Country"), "SE");
}

#[tokio::test]
async fn menu_disconnect() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let (_watcher, b) = logged_in(&fake, &tunnel).await;
    b.t.proxy.connect(HashMap::new()).await.unwrap();
    wait_until::<String>(&b.t.proxy, "ConnectionState", |s| {
        s == connection_state::CONNECTED
    })
    .await;
    wait_for("Disconnect enabled", async || {
        b.enabled().await.contains(&(3, true))
    })
    .await;
    b.click(3).await;
    wait_until::<String>(&b.t.proxy, "ConnectionState", |s| {
        s == connection_state::DISCONNECTED
    })
    .await;
    b.wait_for_icon("disconnected").await;
}

#[tokio::test]
async fn menu_clicks_that_do_not_apply_change_nothing() {
    let (_watcher, b, _fake) = bench().await;
    // Logged out: Connect and Disconnect are disabled, a click does nothing.
    b.click(2).await;
    b.click(3).await;
    // Unknown items and events other than clicks are ignored.
    b.click(99).await;
    b.menu
        .event(2, "hovered", &Variant::from(0_i32), 0)
        .await
        .unwrap();
    tokio::time::sleep(QUIET).await;
    assert_eq!(
        b.t.proxy.connection_state().await.unwrap(),
        connection_state::DISCONNECTED
    );
}

#[tokio::test]
async fn quit_closes_the_app_and_hides_the_icon() {
    let fake = FakeProton::start(without_two_factor()).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let bus = PrivateBus::start().unwrap();
    let watcher = FakeWatcher::start(&bus).await;
    let app = FakeApp::start(&bus).await;
    let gui_conn = bus.connect().await.unwrap();
    let t = TestDaemon::new(&fake)
        .bus(bus)
        .tunnel(tunnel.clone())
        .gui(Arc::new(velia_daemon::SystemGuiLauncher::new(gui_conn)))
        .config(|c| {
            c.tray = true;
            c.gui = true;
        })
        .start()
        .await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    t.proxy.connect(HashMap::new()).await.unwrap();
    wait_until::<String>(&t.proxy, "ConnectionState", |s| {
        s == connection_state::CONNECTED
    })
    .await;
    let b = Bench::item(t).await;
    wait_for("registered", async || watcher.registered().len() == 1).await;

    let downs = tunnel.downs_started();
    b.click(5).await;
    wait_for("App1.Quit", async || app.quits() == 1).await;
    wait_for_owner(&b.client, &item_name(), false).await;
    assert!(!has_owner(&b.client, &item_name()).await);
    // The VPN does not change.
    tokio::time::sleep(QUIET).await;
    assert_eq!(tunnel.downs_started(), downs);
    assert_eq!(
        b.t.proxy.connection_state().await.unwrap(),
        connection_state::CONNECTED
    );
    // The icon does not come back with the watcher, until the next start.
    watcher.stop().await;
    let again = FakeWatcher::start(&b.t.bus).await;
    tokio::time::sleep(QUIET).await;
    assert!(again.registered().is_empty());
}

fn recent(
    pairs: &[(&str, &str)],
) -> std::collections::BTreeMap<String, velia_core::recents::TargetValue> {
    pairs
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                velia_core::recents::TargetValue::Text(v.to_string()),
            )
        })
        .collect()
}

/// A folder with the names of three countries and, for Italian, their
/// translation.
fn iso_codes(dir: &std::path::Path, italian: bool) -> velia_daemon::IsoCodes {
    let json = dir.join("iso_3166-1.json");
    std::fs::write(
        &json,
        r#"{"3166-1": [
            {"alpha_2": "CH", "name": "Switzerland"},
            {"alpha_2": "DE", "name": "Germany"},
            {"alpha_2": "SE", "name": "Sweden"}
        ]}"#,
    )
    .unwrap();
    let mo = italian.then(|| {
        let mo = dir.join("iso_3166-1.mo");
        std::fs::write(
            &mo,
            mo_bytes(&[("Germany", "Germania"), ("Sweden", "Svezia")]),
        )
        .unwrap();
        mo
    });
    velia_daemon::IsoCodes { json, mo }
}

async fn recents_bench(
    italian: bool,
) -> (
    FakeWatcher,
    Bench,
    FakeProton,
    Arc<FakeTunnel>,
    tempfile::TempDir,
) {
    let fake = FakeProton::start(many_countries()).await;
    let tunnel = FakeTunnel::new(Knobs::default());
    let names = tempfile::TempDir::new().unwrap();
    let iso = iso_codes(names.path(), italian);
    let bus = PrivateBus::start().unwrap();
    let watcher = FakeWatcher::start(&bus).await;
    let t = TestDaemon::new(&fake)
        .bus(bus)
        .tunnel(tunnel.clone())
        .config(|c| {
            c.tray = true;
            c.iso_codes = Some(iso);
        })
        .start()
        .await;
    login(&t.proxy, USERNAME, PASSWORD).await.unwrap();
    wait_for_session_state(&t.proxy, session_state::LOGGED_IN).await;
    (watcher, Bench::item(t).await, fake, tunnel, names)
}

#[tokio::test]
async fn recent_connections_submenu() {
    let (_watcher, b, _fake, _tunnel, _names) = recents_bench(false).await;
    // None yet: an empty submenu, active for a signed in account.
    wait_for("the submenu is active", async || {
        b.enabled().await.contains(&(6, true))
    })
    .await;
    assert!(b.recent_items().await.is_empty());

    // Seven recents: the six most recent, by country name, then the city or
    // the server; a profile by its name.
    let profile = velia_core::profiles::default_profiles().remove(0);
    b.state(|s| {
        let targets = [
            recent(&[("Country", "CH")]),
            recent(&[("Country", "DE"), ("City", "Berlin")]),
            recent(&[("Country", "SE"), ("Server", "SE#7")]),
            recent(&[("Country", "XX")]),
            recent(&[("Server", "NO#3")]),
            recent(&[("Profile", profile.id.as_str())]),
            recent(&[("Country", "FR")]),
        ];
        for target in targets {
            s.recents.record(target);
        }
    })
    .await;
    wait_for("six recent connections", async || {
        b.recent_items().await.len() == 6
    })
    .await;
    let items = b.recent_items().await;
    let labels: Vec<&str> = items.iter().map(|(_, l, _)| l.as_str()).collect();
    assert_eq!(
        labels,
        [
            "FR",
            profile.name.as_str(),
            "NO#3",
            "XX",
            "Sweden, SE#7",
            "Germany, Berlin",
        ]
    );
    let ids: Vec<i32> = items.iter().map(|(id, _, _)| *id).collect();
    assert_eq!(ids, [10, 11, 12, 13, 14, 15]);
    assert!(items.iter().all(|(_, _, enabled)| *enabled));

    // Not while a tunnel comes up or goes down; yes while connected.
    for (connection, active) in [
        (connection_state::CONNECTING, false),
        (connection_state::CONNECTED, true),
        (connection_state::DISCONNECTING, false),
        (connection_state::DISCONNECTED, true),
    ] {
        b.state(|s| s.connection_state = connection).await;
        wait_for(connection, async || {
            b.enabled().await.contains(&(6, active))
                && b.recent_items().await.iter().all(|(_, _, e)| *e == active)
        })
        .await;
    }
}

#[tokio::test]
async fn a_recent_connection_connects_and_switches() {
    let (_watcher, b, _fake, _tunnel, _names) = recents_bench(false).await;
    b.state(|s| {
        s.recents.record(recent(&[("Country", "SE")]));
        s.recents.record(recent(&[("Country", "DE")]));
    })
    .await;
    wait_for("two recent connections", async || {
        b.recent_items().await.len() == 2
    })
    .await;
    // Disconnected: a plain `Connect` to Sweden, the second item.
    assert_eq!(b.recent_items().await[1].1, "Sweden");
    b.click(b.recent_items().await[1].0).await;
    wait_until::<String>(&b.t.proxy, "ConnectionState", |s| {
        s == connection_state::CONNECTED
    })
    .await;
    assert_eq!(
        string(&b.t.proxy.connection().await.unwrap(), "Country"),
        "SE"
    );
    // Connected: Germany with `Switch`, without a disconnection in between.
    // The connection to Sweden is now the most recent.
    let items = b.recent_items().await;
    assert_eq!(items[1].1, "Germany");
    b.click(items[1].0).await;
    wait_for("the switch to Germany", async || {
        b.t.proxy
            .connection()
            .await
            .unwrap()
            .get("Country")
            .is_some_and(|c| String::try_from(c.clone()).unwrap() == "DE")
    })
    .await;
}

#[tokio::test]
async fn recent_connections_are_named_in_the_language_of_the_daemon() {
    let (_watcher, b, _fake, _tunnel, _names) = recents_bench(true).await;
    b.state(|s| {
        s.recents.record(recent(&[("Country", "SE")]));
        s.recents
            .record(recent(&[("Country", "CH"), ("City", "Zurich")]));
    })
    .await;
    wait_for("two recent connections", async || {
        b.recent_items().await.len() == 2
    })
    .await;
    // Germany and Sweden have a translation; Switzerland has none.
    let labels: Vec<String> = b
        .recent_items()
        .await
        .into_iter()
        .map(|(_, l, _)| l)
        .collect();
    assert_eq!(labels, ["Switzerland, Zurich", "Svezia"]);
}
