//! The desktop services the tray, the notifications and the launcher of
//! the daemon talk to, as fakes on a private bus: the StatusNotifierWatcher
//! of Plasma, a notification server, Klipper, the user service manager of
//! systemd and the `App1` of the graphical app.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use velia_core::{APP_BUS_NAME, APP_OBJECT_PATH};
use velia_testkit::PrivateBus;
use zbus::OwnedObjectPath;
use zbus::OwnedVariant;

use super::wait_for;

pub const WATCHER: &str = "org.kde.StatusNotifierWatcher";
pub const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
pub const KLIPPER: &str = "org.kde.klipper";
pub const SYSTEMD: &str = "org.freedesktop.systemd1";

/// The name the daemon's tray icon takes.
pub fn item_name() -> String {
    format!("org.kde.StatusNotifierItem-{}-1", std::process::id())
}

/// Whether `name` has an owner on the bus of `conn`.
pub async fn has_owner(conn: &zbus::Connection, name: &str) -> bool {
    let dbus = zbus::fdo::DBusProxy::new(conn).await.expect("DBus proxy");
    let name = zbus::names::BusName::try_from(name).expect("bus name");
    dbus.name_has_owner(name).await.expect("NameHasOwner")
}

/// Waits until `name` has (or has not) an owner.
pub async fn wait_for_owner(conn: &zbus::Connection, name: &str, owned: bool) {
    wait_for(&format!("{name} owned: {owned}"), async || {
        has_owner(conn, name).await == owned
    })
    .await;
}

// ---------------------------------------------------------------------------

#[derive(Default)]
struct WatcherRecord {
    registered: Vec<String>,
}

struct WatcherService(Arc<Mutex<WatcherRecord>>);

#[zbus::interface(name = "org.kde.StatusNotifierWatcher")]
impl WatcherService {
    fn register_status_notifier_item(&self, service: String) {
        self.0.lock().unwrap().registered.push(service);
    }
}

/// `org.kde.StatusNotifierWatcher`: records what is registered with it.
pub struct FakeWatcher {
    conn: zbus::Connection,
    record: Arc<Mutex<WatcherRecord>>,
}

impl FakeWatcher {
    pub async fn start(bus: &PrivateBus) -> Self {
        let conn = bus.connect().await.expect("watcher connection");
        let record = Arc::new(Mutex::default());
        conn.object_server()
            .at("/StatusNotifierWatcher", WatcherService(record.clone()))
            .await
            .unwrap();
        conn.request_name(WATCHER).await.unwrap();
        Self { conn, record }
    }

    pub fn registered(&self) -> Vec<String> {
        self.record.lock().unwrap().registered.clone()
    }

    /// The watcher goes away, as when Plasma restarts.
    pub async fn stop(self) {
        self.conn.release_name(WATCHER).await.unwrap();
        self.conn.close().await.unwrap();
    }
}

// ---------------------------------------------------------------------------

/// One call of `Notify`.
#[derive(Debug, Clone, PartialEq)]
pub struct Notified {
    pub app_name: String,
    pub replaces_id: u32,
    pub app_icon: String,
    pub summary: String,
    pub body: String,
    pub actions: Vec<String>,
    pub desktop_entry: Option<String>,
    pub id: u32,
}

#[derive(Default)]
struct NotificationsRecord {
    notified: Vec<Notified>,
    next_id: u32,
}

struct NotificationsService(Arc<Mutex<NotificationsRecord>>);

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl NotificationsService {
    #[expect(clippy::too_many_arguments, reason = "the signature of Notify")]
    fn notify(
        &self,
        app_name: String,
        replaces_id: u32,
        app_icon: String,
        summary: String,
        body: String,
        actions: Vec<String>,
        hints: HashMap<String, OwnedVariant>,
        _expire_timeout: i32,
    ) -> u32 {
        let mut record = self.0.lock().unwrap();
        let id = if replaces_id == 0 {
            record.next_id += 1;
            record.next_id
        } else {
            replaces_id
        };
        let desktop_entry = hints
            .get("desktop-entry")
            .and_then(|hint| String::try_from(hint.clone()).ok());
        record.notified.push(Notified {
            app_name,
            replaces_id,
            app_icon,
            summary,
            body,
            actions,
            desktop_entry,
            id,
        });
        id
    }

    fn get_capabilities(&self) -> Vec<String> {
        vec!["actions".to_string(), "body".to_string()]
    }
}

/// `org.freedesktop.Notifications`: records every notification.
pub struct FakeNotifications {
    conn: zbus::Connection,
    record: Arc<Mutex<NotificationsRecord>>,
}

impl FakeNotifications {
    pub async fn start(bus: &PrivateBus) -> Self {
        let conn = bus.connect().await.expect("notifications connection");
        let record = Arc::new(Mutex::default());
        conn.object_server()
            .at(
                "/org/freedesktop/Notifications",
                NotificationsService(record.clone()),
            )
            .await
            .unwrap();
        conn.request_name(NOTIFICATIONS).await.unwrap();
        Self { conn, record }
    }

    pub fn notified(&self) -> Vec<Notified> {
        self.record.lock().unwrap().notified.clone()
    }

    /// Waits for `count` notifications in all.
    pub async fn wait_for_count(&self, count: usize) -> Vec<Notified> {
        wait_for(&format!("{count} notifications"), async || {
            self.notified().len() >= count
        })
        .await;
        self.notified()
    }

    /// The user clicks the action `key` of notification `id`.
    pub async fn invoke(&self, id: u32, key: &str) {
        self.conn
            .emit_signal(
                None::<&str>,
                "/org/freedesktop/Notifications",
                NOTIFICATIONS,
                "ActionInvoked",
                &(id, key),
            )
            .await
            .unwrap();
    }
}

// ---------------------------------------------------------------------------

struct KlipperService {
    copied: Arc<Mutex<Vec<String>>>,
    /// Takes the call and never answers.
    hang: bool,
}

#[zbus::interface(name = "org.kde.klipper.klipper")]
impl KlipperService {
    #[zbus(name = "setClipboardContents")]
    async fn set_clipboard_contents(&self, text: String) {
        self.copied.lock().unwrap().push(text);
        if self.hang {
            std::future::pending::<()>().await;
        }
    }
}

/// `org.kde.klipper`: records what is copied.
pub struct FakeKlipper {
    _conn: zbus::Connection,
    copied: Arc<Mutex<Vec<String>>>,
}

impl FakeKlipper {
    pub async fn start(bus: &PrivateBus) -> Self {
        Self::start_with(bus, false).await
    }

    /// A Klipper that takes every call and never answers.
    pub async fn start_hanging(bus: &PrivateBus) -> Self {
        Self::start_with(bus, true).await
    }

    async fn start_with(bus: &PrivateBus, hang: bool) -> Self {
        let conn = bus.connect().await.expect("klipper connection");
        let copied = Arc::new(Mutex::default());
        conn.object_server()
            .at(
                "/klipper",
                KlipperService {
                    copied: copied.clone(),
                    hang,
                },
            )
            .await
            .unwrap();
        conn.request_name(KLIPPER).await.unwrap();
        Self {
            _conn: conn,
            copied,
        }
    }

    pub fn copied(&self) -> Vec<String> {
        self.copied.lock().unwrap().clone()
    }
}

// ---------------------------------------------------------------------------

/// One unit the fake manager was asked to start.
#[derive(Debug, Clone)]
pub struct Started {
    pub name: String,
    pub properties: HashMap<String, OwnedVariant>,
}

impl Started {
    pub fn string(&self, name: &str) -> String {
        String::try_from(self.properties[name].clone()).unwrap()
    }

    /// `(program, argv, flags)` of the only `ExecStartEx` entry.
    pub fn exec_start_ex(&self) -> Vec<(String, Vec<String>, Vec<String>)> {
        <Vec<(String, Vec<String>, Vec<String>)>>::try_from(self.properties["ExecStartEx"].clone())
            .unwrap()
    }
}

struct SystemdService {
    environment: Vec<String>,
    started: Arc<Mutex<Vec<Started>>>,
}

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl SystemdService {
    fn start_transient_unit(
        &self,
        name: String,
        _mode: String,
        properties: Vec<(String, OwnedVariant)>,
        _aux: Vec<(String, Vec<(String, OwnedVariant)>)>,
    ) -> OwnedObjectPath {
        self.started.lock().unwrap().push(Started {
            name,
            properties: properties.into_iter().collect(),
        });
        OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1").unwrap()
    }

    fn subscribe(&self) {}

    fn unsubscribe(&self) {}

    #[zbus(property)]
    fn environment(&self) -> Vec<String> {
        self.environment.clone()
    }
}

/// The user service manager of systemd, with a graphical session.
pub struct FakeSystemd {
    _conn: zbus::Connection,
    started: Arc<Mutex<Vec<Started>>>,
}

impl FakeSystemd {
    pub async fn start(bus: &PrivateBus) -> Self {
        let conn = bus.connect().await.expect("systemd connection");
        let started = Arc::new(Mutex::default());
        conn.object_server()
            .at(
                "/org/freedesktop/systemd1",
                SystemdService {
                    environment: vec!["WAYLAND_DISPLAY=wayland-0".to_string()],
                    started: started.clone(),
                },
            )
            .await
            .unwrap();
        conn.request_name(SYSTEMD).await.unwrap();
        Self {
            _conn: conn,
            started,
        }
    }

    pub fn started(&self) -> Vec<Started> {
        self.started.lock().unwrap().clone()
    }

    pub async fn wait_for_count(&self, count: usize) -> Vec<Started> {
        wait_for(&format!("{count} units started"), async || {
            self.started().len() >= count
        })
        .await;
        self.started()
    }
}

// ---------------------------------------------------------------------------

#[derive(Default)]
struct AppRecord {
    activated: Vec<String>,
    quits: usize,
}

struct AppService {
    record: Arc<Mutex<AppRecord>>,
    /// Takes `Activate` and `Quit` and never answers.
    hang: bool,
}

#[zbus::interface(name = "io.github.paol0b.Velia.App1")]
impl AppService {
    async fn activate(&self, mode: String) -> zbus::fdo::Result<()> {
        if mode != velia_dbus::app::mode::MAIN && mode != velia_dbus::app::mode::COMPACT {
            return Err(zbus::fdo::Error::InvalidArgs(format!("mode {mode:?}")));
        }
        self.record.lock().unwrap().activated.push(mode);
        if self.hang {
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    async fn quit(&self) {
        self.record.lock().unwrap().quits += 1;
        if self.hang {
            std::future::pending::<()>().await;
        }
    }
}

/// The graphical app: `io.github.paol0b.Velia` serving `App1`.
pub struct FakeApp {
    pub conn: zbus::Connection,
    record: Arc<Mutex<AppRecord>>,
}

impl FakeApp {
    pub async fn start(bus: &PrivateBus) -> Self {
        Self::start_with(bus, false).await
    }

    /// An app that takes every call and never answers.
    pub async fn start_hanging(bus: &PrivateBus) -> Self {
        Self::start_with(bus, true).await
    }

    async fn start_with(bus: &PrivateBus, hang: bool) -> Self {
        let conn = bus.connect().await.expect("app connection");
        let record = Arc::new(Mutex::default());
        conn.object_server()
            .at(
                APP_OBJECT_PATH,
                AppService {
                    record: record.clone(),
                    hang,
                },
            )
            .await
            .unwrap();
        conn.request_name(APP_BUS_NAME).await.unwrap();
        Self { conn, record }
    }

    /// The app ends: the name has no owner.
    pub async fn stop(self) {
        self.conn.release_name(APP_BUS_NAME).await.unwrap();
        self.conn.close().await.unwrap();
    }

    pub fn activated(&self) -> Vec<String> {
        self.record.lock().unwrap().activated.clone()
    }

    pub fn quits(&self) -> usize {
        self.record.lock().unwrap().quits
    }

    pub async fn wait_for_activation(&self, mode: &str) {
        wait_for(&format!("Activate({mode:?})"), async || {
            self.activated().iter().any(|m| m == mode)
        })
        .await;
    }
}

/// A short wait to show that something does not happen.
pub const QUIET: std::time::Duration = std::time::Duration::from_millis(300);
