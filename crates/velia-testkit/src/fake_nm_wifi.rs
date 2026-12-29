//! A fake NetworkManager on a private bus with only what the Wi-Fi code
//! reads ([`FakeNmWifi`]): `PrimaryConnection`, an active
//! connection's `Type` and `Devices`, a Wi-Fi device's `ActiveAccessPoint`
//! and an access point's `Ssid`, `Flags`, `WpaFlags` and `RsnFlags`, each
//! with its `PropertiesChanged`. Never the host's NetworkManager.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use zbus::object_server::{Interface, SignalEmitter};
use zbus::{OwnedObjectPath, Variant};

const SERVICE: &str = "org.freedesktop.NetworkManager";
const ROOT: &str = "/org/freedesktop/NetworkManager";
const WIFI_CONNECTION: &str = "/org/freedesktop/NetworkManager/ActiveConnection/1";
const WIRED_CONNECTION: &str = "/org/freedesktop/NetworkManager/ActiveConnection/2";
const WIFI_DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/1";
const WIRED_DEVICE: &str = "/org/freedesktop/NetworkManager/Devices/2";

fn path(text: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(text).expect("a valid object path")
}

fn none() -> OwnedObjectPath {
    path("/")
}

/// What the objects show.
struct Shown {
    primary: OwnedObjectPath,
    access_point: OwnedObjectPath,
}

struct Root(Arc<Mutex<Shown>>);

#[zbus::interface(name = "org.freedesktop.NetworkManager")]
impl Root {
    #[zbus(property)]
    fn primary_connection(&self) -> OwnedObjectPath {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .primary
            .clone()
    }
}

struct Active {
    kind: &'static str,
    device: &'static str,
}

#[zbus::interface(name = "org.freedesktop.NetworkManager.Connection.Active")]
impl Active {
    #[zbus(property, name = "Type")]
    fn kind(&self) -> String {
        self.kind.to_string()
    }

    #[zbus(property)]
    fn devices(&self) -> Vec<OwnedObjectPath> {
        vec![path(self.device)]
    }
}

struct Wireless(Arc<Mutex<Shown>>);

#[zbus::interface(name = "org.freedesktop.NetworkManager.Device.Wireless")]
impl Wireless {
    #[zbus(property)]
    fn active_access_point(&self) -> OwnedObjectPath {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .access_point
            .clone()
    }
}

struct AccessPoint {
    ssid: Vec<u8>,
    secure: bool,
}

#[zbus::interface(name = "org.freedesktop.NetworkManager.AccessPoint")]
impl AccessPoint {
    #[zbus(property)]
    fn ssid(&self) -> Vec<u8> {
        self.ssid.clone()
    }

    /// `PRIVACY` for a network with a key.
    #[zbus(property)]
    fn flags(&self) -> u32 {
        u32::from(self.secure)
    }

    #[zbus(property)]
    fn wpa_flags(&self) -> u32 {
        0
    }

    /// `KEY_MGMT_PSK` for a network with a key.
    #[zbus(property)]
    fn rsn_flags(&self) -> u32 {
        if self.secure { 0x100 } else { 0 }
    }
}

/// A served fake NetworkManager: no primary connection until a test sets
/// one. It owns `org.freedesktop.NetworkManager` on its connection.
pub struct FakeNmWifi {
    conn: zbus::Connection,
    shown: Arc<Mutex<Shown>>,
    access_points: Mutex<u32>,
}

impl FakeNmWifi {
    /// Serves the objects on `conn`, a connection to a private bus, then
    /// takes the name.
    pub async fn serve(conn: &zbus::Connection) -> zbus::Result<FakeNmWifi> {
        let shown = Arc::new(Mutex::new(Shown {
            primary: none(),
            access_point: none(),
        }));
        let server = conn.object_server();
        server.at(ROOT, Root(Arc::clone(&shown))).await?;
        server
            .at(
                WIFI_CONNECTION,
                Active {
                    kind: "802-11-wireless",
                    device: WIFI_DEVICE,
                },
            )
            .await?;
        server
            .at(
                WIRED_CONNECTION,
                Active {
                    kind: "802-3-ethernet",
                    device: WIRED_DEVICE,
                },
            )
            .await?;
        server.at(WIFI_DEVICE, Wireless(Arc::clone(&shown))).await?;
        conn.request_name(SERVICE).await?;
        Ok(FakeNmWifi {
            conn: conn.clone(),
            shown,
            access_points: Mutex::new(0),
        })
    }

    /// The primary connection is Wi-Fi, to a new access point of `ssid`.
    pub async fn set_wifi(&self, ssid: &[u8], secure: bool) -> zbus::Result<()> {
        self.set_access_point(ssid, secure).await?;
        self.set_primary(WIFI_CONNECTION).await
    }

    /// The Wi-Fi device moves to a new access point of `ssid`, as when it
    /// roams; the primary connection stays.
    pub async fn set_access_point(&self, ssid: &[u8], secure: bool) -> zbus::Result<()> {
        let number = {
            let mut count = self
                .access_points
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *count += 1;
            *count
        };
        let at = format!("/org/freedesktop/NetworkManager/AccessPoint/{number}");
        self.conn
            .object_server()
            .at(
                at.as_str(),
                AccessPoint {
                    ssid: ssid.to_vec(),
                    secure,
                },
            )
            .await?;
        self.shown
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .access_point = path(&at);
        self.changed(
            WIFI_DEVICE,
            Wireless::name(),
            "ActiveAccessPoint",
            Variant::from(path(&at)),
        )
        .await
    }

    /// The primary connection is wired.
    pub async fn set_wired(&self) -> zbus::Result<()> {
        self.set_primary(WIRED_CONNECTION).await
    }

    /// No primary connection.
    pub async fn set_offline(&self) -> zbus::Result<()> {
        self.set_primary("/").await
    }

    async fn set_primary(&self, to: &str) -> zbus::Result<()> {
        self.shown
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .primary = path(to);
        self.changed(
            ROOT,
            Root::name(),
            "PrimaryConnection",
            Variant::from(path(to)),
        )
        .await
    }

    async fn changed(
        &self,
        at: &str,
        interface: zbus::names::InterfaceName<'static>,
        property: &str,
        value: Variant<'_>,
    ) -> zbus::Result<()> {
        let emitter = SignalEmitter::new(&self.conn, at)?;
        zbus::fdo::Properties::properties_changed(
            &emitter,
            interface,
            HashMap::from([(property, value)]),
            Cow::Borrowed(&[]),
        )
        .await
    }
}
