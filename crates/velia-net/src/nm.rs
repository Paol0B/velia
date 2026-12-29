use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use futures_util::StreamExt;
use zbus::{Connection, ObjectPath, OwnedObjectPath, OwnedVariant, Variant};

use crate::profile::{
    CERTIFICATE_EXPIRES_KEY, CONNECTION_ID_PREFIX, PROTUN_SERVICE, TunnelProfile, WireGuardProfile,
    connection_settings, is_velia_connection,
};
use crate::stealth::{StealthProfile, stealth_settings};
use crate::tunnel::{BoxFuture, NetError, Tunnel, TunnelHandle};

const STATE_ACTIVATED: u32 = 2;
const STATE_DEACTIVATED: u32 = 4;
const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(30);
const DEACTIVATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait for the reply to any D-Bus call, so that a NetworkManager
/// that hangs gives `NetError::Timeout` instead of a wait without end.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(25);

/// `AddConnection2` flags: `IN_MEMORY` and `BLOCK_AUTOCONNECT`.
const ADD_IN_MEMORY_BLOCK_AUTOCONNECT: u32 = 0x2 | 0x20;
/// `Update2` flags: `IN_MEMORY_ONLY`, `VOLATILE`, `NO_REAPPLY`. The profile
/// of a WireGuard tunnel is volatile.
const UPDATE_WIREGUARD: u32 = 0x8 | 0x10 | 0x40;
/// `Update2` flags: `IN_MEMORY_ONLY`, `NO_REAPPLY`.
const UPDATE_STEALTH: u32 = 0x8 | 0x40;
/// The error of `GetDeviceByIpIface` when no device has that name.
const UNKNOWN_DEVICE: &str = "org.freedesktop.NetworkManager.UnknownDevice";

/// `Settings.Connection.Flags`: the profile is not on disk.
const CONNECTION_UNSAVED: u32 = 0x1;

type SettingsDict = HashMap<String, HashMap<String, OwnedVariant>>;

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
pub(crate) trait NetworkManager {
    fn add_and_activate_connection2(
        &self,
        connection: &SettingsDict,
        device: &ObjectPath<'_>,
        specific_object: &ObjectPath<'_>,
        options: HashMap<&str, Variant<'_>>,
    ) -> zbus::Result<(
        OwnedObjectPath,
        OwnedObjectPath,
        HashMap<String, OwnedVariant>,
    )>;

    fn activate_connection(
        &self,
        connection: &ObjectPath<'_>,
        device: &ObjectPath<'_>,
        specific_object: &ObjectPath<'_>,
    ) -> zbus::Result<OwnedObjectPath>;

    fn deactivate_connection(&self, active_connection: &ObjectPath<'_>) -> zbus::Result<()>;

    fn get_device_by_ip_iface(&self, iface: &str) -> zbus::Result<OwnedObjectPath>;

    #[zbus(property)]
    fn active_connections(&self) -> zbus::Result<Vec<OwnedObjectPath>>;

    #[zbus(property)]
    fn version(&self) -> zbus::Result<String>;

    /// The active connection of the default route; `/` without one
    /// (for the Wi-Fi network).
    #[zbus(property)]
    fn primary_connection(&self) -> zbus::Result<OwnedObjectPath>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Settings",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager/Settings"
)]
trait NmSettings {
    fn add_connection2(
        &self,
        settings: &SettingsDict,
        flags: u32,
        args: HashMap<&str, Variant<'_>>,
    ) -> zbus::Result<(OwnedObjectPath, HashMap<String, OwnedVariant>)>;

    fn list_connections(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Settings.Connection",
    default_service = "org.freedesktop.NetworkManager"
)]
trait NmSettingsConnection {
    fn delete(&self) -> zbus::Result<()>;
    fn get_settings(&self) -> zbus::Result<SettingsDict>;
    fn update2(
        &self,
        settings: &SettingsDict,
        flags: u32,
        args: HashMap<&str, Variant<'_>>,
    ) -> zbus::Result<HashMap<String, OwnedVariant>>;

    #[zbus(property)]
    fn flags(&self) -> zbus::Result<u32>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Connection.Active",
    default_service = "org.freedesktop.NetworkManager"
)]
pub(crate) trait NmActiveConnection {
    #[zbus(property)]
    fn state(&self) -> zbus::Result<u32>;
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;
    #[zbus(property, name = "Type")]
    fn conn_type(&self) -> zbus::Result<String>;
    #[zbus(property)]
    fn connection(&self) -> zbus::Result<OwnedObjectPath>;
    /// The devices the connection uses (for the Wi-Fi network).
    #[zbus(property)]
    fn devices(&self) -> zbus::Result<Vec<OwnedObjectPath>>;

    #[zbus(signal, name = "StateChanged")]
    fn state_changed_signal(&self, state: u32, reason: u32) -> zbus::Result<()>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Device",
    default_service = "org.freedesktop.NetworkManager"
)]
trait NmDevice {
    /// Deletes a software device (NetworkManager's own check).
    fn delete(&self) -> zbus::Result<()>;
    #[zbus(property)]
    fn active_connection(&self) -> zbus::Result<OwnedObjectPath>;
}

/// A Wi-Fi device.
#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Device.Wireless",
    default_service = "org.freedesktop.NetworkManager"
)]
pub(crate) trait NmWireless {
    /// `/` while the device is not associated.
    #[zbus(property)]
    fn active_access_point(&self) -> zbus::Result<OwnedObjectPath>;
}

/// A Wi-Fi access point.
#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.AccessPoint",
    default_service = "org.freedesktop.NetworkManager"
)]
pub(crate) trait NmAccessPoint {
    #[zbus(property)]
    fn ssid(&self) -> zbus::Result<Vec<u8>>;
    /// `NM80211ApFlags`: bit 0 `PRIVACY`.
    #[zbus(property)]
    fn flags(&self) -> zbus::Result<u32>;
    /// `NM80211ApSecurityFlags` of WPA.
    #[zbus(property)]
    fn wpa_flags(&self) -> zbus::Result<u32>;
    /// `NM80211ApSecurityFlags` of RSN (WPA2, WPA3).
    #[zbus(property)]
    fn rsn_flags(&self) -> zbus::Result<u32>;
}

// In zbus 6 every error reply named `org.freedesktop.DBus.Error.*` arrives
// as `Error::FDO`; only the names of NetworkManager itself arrive as
// `Error::MethodError`.

/// The name of an error reply that is not an `org.freedesktop.DBus.Error.*`.
fn method_error_name(e: &zbus::Error) -> Option<&str> {
    match e {
        zbus::Error::MethodError(name, _, _) => Some(name.as_str()),
        _ => None,
    }
}

/// The object or the active connection is gone.
fn is_gone(e: &zbus::Error) -> bool {
    match e {
        zbus::Error::FDO(f) => matches!(
            **f,
            zbus::fdo::Error::UnknownObject(_)
                | zbus::fdo::Error::UnknownMethod(_)
                | zbus::fdo::Error::UnknownInterface(_)
                | zbus::fdo::Error::UnknownProperty(_)
                | zbus::fdo::Error::InvalidArgs(_)
        ),
        _ => method_error_name(e) == Some("org.freedesktop.NetworkManager.ConnectionNotActive"),
    }
}

/// `velia.certificate-expires` in `user.data` of a connection's settings.
fn certificate_expires(settings: &SettingsDict) -> Option<u64> {
    let data = settings.get("user")?.get("data")?.try_clone().ok()?;
    HashMap::<String, String>::try_from(data)
        .ok()?
        .get(CERTIFICATE_EXPIRES_KEY)?
        .parse()
        .ok()
}

fn setting_string(settings: &SettingsDict, section: &str, key: &str) -> Option<String> {
    let value = settings.get(section)?.get(key)?.try_clone().ok()?;
    String::try_from(value).ok()
}

/// Id, type, interface and VPN service of a connection's settings.
type Identity = (String, String, Option<String>, Option<String>);

/// The identity of a profile restricted to `owner` alone; `None` for any
/// other, which is not Velia's to adopt, update or remove.
fn identity(settings: &SettingsDict, owner: &str) -> Option<Identity> {
    if !owned_by(settings, owner) {
        return None;
    }
    Some((
        setting_string(settings, "connection", "id")?,
        setting_string(settings, "connection", "type")?,
        setting_string(settings, "connection", "interface-name"),
        setting_string(settings, "vpn", "service-type"),
    ))
}

/// Whether `connection.permissions` names `owner` alone, as Velia writes it
/// (`user:<owner>`; NetworkManager may add the empty reserved field). A
/// profile for every user, or another user's, is not the daemon's: another
/// principal could have made it.
fn owned_by(settings: &SettingsDict, owner: &str) -> bool {
    let Some(Ok(list)) = settings
        .get("connection")
        .and_then(|c| c.get("permissions"))
        .and_then(|v| v.try_clone().ok())
        .map(Vec::<String>::try_from)
    else {
        return false;
    };
    matches!(list.as_slice(), [only] if only.strip_prefix("user:").is_some_and(|user| {
        user.strip_suffix(':').unwrap_or(user) == owner
    }))
}

/// Whether the device named `velia0`, used by the active connection
/// `device_active`, can be the tunnel of `handle`. A WireGuard `velia0` is
/// the device of this connection. The TUN of the Stealth plugin is no
/// connection's device in NetworkManager (`/`, as for `remove_stray_device`;
/// a VPN's device is the one below it), so a `velia0` that another
/// connection holds, such as another user's profile, is not it.
fn device_is_tunnel(handle: &TunnelHandle, device_active: &str) -> bool {
    device_active == handle.active_connection.as_str()
        || (handle.protocol() == "stealth" && device_active == "/")
}

/// The kernel's interface index of `velia0` now; `None` when there is none.
fn read_ifindex() -> Option<u32> {
    let path = format!("/sys/class/net/{}/ifindex", crate::TUNNEL_INTERFACE);
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
}

/// The index when two reads agree and it is a real one (F-1a).
fn agreed_index(before: Option<u32>, after: Option<u32>) -> Option<u32> {
    before.filter(|index| *index != 0 && Some(*index) == after)
}

/// The server address of a tunnel: `wireguard.peers[0].endpoint` for
/// WireGuard, the `settings` JSON of `vpn.data` for Stealth.
fn endpoint(settings: &SettingsDict) -> Option<Ipv4Addr> {
    if let Some(peers) = settings.get("wireguard").and_then(|w| w.get("peers")) {
        let peers = Vec::<HashMap<String, OwnedVariant>>::try_from(peers.try_clone().ok()?).ok()?;
        let endpoint = String::try_from(peers.first()?.get("endpoint")?.try_clone().ok()?).ok()?;
        return endpoint.parse::<SocketAddrV4>().ok().map(|a| *a.ip());
    }
    let data =
        HashMap::<String, String>::try_from(settings.get("vpn")?.get("data")?.try_clone().ok()?)
            .ok()?;
    let json: serde_json::Value =
        serde_json::from_str(&data.get("settings")?.replace("\\,", ",")).ok()?;
    json["peers"][0]["endpoint"].as_str()?.parse().ok()
}

pub(crate) fn map_error(e: zbus::Error) -> NetError {
    match &e {
        // `Builder::method_timeout`.
        zbus::Error::InputOutput(io) if io.kind() == std::io::ErrorKind::TimedOut => {
            NetError::Timeout
        }
        zbus::Error::FDO(f) => match **f {
            zbus::fdo::Error::ServiceUnknown(_) | zbus::fdo::Error::NameHasNoOwner(_) => {
                NetError::NetworkManagerMissing
            }
            zbus::fdo::Error::NoReply(_)
            | zbus::fdo::Error::Timeout(_)
            | zbus::fdo::Error::TimedOut(_) => NetError::Timeout,
            _ => NetError::DBus(e.to_string()),
        },
        _ if method_error_name(&e) == Some("org.freedesktop.NetworkManager.PermissionDenied") => {
            NetError::PermissionDenied(e.to_string())
        }
        _ => NetError::DBus(e.to_string()),
    }
}

pub struct NetworkManagerTunnel {
    conn: Connection,
    /// The login name in `connection.permissions` of the daemon's profiles.
    owner: String,
}

impl NetworkManagerTunnel {
    /// NetworkManager on the system bus, for the profiles of `owner` (the
    /// login name the daemon writes in `connection.permissions`).
    pub async fn system(owner: String) -> Result<Self, NetError> {
        let conn = zbus::connection::Builder::system()
            .method_timeout(CALL_TIMEOUT)
            .build()
            .await
            .map_err(map_error)?;
        Ok(Self { conn, owner })
    }

    async fn active_proxy(
        &self,
        path: &OwnedObjectPath,
    ) -> Result<NmActiveConnectionProxy<'_>, NetError> {
        NmActiveConnectionProxy::builder(&self.conn)
            .path(path.clone())
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(map_error)
    }

    /// Reads id, type, settings path and state of an active connection.
    /// `None` if it is gone.
    async fn identify(
        &self,
        active: &OwnedObjectPath,
    ) -> Result<Option<(String, String, OwnedObjectPath, u32)>, NetError> {
        let proxy = self.active_proxy(active).await?;
        let read = async {
            Ok((
                proxy.id().await?,
                proxy.conn_type().await?,
                proxy.connection().await?,
                proxy.state().await?,
            ))
        };
        match read.await {
            Ok(v) => Ok(Some(v)),
            Err(e) if is_gone(&e) => Ok(None),
            Err(e) => Err(map_error(e)),
        }
    }

    /// Reads id, type and interface of an active connection. `None` if it is gone.
    async fn describe(&self, active: &OwnedObjectPath) -> Result<Option<TunnelHandle>, NetError> {
        let Some((id, conn_type, settings, _state)) = self.identify(active).await? else {
            return Ok(None);
        };
        self.with_interface(active, id, conn_type, settings).await
    }

    async fn settings_proxy(
        &self,
        path: &OwnedObjectPath,
    ) -> Result<NmSettingsConnectionProxy<'_>, NetError> {
        NmSettingsConnectionProxy::builder(&self.conn)
            .path(path.clone())
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(map_error)
    }

    async fn with_interface(
        &self,
        active: &OwnedObjectPath,
        id: String,
        conn_type: String,
        settings: OwnedObjectPath,
    ) -> Result<Option<TunnelHandle>, NetError> {
        let sc = self.settings_proxy(&settings).await?;
        let dict = match sc.get_settings().await {
            Ok(d) => d,
            Err(e) if is_gone(&e) => return Ok(None),
            Err(e) => return Err(map_error(e)),
        };
        if !owned_by(&dict, &self.owner) {
            return Ok(None);
        }
        let interface = setting_string(&dict, "connection", "interface-name");
        let vpn_service = setting_string(&dict, "vpn", "service-type");
        Ok(Some(TunnelHandle {
            connection_id: id,
            active_connection: active.clone(),
            settings,
            conn_type,
            interface,
            certificate_expires: certificate_expires(&dict),
            vpn_service,
            endpoint: endpoint(&dict),
        }))
    }

    /// Waits until the active connection is deactivated or gone.
    async fn wait_deactivated(&self, active: &OwnedObjectPath) -> Result<u32, NetError> {
        let proxy = self.active_proxy(active).await?;
        let mut changes = proxy
            .receive_state_changed_signal()
            .await
            .map_err(map_error)?;
        match proxy.state().await {
            Ok(STATE_DEACTIVATED) => return Ok(0),
            Ok(_) => {}
            Err(e) if is_gone(&e) => return Ok(0),
            Err(e) => return Err(map_error(e)),
        }
        while let Some(signal) = changes.next().await {
            let args = signal.args().map_err(map_error)?;
            if args.state == STATE_DEACTIVATED {
                return Ok(args.reason);
            }
        }
        Ok(0)
    }

    /// Waits until the active connection is activated. Gives the last
    /// reason NetworkManager reported. A connection that is gone or
    /// deactivated is `ActivationFailed`.
    async fn wait_activated(&self, active: &OwnedObjectPath) -> Result<u32, NetError> {
        let proxy = self.active_proxy(active).await?;
        let mut changes = proxy
            .receive_state_changed_signal()
            .await
            .map_err(map_error)?;
        match proxy.state().await {
            Ok(STATE_ACTIVATED) => return Ok(0),
            Ok(STATE_DEACTIVATED) => return Err(NetError::ActivationFailed { reason: 0 }),
            Ok(_) => {}
            Err(e) if is_gone(&e) => return Err(NetError::ActivationFailed { reason: 0 }),
            Err(e) => return Err(map_error(e)),
        }
        while let Some(signal) = changes.next().await {
            let args = signal.args().map_err(map_error)?;
            match args.state {
                STATE_ACTIVATED => return Ok(args.reason),
                STATE_DEACTIVATED => {
                    return Err(NetError::ActivationFailed {
                        reason: args.reason,
                    });
                }
                _ => {}
            }
        }
        Err(NetError::DBus("state signal stream ended".into()))
    }

    async fn deactivate(&self, active: &OwnedObjectPath) -> Result<(), NetError> {
        let nm = NetworkManagerProxy::new(&self.conn)
            .await
            .map_err(map_error)?;
        match nm.deactivate_connection(active).await {
            Ok(()) => {}
            Err(e) if is_gone(&e) => return Ok(()),
            Err(e) => return Err(map_error(e)),
        }
        match tokio::time::timeout(DEACTIVATION_TIMEOUT, self.wait_deactivated(active)).await {
            Ok(r) => r.map(|_| ()),
            Err(_) => Err(NetError::Timeout),
        }
    }

    async fn do_up(&self, profile: &TunnelProfile) -> Result<TunnelHandle, NetError> {
        match profile {
            TunnelProfile::WireGuard(p) => self.up_wireguard(p).await,
            TunnelProfile::Stealth(p) => self.up_stealth(p).await,
        }
    }

    async fn up_wireguard(&self, profile: &WireGuardProfile) -> Result<TunnelHandle, NetError> {
        let nm = NetworkManagerProxy::new(&self.conn)
            .await
            .map_err(map_error)?;
        let root = ObjectPath::from_static_str_unchecked("/");
        let options = HashMap::from([
            ("persist", Variant::from("volatile")),
            ("bind-activation", Variant::from("none")),
        ]);
        let (settings, active) = {
            let settings = connection_settings(profile);
            let (settings_path, active, _) = nm
                .add_and_activate_connection2(settings.as_dict(), &root, &root, options)
                .await
                .map_err(map_error)?;
            (settings_path, active)
        };
        let reason = self.await_activated(&active).await?;
        self.described_after_up(&active, reason, || TunnelHandle {
            connection_id: profile.connection_id(),
            active_connection: active.clone(),
            settings: settings.clone(),
            conn_type: "wireguard".into(),
            interface: Some(crate::TUNNEL_INTERFACE.into()),
            certificate_expires: Some(profile.certificate_expires),
            vpn_service: None,
            endpoint: Some(*profile.endpoint.ip()),
        })
        .await
    }

    /// Adds the profile in memory, activates it, and deletes it again if
    /// that fails for any reason.
    async fn up_stealth(&self, profile: &StealthProfile) -> Result<TunnelHandle, NetError> {
        let settings_api = NmSettingsProxy::new(&self.conn).await.map_err(map_error)?;
        let (settings, _) = settings_api
            .add_connection2(
                stealth_settings(profile).as_dict(),
                ADD_IN_MEMORY_BLOCK_AUTOCONNECT,
                HashMap::new(),
            )
            .await
            .map_err(map_error)?;
        let result = self.activate_stealth(profile, &settings).await;
        if result.is_err() {
            self.delete_profile(&settings).await;
        }
        result
    }

    async fn activate_stealth(
        &self,
        profile: &StealthProfile,
        settings: &OwnedObjectPath,
    ) -> Result<TunnelHandle, NetError> {
        let nm = NetworkManagerProxy::new(&self.conn)
            .await
            .map_err(map_error)?;
        let root = ObjectPath::from_static_str_unchecked("/");
        let active = nm
            .activate_connection(settings, &root, &root)
            .await
            .map_err(map_error)?;
        let reason = self.await_activated(&active).await?;
        self.described_after_up(&active, reason, || TunnelHandle {
            connection_id: profile.connection_id(),
            active_connection: active.clone(),
            settings: settings.clone(),
            conn_type: "vpn".into(),
            interface: Some(crate::TUNNEL_INTERFACE.into()),
            certificate_expires: Some(profile.certificate_expires),
            vpn_service: Some(PROTUN_SERVICE.into()),
            endpoint: Some(profile.endpoint),
        })
        .await
    }

    /// Waits for `ACTIVATED`, up to 30 s. A tunnel that may still come up
    /// is deactivated first: no tunnel is left behind untracked.
    async fn await_activated(&self, active: &OwnedObjectPath) -> Result<u32, NetError> {
        match tokio::time::timeout(ACTIVATION_TIMEOUT, self.wait_activated(active)).await {
            Ok(Ok(reason)) => Ok(reason),
            // NetworkManager deactivated it already.
            Ok(Err(e @ NetError::ActivationFailed { .. })) => Err(e),
            Ok(Err(e)) => {
                let _ = self.deactivate(active).await;
                Err(e)
            }
            Err(_) => {
                let _ = self.deactivate(active).await;
                Err(NetError::Timeout)
            }
        }
    }

    /// The handle of a tunnel that just reached `ACTIVATED`. One that is gone
    /// again is a failed activation, with the last reason seen, never an
    /// invented handle. One that cannot be read must not be lost: `fallback`.
    async fn described_after_up(
        &self,
        active: &OwnedObjectPath,
        last_reason: u32,
        fallback: impl FnOnce() -> TunnelHandle,
    ) -> Result<TunnelHandle, NetError> {
        match self.describe(active).await {
            Ok(Some(handle)) => Ok(handle),
            Ok(None) => Err(NetError::ActivationFailed {
                reason: last_reason,
            }),
            Err(_) => Ok(fallback()),
        }
    }

    /// Deletes a profile this task created or checked. Gone is fine; any
    /// other failure is logged and left to `sweep`.
    async fn delete_profile(&self, settings: &OwnedObjectPath) {
        let result = match self.settings_proxy(settings).await {
            Ok(proxy) => proxy.delete().await,
            Err(e) => {
                tracing::warn!("cannot reach a Stealth profile to delete it: {e}");
                return;
            }
        };
        match result {
            Ok(()) => {}
            Err(e) if is_gone(&e) => {}
            Err(e) => tracing::warn!("cannot delete a Stealth profile: {e}"),
        }
    }

    /// Deletes the Stealth profile `handle` names, only if its path still
    /// holds that Velia profile. For WireGuard it does nothing: NetworkManager
    /// removes a volatile profile itself.
    async fn delete_stealth_profile(&self, handle: &TunnelHandle) -> Result<(), NetError> {
        if handle.vpn_service.as_deref() != Some(PROTUN_SERVICE) {
            return Ok(());
        }
        let sc = self.settings_proxy(&handle.settings).await?;
        let dict = match sc.get_settings().await {
            Ok(d) => d,
            Err(e) if is_gone(&e) => return Ok(()),
            Err(e) => return Err(map_error(e)),
        };
        let ours =
            identity(&dict, &self.owner).is_some_and(|(id, conn_type, interface, service)| {
                id == handle.connection_id
                    && is_velia_connection(
                        &id,
                        &conn_type,
                        interface.as_deref(),
                        service.as_deref(),
                    )
            });
        if !ours {
            return Ok(());
        }
        match sc.delete().await {
            Ok(()) => Ok(()),
            Err(e) if is_gone(&e) => Ok(()),
            Err(e) => Err(map_error(e)),
        }
    }

    /// Deactivates the connection `handle` names, only if its path still
    /// holds that Velia connection: NetworkManager numbers active
    /// connections anew after a restart, and the path may now be another
    /// connection's. Anything else at that path counts as gone.
    async fn do_down(&self, handle: &TunnelHandle) -> Result<(), NetError> {
        // A describe error is kept, but the profile is still deleted below.
        let current = self.describe(&handle.active_connection).await;
        let same = current.as_ref().is_ok_and(|current| {
            current.as_ref().is_some_and(|current| {
                current.connection_id == handle.connection_id
                    && is_velia_connection(
                        &current.connection_id,
                        &current.conn_type,
                        current.interface.as_deref(),
                        current.vpn_service.as_deref(),
                    )
            })
        });
        let described = current.map(|_| ());
        let deactivated = if same {
            self.deactivate(&handle.active_connection).await
        } else {
            Ok(())
        };
        // The profile of a Stealth tunnel stays in memory after it goes down,
        // with the private key: delete it even if the deactivation failed.
        let deleted = self.delete_stealth_profile(handle).await;
        described.and(deactivated).and(deleted)
    }

    async fn do_set_certificate_expires(
        &self,
        handle: &TunnelHandle,
        expires: u64,
    ) -> Result<(), NetError> {
        let sc = self.settings_proxy(&handle.settings).await?;
        let mut dict = match sc.get_settings().await {
            Ok(d) => d,
            Err(e) if is_gone(&e) => return Ok(()),
            Err(e) => return Err(map_error(e)),
        };
        // The path may now hold another connection.
        let Some((id, conn_type, interface, service)) = identity(&dict, &self.owner) else {
            return Ok(());
        };
        if id != handle.connection_id
            || !is_velia_connection(&id, &conn_type, interface.as_deref(), service.as_deref())
        {
            return Ok(());
        }
        let mut data = dict
            .get("user")
            .and_then(|u| u.get("data"))
            .and_then(|d| d.try_clone().ok())
            .and_then(|d| HashMap::<String, String>::try_from(d).ok())
            .unwrap_or_default();
        data.insert(CERTIFICATE_EXPIRES_KEY.to_owned(), expires.to_string());
        let data = OwnedVariant::try_from(Variant::from(data)).expect("no file descriptors");
        dict.entry("user".to_owned())
            .or_default()
            .insert("data".to_owned(), data);
        // Secrets are not sent: NetworkManager keeps the ones it has.
        let flags = if service.is_some() {
            UPDATE_STEALTH
        } else {
            UPDATE_WIREGUARD
        };
        match sc.update2(&dict, flags, HashMap::new()).await {
            Ok(_) => Ok(()),
            Err(e) if is_gone(&e) => Ok(()),
            Err(e) => Err(map_error(e)),
        }
    }

    async fn do_sweep(&self) -> Result<usize, NetError> {
        let nm = NetworkManagerProxy::builder(&self.conn)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(map_error)?;
        // A profile that is, or may be, in use is not swept: an active
        // connection that cannot be read stops the sweep.
        let mut in_use = HashSet::new();
        for active in nm.active_connections().await.map_err(map_error)? {
            if let Some((_, _, settings, state)) = self.identify(&active).await?
                && state != STATE_DEACTIVATED
            {
                in_use.insert(settings);
            }
        }
        let settings_api = NmSettingsProxy::new(&self.conn).await.map_err(map_error)?;
        let mut swept = 0;
        // A profile that cannot be deleted does not stop the others.
        let mut first_error = None;
        for path in settings_api.list_connections().await.map_err(map_error)? {
            if in_use.contains(&path) {
                continue;
            }
            let sc = self.settings_proxy(&path).await?;
            let read = async { Ok((sc.get_settings().await?, sc.flags().await?)) };
            let (dict, flags) = match read.await {
                Ok(read) => read,
                Err(e) if is_gone(&e) => continue,
                Err(e) => match map_error(e) {
                    e @ (NetError::Timeout | NetError::NetworkManagerMissing) => return Err(e),
                    e => {
                        tracing::debug!("skipped a profile that cannot be read: {e}");
                        continue;
                    }
                },
            };
            let ours =
                identity(&dict, &self.owner).is_some_and(|(id, conn_type, interface, service)| {
                    is_velia_connection(&id, &conn_type, interface.as_deref(), service.as_deref())
                });
            if !ours || flags & CONNECTION_UNSAVED == 0 {
                continue;
            }
            match sc.delete().await {
                Ok(()) => swept += 1,
                Err(e) if is_gone(&e) => {}
                Err(e) => {
                    tracing::warn!("cannot delete a leftover profile: {e}");
                    first_error.get_or_insert_with(|| map_error(e));
                }
            }
        }
        match first_error {
            Some(e) => {
                tracing::warn!("swept {swept} profiles before the first failure");
                Err(e)
            }
            None => Ok(swept),
        }
    }

    async fn do_remove_stray_device(&self) -> Result<bool, NetError> {
        let nm = NetworkManagerProxy::builder(&self.conn)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(map_error)?;
        let path = match nm.get_device_by_ip_iface(crate::TUNNEL_INTERFACE).await {
            Ok(path) => path,
            Err(e) if method_error_name(&e) == Some(UNKNOWN_DEVICE) => return Ok(false),
            Err(e) => return Err(map_error(e)),
        };
        let device = NmDeviceProxy::builder(&self.conn)
            .path(path)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(map_error)?;
        // A connection uses it: a tunnel, or one being brought up.
        match device.active_connection().await {
            Ok(active) if active.as_str() == "/" => {}
            Ok(_) => return Ok(false),
            Err(e) if is_gone(&e) => return Ok(false),
            Err(e) => return Err(map_error(e)),
        }
        match device.delete().await {
            Ok(()) => Ok(true),
            Err(e) if is_gone(&e) => Ok(false),
            Err(e) => Err(map_error(e)),
        }
    }

    async fn do_interface_index(&self, handle: &TunnelHandle) -> Result<Option<u32>, NetError> {
        let nm = NetworkManagerProxy::builder(&self.conn)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(map_error)?;
        let path = match nm.get_device_by_ip_iface(crate::TUNNEL_INTERFACE).await {
            Ok(path) => path,
            Err(e) if method_error_name(&e) == Some(UNKNOWN_DEVICE) => return Ok(None),
            Err(e) => return Err(map_error(e)),
        };
        let device = NmDeviceProxy::builder(&self.conn)
            .path(path)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(map_error)?;
        // Read before and after the check (F-1a): the same device throughout.
        let before = read_ifindex();
        match device.active_connection().await {
            Ok(active) if device_is_tunnel(handle, active.as_str()) => {}
            Ok(_) => return Ok(None),
            Err(e) if is_gone(&e) => return Ok(None),
            Err(e) => return Err(map_error(e)),
        }
        // NetworkManager 1.58 has no `Ifindex` property on its devices: the
        // kernel's own number, read again once the device is known to be
        // ours. Gone or made again in between: no index (no device is
        // accepted then).
        Ok(agreed_index(before, read_ifindex()))
    }

    async fn do_find_existing(&self) -> Result<Option<TunnelHandle>, NetError> {
        let nm = NetworkManagerProxy::builder(&self.conn)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(map_error)?;
        for active in nm.active_connections().await.map_err(map_error)? {
            // An error on one connection, such as another user's, must not
            // stop the scan. One of NetworkManager itself must: without an
            // answer, a Velia tunnel may still run.
            let (id, conn_type, settings, state) = match self.identify(&active).await {
                Ok(Some(found)) => found,
                Ok(None) => continue,
                Err(e @ (NetError::Timeout | NetError::NetworkManagerMissing)) => return Err(e),
                Err(e) => {
                    tracing::debug!("skipped an active connection that cannot be read: {e}");
                    continue;
                }
            };
            // A deactivated connection stays listed for a moment.
            if !id.starts_with(CONNECTION_ID_PREFIX)
                || !matches!(conn_type.as_str(), "wireguard" | "vpn")
                || state == STATE_DEACTIVATED
            {
                continue;
            }
            // Only the settings of candidates are read. Velia's own are
            // always readable to their owner.
            match self.with_interface(&active, id, conn_type, settings).await {
                Ok(Some(handle))
                    if is_velia_connection(
                        &handle.connection_id,
                        &handle.conn_type,
                        handle.interface.as_deref(),
                        handle.vpn_service.as_deref(),
                    ) =>
                {
                    return Ok(Some(handle));
                }
                Ok(_) => {}
                Err(e @ (NetError::Timeout | NetError::NetworkManagerMissing)) => return Err(e),
                Err(e) => {
                    tracing::debug!("skipped a connection whose settings cannot be read: {e}");
                }
            }
        }
        Ok(None)
    }
}

impl Tunnel for NetworkManagerTunnel {
    fn up<'a>(
        &'a self,
        profile: &'a TunnelProfile,
    ) -> BoxFuture<'a, Result<TunnelHandle, NetError>> {
        Box::pin(self.do_up(profile))
    }

    fn down<'a>(&'a self, handle: &'a TunnelHandle) -> BoxFuture<'a, Result<(), NetError>> {
        Box::pin(self.do_down(handle))
    }

    fn find_existing(&self) -> BoxFuture<'_, Result<Option<TunnelHandle>, NetError>> {
        Box::pin(self.do_find_existing())
    }

    fn wait_down<'a>(&'a self, handle: &'a TunnelHandle) -> BoxFuture<'a, Result<u32, NetError>> {
        Box::pin(self.wait_deactivated(&handle.active_connection))
    }

    fn set_certificate_expires<'a>(
        &'a self,
        handle: &'a TunnelHandle,
        expires: u64,
    ) -> BoxFuture<'a, Result<(), NetError>> {
        Box::pin(self.do_set_certificate_expires(handle, expires))
    }

    fn sweep(&self) -> BoxFuture<'_, Result<usize, NetError>> {
        Box::pin(self.do_sweep())
    }

    fn remove_stray_device(&self) -> BoxFuture<'_, Result<bool, NetError>> {
        Box::pin(self.do_remove_stray_device())
    }

    fn interface_index<'a>(
        &'a self,
        handle: &'a TunnelHandle,
    ) -> BoxFuture<'a, Result<Option<u32>, NetError>> {
        Box::pin(self.do_interface_index(handle))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use zbus::fdo;

    use super::*;

    fn fdo_error(error: fdo::Error) -> zbus::Error {
        zbus::Error::FDO(Box::new(error))
    }

    // F-1a (final wave): the index is read before and after NetworkManager
    // says the device is ours; a device made again in between gives two
    // different numbers, and then there is no index.
    #[test]
    fn the_index_counts_only_when_both_reads_agree() {
        assert_eq!(agreed_index(Some(7), Some(7)), Some(7));
        assert_eq!(agreed_index(Some(7), Some(8)), None);
        assert_eq!(agreed_index(None, Some(7)), None);
        assert_eq!(agreed_index(Some(7), None), None);
        assert_eq!(agreed_index(Some(0), Some(0)), None);
    }

    // A velia0 that another connection holds is not the tunnel, whatever its
    // protocol; the Stealth TUN is no connection's device.
    #[test]
    fn only_a_device_no_other_connection_holds_is_the_tunnel() {
        let handle = |vpn_service: Option<&str>| TunnelHandle {
            connection_id: "Velia CH#1".into(),
            active_connection: OwnedObjectPath::try_from(
                "/org/freedesktop/NetworkManager/ActiveConnection/5",
            )
            .unwrap(),
            settings: OwnedObjectPath::try_from("/org/freedesktop/NetworkManager/Settings/5")
                .unwrap(),
            conn_type: if vpn_service.is_some() {
                "vpn"
            } else {
                "wireguard"
            }
            .into(),
            interface: Some(crate::TUNNEL_INTERFACE.into()),
            certificate_expires: None,
            vpn_service: vpn_service.map(str::to_owned),
            endpoint: None,
        };
        let own = "/org/freedesktop/NetworkManager/ActiveConnection/5";
        let other = "/org/freedesktop/NetworkManager/ActiveConnection/9";
        let wireguard = handle(None);
        assert!(device_is_tunnel(&wireguard, own));
        assert!(!device_is_tunnel(&wireguard, "/"));
        assert!(!device_is_tunnel(&wireguard, other));
        let stealth = handle(Some(PROTUN_SERVICE));
        assert!(device_is_tunnel(&stealth, "/"));
        assert!(device_is_tunnel(&stealth, own));
        assert!(!device_is_tunnel(&stealth, other));
    }

    // Only a profile restricted to the daemon's user is the daemon's: one for
    // every user, or that names another user too, could be someone else's.
    #[test]
    fn only_profiles_of_the_owner_alone_are_ours() {
        let with = |permissions: Vec<&str>| {
            let mut settings = SettingsDict::new();
            settings.entry("connection".into()).or_default().insert(
                "permissions".into(),
                crate::profile::owned(
                    permissions
                        .into_iter()
                        .map(str::to_owned)
                        .collect::<Vec<_>>(),
                ),
            );
            settings
        };
        assert!(owned_by(&with(vec!["user:velia"]), "velia"));
        assert!(owned_by(&with(vec!["user:velia:"]), "velia"));
        assert!(!owned_by(&with(vec![]), "velia"));
        assert!(!owned_by(&with(vec!["user:other"]), "velia"));
        assert!(!owned_by(&with(vec!["user:velia", "user:other"]), "velia"));
        assert!(!owned_by(&with(vec!["user:velia2"]), "velia"));
        assert!(!owned_by(&with(vec!["group:velia"]), "velia"));
        assert!(!owned_by(&SettingsDict::new(), "velia"));
    }

    #[test]
    fn timeouts_map_to_timeout() {
        let io = std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out");
        assert!(matches!(
            map_error(zbus::Error::InputOutput(Arc::new(io))),
            NetError::Timeout
        ));
        for error in [
            fdo::Error::NoReply("no reply".into()),
            fdo::Error::Timeout("timeout".into()),
            fdo::Error::TimedOut("timed out".into()),
        ] {
            assert!(
                matches!(map_error(fdo_error(error)), NetError::Timeout),
                "not a timeout"
            );
        }
    }

    #[test]
    fn missing_service_maps_to_network_manager_missing() {
        for error in [
            fdo::Error::ServiceUnknown("unknown".into()),
            fdo::Error::NameHasNoOwner("no owner".into()),
        ] {
            assert!(matches!(
                map_error(fdo_error(error)),
                NetError::NetworkManagerMissing
            ));
        }
    }

    #[test]
    fn vanished_objects_are_gone() {
        assert!(is_gone(&fdo_error(fdo::Error::UnknownObject("x".into()))));
        assert!(is_gone(&fdo_error(fdo::Error::UnknownMethod("x".into()))));
        assert!(!is_gone(&fdo_error(fdo::Error::AccessDenied("x".into()))));
        assert!(!is_gone(&fdo_error(fdo::Error::NoReply("x".into()))));
    }

    fn with_user_data(entries: &[(&str, &str)]) -> SettingsDict {
        let data: HashMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let user = HashMap::from([(
            "data".to_owned(),
            OwnedVariant::try_from(Variant::from(data)).unwrap(),
        )]);
        HashMap::from([("user".to_owned(), user)])
    }

    #[test]
    fn certificate_expiry_is_read_from_user_data() {
        assert_eq!(
            certificate_expires(&with_user_data(&[
                ("other.key", "x"),
                ("velia.certificate-expires", "1800000000"),
            ])),
            Some(1_800_000_000)
        );
        assert_eq!(certificate_expires(&SettingsDict::new()), None);
        assert_eq!(certificate_expires(&with_user_data(&[])), None);
        for bad in ["", "soon", "-1", "1800000000 ", "0x6b49d200"] {
            assert_eq!(
                certificate_expires(&with_user_data(&[("velia.certificate-expires", bad)])),
                None,
                "{bad:?}"
            );
        }
    }

    fn dict(sections: &[(&str, &str, Variant<'_>)]) -> SettingsDict {
        let mut dict = SettingsDict::new();
        for (section, key, value) in sections {
            dict.entry((*section).to_owned()).or_default().insert(
                (*key).to_owned(),
                OwnedVariant::try_from(value.clone()).unwrap(),
            );
        }
        dict
    }

    #[test]
    fn endpoint_is_read_from_settings() {
        let peer: HashMap<String, Variant<'_>> = HashMap::from([
            ("public-key".to_owned(), Variant::from("AAAA")),
            ("endpoint".to_owned(), Variant::from("198.18.77.2:51820")),
        ]);
        let wireguard = dict(&[("wireguard", "peers", Variant::from(vec![peer]))]);
        assert_eq!(endpoint(&wireguard), Some("198.18.77.2".parse().unwrap()));

        let data: HashMap<String, String> = HashMap::from([
            ("private-key-flags".to_owned(), "0".to_owned()),
            (
                "settings".to_owned(),
                r#"{"version":1\,"peers":[{"id":"CH#1"\,"endpoint":"198.18.77.2"\,"tls-ports":[443\,8443]}]\,"pcap-file":null}"#
                    .to_owned(),
            ),
        ]);
        let stealth = dict(&[("vpn", "data", Variant::from(data))]);
        assert_eq!(endpoint(&stealth), Some("198.18.77.2".parse().unwrap()));

        assert_eq!(endpoint(&SettingsDict::new()), None);
        let bad: HashMap<String, Variant<'_>> =
            HashMap::from([("endpoint".to_owned(), Variant::from("[::1]:51820"))]);
        assert_eq!(
            endpoint(&dict(&[("wireguard", "peers", Variant::from(vec![bad]))])),
            None
        );
    }

    /// An error reply named `name`, as zbus delivers it.
    fn error_reply(name: &str) -> zbus::Error {
        let call = zbus::Message::method_call("/", "DeactivateConnection")
            .destination(":1.2")
            .build(&())
            .unwrap();
        zbus::Message::error(&call.header(), name)
            .build(&"The connection was not active.")
            .unwrap()
            .into()
    }

    #[test]
    fn connection_not_active_is_gone() {
        // NetworkManager's reply to DeactivateConnection of a connection
        // that is no longer active.
        assert!(is_gone(&error_reply(
            "org.freedesktop.NetworkManager.ConnectionNotActive"
        )));
        assert!(!is_gone(&error_reply(
            "org.freedesktop.NetworkManager.PermissionDenied"
        )));
    }
}
