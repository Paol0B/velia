use std::future::Future;
use std::net::Ipv4Addr;
use std::pin::Pin;

use zbus::OwnedObjectPath;

use crate::profile::{CONNECTION_ID_PREFIX, PROTUN_SERVICE, TunnelProfile};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A Velia tunnel that NetworkManager holds, active or being activated.
#[derive(Debug, Clone)]
pub struct TunnelHandle {
    pub connection_id: String,
    pub active_connection: OwnedObjectPath,
    pub settings: OwnedObjectPath,
    /// NetworkManager connection type, e.g. "wireguard".
    pub conn_type: String,
    /// `interface-name` from GetSettings.
    pub interface: Option<String>,
    /// When the certificate of the tunnel expires, Unix time in seconds, from
    /// the `user.data` of GetSettings. `None` if missing or unreadable.
    pub certificate_expires: Option<u64>,
    /// `vpn.service-type`, for a connection of type `vpn`.
    pub vpn_service: Option<String>,
    /// The server address, from the settings. `None` if unreadable.
    pub endpoint: Option<Ipv4Addr>,
}

impl TunnelHandle {
    /// The connection id without the Velia prefix.
    pub fn server_name(&self) -> &str {
        self.connection_id
            .strip_prefix(CONNECTION_ID_PREFIX)
            .unwrap_or(&self.connection_id)
    }

    /// `stealth` for the `protun` plugin, `wireguard` otherwise.
    pub fn protocol(&self) -> &'static str {
        if self.vpn_service.as_deref() == Some(PROTUN_SERVICE) {
            "stealth"
        } else {
            "wireguard"
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("NetworkManager is not available on the system bus")]
    NetworkManagerMissing,
    #[error("NetworkManager denied the request: {0}")]
    PermissionDenied(String),
    #[error("NetworkManager failed to activate the tunnel (reason {reason})")]
    ActivationFailed { reason: u32 },
    #[error("timed out waiting for NetworkManager")]
    Timeout,
    #[error("D-Bus error: {0}")]
    DBus(String),
}

pub trait Tunnel: Send + Sync {
    /// A Stealth profile that fails to come up is deleted before the error.
    fn up<'a>(
        &'a self,
        profile: &'a TunnelProfile,
    ) -> BoxFuture<'a, Result<TunnelHandle, NetError>>;
    /// Takes the tunnel down and waits until it is. A connection that is gone,
    /// or whose path now holds another connection, counts as down. A Stealth
    /// profile is deleted too.
    fn down<'a>(&'a self, handle: &'a TunnelHandle) -> BoxFuture<'a, Result<(), NetError>>;
    /// The Velia tunnel NetworkManager holds, active or being activated.
    fn find_existing(&self) -> BoxFuture<'_, Result<Option<TunnelHandle>, NetError>>;
    /// Resolves with NetworkManager's state reason once the connection is deactivated or gone.
    fn wait_down<'a>(&'a self, handle: &'a TunnelHandle) -> BoxFuture<'a, Result<u32, NetError>>;
    /// Writes a new certificate expiry, Unix time in seconds, into the live
    /// profile, in memory only. The tunnel keeps running. A connection that
    /// is gone, or whose path now holds another connection, counts as done:
    /// `Ok(())`, nothing written.
    fn set_certificate_expires<'a>(
        &'a self,
        handle: &'a TunnelHandle,
        expires: u64,
    ) -> BoxFuture<'a, Result<(), NetError>>;
    /// Removes the network device named `velia0` when no connection uses
    /// it, as the TUN device of a Stealth plugin process that outlived a
    /// crash of NetworkManager: with it in place every later `up` fails
    /// (`wrong-type`). Whether one was removed. It must run only while no
    /// Velia tunnel is listed and no `up` is in progress. The default does
    /// nothing.
    fn remove_stray_device(&self) -> BoxFuture<'_, Result<bool, NetError>> {
        Box::pin(async { Ok(false) })
    }
    /// The interface index of the tunnel of `handle`, `velia0`, once it is
    /// up: the kill switch accepts that device by its index only.
    /// `None` when there is no such device now, or it belongs to
    /// another connection. The default knows none.
    fn interface_index<'a>(
        &'a self,
        _handle: &'a TunnelHandle,
    ) -> BoxFuture<'a, Result<Option<u32>, NetError>> {
        Box::pin(async { Ok(None) })
    }
    /// Deletes the inactive in-memory Velia profiles NetworkManager holds; how
    /// many. It removes what a dropped `up` may leave behind. It must not run
    /// while an `up` is in progress: the profile `up` has just added and not
    /// yet activated is inactive too. A profile that cannot be deleted does
    /// not stop the others; the first such error is returned at the end.
    fn sweep(&self) -> BoxFuture<'_, Result<usize, NetError>>;
}
