//! WireGuard and Stealth tunnels for Velia, created as in-memory NetworkManager profiles.

pub mod events;
mod nm;
mod plugin;
mod profile;
mod stealth;
mod tunnel;
pub mod wifi;

pub use nm::NetworkManagerTunnel;
pub use plugin::{VPN_PLUGIN_DIRS, protun_plugin_installed};
pub use profile::{
    CONNECTION_ID_PREFIX, ConnectionSettings, DNS_PRIORITY, PROTUN_SERVICE, TUNNEL_INTERFACE,
    TunnelProfile, VELIA_FWMARK, WireGuardProfile, connection_settings, is_velia_connection,
};
/// The tunnel's own addresses; `velia-helper` keeps copies for its rules.
pub use profile::{IPV4_ADDRESS as TUNNEL_IPV4_ADDRESS, IPV6_ADDRESS as TUNNEL_IPV6_ADDRESS};
pub use stealth::{ProtunPorts, StealthProfile, stealth_settings};
pub use tunnel::{BoxFuture, NetError, Tunnel, TunnelHandle};
