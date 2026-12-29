//! The protocols of a connection: the
//! transports a connection tries, their NetworkManager profiles, and the
//! probe that tells whether a tunnel carries traffic.
//!
//! WireGuard alone is `connected` once NetworkManager has activated it.
//! NetworkManager activates a Stealth tunnel before it carries traffic, as
//! the `protun` plugin keeps trying a server that does not answer, so
//! Stealth is `connected` only once the probe passed. Smart brings WireGuard
//! up and probes it; when the probe fails, WireGuard goes down and Stealth,
//! when the plugin is installed, is brought up and probed in turn.

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream};
use velia_core::settings::Protocol;
use velia_net::{ProtunPorts, StealthProfile, TunnelProfile, WireGuardProfile};
use zeroize::Zeroizing;

use crate::BoxFuture;

/// How long the default probe waits for an answer.
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// The TLS port of Stealth when the client configuration names none.
const DEFAULT_STEALTH_PORT: u16 = 443;

/// Tells whether the tunnel that is up carries traffic.
pub trait TunnelProbe: Send + Sync {
    fn passes_traffic(&self) -> BoxFuture<'_, bool>;
}

/// A TCP connection to the local agent inside the tunnel,
/// `10.2.0.1:65432`. An answer, or a refusal, within `timeout` came back
/// through the tunnel: it carries traffic. The connection is closed at once.
pub struct TcpProbe {
    pub addr: SocketAddr,
    /// The tunnel's interface, the only one the probe leaves through
    /// (`SO_BINDTODEVICE`): another route to `addr`, such as another tunnel
    /// or a LAN on the same addresses, must not make a dead tunnel pass.
    /// `None` only for fakes on 127.0.0.1.
    pub interface: Option<String>,
    pub timeout: Duration,
}

impl TunnelProbe for TcpProbe {
    fn passes_traffic(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            match tokio::time::timeout(self.timeout, self.connect()).await {
                Ok(Ok(_)) => true,
                Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => true,
                Ok(Err(e)) => {
                    tracing::info!("the tunnel probe got no answer: {e}");
                    false
                }
                Err(_) => {
                    tracing::info!(
                        "the tunnel probe got no answer within {} s",
                        self.timeout.as_secs()
                    );
                    false
                }
            }
        })
    }
}

impl TcpProbe {
    async fn connect(&self) -> std::io::Result<TcpStream> {
        let socket = match self.addr {
            SocketAddr::V4(_) => TcpSocket::new_v4(),
            SocketAddr::V6(_) => TcpSocket::new_v6(),
        }?;
        if let Some(interface) = &self.interface {
            socket
                .bind_device(Some(interface.as_bytes()))
                .map_err(|e| {
                    std::io::Error::new(
                        e.kind(),
                        format!("cannot use the interface {interface}: {e}"),
                    )
                })?;
        }
        socket.connect(self.addr).await
    }
}

/// What carries a tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    /// WireGuard over UDP, in the kernel.
    WireGuard,
    /// WireGuard over TLS, through Proton's `protun` plugin.
    Stealth,
}

impl Transport {
    /// The `Protocol` of `Connection`.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Transport::WireGuard => velia_dbus::protocol::WIREGUARD,
            Transport::Stealth => velia_dbus::protocol::STEALTH,
        }
    }

    /// The transport a connection with `protocol` tries first: Smart tries
    /// WireGuard first.
    pub(crate) fn first(protocol: Protocol) -> Transport {
        match protocol {
            Protocol::Stealth => Transport::Stealth,
            Protocol::Smart | Protocol::WireGuard => Transport::WireGuard,
        }
    }
}

/// Whether a tunnel of `transport`, for a connection with `protocol`, is
/// `connected` only once the probe passed.
pub(crate) fn is_probed(protocol: Protocol, transport: Transport) -> bool {
    protocol == Protocol::Smart || transport == Transport::Stealth
}

/// The ports Stealth tries: the TLS ports of the client configuration, or
/// 443 when it names none. Never UDP or TCP: those are not Stealth.
pub(crate) fn stealth_ports(tls: &[u16]) -> ProtunPorts {
    let tls = if tls.is_empty() {
        vec![DEFAULT_STEALTH_PORT]
    } else {
        tls.to_vec()
    };
    ProtunPorts {
        udp: Vec::new(),
        tcp: Vec::new(),
        tls,
    }
}

/// The server a connection goes to, for either transport.
#[derive(Clone, Debug)]
pub(crate) struct Peer {
    pub(crate) server: String,
    pub(crate) entry_ip: Ipv4Addr,
    pub(crate) public_key: [u8; 32],
    /// The UDP port of WireGuard.
    pub(crate) wireguard_port: u16,
    /// The TLS ports of Stealth, as the client configuration names them.
    pub(crate) stealth_ports: Vec<u16>,
    /// The server has IPv6 and the setting is on.
    pub(crate) ipv6: bool,
    /// The custom DNS servers in effect: velia-net decides per
    /// address family.
    pub(crate) dns: Vec<IpAddr>,
}

/// The NetworkManager profile of a tunnel of `transport` to `peer`, with
/// the base64 X25519 `private_key`, for the local user `owner`.
pub(crate) fn tunnel_profile(
    peer: &Peer,
    transport: Transport,
    private_key: Zeroizing<String>,
    owner: &str,
    certificate_expires: u64,
) -> TunnelProfile {
    match transport {
        Transport::WireGuard => TunnelProfile::WireGuard(WireGuardProfile {
            server_name: peer.server.clone(),
            private_key,
            peer_public_key: peer.public_key,
            endpoint: SocketAddrV4::new(peer.entry_ip, peer.wireguard_port),
            ipv6: peer.ipv6,
            dns: peer.dns.clone(),
            owner: owner.to_string(),
            certificate_expires,
        }),
        Transport::Stealth => TunnelProfile::Stealth(StealthProfile {
            server_name: peer.server.clone(),
            private_key,
            peer_public_key: peer.public_key,
            endpoint: peer.entry_ip,
            ports: stealth_ports(&peer.stealth_ports),
            ipv6: peer.ipv6,
            dns: peer.dns.clone(),
            owner: owner.to_string(),
            certificate_expires,
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    fn probe(addr: SocketAddr) -> TcpProbe {
        TcpProbe {
            addr,
            interface: None,
            timeout: Duration::from_secs(5),
        }
    }

    fn probe_through(addr: SocketAddr, interface: &str) -> TcpProbe {
        TcpProbe {
            interface: Some(interface.to_string()),
            ..probe(addr)
        }
    }

    #[tokio::test]
    async fn an_answer_or_a_refusal_passes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(probe(listener.local_addr().unwrap()).passes_traffic().await);
        let closed = listener.local_addr().unwrap();
        drop(listener);
        assert!(probe(closed).passes_traffic().await);
    }

    #[tokio::test]
    async fn the_probe_leaves_through_the_tunnel_interface_only() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // 127.0.0.1 is behind `lo`.
        assert!(probe_through(addr, "lo").passes_traffic().await);
        // The tunnel's interface is gone: no other route makes it pass.
        assert!(!probe_through(addr, "velia-none0").passes_traffic().await);
    }

    #[tokio::test]
    async fn no_route_fails() {
        // Linux refuses a TCP connection to a multicast address at once,
        // without sending anything.
        let multicast = SocketAddr::from((Ipv4Addr::new(224, 0, 0, 1), 65432));
        assert!(!probe(multicast).passes_traffic().await);
    }

    #[test]
    fn transports_of_each_protocol() {
        assert_eq!(Transport::first(Protocol::Smart), Transport::WireGuard);
        assert_eq!(Transport::first(Protocol::WireGuard), Transport::WireGuard);
        assert_eq!(Transport::first(Protocol::Stealth), Transport::Stealth);
        assert!(!is_probed(Protocol::WireGuard, Transport::WireGuard));
        assert!(is_probed(Protocol::Smart, Transport::WireGuard));
        assert!(is_probed(Protocol::Smart, Transport::Stealth));
        assert!(is_probed(Protocol::Stealth, Transport::Stealth));
    }

    #[test]
    fn stealth_uses_the_tls_ports_or_443() {
        assert_eq!(stealth_ports(&[]).tls, [443]);
        let ports = stealth_ports(&[8443, 443]);
        assert_eq!(ports.tls, [8443, 443]);
        assert!(ports.udp.is_empty() && ports.tcp.is_empty());
    }

    #[test]
    fn profiles_carry_the_peer() {
        let peer = Peer {
            server: "CH#1".into(),
            entry_ip: Ipv4Addr::new(198, 18, 77, 2),
            public_key: [7; 32],
            wireguard_port: 51820,
            stealth_ports: vec![],
            ipv6: true,
            dns: vec!["10.2.0.53".parse().unwrap()],
        };
        let key = || Zeroizing::new("a-key".to_string());
        let TunnelProfile::WireGuard(wireguard) =
            tunnel_profile(&peer, Transport::WireGuard, key(), "alice", 9)
        else {
            panic!("WireGuard");
        };
        assert_eq!(wireguard.endpoint.to_string(), "198.18.77.2:51820");
        assert_eq!(wireguard.dns, peer.dns);
        assert!(wireguard.ipv6);
        assert_eq!(wireguard.owner, "alice");
        assert_eq!(wireguard.certificate_expires, 9);
        let TunnelProfile::Stealth(stealth) =
            tunnel_profile(&peer, Transport::Stealth, key(), "alice", 9)
        else {
            panic!("Stealth");
        };
        assert_eq!(stealth.endpoint, peer.entry_ip);
        assert_eq!(stealth.ports.tls, [443]);
        assert_eq!(stealth.dns, peer.dns);
        assert_eq!(stealth.peer_public_key, [7; 32]);
    }
}
