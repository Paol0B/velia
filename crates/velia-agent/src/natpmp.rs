//! NAT-PMP (RFC 6886) TCP port mapping with the gateway of Proton's server.
//!
//! Follows ProtonVPN/python-proton-vpn-api-core, commit
//! 147ef7a2dce81158b6ae660ee4cdd9820401c7a4, `src/local_agent/port_forwarding.rs`
//! (`request_port_forwarding`): a 60-s mapping of any port, the internal port
//! of the reply as the result, and a reply that does not come asked again
//! with twice the wait. Copyright (c) 2024 Proton AG. License:
//! GPL-3.0-or-later.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::error::AgentError;

/// The NAT-PMP gateway, inside the tunnel.
pub const NAT_PMP_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 2, 0, 1), 5351));

const VERSION: u8 = 0;
const OPERATION_MAP_TCP: u8 = 2;
/// 128 + the request's operation.
const OPERATION_MAP_TCP_REPLY: u8 = 130;
const LIFETIME_SECONDS: u32 = 60;
const LIFETIME: [u8; 4] = LIFETIME_SECONDS.to_be_bytes();

/// Version, operation, reserved (2 bytes), internal port 0 and external port
/// 0 (any), lifetime.
const TCP_MAPPING_REQUEST: [u8; 12] = [
    VERSION,
    OPERATION_MAP_TCP,
    0,
    0,
    0,
    0,
    0,
    0,
    LIFETIME[0],
    LIFETIME[1],
    LIFETIME[2],
    LIFETIME[3],
];

const REPLY_LEN: usize = 16;

/// A mapping the gateway granted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortMapping {
    /// The forwarded port: the reply's internal port, as Proton reads it.
    pub port: u16,
    /// Seconds the mapping lasts unless asked again.
    pub lifetime: u32,
}

/// Asks the gateway at `addr` for a TCP mapping. Each request waits
/// `timeout` for its reply, then is sent again with twice the wait, up to
/// `retries` times. With an `interface`, the requests leave through it only
/// (`SO_BINDTODEVICE`), never by another route to `addr`.
pub async fn request_tcp_mapping(
    addr: SocketAddr,
    interface: Option<&str>,
    timeout: Duration,
    retries: u32,
) -> Result<PortMapping, AgentError> {
    let local = match addr {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(local).await.map_err(AgentError::from_io)?;
    if let Some(interface) = interface {
        socket
            .bind_device(Some(interface.as_bytes()))
            .map_err(|e| AgentError::bind_device(interface, &e))?;
    }
    socket.connect(addr).await.map_err(AgentError::from_io)?;

    let mut wait = timeout;
    for _ in 0..=retries {
        tokio::time::timeout(wait, socket.send(&TCP_MAPPING_REQUEST))
            .await
            .map_err(|_| AgentError::Timeout)?
            .map_err(AgentError::from_io)?;
        let mut reply = [0u8; REPLY_LEN];
        match tokio::time::timeout(wait, socket.recv(&mut reply)).await {
            Ok(Ok(length)) => return read_reply(&reply[..length]),
            Ok(Err(err)) => return Err(AgentError::from_io(err)),
            Err(_) => wait = wait.saturating_mul(2),
        }
    }
    Err(AgentError::PortMapping(format!(
        "no reply to {} requests",
        u64::from(retries) + 1
    )))
}

/// Version, operation, result code (2 bytes), seconds since the gateway's
/// start (4), internal port (2), external port (2), lifetime (4).
fn read_reply(reply: &[u8]) -> Result<PortMapping, AgentError> {
    let Ok(reply) = <&[u8; REPLY_LEN]>::try_from(reply) else {
        return Err(AgentError::PortMapping(format!(
            "a reply of {} bytes instead of {REPLY_LEN}",
            reply.len()
        )));
    };
    if reply[0] != VERSION {
        return Err(AgentError::PortMapping(format!(
            "reply version {}",
            reply[0]
        )));
    }
    let result_code = u16::from_be_bytes([reply[2], reply[3]]);
    if result_code != 0 {
        return Err(AgentError::PortMapping(format!(
            "result code {result_code}"
        )));
    }
    if reply[1] != OPERATION_MAP_TCP_REPLY {
        return Err(AgentError::PortMapping(format!(
            "reply operation {} instead of {OPERATION_MAP_TCP_REPLY}",
            reply[1]
        )));
    }
    Ok(PortMapping {
        port: u16::from_be_bytes([reply[8], reply[9]]),
        lifetime: u32::from_be_bytes([reply[12], reply[13], reply[14], reply[15]]),
    })
}
