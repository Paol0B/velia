//! Velia's client of Proton's local agent, inside the tunnel, and of its
//! NAT-PMP gateway, reused from
//! ProtonVPN/python-proton-vpn-api-core (GPL-3.0-or-later) as each module
//! says.
//!
//! - [`AgentConnection`]: TLS to [`AGENT_ADDR`], the server checked against
//!   Proton's two roots ([`AgentRoots`]) and the server's name, the client
//!   authenticated with the session's certificate and Ed25519 key. Then
//!   messages of at most [`MAX_MESSAGE_LEN`] bytes, each after its 4-byte
//!   big-endian length: [`Request`] out, [`Response`] in.
//! - [`request_tcp_mapping`]: a TCP port mapping from [`NAT_PMP_ADDR`].
//!
//! Of the agent, only the connection has a time limit. A request, once its
//! first byte has left, is never cut short ([`AgentWriter::send`]); reads
//! wait for the agent and are cancel-safe ([`AgentReader::read`]). Each
//! NAT-PMP request waits a set time to be sent and for its reply. Nothing
//! here blocks a thread.

mod connection;
mod error;
mod message;
mod natpmp;
mod roots;

pub use connection::{AGENT_ADDR, AgentConnection, AgentCredentials, AgentReader, AgentWriter};
pub use error::AgentError;
pub use message::{
    AgentFeatures, ConnectionDetails, MAX_MESSAGE_LEN, NetShieldStats, Reason, ReasonCode, Request,
    Response, State, Status,
};
pub use natpmp::{NAT_PMP_ADDR, PortMapping, request_tcp_mapping};
pub use roots::AgentRoots;
