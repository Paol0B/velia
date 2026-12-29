//! `velia-helper`, the privileged service of Velia.
#![deny(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};

pub mod authority;
pub mod caller;
pub mod kernel;
pub mod modes;
pub mod nft;
pub mod policy;
pub mod service;
pub mod split;
pub mod store;

/// The tunnel's interface, as `velia_net::TUNNEL_INTERFACE`. Fixed in the
/// service, never a D-Bus argument; `tests/constants.rs` keeps the copies equal.
pub const TUNNEL_INTERFACE: &str = "velia0";
/// The tunnel's IPv4 address, as `velia_net::TUNNEL_IPV4_ADDRESS`.
pub const TUNNEL_IPV4: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 2);
/// The tunnel's IPv6 address, as `velia_net::TUNNEL_IPV6_ADDRESS`.
pub const TUNNEL_IPV6: Ipv6Addr = Ipv6Addr::new(0x2a07, 0xb944, 0, 0, 0, 0, 2, 2);
