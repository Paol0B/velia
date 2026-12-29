//! The service holds its own copies of the tunnel's fixed values (they are
//! never D-Bus arguments). `velia-net` is only a dev-dependency here, so the
//! service does not link it; this test keeps the copies equal.

use std::net::IpAddr;

#[test]
fn tunnel_constants_match_velia_net() {
    assert_eq!(velia_helper::TUNNEL_INTERFACE, velia_net::TUNNEL_INTERFACE);
    assert_eq!(
        IpAddr::from(velia_helper::TUNNEL_IPV4),
        velia_net::TUNNEL_IPV4_ADDRESS.parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        IpAddr::from(velia_helper::TUNNEL_IPV6),
        velia_net::TUNNEL_IPV6_ADDRESS.parse::<IpAddr>().unwrap()
    );
    assert_eq!(velia_helper::nft::FWMARK, velia_net::VELIA_FWMARK);
}

/// NetworkManager names the tunnel's routing table after the profile's
/// fwmark (table 1447382081, rule 30965 `not fwmark ... lookup`).
#[test]
fn tunnel_table_is_the_fwmark_of_the_profile() {
    assert_eq!(velia_helper::split::TUNNEL_TABLE, velia_net::VELIA_FWMARK);
}
