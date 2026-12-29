//! `velia-helper` cannot depend on `velia-net`: the fwmark the tunnel sets
//! is written twice, and this test keeps the copies equal.

#[test]
fn fwmark_matches_the_helper_contract() {
    assert_eq!(velia_net::VELIA_FWMARK, velia_dbus::helper::VELIA_FWMARK);
}
