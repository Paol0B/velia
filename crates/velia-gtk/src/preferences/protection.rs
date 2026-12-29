//! "Protection": what is blocked, and what stays reachable.

use adw::prelude::*;
use velia_dbus::keys;

use super::parts;
use crate::{settings, t};

pub fn page() -> adw::PreferencesPage {
    let page = parts::page("protection", &t!("Protection"), "security-high-symbolic");
    let protect = adw::PreferencesGroup::new();
    protect.add(&settings::net_shield());
    protect.add(&settings::kill_switch());
    protect.add(&settings::switch(
        keys::ALLOW_LAN,
        &t!("Allow LAN Connections"),
        &t!("Keep printers and other local devices reachable while the kill switch blocks"),
    ));
    page.add(&protect);
    let ports = adw::PreferencesGroup::new();
    ports.add(&settings::port_forwarding());
    ports.add(&settings::switch(
        keys::PORT_NOTIFICATIONS,
        &t!("Port Change Notifications"),
        &t!("Notify when the forwarded port changes"),
    ));
    page.add(&ports);
    page
}
