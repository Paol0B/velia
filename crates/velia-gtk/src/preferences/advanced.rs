//! "Advanced": alternative routing, IPv6, the NAT type and custom DNS.

use std::net::IpAddr;

use adw::prelude::*;
use gtk::glib;
use velia_client::client::SettingValue;
use velia_core::settings::MAX_CUSTOM_DNS;
use velia_dbus::{keys, kill_switch};

use super::parts::{self, Entry, Icon, Listing};
use crate::core::core;
use crate::{settings, t, window};

pub fn page() -> adw::PreferencesPage {
    let page = parts::page("advanced", &t!("Advanced"), "applications-system-symbolic");
    let group = adw::PreferencesGroup::new();
    group.add(&routing_row());
    group.add(&settings::switch(
        keys::IPV6,
        &t!("IPv6"),
        &t!("Let IPv6 traffic go through the VPN"),
    ));
    group.add(&settings::switch(
        keys::MODERATE_NAT,
        &t!("Moderate NAT"),
        &t!("Some games and apps work better, with less protection than strict NAT"),
    ));
    page.add(&group);
    page.add(&dns_group());
    page
}

/// Turning it off with the kill switch on cuts the way to the service, so
/// it is confirmed first.
fn routing_row() -> adw::SwitchRow {
    let key = keys::ALTERNATIVE_ROUTING;
    let row = adw::SwitchRow::builder()
        .title(t!("Alternative Routing"))
        .build();
    row.connect_active_notify(move |row| {
        if row.is_active() == settings::is_on(key) {
            return;
        }
        let level = settings::text(keys::KILL_SWITCH);
        if row.is_active() || level.is_empty() || level == kill_switch::OFF {
            settings::set(key, SettingValue::Bool(row.is_active()));
        } else {
            confirm_off(row);
        }
    });
    settings::follow(
        &row,
        key,
        &t!("Reach Proton through other routes when the usual ones are blocked"),
        move |row| {
            if settings::editable(key) || row.is_active() == settings::is_on(key) {
                row.set_active(settings::is_on(key));
            }
        },
    );
    row
}

fn confirm_off(row: &adw::SwitchRow) {
    let dialog = adw::AlertDialog::new(
        Some(&t!("Turn Off Alternative Routing?")),
        Some(&t!(
            "With the kill switch on, Velia reaches the VPN service only through alternative routing. Sign-in and new certificates will fail."
        )),
    );
    dialog.add_responses(&[("cancel", &t!("_Cancel")), ("turn-off", &t!("_Turn Off"))]);
    dialog.set_response_appearance("turn-off", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    dialog.connect_response(
        None,
        glib::clone!(
            #[weak]
            row,
            move |_, response| {
                if response == "turn-off" {
                    settings::set(keys::ALTERNATIVE_ROUTING, SettingValue::Bool(false));
                } else {
                    row.set_active(settings::is_on(keys::ALTERNATIVE_ROUTING));
                }
            }
        ),
    );
    dialog.present(window::current().as_ref());
}

/// Whether `text` may join the DNS servers `list`.
fn valid_dns(text: &str, list: &[String]) -> bool {
    list.len() < MAX_CUSTOM_DNS
        && !list.iter().any(|saved| saved == text)
        && text.parse::<IpAddr>().is_ok()
}

fn dns_group() -> adw::PreferencesGroup {
    let key = keys::CUSTOM_DNS;
    let address = parts::adder(key, &t!("DNS Server Address"), valid_dns);
    let group = adw::PreferencesGroup::builder()
        .title(t!("Custom DNS Servers"))
        .build();
    let listing = Listing::new(&group, vec![address.clone().upcast()], move |entry| {
        let list = parts::without(settings::list(key), &entry.value);
        settings::set(key, SettingValue::List(list));
    });
    core().watch(&group, move |group, _| {
        let saved = settings::list(key);
        group.set_description(Some(&settings::note(key).unwrap_or_else(|| {
            t!("Up to 3 IP addresses. While they are set, NetShield is off.")
        })));
        address.set_visible(saved.len() < MAX_CUSTOM_DNS);
        let entries = saved
            .into_iter()
            .map(|value| Entry {
                title: value.clone(),
                value,
                icon: Icon::None,
            })
            .collect();
        listing.show(entries, settings::editable(key));
    });
    group
}

#[cfg(test)]
mod tests {
    use super::valid_dns;

    #[test]
    fn dns_servers_are_up_to_three_distinct_addresses() {
        let mut list = vec!["1.1.1.1".to_string()];
        assert!(valid_dns("2606:4700::1111", &list));
        assert!(!valid_dns("1.1.1.1", &list));
        assert!(!valid_dns("10.0.0.0/8", &list));
        assert!(!valid_dns("dns.example", &list));
        list.extend(["8.8.8.8".to_string(), "9.9.9.9".to_string()]);
        assert!(!valid_dns("8.8.4.4", &list));
    }
}
