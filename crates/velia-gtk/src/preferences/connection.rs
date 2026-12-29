//! "Connection": the protocol, where "Connect" goes, the locations never
//! chosen, and the Wi-Fi networks.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;
use velia_client::client::{Reply, Request, SettingValue, Target};
use velia_core::distro::Family;
use velia_core::recents::TargetValue;
use velia_core::settings::{
    ExcludedLocation, MAX_EXCLUDED_LOCATIONS, MAX_TRUSTED_NETWORKS, parse_trusted_network,
};
use velia_dbus::{keys, protocol};

use super::parts::{self, Entry, Icon, Listing};
use crate::core::core;
use crate::{actions, countries, settings, t, text, window};

pub fn page() -> adw::PreferencesPage {
    let page = parts::page("connection", &t!("Connection"), "network-vpn-symbolic");
    page.add(&protocol_group());
    page.add(&speed_group());
    page.add(&locations_group());
    page.add(&wifi_group());
    page
}

fn protocol_group() -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title(t!("Protocol"))
        .build();
    let rows = parts::radios(
        &group,
        keys::PROTOCOL,
        vec![
            (
                protocol::SMART,
                t!("Smart"),
                t!("Picks the protocol that works best on your network"),
            ),
            (protocol::WIREGUARD, t!("WireGuard"), t!("Fast and modern")),
            (
                protocol::STEALTH,
                t!("Stealth"),
                t!("Hides that you use a VPN, for networks that block it"),
            ),
        ],
        |value| settings::set(keys::PROTOCOL, SettingValue::Text(value.into())),
    );
    let install = parts::link(&t!("Install Stealth"), install_stealth);
    group.add(&install);
    core().watch(&group, move |group, _| {
        group.set_description(settings::note(keys::PROTOCOL).as_deref());
        let available = core().snapshot().stealth_available;
        for (row, stealth) in rows.iter().zip([false, false, true]) {
            row.set_sensitive(settings::editable(keys::PROTOCOL) && (available || !stealth));
        }
        install.set_visible(!available);
    });
    group
}

fn speed_group() -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::new();
    group.add(&settings::switch(
        keys::VPN_ACCELERATOR,
        &t!("VPN Accelerator"),
        &t!("Makes distant servers faster"),
    ));
    group
}

/// The subpage that says how to install Proton's plugin on this system.
fn install_stealth() {
    let os_release = std::fs::read_to_string("/etc/os-release")
        .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))
        .unwrap_or_default();
    let family = Family::detect(
        &os_release,
        std::path::Path::new("/run/ostree-booted").exists(),
    );
    let explanation = match family {
        Family::FedoraAtomic => t!(
            "Add Proton’s repository as Proton’s guide for Fedora says, with rpm-ostree install in place of dnf install. Then run this command and restart the computer."
        ),
        Family::Fedora | Family::Debian => t!(
            "Add Proton’s repository as Proton’s guide says. Then run this command and restart the computer."
        ),
        Family::Arch => t!("Run this command and restart the computer."),
        Family::Other => t!(
            "Install Proton’s package python3-proton-vpn-api-core, which contains the protun plugin. Proton’s guide explains how. Then restart the computer."
        ),
    };
    let group = adw::PreferencesGroup::builder()
        .description(explanation)
        .build();
    let command = family.stealth_install_command();
    if !command.is_empty() {
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title(command)
            .title_selectable(true)
            .build();
        row.add_css_class("monospace");
        let copy = gtk::Button::builder()
            .icon_name("edit-copy-symbolic")
            .tooltip_text(t!("Copy Command"))
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        copy.connect_clicked(move |_| actions::copy(command));
        row.add_suffix(&copy);
        group.add(&row);
    }
    let guide = adw::ButtonRow::builder()
        .title(t!("Open Proton’s Guide"))
        .build();
    guide.connect_activated(move |_| actions::open_uri(family.proton_guide_url()));
    group.add(&guide);
    let page = adw::PreferencesPage::new();
    page.add(&group);
    parts::push(&t!("Install Stealth"), &page, None);
}

/// The choices of "Default Connection". `Saved` is a target chosen
/// elsewhere: it is shown, never sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Default {
    Fastest,
    Random,
    Last,
    Saved,
}

const DEFAULTS: [Default; 4] = [
    Default::Fastest,
    Default::Random,
    Default::Last,
    Default::Saved,
];

fn flag(key: &str) -> Target {
    Target::from([(key.to_string(), TargetValue::Flag(true))])
}

fn default_of(saved: Option<&SettingValue>) -> Default {
    match saved {
        None => Default::Fastest,
        Some(SettingValue::Dict(target)) if target.is_empty() => Default::Fastest,
        Some(SettingValue::Dict(target)) if *target == flag(keys::RANDOM) => Default::Random,
        Some(SettingValue::Dict(target)) if *target == flag(keys::LAST) => Default::Last,
        Some(_) => Default::Saved,
    }
}

fn target_of(choice: Default) -> Option<SettingValue> {
    match choice {
        Default::Fastest => Some(SettingValue::Dict(Target::new())),
        Default::Random => Some(SettingValue::Dict(flag(keys::RANDOM))),
        Default::Last => Some(SettingValue::Dict(flag(keys::LAST))),
        Default::Saved => None,
    }
}

fn default_row() -> adw::ComboRow {
    let model = gtk::StringList::new(&[
        &t!("Fastest country"),
        &t!("Random country"),
        &t!("Last connection"),
    ]);
    let row = adw::ComboRow::builder()
        .title(t!("Default Connection"))
        .model(&model)
        .build();
    // Set while the row is made to show the saved value: nothing is asked.
    let showing = Rc::new(Cell::new(false));
    row.connect_selected_notify(glib::clone!(
        #[strong]
        showing,
        move |row| {
            let saved = default_of(settings::value(keys::DEFAULT_CONNECTION).as_ref());
            if !showing.get()
                && let Some(&choice) = DEFAULTS.get(row.selected() as usize)
                && choice != saved
                && let Some(target) = target_of(choice)
            {
                settings::set(keys::DEFAULT_CONNECTION, target);
            }
        }
    ));
    settings::follow(
        &row,
        keys::DEFAULT_CONNECTION,
        &t!("Where “Connect” goes"),
        move |row| {
            let key = keys::DEFAULT_CONNECTION;
            let saved = default_of(settings::value(key).as_ref());
            showing.set(true);
            let custom = saved == Default::Saved;
            if custom != (model.n_items() == 4) {
                if custom {
                    model.append(&t!("Saved connection"));
                } else if settings::editable(key) {
                    model.remove(3);
                }
            }
            if let Some(index) = DEFAULTS.iter().position(|c| *c == saved) {
                row.set_selected(index as u32);
            }
            showing.set(false);
        },
    );
    row
}

fn locations_group() -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title(t!("Locations"))
        .build();
    group.add(&default_row());
    let (excluded, number) = parts::counted_link(&t!("Excluded Locations"), excluded_page);
    group.add(&excluded);
    core().watch(&excluded, move |row, _| {
        let key = keys::EXCLUDED_LOCATIONS;
        number.set_label(&settings::list(key).len().to_string());
        row.set_subtitle(
            &settings::note(key)
                .unwrap_or_else(|| t!("Never used by the fastest and random connections")),
        );
    });
    group.add(&settings::switch(
        keys::AUTO_CONNECT,
        &t!("Connect at Login"),
        &t!("Connect when you log in to the computer"),
    ));
    group
}

/// What to call an excluded location: the country, or the city in it.
fn location_title(code: &str) -> String {
    match code.parse::<ExcludedLocation>() {
        Ok(ExcludedLocation {
            country,
            city: Some(city),
        }) => format!("{city}, {}", countries::name(&country.to_string())),
        _ => countries::name(code),
    }
}

fn excluded_page() {
    let key = keys::EXCLUDED_LOCATIONS;
    let add = adw::ButtonRow::builder()
        .title(t!("Add Location…"))
        .start_icon_name("list-add-symbolic")
        .build();
    add.connect_activated(|_| country_page());
    let group = adw::PreferencesGroup::builder()
        .description(t!(
            "The fastest and random connections never use these countries and cities."
        ))
        .build();
    let listing = Listing::new(&group, vec![add.clone().upcast()], move |entry| {
        let list = parts::without(settings::list(key), &entry.value);
        settings::set(key, SettingValue::List(list));
    });
    core().watch(&group, move |_, _| {
        let saved = settings::list(key);
        let editable = settings::editable(key);
        add.set_sensitive(editable && saved.len() < MAX_EXCLUDED_LOCATIONS);
        let entries = saved
            .into_iter()
            .map(|value| Entry {
                title: location_title(&value),
                icon: Icon::Flag(value.split('/').next().unwrap_or_default().to_string()),
                value,
            })
            .collect();
        listing.show(entries, editable);
    });
    let page = adw::PreferencesPage::new();
    page.add(&group);
    parts::push(&t!("Excluded Locations"), &page, None);
}

/// Adds `location`, a country or `US/Miami`, to the excluded ones.
fn exclude(location: &str) -> bool {
    let key = keys::EXCLUDED_LOCATIONS;
    let mut list = settings::list(key);
    let new = settings::editable(key)
        && list.len() < MAX_EXCLUDED_LOCATIONS
        && !list.iter().any(|saved| saved == location);
    if new {
        list.push(location.to_string());
        settings::set(key, SettingValue::List(list));
    }
    new
}

/// The country and those of its cities that can still be excluded.
fn city_page(code: &str, country: &str) {
    let (code, country) = (code.to_string(), country.to_string());
    glib::spawn_future_local(async move {
        let request = Request::ListServers {
            country: Some(code.clone()),
            query: None,
        };
        let servers = match core().call(request).await {
            Some(Ok(Reply::Servers(servers))) => servers,
            Some(Err(error)) => return window::toast(&text::refusal(&error)),
            _ => return,
        };
        let excluded = settings::list(keys::EXCLUDED_LOCATIONS);
        let cities: BTreeSet<String> = servers.into_iter().filter_map(|s| s.city).collect();
        let whole = (code.clone(), t!("All of %1", country));
        let rows = std::iter::once(whole)
            .chain(
                cities
                    .into_iter()
                    .map(|city| (format!("{code}/{city}"), city)),
            )
            .filter(|(location, _)| !excluded.contains(location))
            .map(|(location, city)| {
                let row = adw::ActionRow::builder()
                    .use_markup(false)
                    .title(&city)
                    .activatable(true)
                    .build();
                row.connect_activated(move |_| {
                    if exclude(&location) {
                        // This page and the countries.
                        parts::pop();
                        parts::pop();
                    }
                });
                (city, row)
            })
            .collect();
        parts::search(
            &country,
            &t!("Search cities"),
            &t!("No Cities Found"),
            None,
            rows,
        );
    });
}

/// The countries that can still be excluded, with a search. A row opens the
/// choice between the whole country and one of its cities.
fn country_page() {
    let key = keys::EXCLUDED_LOCATIONS;
    let excluded = settings::list(key);
    let mut choices: Vec<(String, String)> = core()
        .countries()
        .iter()
        .filter(|country| !excluded.contains(&country.code))
        .map(|country| (countries::name(&country.code), country.code.clone()))
        .collect();
    choices.sort_by_cached_key(|(name, _)| name.to_lowercase());
    let rows = choices
        .into_iter()
        .map(|(name, code)| {
            let row = adw::ActionRow::builder()
                .use_markup(false)
                .title(&name)
                .activatable(true)
                .build();
            row.add_prefix(&countries::flag(&code));
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            row.connect_activated(glib::clone!(
                #[strong]
                name,
                move |_| city_page(&code, &name)
            ));
            (name, row)
        })
        .collect();
    parts::search(
        &t!("Add Location"),
        &t!("Search countries"),
        &t!("No Countries Found"),
        None,
        rows,
    );
}

fn wifi_group() -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder().title(t!("Wi-Fi")).build();
    group.add(&settings::switch(
        keys::CONNECT_ON_UNTRUSTED_WIFI,
        &t!("Connect on Untrusted Wi-Fi"),
        &t!("Connect when you join a network that is not trusted"),
    ));
    let (trusted, number) = parts::counted_link(&t!("Trusted Networks"), trusted_page);
    group.add(&trusted);
    core().watch(&trusted, move |row, _| {
        let key = keys::TRUSTED_NETWORKS;
        number.set_label(&settings::list(key).len().to_string());
        row.set_subtitle(&settings::note(key).unwrap_or_default());
    });
    group
}

fn trusted_page() {
    let key = keys::TRUSTED_NETWORKS;
    let name = parts::adder(key, &t!("Network Name"), |text, list| {
        list.len() < MAX_TRUSTED_NETWORKS
            && !list.iter().any(|saved| saved == text)
            && parse_trusted_network(text).is_some()
    });
    let current = adw::ButtonRow::builder()
        .title(t!("Add Current Network"))
        .start_icon_name("list-add-symbolic")
        .build();
    current.connect_activated(move |_| {
        let mut list = settings::list(key);
        if let Some(wifi) = &core().snapshot().wifi
            && !list.contains(&wifi.ssid)
        {
            list.push(wifi.ssid.clone());
            settings::set(key, SettingValue::List(list));
        }
    });
    let group = adw::PreferencesGroup::builder()
        .description(t!(
            "Velia does not connect by itself on these Wi-Fi networks."
        ))
        .build();
    let tail = vec![name.upcast(), current.clone().upcast()];
    let listing = Listing::new(&group, tail, move |entry| {
        let list = parts::without(settings::list(key), &entry.value);
        settings::set(key, SettingValue::List(list));
    });
    core().watch(&group, move |_, _| {
        let saved = settings::list(key);
        let editable = settings::editable(key);
        let untrusted = core().snapshot().wifi.as_ref().is_some_and(|wifi| {
            !saved.contains(&wifi.ssid) && parse_trusted_network(&wifi.ssid).is_some()
        });
        current.set_visible(untrusted && saved.len() < MAX_TRUSTED_NETWORKS);
        current.set_sensitive(editable);
        let entries = saved
            .into_iter()
            .map(|value| Entry {
                title: value.clone(),
                value,
                icon: Icon::None,
            })
            .collect();
        listing.show(entries, editable);
    });
    let page = adw::PreferencesPage::new();
    page.add(&group);
    parts::push(&t!("Trusted Networks"), &page, None);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_default_chosen_elsewhere_is_never_sent() {
        let custom = SettingValue::Dict(Target::from([(
            keys::COUNTRY.to_string(),
            TargetValue::Text("CH".into()),
        )]));
        assert_eq!(default_of(Some(&custom)), Default::Saved);
        assert_eq!(target_of(Default::Saved), None);
    }

    #[test]
    fn default_choices_round_trip() {
        assert_eq!(default_of(None), Default::Fastest);
        for choice in [Default::Fastest, Default::Random, Default::Last] {
            assert_eq!(default_of(target_of(choice).as_ref()), choice);
        }
    }
}
