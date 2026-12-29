//! "Split Tunneling": the mode, and the apps and addresses of the mode in
//! use. A change that closes or breaks open connections is confirmed first.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};
use velia_client::apps::{AppEntry, data_dirs, installed_apps, languages};
use velia_client::client::SettingValue;
use velia_core::settings::{MAX_SPLIT_ENTRIES, parse_split_ip};
use velia_dbus::{connection_state, keys, split_tunneling};

use super::parts::{self, Entry, Icon, Listing};
use crate::core::core;
use crate::{settings, t, window};

/// The installed apps; `None` while they are read.
type Apps = Rc<RefCell<Option<Vec<AppEntry>>>>;

/// The keys of the lists of the mode in use: apps and addresses.
fn lists_of(mode: &str) -> Option<(&'static str, &'static str)> {
    match mode {
        split_tunneling::EXCLUDE => Some((keys::SPLIT_EXCLUDE_APPS, keys::SPLIT_EXCLUDE_IPS)),
        split_tunneling::INCLUDE => Some((keys::SPLIT_INCLUDE_APPS, keys::SPLIT_INCLUDE_IPS)),
        _ => None,
    }
}

/// Whether the system holds the split now: a change can close connections.
fn engaged() -> bool {
    use connection_state::{CONNECTED, CONNECTING, RECONNECTING};
    [CONNECTING, CONNECTED, RECONNECTING].contains(&core().snapshot().connection_state.as_str())
}

pub fn page() -> adw::PreferencesPage {
    let page = parts::page(
        "split-tunneling",
        &t!("Split Tunneling"),
        "network-transmit-receive-symbolic",
    );
    page.add(&mode_group());

    let apps: Apps = Rc::default();
    let add_app = add_row(&t!("Add App…"));
    add_app.connect_activated(glib::clone!(
        #[strong]
        apps,
        move |_| app_page(&apps)
    ));
    let app_group = adw::PreferencesGroup::new();
    let app_list = Rc::new(Listing::new(
        &app_group,
        vec![add_app.clone().upcast()],
        |entry| remove(entry, true),
    ));
    let add_address = add_row(&t!("Add Address…"));
    add_address.connect_activated(|_| address_page());
    let address_group = adw::PreferencesGroup::new();
    let address_list = Rc::new(Listing::new(
        &address_group,
        vec![add_address.clone().upcast()],
        |entry| remove(entry, false),
    ));
    page.add(&app_group);
    page.add(&address_group);

    let show: Rc<dyn Fn()> = Rc::new(glib::clone!(
        #[weak]
        app_group,
        #[weak]
        address_group,
        #[strong]
        apps,
        move || {
            let mode = settings::text(keys::SPLIT_TUNNELING);
            // Off, and on the free plan: nothing is in use.
            let in_use = lists_of(&mode).filter(|_| !core().free_plan());
            app_group.set_visible(in_use.is_some());
            address_group.set_visible(in_use.is_some());
            let Some((apps_key, ips_key)) = in_use else {
                return;
            };
            let include = mode == split_tunneling::INCLUDE;
            app_group.set_title(&if include {
                t!("Apps That Use the VPN")
            } else {
                t!("Apps Outside the VPN")
            });
            app_group.set_description(Some(&settings::note(apps_key).unwrap_or_else(|| {
                t!(
                    "Apps started from the application menu are recognised. For a program started in a terminal, use “velia-cli run”."
                )
            })));
            address_group.set_title(&if include {
                t!("Addresses That Use the VPN")
            } else {
                t!("Addresses Outside the VPN")
            });
            address_group.set_description(settings::note(ips_key).as_deref());
            let saved = settings::list(apps_key);
            let editable = settings::editable(apps_key);
            let known = apps.borrow();
            // The picker shows the apps read when it opens.
            add_app.set_sensitive(known.is_some() && editable && saved.len() < MAX_SPLIT_ENTRIES);
            let entries = saved
                .into_iter()
                .map(|value| {
                    let app = known.iter().flatten().find(|app| app.id == value);
                    Entry {
                        title: app.map_or_else(|| value.clone(), |app| app.name.clone()),
                        icon: Icon::App(app.map(|app| app.icon.clone()).unwrap_or_default()),
                        value,
                    }
                })
                .collect();
            app_list.show(entries, editable);
            let saved = settings::list(ips_key);
            let editable = settings::editable(ips_key);
            add_address.set_sensitive(editable && saved.len() < MAX_SPLIT_ENTRIES);
            let entries = saved
                .into_iter()
                .map(|value| Entry {
                    title: value.clone(),
                    value,
                    icon: Icon::None,
                })
                .collect();
            address_list.show(entries, editable);
        }
    ));
    core().watch(&page, {
        let show = show.clone();
        move |_, _| show()
    });
    glib::spawn_future_local(async move {
        let read = gio::spawn_blocking(|| installed_apps(&data_dirs(), &languages())).await;
        apps.replace(Some(read.unwrap_or_default()));
        show();
    });
    page
}

fn add_row(title: &str) -> adw::ButtonRow {
    adw::ButtonRow::builder()
        .title(title)
        .start_icon_name("list-add-symbolic")
        .build()
}

/// What to say first about any of the split keys, the most serious first.
fn split_note() -> Option<String> {
    use velia_client::settings_view::KeyStatus;
    let all = [
        keys::SPLIT_TUNNELING,
        keys::SPLIT_EXCLUDE_APPS,
        keys::SPLIT_EXCLUDE_IPS,
        keys::SPLIT_INCLUDE_APPS,
        keys::SPLIT_INCLUDE_IPS,
    ];
    let rank = |status: KeyStatus| match status {
        KeyStatus::Locked => 0,
        KeyStatus::Applying => 1,
        KeyStatus::NotInEffect(_) => 2,
        KeyStatus::PendingReconnect => 3,
        KeyStatus::InEffect => 4,
    };
    let worst = all.into_iter().min_by_key(|key| rank(core().status(key)))?;
    settings::note(worst)
}

const MODES: [&str; 3] = [
    split_tunneling::OFF,
    split_tunneling::EXCLUDE,
    split_tunneling::INCLUDE,
];

fn mode_group() -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::new();
    let rows: Rc<RefCell<Vec<glib::WeakRef<adw::ActionRow>>>> = Rc::default();
    let made = parts::radios(
        &group,
        keys::SPLIT_TUNNELING,
        vec![
            (
                split_tunneling::OFF,
                t!("Off"),
                t!("Every app and address uses the VPN"),
            ),
            (
                split_tunneling::EXCLUDE,
                t!("Exclude"),
                t!("The apps and addresses you list stay outside the VPN"),
            ),
            (
                split_tunneling::INCLUDE,
                t!("Include"),
                t!("Only the apps and addresses you list use the VPN"),
            ),
        ],
        glib::clone!(
            #[strong]
            rows,
            move |mode| {
                let rows = rows
                    .borrow()
                    .iter()
                    .filter_map(glib::WeakRef::upgrade)
                    .collect();
                choose_mode(mode, rows);
            }
        ),
    );
    rows.replace(made.iter().map(ObjectExt::downgrade).collect());
    core().watch(&group, move |group, _| {
        group.set_description(Some(
            &split_note().unwrap_or_else(|| t!("Choose which apps and addresses use the VPN")),
        ));
        for row in &made {
            row.set_sensitive(settings::editable(keys::SPLIT_TUNNELING));
        }
    });
    group
}

/// Asks for a mode: from one mode in use to another choice, while the system
/// holds it, only after a confirmation.
fn choose_mode(mode: &'static str, rows: Vec<adw::ActionRow>) {
    let key = keys::SPLIT_TUNNELING;
    let saved = settings::text(key);
    let send = move || settings::set(key, SettingValue::Text(mode.into()));
    if !engaged() || lists_of(&saved).is_none() {
        send();
        return;
    }
    let (heading, body, answer) = if mode == split_tunneling::OFF {
        let body = if saved == split_tunneling::EXCLUDE {
            t!(
                "Every app and address will use the VPN. The apps now outside the VPN lose their open connections."
            )
        } else {
            t!(
                "Every app and address will use the VPN. The apps now outside the VPN, all those not on the list, lose their open connections."
            )
        };
        (t!("Turn Off Split Tunneling?"), body, t!("_Turn Off"))
    } else {
        let first = if mode == split_tunneling::INCLUDE {
            t!("Only the listed apps and addresses will use the VPN.")
        } else {
            t!("Every app and address will use the VPN except the listed ones.")
        };
        let body = format!(
            "{first} {}",
            t!(
                "Apps that move into the VPN lose their open connections; the connections of apps that move out of it may stop working."
            )
        );
        (
            t!("Change the Split Tunneling Mode?"),
            body,
            t!("C_hange Mode"),
        )
    };
    confirm(&heading, &body, &answer, move |agreed| {
        if agreed {
            send();
        } else {
            parts::uncheck(&rows, &MODES, key);
        }
    });
}

fn confirm(heading: &str, body: &str, answer: &str, done: impl Fn(bool) + 'static) {
    let dialog = adw::AlertDialog::new(Some(heading), Some(body));
    dialog.add_responses(&[("cancel", &t!("_Cancel")), ("apply", answer)]);
    dialog.set_response_appearance("apply", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    dialog.connect_response(None, move |_, response| done(response == "apply"));
    dialog.present(window::current().as_ref());
}

fn remove(entry: &Entry, app: bool) {
    let mode = settings::text(keys::SPLIT_TUNNELING);
    let Some((apps_key, ips_key)) = lists_of(&mode) else {
        return;
    };
    let key = if app { apps_key } else { ips_key };
    let value = entry.value.clone();
    let send = move || {
        let list = parts::without(settings::list(key), &value);
        settings::set(key, SettingValue::List(list));
    };
    if !engaged() {
        send();
        return;
    }
    let name = &entry.title;
    let exclude = mode == split_tunneling::EXCLUDE;
    let body = match (app, exclude) {
        (true, true) => t!(
            "%1 will use the VPN again. Its open connections will be closed.",
            name
        ),
        (true, false) => t!(
            "%1 will no longer use the VPN. Its open connections may stop working.",
            name
        ),
        (false, true) => t!(
            "Traffic to %1 will use the VPN again. Open connections to it may stop working.",
            name
        ),
        (false, false) => t!(
            "Traffic to %1 will no longer use the VPN. Open connections to it may stop working.",
            name
        ),
    };
    confirm(
        &t!("Remove %1?", name),
        &body,
        &t!("_Remove"),
        move |agreed| {
            if agreed {
                send();
            }
        },
    );
}

/// Adds `value` to the list `key`, once.
fn add(key: &str, value: String) {
    let mut list = settings::list(key);
    if settings::editable(key) && !list.contains(&value) {
        list.push(value);
        settings::set(key, SettingValue::List(list));
        parts::pop();
    }
}

fn app_page(apps: &Apps) {
    let mode = settings::text(keys::SPLIT_TUNNELING);
    let Some((key, _)) = lists_of(&mode) else {
        return;
    };
    let listed = settings::list(key);
    let rows = apps
        .borrow()
        .iter()
        .flatten()
        .filter(|app| !listed.contains(&app.id))
        .map(|app| {
            let row = adw::ActionRow::builder()
                .use_markup(false)
                .title(&app.name)
                .title_lines(1)
                .activatable(true)
                .build();
            row.add_prefix(&parts::app_icon(&app.icon));
            let id = app.id.clone();
            row.connect_activated(move |_| add(key, id.clone()));
            (app.name.clone(), row)
        })
        .collect();
    let warning = engaged().then(|| {
        if mode == split_tunneling::INCLUDE {
            t!("Apps that move into the VPN lose their open connections.")
        } else {
            t!("The open connections of apps that move out of the VPN may stop working.")
        }
    });
    parts::search(
        &t!("Add App"),
        &t!("Search apps"),
        &t!("No Apps Found"),
        warning,
        rows,
    );
}

/// Whether `text` may join the addresses `list`.
fn valid_address(text: &str, list: &[String]) -> bool {
    list.len() < MAX_SPLIT_ENTRIES
        && !list.iter().any(|saved| saved == text)
        && parse_split_ip(text).is_some()
}

fn address_page() {
    let Some((_, key)) = lists_of(&settings::text(keys::SPLIT_TUNNELING)) else {
        return;
    };
    let entry = adw::EntryRow::builder()
        .title(t!("Address and Prefix Length"))
        .build();
    let button = adw::ButtonRow::builder()
        .title(t!("Add"))
        .sensitive(false)
        .build();
    button.add_css_class("suggested-action");
    let mut description = t!("Type a network such as 10.0.0.0/8, or a single address with /32.");
    if engaged() {
        description.push(' ');
        description.push_str(&t!(
            "Open connections to addresses that move into or out of the VPN may stop working."
        ));
    }
    let apply = glib::clone!(
        #[weak]
        entry,
        move || {
            let text = entry.text().trim().to_string();
            if valid_address(&text, &settings::list(key)) {
                add(key, text);
            }
        }
    );
    entry.connect_changed(glib::clone!(
        #[weak]
        button,
        move |entry| {
            let text = entry.text();
            let text = text.trim();
            let valid = valid_address(text, &settings::list(key));
            button.set_sensitive(valid);
            if valid || text.is_empty() {
                entry.remove_css_class("error");
            } else {
                entry.add_css_class("error");
            }
        }
    ));
    entry.connect_entry_activated({
        let apply = apply.clone();
        move |_| apply()
    });
    button.connect_activated(move |_| apply());
    let fields = adw::PreferencesGroup::builder()
        .description(description)
        .build();
    fields.add(&entry);
    let actions = adw::PreferencesGroup::new();
    actions.add(&button);
    let page = adw::PreferencesPage::new();
    page.add(&fields);
    page.add(&actions);
    parts::push(&t!("Add Address"), &page, None);
    entry.grab_focus();
}

#[cfg(test)]
mod tests {
    use super::valid_address;

    #[test]
    fn addresses_are_networks_in_canonical_form() {
        let list = vec!["10.0.0.0/8".to_string()];
        assert!(valid_address("192.168.1.5/32", &list));
        assert!(valid_address("2001:db8::/32", &list));
        assert!(!valid_address("10.0.0.0/8", &list));
        assert!(!valid_address("192.168.1.5", &list));
        assert!(!valid_address("192.168.1.5/24", &list));
        assert!(!valid_address("0.0.0.0/0", &list));
    }
}
