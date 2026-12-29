//! The rows that show and change one key of `Settings`. A row always shows
//! the value the daemon saved: a change asks, and the row follows the
//! answer. What keeps the value from being in effect goes in the subtitle.

use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;
use velia_client::client::{Request, SettingValue};
use velia_client::settings_view::{KeyStatus, Reason};
use velia_dbus::{keys, kill_switch};

use crate::core::{Presence, core};
use crate::{actions, t, tn, window};

/// The saved value of `key`.
pub fn value(key: &str) -> Option<SettingValue> {
    core().snapshot().settings.get(key).cloned()
}

pub fn is_on(key: &str) -> bool {
    value(key) == Some(SettingValue::Bool(true))
}

pub fn text(key: &str) -> String {
    match value(key) {
        Some(SettingValue::Text(text)) => text,
        _ => String::new(),
    }
}

pub fn list(key: &str) -> Vec<String> {
    match value(key) {
        Some(SettingValue::List(items)) => items,
        _ => Vec::new(),
    }
}

/// Asks the daemon to save `value`.
pub fn set(key: &str, value: SettingValue) {
    actions::send(Request::SetSettings([(key.to_string(), value)].into()));
}

/// Whether `key` may be changed now: the plan has it, and no call that
/// changes it is in flight.
pub fn editable(key: &str) -> bool {
    core().presence() == Presence::Present
        && core().exclusive().is_none()
        && !matches!(core().status(key), KeyStatus::Locked | KeyStatus::Applying)
}

fn reason(reason: Reason) -> String {
    match reason {
        Reason::HelperMissing => {
            t!("Not in effect: the Velia system service is not installed or not running")
        }
        Reason::HelperFailed => t!("Not in effect: the Velia system service failed"),
        Reason::NotAuthorized => t!("Not in effect: the change was not authorized"),
        Reason::NotApplied => t!("Not in effect: the system service is not holding it"),
    }
}

/// What to say about `key` instead of its description; `None` while its
/// value is in effect.
pub fn note(key: &str) -> Option<String> {
    match core().status(key) {
        KeyStatus::InEffect => None,
        KeyStatus::Applying => Some(t!("Applying…")),
        KeyStatus::PendingReconnect => Some(t!("Reconnect to apply")),
        KeyStatus::NotInEffect(why) => Some(reason(why)),
        KeyStatus::Locked => Some(t!("Requires a paid plan")),
    }
}

/// Keeps `row` in step with `key`: its subtitle, whether it can be used,
/// and the value through `show`.
pub fn follow<R: IsA<adw::ActionRow> + IsA<gtk::Widget> + IsA<glib::Object>>(
    row: &R,
    key: &'static str,
    description: &str,
    show: impl Fn(&R) + 'static,
) {
    let description = description.to_string();
    core().watch(row, move |row, _| {
        show(row);
        row.set_subtitle(&note(key).unwrap_or_else(|| description.clone()));
        row.set_sensitive(editable(key));
    });
}

/// The switch of the boolean `key`.
pub fn switch(key: &'static str, title: &str, description: &str) -> adw::SwitchRow {
    let row = adw::SwitchRow::builder().title(title).build();
    row.connect_active_notify(move |row| {
        if row.is_active() != is_on(key) {
            set(key, SettingValue::Bool(row.is_active()));
        }
    });
    // A refused change ends the call: the switch goes back.
    follow(&row, key, description, move |row| {
        if editable(key) || row.is_active() == is_on(key) {
            row.set_active(is_on(key));
        }
    });
    row
}

/// The choice of `key` among `choices`, value and name. `change` replaces
/// the plain [`set`].
pub fn choice(
    key: &'static str,
    title: &str,
    description: &str,
    choices: Vec<(SettingValue, String)>,
    change: impl Fn(SettingValue) + 'static,
) -> adw::ComboRow {
    let names: Vec<&str> = choices.iter().map(|(_, name)| name.as_str()).collect();
    let row = adw::ComboRow::builder()
        .title(title)
        .model(&gtk::StringList::new(&names))
        .build();
    whole_choices(&row);
    let values: Rc<Vec<SettingValue>> = Rc::new(choices.into_iter().map(|(v, _)| v).collect());
    let saved = {
        let values = values.clone();
        move || {
            let saved = value(key)?;
            values.iter().position(|v| *v == saved)
        }
    };
    {
        let saved = saved.clone();
        row.connect_selected_notify(move |row| {
            let selected = row.selected() as usize;
            if saved().is_some_and(|saved| saved != selected)
                && let Some(value) = values.get(selected)
            {
                change(value.clone());
            }
        });
    }
    follow(&row, key, description, move |row| {
        let index = saved().map_or(gtk::INVALID_LIST_POSITION, |i| i as u32);
        if editable(key) && row.selected() != index {
            row.set_selected(index);
        }
    });
    row
}

/// Shows the chosen name of `row` whole: in a narrow window the text beside
/// it wraps instead. The list keeps the mark on the chosen one.
fn whole_choices(row: &adw::ComboRow) {
    let name = |item: &gtk::ListItem| {
        item.item()
            .and_downcast::<gtk::StringObject>()
            .map(|name| name.string())
            .unwrap_or_default()
    };
    let chosen = gtk::SignalListItemFactory::new();
    chosen.connect_bind(move |_, item| {
        if let Some(item) = item.downcast_ref::<gtk::ListItem>() {
            item.set_child(Some(&gtk::Label::new(Some(&name(item)))));
        }
    });
    let listed = gtk::SignalListItemFactory::new();
    listed.connect_bind(glib::clone!(
        #[weak]
        row,
        move |_, item| {
            let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            let line = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            line.append(&gtk::Label::new(Some(&name(item))));
            let mark = gtk::Image::from_icon_name("object-select-symbolic");
            line.append(&mark);
            let position = item.position();
            row.bind_property("selected", &mark, "opacity")
                .transform_to(move |_, selected: u32| {
                    Some(if selected == position { 1.0 } else { 0.0 })
                })
                .sync_create()
                .build();
            item.set_child(Some(&line));
        }
    ));
    row.set_factory(Some(&chosen));
    row.set_list_factory(Some(&listed));
}

/// What NetShield blocked on this connection.
fn blocked() -> String {
    let Some(blocked) = core().blocked() else {
        return String::new();
    };
    t!(
        "Blocked %1, %2 and %3",
        tn!("%1 ad", "%1 ads", blocked.ads),
        tn!("%1 tracker", "%1 trackers", blocked.trackers),
        tn!("%1 malicious site", "%1 malicious sites", blocked.malware)
    )
}

/// NetShield. Custom DNS servers turn it off.
pub fn net_shield() -> adw::ComboRow {
    let row = choice(
        keys::NET_SHIELD,
        &t!("NetShield"),
        "",
        vec![
            (SettingValue::Uint(0), t!("Off")),
            (SettingValue::Uint(1), t!("Malware")),
            (SettingValue::Uint(2), t!("Malware and ads")),
        ],
        |value| set(keys::NET_SHIELD, value),
    );
    core().watch(&row, |row, _| {
        let by_dns = !core().free_plan() && !list(keys::CUSTOM_DNS).is_empty();
        row.set_subtitle(&if by_dns {
            t!("Off while custom DNS servers are set")
        } else {
            note(keys::NET_SHIELD).unwrap_or_else(|| match value(keys::NET_SHIELD) {
                _ if core().blocked().is_some() => blocked(),
                Some(SettingValue::Uint(1)) => t!("Blocks malware"),
                Some(SettingValue::Uint(2)) => t!("Blocks malware, ads and trackers"),
                _ => t!("Does not block anything"),
            })
        });
    });
    row
}

/// The kill switch. Its state in the kernel matters more than the saved
/// value: "off" that still blocks, or "advanced" that does not, says so.
pub fn kill_switch() -> adw::ComboRow {
    let level = |name: &str| SettingValue::Text(name.to_string());
    let row = choice(
        keys::KILL_SWITCH,
        &t!("Kill Switch"),
        "",
        vec![
            (level(kill_switch::OFF), t!("Off")),
            (level(kill_switch::STANDARD), t!("Standard")),
            (level(kill_switch::ADVANCED), t!("Advanced")),
        ],
        |_| {},
    );
    row.connect_selected_notify(|row| {
        let asked = match row.selected() {
            0 => kill_switch::OFF,
            1 => kill_switch::STANDARD,
            2 => kill_switch::ADVANCED,
            _ => return,
        };
        if text(keys::KILL_SWITCH) != asked {
            choose_kill_switch(row, asked);
        }
    });
    core().watch(&row, |row, _| row.set_subtitle(&kill_switch_note()));
    row
}

fn kill_switch_note() -> String {
    let saved = text(keys::KILL_SWITCH);
    if core().is_busy("DisableKillSwitch") {
        return t!("Waiting for authorization. A password prompt may be open in another window.");
    }
    match core().status(keys::KILL_SWITCH) {
        KeyStatus::NotInEffect(_) if saved == kill_switch::OFF => {
            t!("The kill switch may still be blocking the internet")
        }
        KeyStatus::NotInEffect(why) => reason(why),
        KeyStatus::Applying => t!("Applying…"),
        _ => match saved.as_str() {
            kill_switch::STANDARD => t!("Blocks the internet if the VPN connection drops"),
            kill_switch::ADVANCED => {
                t!("Blocks the internet whenever the VPN is off, also after a restart")
            }
            _ => t!("Does not block the internet when the VPN is off"),
        },
    }
}

/// Asks for a level of the kill switch: "off" goes through the call that can
/// ask for a password, "advanced" is confirmed first.
fn choose_kill_switch(row: &adw::ComboRow, asked: &'static str) {
    match asked {
        kill_switch::OFF => actions::disable_kill_switch(),
        kill_switch::ADVANCED => {
            let dialog = adw::AlertDialog::new(
                Some(&t!("Turn On the Advanced Kill Switch?")),
                Some(&t!(
                    "It blocks the internet whenever the VPN is off, also after a restart. Turning it off later may require an administrator password."
                )),
            );
            dialog.add_responses(&[("cancel", &t!("_Cancel")), ("turn-on", &t!("_Turn On"))]);
            dialog.set_response_appearance("turn-on", adw::ResponseAppearance::Suggested);
            dialog.set_default_response(Some("turn-on"));
            dialog.set_close_response("cancel");
            let row = row.downgrade();
            dialog.connect_response(None, move |_, response| {
                if response == "turn-on" {
                    set(
                        keys::KILL_SWITCH,
                        SettingValue::Text(kill_switch::ADVANCED.into()),
                    );
                } else if let Some(row) = row.upgrade() {
                    let saved = text(keys::KILL_SWITCH);
                    row.set_selected(u32::from(saved == kill_switch::STANDARD));
                }
            });
            dialog.present(window::current().as_ref());
        }
        _ => set(keys::KILL_SWITCH, SettingValue::Text(asked.into())),
    }
}

/// Port forwarding, with the active port and a button that copies it.
pub fn port_forwarding() -> adw::SwitchRow {
    let row = switch(keys::PORT_FORWARDING, &t!("Port Forwarding"), "");
    let copy = gtk::Button::builder()
        .icon_name("edit-copy-symbolic")
        .tooltip_text(t!("Copy Port Number"))
        .valign(gtk::Align::Center)
        .css_classes(["flat"])
        .build();
    copy.connect_clicked(|_| {
        if let Some(port) = core().snapshot().connection.forwarded_port {
            actions::copy(&port.to_string());
        }
    });
    row.add_suffix(&copy);
    core().watch(
        &row,
        glib::clone!(
            #[weak]
            copy,
            move |row, _| {
                let snapshot = core().snapshot();
                let port = snapshot.connection.forwarded_port;
                copy.set_visible(port.is_some());
                let connected =
                    snapshot.connection_state == velia_dbus::connection_state::CONNECTED;
                row.set_subtitle(&match (note(keys::PORT_FORWARDING), port) {
                    (Some(note), _) => note,
                    (None, Some(port)) => t!("Active port: %1", port),
                    (None, None) if connected && is_on(keys::PORT_FORWARDING) => {
                        t!("This server has not given a port yet")
                    }
                    (None, None) => t!("For peer-to-peer apps"),
                });
            }
        ),
    );
    row
}
