//! "General": notifications, support, and the reset of every setting.

use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use adw::prelude::*;
use gtk::{gio, glib};
use velia_client::client::{Reply, Request, SettingValue};
use velia_client::logs::{read_journal, scrub};
use velia_dbus::{keys, kill_switch, protocol, split_tunneling};

use super::parts;
use crate::core::core;
use crate::{actions, settings, t, text, tn, window};

/// The most lines of the journal in an export.
const MAX_LINES: usize = 5000;

pub fn page() -> adw::PreferencesPage {
    let page = parts::page("general", &t!("General"), "preferences-other-symbolic");
    let notifications = adw::PreferencesGroup::new();
    notifications.add(&settings::switch(
        keys::NOTIFICATIONS,
        &t!("Notifications"),
        &t!("Notify when the connection changes or fails"),
    ));
    notifications.add(&settings::switch(
        keys::OPEN_WIFI_WARNING,
        &t!("Unsecured Wi-Fi Warnings"),
        &t!("Notify when you join a Wi-Fi network without a password"),
    ));
    page.add(&notifications);
    page.add(&support_group());
    page.add(&reset_group());
    page
}

fn support_group() -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title(t!("Support"))
        .build();
    let export = adw::ActionRow::builder()
        .title(t!("Export Logs…"))
        .subtitle(t!(
            "The last 24 hours, without IP addresses, email addresses, your account and Wi-Fi names"
        ))
        .activatable(true)
        .build();
    export.add_suffix(&gtk::Image::from_icon_name("document-save-symbolic"));
    export.connect_activated(export_logs);
    group.add(&export);
    let report = adw::ActionRow::builder()
        .title(t!("Report an Issue"))
        .activatable(true)
        .build();
    report.add_suffix(&gtk::Image::from_icon_name("adw-external-link-symbolic"));
    report.connect_activated(|_| actions::open_uri(velia_core::REPORT_ISSUE_URL));
    group.add(&report);
    group
}

fn export_logs(row: &adw::ActionRow) {
    let filter = gtk::FileFilter::new();
    filter.set_name(Some(&t!("Text files")));
    filter.add_mime_type("text/plain");
    let filters = gio::ListStore::new::<gtk::FileFilter>();
    filters.append(&filter);
    let dialog = gtk::FileDialog::builder()
        .title(t!("Export Logs"))
        .initial_name("velia-log.txt")
        .filters(&filters)
        .build();
    if let Some(documents) = glib::user_special_dir(glib::UserDirectory::Documents) {
        dialog.set_initial_folder(Some(&gio::File::for_path(documents)));
    }
    let row = row.downgrade();
    glib::spawn_future_local(async move {
        // An error is the user closing the dialog.
        let Ok(file) = dialog.save_future(window::current().as_ref()).await else {
            return;
        };
        let Some(path) = file.path() else {
            window::toast(&t!("Could not save the logs: %1", t!("not a local file")));
            return;
        };
        if let Some(row) = row.upgrade() {
            row.set_sensitive(false);
        }
        let snapshot = core().snapshot();
        let mut ssids = settings::list(keys::TRUSTED_NETWORKS);
        ssids.extend(snapshot.wifi.as_ref().map(|wifi| wifi.ssid.clone()));
        let account = snapshot.account_name.clone();
        let written = gio::spawn_blocking(move || write_logs(path, &account, &ssids)).await;
        if let Some(row) = row.upgrade() {
            row.set_sensitive(true);
        }
        window::toast(&match written {
            Ok(Ok(())) => t!("Logs saved"),
            Ok(Err(error)) => t!("Could not save the logs: %1", error),
            Err(_) => t!("Could not save the logs: %1", t!("the export stopped")),
        });
    });
}

/// The journal, scrubbed, written to `path` (0600).
fn write_logs(path: PathBuf, account: &str, ssids: &[String]) -> std::io::Result<()> {
    let journal = read_journal(MAX_LINES)?;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?
        .write_all(scrub(&journal, account, ssids).as_bytes())
}

/// What restoring the defaults changes for the protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Consequence {
    KillSwitchOff,
    NoLongerBlocked,
    AllowLan,
    SplitOff,
    SplitEmptied,
    Ipv6On,
    DnsRemoved,
    NetShield,
    Protocol,
    AlternativeRouting,
    NoAutoConnect,
    NoUntrustedWifi,
    TrustedRemoved(u32),
}

impl Consequence {
    fn text(self) -> String {
        match self {
            Self::KillSwitchOff => t!("The kill switch will be turned off."),
            Self::NoLongerBlocked => {
                t!("The internet will no longer be blocked while the VPN is disconnected.")
            }
            Self::AllowLan => {
                t!("Devices on your local network will be reachable again (Allow LAN turns on).")
            }
            Self::SplitOff => {
                t!("Split tunneling will be turned off: every app and address will use the VPN.")
            }
            Self::SplitEmptied => {
                t!("The split tunneling lists of apps and addresses will be emptied.")
            }
            Self::Ipv6On => t!("IPv6 will be turned on."),
            Self::DnsRemoved => t!("Your custom DNS servers will be removed."),
            Self::NetShield => t!("NetShield will block ads, trackers and malware."),
            Self::Protocol => t!("The protocol will go back to Smart."),
            Self::AlternativeRouting => t!(
                "Alternative routing will be turned on: Velia may reach Proton through third-party servers when the usual routes are blocked."
            ),
            Self::NoAutoConnect => t!("Velia will no longer connect when you log in."),
            Self::NoUntrustedWifi => {
                t!("Velia will no longer connect by itself on untrusted Wi-Fi.")
            }
            Self::TrustedRemoved(n) => tn!(
                "%1 trusted Wi-Fi network will be removed.",
                "%1 trusted Wi-Fi networks will be removed.",
                n
            ),
        }
    }
}

type Settings = BTreeMap<String, SettingValue>;

fn saved_text<'a>(settings: &'a Settings, key: &str, default: &'a str) -> &'a str {
    settings
        .get(key)
        .and_then(SettingValue::as_text)
        .unwrap_or(default)
}

fn saved_list_len(settings: &Settings, key: &str) -> usize {
    match settings.get(key) {
        Some(SettingValue::List(items)) => items.len(),
        _ => 0,
    }
}

/// Only what differs from the defaults of the daemon.
fn consequences(settings: &Settings, max_tier: i32) -> Vec<Consequence> {
    use Consequence as C;
    let is = |key: &str, value: bool| settings.get(key) == Some(&SettingValue::Bool(value));
    let level = saved_text(settings, keys::KILL_SWITCH, kill_switch::OFF);
    let split = saved_text(settings, keys::SPLIT_TUNNELING, split_tunneling::OFF);
    let split_lists = [
        keys::SPLIT_EXCLUDE_APPS,
        keys::SPLIT_EXCLUDE_IPS,
        keys::SPLIT_INCLUDE_APPS,
        keys::SPLIT_INCLUDE_IPS,
    ];
    let trusted = saved_list_len(settings, keys::TRUSTED_NETWORKS);
    let trusted = u32::try_from(trusted).unwrap_or(u32::MAX);
    // On the free plan NetShield stays off whatever is saved.
    let net_shield = max_tier != 0
        && matches!(settings.get(keys::NET_SHIELD), Some(SettingValue::Uint(n)) if *n != 2);
    [
        (level != kill_switch::OFF, C::KillSwitchOff),
        (level == kill_switch::ADVANCED, C::NoLongerBlocked),
        (is(keys::ALLOW_LAN, false), C::AllowLan),
        (split != split_tunneling::OFF, C::SplitOff),
        (
            split_lists
                .iter()
                .any(|key| saved_list_len(settings, key) > 0),
            C::SplitEmptied,
        ),
        (is(keys::IPV6, false), C::Ipv6On),
        (
            saved_list_len(settings, keys::CUSTOM_DNS) > 0,
            C::DnsRemoved,
        ),
        (net_shield, C::NetShield),
        (
            saved_text(settings, keys::PROTOCOL, protocol::SMART) != protocol::SMART,
            C::Protocol,
        ),
        (is(keys::ALTERNATIVE_ROUTING, false), C::AlternativeRouting),
        (is(keys::AUTO_CONNECT, true), C::NoAutoConnect),
        (
            is(keys::CONNECT_ON_UNTRUSTED_WIFI, true),
            C::NoUntrustedWifi,
        ),
        (trusted > 0, C::TrustedRemoved(trusted)),
    ]
    .into_iter()
    .filter_map(|(applies, consequence)| applies.then_some(consequence))
    .collect()
}

/// Whether a reconnection follows the reset while connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reconnection {
    Yes,
    Maybe,
    No,
}

/// A key that is not `pending` started the connection with its saved value;
/// a pending `Ipv6` with the other one. The protocol may be fixed by the
/// connection, and a pending protocol or DNS list may have started with any
/// value.
fn reconnection(settings: &Settings, pending: &[String], max_tier: i32) -> Reconnection {
    use Reconnection as R;
    let waits = |key: &str| pending.iter().any(|k| k == key);
    let ipv6 = settings.get(keys::IPV6) != Some(&SettingValue::Bool(false));
    let mut result = if waits(keys::IPV6) == ipv6 {
        R::Yes
    } else {
        R::No
    };
    let dns = max_tier != 0 && saved_list_len(settings, keys::CUSTOM_DNS) > 0;
    if waits(keys::CUSTOM_DNS) {
        result = if dns && result != R::Yes {
            R::Maybe
        } else {
            R::Yes
        };
    } else if dns {
        result = R::Yes;
    }
    let smart = saved_text(settings, keys::PROTOCOL, protocol::SMART) == protocol::SMART;
    if result == R::No && (waits(keys::PROTOCOL) || !smart) {
        result = R::Maybe;
    }
    result
}

fn reset_group() -> adw::PreferencesGroup {
    let button = adw::ButtonRow::builder()
        .title(t!("Restore Defaults…"))
        .build();
    // The builder's `css_classes` would drop the classes of a button row.
    button.add_css_class("destructive-action");
    button.connect_activated(|_| confirm_reset());
    let group = adw::PreferencesGroup::new();
    group.add(&button);
    core().watch(&button, |button, _| {
        // Not while another change of every setting runs: a kill switch
        // call may wait for a password.
        button
            .set_sensitive(core().exclusive().is_none() && !core().snapshot().settings.is_empty());
    });
    group
}

fn confirm_reset() {
    let snapshot = core().snapshot();
    let changes = consequences(&snapshot.settings, snapshot.max_tier);
    let mut body = t!("Every setting goes back to its default value. Your profiles are kept.");
    body.push_str("\n\n");
    if changes.is_empty() {
        body.push_str(&t!("Nothing changes for your protection."));
    } else {
        body.push_str(&t!("For your protection, this means:"));
        for change in &changes {
            body.push_str("\n• ");
            body.push_str(&change.text());
        }
    }
    if core().online() {
        body.push_str("\n\n");
        body.push_str(&match reconnection(
            &snapshot.settings,
            &snapshot.pending_settings,
            snapshot.max_tier,
        ) {
            Reconnection::Yes => t!(
                "Velia then reconnects to apply the new IPv6 or DNS settings: the VPN stops for a moment."
            ),
            Reconnection::Maybe => t!(
                "Velia then reconnects if the protocol, IPv6 or DNS of this connection change: the VPN stops for a moment."
            ),
            Reconnection::No => t!("The VPN connection stays up."),
        });
    }
    let answer = if changes.contains(&Consequence::KillSwitchOff) {
        t!("_Restore and Turn Off Kill Switch")
    } else {
        t!("_Restore Defaults")
    };
    let dialog = adw::AlertDialog::new(Some(&t!("Restore Default Settings?")), Some(&body));
    dialog.add_responses(&[("cancel", &t!("_Cancel")), ("restore", &answer)]);
    dialog.set_response_appearance("restore", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    dialog.connect_response(Some("restore"), |_, _| reset());
    dialog.present(window::current().as_ref());
}

fn reset() {
    glib::spawn_future_local(async {
        match core().call(Request::ResetSettings).await {
            // What waits for a new connection is applied at once.
            Some(Ok(Reply::Pending(keys))) if !keys.is_empty() && core().online() => {
                actions::send(Request::Reconnect);
            }
            Some(Err(error)) => window::toast(&text::refusal(&error)),
            _ => {}
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(pairs: &[(&str, SettingValue)]) -> Settings {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect()
    }

    fn text(value: &str) -> SettingValue {
        SettingValue::Text(value.into())
    }

    fn list(value: &str) -> SettingValue {
        SettingValue::List(vec![value.into()])
    }

    #[test]
    fn defaults_have_no_consequences() {
        let defaults = settings(&[
            (keys::KILL_SWITCH, text("off")),
            (keys::PROTOCOL, text("smart")),
            (keys::NET_SHIELD, SettingValue::Uint(2)),
            (keys::IPV6, SettingValue::Bool(true)),
        ]);
        assert_eq!(consequences(&defaults, 2), []);
    }

    #[test]
    fn only_what_differs_is_listed() {
        use Consequence as C;
        let changed = settings(&[
            (keys::KILL_SWITCH, text("advanced")),
            (keys::NET_SHIELD, SettingValue::Uint(0)),
            (keys::SPLIT_INCLUDE_IPS, list("10.0.0.0/8")),
            (keys::TRUSTED_NETWORKS, list("home")),
        ]);
        assert_eq!(
            consequences(&changed, 2),
            [
                C::KillSwitchOff,
                C::NoLongerBlocked,
                C::SplitEmptied,
                C::NetShield,
                C::TrustedRemoved(1)
            ]
        );
        assert!(!consequences(&changed, 0).contains(&C::NetShield));
    }

    #[test]
    fn reconnection_follows_what_the_connection_started_with() {
        use Reconnection as R;
        let pending = |key: &str| vec![key.to_string()];
        let off = settings(&[(keys::IPV6, SettingValue::Bool(false))]);
        assert_eq!(reconnection(&Settings::new(), &[], 2), R::No);
        assert_eq!(reconnection(&off, &[], 2), R::Yes);
        assert_eq!(reconnection(&off, &pending(keys::IPV6), 2), R::No);
        let dns = settings(&[(keys::CUSTOM_DNS, list("1.1.1.1"))]);
        assert_eq!(reconnection(&dns, &[], 2), R::Yes);
        assert_eq!(reconnection(&dns, &pending(keys::CUSTOM_DNS), 2), R::Maybe);
        assert_eq!(reconnection(&dns, &[], 0), R::No);
        let stealth = settings(&[(keys::PROTOCOL, text("stealth"))]);
        assert_eq!(reconnection(&stealth, &[], 2), R::Maybe);
    }
}
