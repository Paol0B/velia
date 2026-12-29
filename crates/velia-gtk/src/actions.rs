//! What the user asks from more than one place: the calls to the daemon
//! with their failures as toasts, and the actions of the menu.

use std::cell::RefCell;

use adw::prelude::*;
use gtk::{gio, glib};
use velia_client::client::{Reply, Request, Target};
use velia_client::lists::Row;
use velia_core::recents::TargetValue;
use velia_dbus::{connection_state, keys};

use crate::core::core;
use crate::{about, preferences, t, text, window};

/// Proton's page of the plans.
const PLANS: &str = "https://protonvpn.com/pricing";

thread_local! {
    /// The last target this app asked for: "Try Again" asks for it once more.
    static LAST: RefCell<Target> = RefCell::default();
}

/// Sends `request`; a refusal becomes a toast.
pub fn send(request: Request) {
    glib::spawn_future_local(async move {
        if let Some(Err(error)) = core().call(request).await {
            window::toast(&text::refusal(&error));
        }
    });
}

/// `{Default: true}`: where the setting `DefaultConnection` says.
fn default_target() -> Target {
    Target::from([(keys::DEFAULT.to_string(), TargetValue::Flag(true))])
}

pub fn connect(target: Target) {
    LAST.with(|last| last.replace(target.clone()));
    let mut target = target;
    if core().online() {
        target.insert(keys::SWITCH.to_string(), TargetValue::Flag(true));
    }
    window::show_connection();
    send(Request::Connect(target));
}

pub fn connect_default() {
    connect(default_target());
}

pub fn disconnect() {
    send(Request::Disconnect);
}

/// "Try Again" after an error.
pub fn retry() {
    if core().online() {
        send(Request::Reconnect);
        return;
    }
    let last = LAST.with(|last| last.borrow().clone());
    connect(if last.is_empty() {
        default_target()
    } else {
        last
    });
}

/// A row of a list was activated.
pub fn activate(row: &Row) {
    if row.locked {
        offer_plans();
    } else if row.maintenance {
        window::toast(&t!("This location is under maintenance"));
    } else if row.current {
        window::show_connection();
    } else {
        connect(row.target.clone());
    }
}

/// The plan does not include what was asked.
pub fn offer_plans() {
    let dialog = adw::AlertDialog::new(
        Some(&t!("Paid Plan Required")),
        Some(&t!(
            "Choosing a location, profiles and most features are part of the paid plans of Proton VPN."
        )),
    );
    dialog.add_responses(&[("cancel", &t!("_Cancel")), ("plans", &t!("_See Plans"))]);
    dialog.set_response_appearance("plans", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("plans"));
    dialog.set_close_response("cancel");
    dialog.connect_response(Some("plans"), |_, _| open_uri(PLANS));
    dialog.present(window::current().as_ref());
}

/// Opens a page in the browser.
pub fn open_uri(uri: &str) {
    let uri = uri.to_string();
    glib::spawn_future_local(async move {
        let launcher = gtk::UriLauncher::new(&uri);
        if launcher
            .launch_future(window::current().as_ref())
            .await
            .is_err()
        {
            window::toast(&t!("Could not open the browser"));
        }
    });
}

pub fn copy(text: &str) {
    if let Some(window) = window::current() {
        window.clipboard().set_text(text);
        window::toast(&t!("Copied to clipboard"));
    }
}

/// Takes the kill switch's rules away. It may wait for the password of an
/// administrator.
pub fn disable_kill_switch() {
    glib::spawn_future_local(async move {
        if let Some(Err(error)) = core().call(Request::DisableKillSwitch).await {
            window::toast(&match error.name.as_str() {
                "NotAuthorized" => t!("Not authorized: the kill switch stays on"),
                "Timeout" => t!("No answer in time: the kill switch may still be on"),
                _ => t!("The Velia system service failed: the kill switch stays on"),
            });
        }
    });
}

/// Starts the daemon with D-Bus activation.
pub async fn start_service() -> bool {
    matches!(
        core().call(Request::StartService).await,
        Some(Ok(Reply::Done))
    )
}

fn sign_out() {
    if core().snapshot().connection_state == connection_state::DISCONNECTED {
        send(Request::Logout);
        return;
    }
    let dialog = adw::AlertDialog::new(
        Some(&t!("Sign Out?")),
        Some(&t!("Signing out disconnects the VPN.")),
    );
    dialog.add_responses(&[("cancel", &t!("_Cancel")), ("sign-out", &t!("_Sign Out"))]);
    dialog.set_response_appearance("sign-out", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    dialog.connect_response(Some("sign-out"), |_, _| send(Request::Logout));
    dialog.present(window::current().as_ref());
}

fn toggle_connection() {
    match core().snapshot().connection_state.as_str() {
        connection_state::DISCONNECTED => connect_default(),
        connection_state::DISCONNECTING => {}
        _ => disconnect(),
    }
}

/// The dialog of the keyboard shortcuts.
fn shortcuts() -> adw::ShortcutsDialog {
    let dialog = adw::ShortcutsDialog::new();
    let section = adw::ShortcutsSection::new(None);
    for (title, action) in [
        (t!("Connect or Disconnect"), "app.toggle-connection"),
        (t!("Search Locations"), "app.search"),
    ] {
        section.add(adw::ShortcutsItem::from_action(&title, action));
    }
    dialog.add(section);
    let general = adw::ShortcutsSection::new(Some(&t!("General")));
    for (title, action) in [
        (t!("Preferences"), "app.preferences"),
        (t!("Keyboard Shortcuts"), "app.shortcuts"),
        (t!("Close Window"), "window.close"),
        (t!("Quit"), "app.quit"),
    ] {
        general.add(adw::ShortcutsItem::from_action(&title, action));
    }
    general.add(adw::ShortcutsItem::new(&t!("Main Menu"), "F10"));
    dialog.add(general);
    dialog
}

/// The actions of the app and their keys. Those that need the account are
/// off without it.
pub fn install(app: &adw::Application) {
    let add = |name: &str, keys: &[&str], run: fn()| {
        let action = gio::SimpleAction::new(name, None);
        action.connect_activate(move |_, _| run());
        app.add_action(&action);
        app.set_accels_for_action(&format!("app.{name}"), keys);
        action
    };
    add("quit", &["<Control>q"], || {
        if let Some(app) = gio::Application::default() {
            app.quit();
        }
    });
    add("shortcuts", &["<Control>question"], || {
        shortcuts().present(window::current().as_ref());
    });
    add("about", &[], || {
        about::dialog().present(window::current().as_ref());
    });
    app.set_accels_for_action("window.close", &["<Control>w"]);
    let account = [
        add("preferences", &["<Control>comma"], || {
            preferences::present(None);
        }),
        add("search", &["<Control>f"], window::search),
        add("toggle-connection", &["<Control>d"], toggle_connection),
        add("sign-out", &[], sign_out),
    ];
    core().watch(app, move |_, _| {
        let on = core().logged_in();
        for action in &account {
            action.set_enabled(on);
        }
    });
}
