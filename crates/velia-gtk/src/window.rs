//! The window: the page for the state of the service and of the account,
//! and, signed in, the three views of the app.

use std::cell::RefCell;

use adw::prelude::*;
use gtk::{gio, glib};
use velia_client::client::Request;
use velia_dbus::{connection_state, last_error, session_state};

use crate::core::{Change, Presence, core};
use crate::text::Remedy;
use crate::{actions, connection, locations, login, preferences, profiles, t, text, window_size};

const CONNECTION: &str = "connection";
const LOCATIONS: &str = "locations";
const PROFILES: &str = "profiles";

/// The parts of the window other modules reach.
struct Parts {
    window: glib::WeakRef<adw::ApplicationWindow>,
    toasts: adw::ToastOverlay,
    navigation: adw::NavigationView,
    views: adw::ViewStack,
    search: gtk::ToggleButton,
}

thread_local! {
    static PARTS: RefCell<Option<Parts>> = const { RefCell::new(None) };
}

fn with_parts<T>(use_them: impl FnOnce(&Parts) -> T) -> Option<T> {
    PARTS.with(|parts| parts.borrow().as_ref().map(use_them))
}

pub fn current() -> Option<adw::ApplicationWindow> {
    with_parts(|parts| parts.window.upgrade()).flatten()
}

/// Shows `title` for a few seconds: in the open dialog, if it takes toasts.
pub fn toast(title: &str) {
    let toast = adw::Toast::builder().title(title).use_markup(false).build();
    let dialog = current()
        .and_then(|window| window.visible_dialog())
        .and_downcast::<adw::PreferencesDialog>();
    match dialog {
        Some(dialog) => dialog.add_toast(toast),
        None => {
            with_parts(|parts| parts.toasts.add_toast(toast));
        }
    }
}

/// Goes to the connection view, from wherever the user is.
pub fn show_connection() {
    with_parts(|parts| {
        parts.navigation.pop_to_tag("main");
        parts.views.set_visible_child_name(CONNECTION);
    });
    connection::focus();
}

/// Opens the search of the locations.
pub fn search() {
    with_parts(|parts| {
        parts.navigation.pop_to_tag("main");
        parts.views.set_visible_child_name(LOCATIONS);
        parts.search.set_active(true);
    });
}

/// Pushes the page of a country or of a city.
pub fn push(page: &adw::NavigationPage) {
    with_parts(|parts| parts.navigation.push(page));
}

/// Shows the window, making it the first time.
pub fn present(app: &adw::Application) {
    let window = current().unwrap_or_else(|| build(app));
    window.present();
}

fn build(app: &adw::Application) -> adw::ApplicationWindow {
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .title("Velia")
        .width_request(360)
        .height_request(294)
        .build();
    window_size::restore(&window);
    window.connect_close_request(|window| {
        window_size::save(window);
        glib::Propagation::Proceed
    });

    let navigation = adw::NavigationView::new();
    let views = adw::ViewStack::new();
    let search = gtk::ToggleButton::builder()
        .icon_name("system-search-symbolic")
        .tooltip_text(t!("Search"))
        .build();
    let toasts = adw::ToastOverlay::new();
    PARTS.with(|parts| {
        parts.replace(Some(Parts {
            window: window.downgrade(),
            toasts: toasts.clone(),
            navigation: navigation.clone(),
            views: views.clone(),
            search: search.clone(),
        }));
    });

    navigation.add(&main_page(&window, &views, &search));
    let pages = gtk::Stack::builder()
        .transition_type(gtk::StackTransitionType::Crossfade)
        .build();
    pages.add_named(&waiting_page(), Some("waiting"));
    pages.add_named(&service_page(), Some("service"));
    pages.add_named(&login::page(), Some("login"));
    pages.add_named(&navigation, Some("main"));
    core().watch(&pages, |pages, change| {
        if change == Change::State {
            pages.set_visible_child_name(match core().presence() {
                Presence::Unknown => "waiting",
                Presence::Missing => "service",
                Presence::Present => match core().snapshot().session_state.as_str() {
                    session_state::LOGGED_IN => "main",
                    session_state::RESTORING => "waiting",
                    _ => "login",
                },
            });
        }
    });
    toasts.set_child(Some(&pages));
    window.set_content(Some(&toasts));
    window
}

/// The menu of the app. The items for the account go only with one.
pub fn menu_button(signed_in: bool) -> gtk::MenuButton {
    let menu = gio::Menu::new();
    if signed_in {
        let account = gio::Menu::new();
        account.append(Some(&t!("_Sign Out")), Some("app.sign-out"));
        menu.append_section(None, &account);
    }
    let app = gio::Menu::new();
    if signed_in {
        app.append(Some(&t!("_Preferences")), Some("app.preferences"));
    }
    app.append(Some(&t!("_Keyboard Shortcuts")), Some("app.shortcuts"));
    app.append(Some(&t!("_About Velia")), Some("app.about"));
    menu.append_section(None, &app);
    let button = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .menu_model(&menu)
        .tooltip_text(t!("Main Menu"))
        .primary(true)
        .build();
    button.update_property(&[gtk::accessible::Property::Label(&t!("Main Menu"))]);
    button
}

/// A page with only a header bar around `content`.
fn plain_page(content: &impl IsA<gtk::Widget>) -> adw::ToolbarView {
    let header = adw::HeaderBar::new();
    header.pack_end(&menu_button(false));
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(content));
    view
}

/// The service is starting, or restoring the session.
fn waiting_page() -> adw::ToolbarView {
    let spinner = adw::Spinner::builder()
        .width_request(48)
        .height_request(48)
        .halign(gtk::Align::Center)
        .valign(gtk::Align::Center)
        .build();
    spinner
        .upcast_ref::<gtk::Widget>()
        .update_property(&[gtk::accessible::Property::Label(&t!("Loading"))]);
    plain_page(&spinner)
}

fn service_page() -> adw::ToolbarView {
    let start = gtk::Button::builder()
        .label(t!("_Start Service"))
        .use_underline(true)
        .halign(gtk::Align::Center)
        .css_classes(["pill", "suggested-action"])
        .build();
    let status = adw::StatusPage::builder()
        .icon_name("network-vpn-disabled-symbolic")
        .title(t!("Velia Service Not Running"))
        .description(t!("Velia needs its background service to work"))
        .child(&start)
        .build();
    start.connect_clicked(glib::clone!(
        #[weak]
        status,
        move |start| {
            start.set_sensitive(false);
            glib::spawn_future_local(glib::clone!(
                #[weak]
                start,
                async move {
                    if !actions::start_service().await {
                        status.set_description(Some(&t!(
                            "The service could not start. Check it in a terminal with “systemctl --user status velia-daemon”."
                        )));
                    }
                    start.set_sensitive(true);
                }
            ));
        }
    ));
    plain_page(&status)
}

fn main_page(
    window: &adw::ApplicationWindow,
    views: &adw::ViewStack,
    search: &gtk::ToggleButton,
) -> adw::NavigationPage {
    let connection = connection::view(window);
    views
        .add_titled_with_icon(
            &connection,
            Some(CONNECTION),
            &t!("Connection"),
            "network-vpn-symbolic",
        )
        .set_use_underline(false);
    views.add_titled_with_icon(
        &locations::view(window, search),
        Some(LOCATIONS),
        &t!("Locations"),
        "mark-location-symbolic",
    );
    views.add_titled_with_icon(
        &profiles::view(),
        Some(PROFILES),
        &t!("Profiles"),
        "starred-symbolic",
    );

    let switcher = adw::ViewSwitcher::builder()
        .stack(views)
        .policy(adw::ViewSwitcherPolicy::Wide)
        .build();
    let header = adw::HeaderBar::builder().title_widget(&switcher).build();
    header.pack_start(search);
    header.pack_end(&menu_button(true));
    // The search belongs to the locations.
    views
        .bind_property("visible-child-name", search, "visible")
        .transform_to(|_, name: Option<String>| Some(name.as_deref() == Some(LOCATIONS)))
        .sync_create()
        .build();

    let bottom = adw::ViewSwitcherBar::builder().stack(views).build();
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.add_top_bar(&error_banner());
    view.add_top_bar(&reconnect_banner());
    view.add_top_bar(&version_banner());
    view.add_bottom_bar(&bottom);
    view.set_content(Some(views));

    let narrow = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
        adw::BreakpointConditionLengthType::MaxWidth,
        600.0,
        adw::LengthUnit::Sp,
    ));
    narrow.add_setter(&bottom, "reveal", Some(&true.to_value()));
    narrow.add_setter(
        &header,
        "title-widget",
        Some(&None::<gtk::Widget>.to_value()),
    );
    window.add_breakpoint(narrow);

    adw::NavigationPage::with_tag(&view, "Velia", "main")
}

/// The failure of the daemon's background work, until the user looked at
/// it or it changes.
fn error_banner() -> adw::Banner {
    thread_local! {
        static SEEN: RefCell<(String, String)> = RefCell::default();
    }
    let banner = adw::Banner::builder()
        .button_label(t!("_Details"))
        .use_markup(false)
        .build();
    core().watch(&banner, |banner, change| {
        if change != Change::State {
            return;
        }
        let snapshot = core().snapshot();
        let (code, _) = &snapshot.last_error;
        let state = snapshot.connection_state.as_str();
        // A new attempt, or no error any more: the next one is news.
        if code.is_empty()
            || [connection_state::CONNECTING, connection_state::RECONNECTING].contains(&state)
        {
            SEEN.with(|seen| seen.take());
        }
        // The error outlives a reconnection that worked.
        let over = code == last_error::TUNNEL_LOST && state == connection_state::CONNECTED;
        let seen = SEEN.with(|seen| *seen.borrow() == snapshot.last_error);
        if !code.is_empty() {
            banner.set_title(&text::error(code).0);
        }
        banner.set_revealed(!code.is_empty() && !over && !seen);
    });
    banner.connect_button_clicked(|banner| {
        let snapshot = core().snapshot();
        let (code, message) = snapshot.last_error.clone();
        let (title, remedy) = text::error(&code);
        let dialog = adw::AlertDialog::new(Some(&title), Some(&message));
        dialog.add_response("close", &t!("_Close"));
        dialog.set_close_response("close");
        let answer = match remedy {
            Remedy::None => None,
            Remedy::Retry => Some(t!("_Try Again")),
            Remedy::SignIn => Some(t!("_Sign In")),
            Remedy::Report => Some(t!("_Report Issue")),
            Remedy::Preferences(_) => Some(t!("Open _Preferences")),
        };
        if let Some(label) = answer {
            dialog.add_response("remedy", &label);
            dialog.set_response_appearance("remedy", adw::ResponseAppearance::Suggested);
            dialog.set_default_response(Some("remedy"));
        }
        dialog.connect_response(None, move |_, response| {
            if response != "remedy" {
                return;
            }
            match remedy {
                Remedy::None => {}
                Remedy::Retry => actions::retry(),
                Remedy::SignIn => actions::send(Request::Logout),
                Remedy::Report => actions::open_uri(velia_core::REPORT_ISSUE_URL),
                Remedy::Preferences(page) => preferences::present(Some(page)),
            }
        });
        SEEN.with(|seen| seen.replace((code, message)));
        banner.set_revealed(false);
        dialog.present(current().as_ref());
    });
    banner
}

/// The kill switch blocks the internet while the VPN is down.
pub fn kill_switch_banner() -> adw::Banner {
    let banner = adw::Banner::builder()
        .title(t!("The kill switch is blocking the internet"))
        .use_markup(false)
        .build();
    banner.connect_button_clicked(|_| actions::disable_kill_switch());
    core().watch(&banner, |banner, _| {
        let snapshot = core().snapshot();
        // While a password is asked for, a second click does nothing.
        let waiting =
            core().is_busy("DisableKillSwitch") || core().is_busy("SetSettings:KillSwitch");
        let label = t!("_Turn Off");
        banner.set_button_label((!waiting).then_some(label.as_str()));
        banner.set_revealed(
            snapshot.kill_switch_active && snapshot.connection_state != connection_state::CONNECTED,
        );
    });
    banner
}

/// A setting that applies from the next connection changed.
fn reconnect_banner() -> adw::Banner {
    let banner = adw::Banner::builder()
        .title(t!("Reconnect to apply the new settings"))
        .use_markup(false)
        .build();
    banner.connect_button_clicked(|_| actions::send(Request::Reconnect));
    core().watch(&banner, |banner, _| {
        let label = t!("_Reconnect");
        let waiting = core().is_busy("Reconnect");
        banner.set_button_label((!waiting).then_some(label.as_str()));
        banner.set_revealed(core().online() && !core().snapshot().pending_settings.is_empty());
    });
    banner
}

/// The service and the app come from different versions.
fn version_banner() -> adw::Banner {
    let banner = adw::Banner::builder()
        .title(t!("The Velia service has a different version: restart it"))
        .use_markup(false)
        .build();
    core().watch(&banner, |banner, _| {
        let version = &core().snapshot().version;
        banner.set_revealed(!version.is_empty() && version != env!("CARGO_PKG_VERSION"));
    });
    banner
}
