//! The connection view: the state with its button, the details, the
//! features one changes often, and the recent connections.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use gtk::{gio, glib};
use velia_client::client::{Request, Snapshot, Target};
use velia_client::lists::{Row, recent_rows};
use velia_client::traffic::{Speedometer, read_counters};
use velia_dbus::{connection_state, kill_switch};

use crate::core::{Change, core};
use crate::{actions, countries, map, preferences, settings, t, text};

/// The layout of a wide window.
const WIDE: &str = "wide";
const SYS_CLASS_NET: &str = "/sys/class/net";
const TICK: Duration = Duration::from_secs(1);
/// How many ticks pass between two readings of what NetShield blocked.
const STATS_EVERY: u32 = 60;

/// What the big button does.
#[derive(Clone, Copy, PartialEq)]
enum Main {
    Connect,
    Cancel,
    Disconnect,
}

/// What the state looks like.
struct Look {
    icon: &'static str,
    /// The style class of the icon.
    tone: &'static str,
    title: String,
    description: String,
    working: bool,
    main: Option<Main>,
}

struct View {
    icon: gtk::Image,
    spinner: adw::Spinner,
    title: gtk::Label,
    description: gtk::Label,
    main: gtk::Button,
    change_server: gtk::Button,
    unblock: gtk::Button,
    asks: Cell<Main>,
    details: Details,
    speed: RefCell<(String, Speedometer)>,
    ticking: Cell<bool>,
    ticks: Cell<u32>,
    recents: adw::PreferencesGroup,
    recent_rows: RefCell<(Vec<Row>, Vec<adw::ActionRow>)>,
}

/// The rows of the details; each is hidden while its value is not known.
struct Details {
    group: adw::PreferencesGroup,
    /// Where the user is, while no tunnel runs.
    location: adw::ActionRow,
    home: gtk::Image,
    flag: gtk::Image,
    server: adw::ActionRow,
    address: adw::ActionRow,
    protocol: adw::ActionRow,
    traffic: adw::ActionRow,
}

fn property(title: &str) -> adw::ActionRow {
    adw::ActionRow::builder()
        .title(title)
        .use_markup(false)
        .subtitle_selectable(true)
        .css_classes(["property"])
        .build()
}

fn show_property(row: &adw::ActionRow, value: Option<String>) {
    row.set_visible(value.is_some());
    row.set_subtitle(&value.unwrap_or_default());
}

impl Details {
    fn new() -> Self {
        let details = Self {
            group: adw::PreferencesGroup::builder()
                .title(t!("Details"))
                .build(),
            location: property(&t!("Location")),
            home: countries::flag(""),
            flag: countries::flag(""),
            server: property(&t!("Server")),
            address: property(&t!("IP Address")),
            protocol: property(&t!("Protocol")),
            traffic: property(&t!("Traffic")),
        };
        details.location.add_suffix(&details.home);
        details.server.add_suffix(&details.flag);
        for row in [
            &details.location,
            &details.address,
            &details.server,
            &details.protocol,
            &details.traffic,
        ] {
            details.group.add(row);
        }
        details
    }

    fn show(&self, snapshot: &Snapshot) {
        let up = snapshot.connection_state != connection_state::DISCONNECTED;
        let connection = &snapshot.connection;
        let home = snapshot.location.as_ref().filter(|_| !up);
        if let Some(code) = &connection.country {
            countries::set_flag(&self.flag, code);
        }
        self.flag.set_visible(connection.country.is_some());
        // The state above says where the connection goes.
        show_property(
            &self.location,
            home.filter(|home| !home.country.is_empty()).map(|home| {
                countries::set_flag(&self.home, &home.country);
                let country = countries::name(&home.country);
                match &home.isp {
                    Some(provider) => format!("{country} · {provider}"),
                    None => country,
                }
            }),
        );
        show_property(
            &self.server,
            connection
                .server
                .clone()
                .filter(|_| up)
                .map(|server| match connection.load {
                    Some(load) => format!("{server} · {}", t!("%1% load", load)),
                    None => server,
                }),
        );
        // While connected, never the user's real address.
        show_property(
            &self.address,
            match home {
                Some(home) => Some(home.ip.clone()).filter(|ip| !ip.is_empty()),
                None => connection.exit_ip.clone().filter(|_| up),
            },
        );
        show_property(
            &self.protocol,
            connection
                .protocol
                .as_ref()
                .filter(|_| up)
                .map(|name| text::protocol(name, connection.smart == Some(true))),
        );
        let connected = snapshot.connection_state == connection_state::CONNECTED;
        self.traffic.set_visible(connected);
        self.group.set_visible(up || home.is_some());
    }
}

/// Where the connection goes: the profile, or the city and the country.
fn place(snapshot: &Snapshot) -> Option<String> {
    let connection = &snapshot.connection;
    if let Some(profile) = &connection.profile_name {
        return Some(profile.clone());
    }
    let country = countries::name(connection.country.as_ref()?);
    Some(match (&connection.entry_country, &connection.city) {
        (Some(entry), _) => t!("%1, via %2", country, countries::name(entry)),
        (None, Some(city)) => t!("%1, %2", city, country),
        (None, None) => country,
    })
}

/// The kill switch blocks the internet and nothing is on its way.
fn blocked(snapshot: &Snapshot) -> bool {
    snapshot.kill_switch_active && snapshot.connection_state == connection_state::DISCONNECTED
}

fn look(snapshot: &Snapshot) -> Look {
    let place = place(snapshot);
    match snapshot.connection_state.as_str() {
        connection_state::CONNECTED => Look {
            icon: "network-vpn-symbolic",
            tone: "success",
            title: t!("Protected"),
            description: match (place, snapshot.connection.since) {
                (Some(place), Some(since)) => t!(
                    "Connected to %1 for %2",
                    place,
                    text::duration(text::now().saturating_sub(since))
                ),
                (Some(place), None) => t!("Connected to %1", place),
                (None, _) => t!("Connected"),
            },
            working: false,
            main: Some(Main::Disconnect),
        },
        connection_state::CONNECTING => Look {
            icon: "network-vpn-acquiring-symbolic",
            tone: "dimmed",
            title: t!("Connecting"),
            description: match place {
                Some(place) => t!("Setting up a secure tunnel to %1", place),
                None => t!("Setting up a secure tunnel"),
            },
            working: true,
            main: Some(Main::Cancel),
        },
        connection_state::RECONNECTING => {
            let wait = snapshot
                .connection
                .next_attempt
                .map_or(0, |at| at.saturating_sub(text::now()));
            Look {
                icon: "network-vpn-acquiring-symbolic",
                tone: "dimmed",
                title: t!("Reconnecting"),
                description: if wait > 0 {
                    t!("Next attempt in %1 s", wait)
                } else {
                    t!("Setting up a secure tunnel")
                },
                working: true,
                main: Some(Main::Cancel),
            }
        }
        connection_state::DISCONNECTING => Look {
            icon: "network-vpn-acquiring-symbolic",
            tone: "dimmed",
            title: t!("Disconnecting"),
            description: String::new(),
            working: true,
            main: None,
        },
        _ if blocked(snapshot) => Look {
            icon: "action-unavailable-symbolic",
            tone: "warning",
            title: t!("Internet Blocked"),
            description: if settings::text(velia_dbus::keys::KILL_SWITCH) == kill_switch::ADVANCED {
                t!("The advanced kill switch is on. Connect to use the internet.")
            } else {
                t!("The kill switch is on. Connect to use the internet.")
            },
            working: false,
            main: Some(Main::Connect),
        },
        _ => Look {
            icon: "network-vpn-disabled-symbolic",
            tone: "dimmed",
            title: t!("Not Protected"),
            description: t!("Websites and your provider can see where you are"),
            working: false,
            main: Some(Main::Connect),
        },
    }
}

/// A column that scrolls: `slots` of the view, one above the other.
fn column(slots: &[&str], width: i32) -> gtk::ScrolledWindow {
    let content = gtk::Box::new(gtk::Orientation::Vertical, 24);
    for slot in slots {
        content.append(&adw::LayoutSlot::new(slot));
    }
    let clamp = adw::Clamp::builder()
        .maximum_size(width)
        .margin_top(24)
        .margin_bottom(24)
        .margin_start(12)
        .margin_end(12)
        .child(&content)
        .build();
    gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&clamp)
        .build()
}

/// The map above the state in one column, or beside it in a wide window.
fn layouts(map: &gtk::Overlay, state: &gtk::Box) -> adw::MultiLayoutView {
    let wide = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    wide.append(
        &adw::Bin::builder()
            .hexpand(true)
            .margin_top(6)
            .margin_bottom(12)
            .margin_start(12)
            .child(&adw::LayoutSlot::new("map"))
            .build(),
    );
    let side = column(&["state"], 420);
    side.set_width_request(420);
    wide.append(&side);
    let view = adw::MultiLayoutView::new();
    for (name, content) in [
        (
            "column",
            column(&["map", "state"], 600).upcast::<gtk::Widget>(),
        ),
        (WIDE, wide.upcast()),
    ] {
        let layout = adw::Layout::new(&content);
        layout.set_name(Some(name));
        view.add_layout(layout);
    }
    view.set_child("map", map);
    view.set_child("state", state);
    view.set_layout_name("column");
    view
}

thread_local! {
    static BUTTON: glib::WeakRef<gtk::Button> = glib::WeakRef::new();
}

/// The keyboard goes to the button that connects or disconnects.
pub fn focus() {
    if let Some(button) = BUTTON.with(glib::WeakRef::upgrade) {
        button.grab_focus();
    }
}

pub fn view(window: &adw::ApplicationWindow) -> adw::MultiLayoutView {
    let view = Rc::new(View {
        icon: gtk::Image::builder()
            .pixel_size(64)
            .accessible_role(gtk::AccessibleRole::Presentation)
            .build(),
        spinner: adw::Spinner::builder()
            .width_request(64)
            .height_request(64)
            .halign(gtk::Align::Center)
            .build(),
        title: gtk::Label::builder()
            .wrap(true)
            .justify(gtk::Justification::Center)
            .css_classes(["title-1"])
            .accessible_role(gtk::AccessibleRole::Status)
            .build(),
        description: gtk::Label::builder()
            .wrap(true)
            .justify(gtk::Justification::Center)
            .css_classes(["numeric"])
            .build(),
        main: gtk::Button::builder()
            .use_underline(true)
            .css_classes(["pill"])
            .build(),
        change_server: gtk::Button::builder()
            .use_underline(true)
            .css_classes(["pill", "numeric"])
            .build(),
        unblock: gtk::Button::builder()
            .label(t!("_Turn Off Kill Switch"))
            .use_underline(true)
            .css_classes(["pill"])
            .build(),
        asks: Cell::new(Main::Connect),
        details: Details::new(),
        speed: RefCell::default(),
        ticking: Cell::new(false),
        ticks: Cell::new(0),
        recents: adw::PreferencesGroup::builder()
            .title(t!("Recent Connections"))
            .build(),
        recent_rows: RefCell::default(),
    });

    let state = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .build();
    state.append(&view.icon);
    state.append(&view.spinner);
    state.append(&view.title);
    state.append(&view.description);
    let buttons = adw::WrapBox::builder()
        .child_spacing(12)
        .line_spacing(12)
        .align(0.5)
        .margin_top(12)
        .halign(gtk::Align::Center)
        .build();
    buttons.append(&view.main);
    buttons.append(&view.change_server);
    buttons.append(&view.unblock);
    state.append(&buttons);

    let features = adw::PreferencesGroup::builder()
        .title(t!("Protection"))
        .build();
    features.add(&settings::net_shield());
    features.add(&settings::kill_switch());
    features.add(&settings::port_forwarding());
    features.add(&split_tunneling());

    let content = gtk::Box::new(gtk::Orientation::Vertical, 24);
    content.append(&state);
    content.append(&view.details.group);
    content.append(&features);
    content.append(&view.recents);
    let layouts = layouts(&map::view(), &content);
    let wide = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
        adw::BreakpointConditionLengthType::MinWidth,
        1000.0,
        adw::LengthUnit::Sp,
    ));
    wide.add_setter(&layouts, "layout-name", Some(&WIDE.to_value()));
    window.add_breakpoint(wide);

    BUTTON.with(|button| button.set(Some(&view.main)));
    view.main.connect_clicked(glib::clone!(
        #[weak]
        view,
        move |_| match view.asks.get() {
            Main::Connect => actions::connect_default(),
            Main::Cancel | Main::Disconnect => actions::disconnect(),
        }
    ));
    view.change_server
        .connect_clicked(|_| actions::send(Request::ChangeServer));
    view.unblock
        .connect_clicked(|_| actions::disable_kill_switch());
    layouts.connect_map(glib::clone!(
        #[strong]
        view,
        move |layouts| view.tick_while_shown(layouts)
    ));
    core().watch(&layouts, move |layouts, change| {
        match change {
            Change::State | Change::Busy => view.show(),
            Change::Profiles => view.show_recents(),
            Change::Servers => {}
        }
        view.tick_while_shown(layouts);
    });
    layouts
}

/// The row that opens the split tunneling of the preferences.
fn split_tunneling() -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(t!("Split Tunneling"))
        .activatable(true)
        .build();
    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    row.connect_activated(|_| preferences::present(Some("split-tunneling")));
    core().watch(&row, |row, _| {
        let key = velia_dbus::keys::SPLIT_TUNNELING;
        row.set_subtitle(&settings::note(key).unwrap_or_else(
            || match settings::text(key).as_str() {
                velia_dbus::split_tunneling::EXCLUDE => t!("Some apps and addresses skip the VPN"),
                velia_dbus::split_tunneling::INCLUDE => {
                    t!("Only some apps and addresses use the VPN")
                }
                _ => t!("Everything uses the VPN"),
            },
        ));
    });
    row
}

impl View {
    fn show(&self) {
        let snapshot = core().snapshot();
        let look = look(&snapshot);
        self.icon.set_icon_name(Some(look.icon));
        self.icon.set_css_classes(&[look.tone]);
        self.icon.set_visible(!look.working);
        self.spinner.set_visible(look.working);
        if self.title.label() != look.title {
            self.title.set_label(&look.title);
        }
        self.description.set_label(&look.description);
        self.description.set_visible(!look.description.is_empty());
        self.show_button(look.main);
        self.show_change_server(&snapshot);
        self.unblock.set_visible(blocked(&snapshot));
        self.unblock.set_sensitive(
            !core().is_busy("DisableKillSwitch") && !core().is_busy("SetSettings:KillSwitch"),
        );
        self.details.show(&snapshot);
        self.show_recents();
    }

    fn show_button(&self, main: Option<Main>) {
        self.main.set_visible(main.is_some());
        let Some(main) = main else { return };
        self.asks.set(main);
        let (label, busy) = match main {
            Main::Connect => (t!("_Connect"), "Connect"),
            Main::Cancel => (t!("C_ancel"), "Disconnect"),
            Main::Disconnect => (t!("_Disconnect"), "Disconnect"),
        };
        self.main.set_label(&label);
        self.main.set_sensitive(!core().is_busy(busy));
        if main == Main::Connect {
            self.main.add_css_class("suggested-action");
        } else {
            self.main.remove_css_class("suggested-action");
        }
    }

    /// The free plan gets another server at random, after a wait.
    fn show_change_server(&self, snapshot: &Snapshot) {
        let shown =
            snapshot.max_tier == 0 && snapshot.connection_state == connection_state::CONNECTED;
        self.change_server.set_visible(shown);
        if !shown {
            return;
        }
        let wait = snapshot.change_server_at.saturating_sub(text::now());
        self.change_server.set_label(&if wait > 0 {
            t!("Change Server in %1", text::duration(wait))
        } else {
            t!("C_hange Server")
        });
        self.change_server
            .set_sensitive(wait == 0 && !core().is_busy("ChangeServer"));
    }

    fn show_recents(&self) {
        let snapshot = core().snapshot();
        let rows = recent_rows(&snapshot.recents, &core().profiles(), &countries::name);
        let mut shown = self.recent_rows.borrow_mut();
        if shown.0 == rows {
            return;
        }
        for widget in shown.1.drain(..) {
            self.recents.remove(&widget);
        }
        shown.1 = rows.iter().map(recent).collect();
        for widget in &shown.1 {
            self.recents.add(widget);
        }
        self.recents.set_visible(!rows.is_empty());
        shown.0 = rows;
    }

    /// The clock of the view runs only while something on screen counts.
    fn tick_while_shown(self: &Rc<Self>, page: &adw::MultiLayoutView) {
        if self.ticking.get() || !page.is_mapped() || !self.counts() {
            return;
        }
        self.ticking.set(true);
        let page = page.downgrade();
        let view = Rc::downgrade(self);
        glib::timeout_add_local(TICK, move || {
            let Some(view) = view.upgrade() else {
                return glib::ControlFlow::Break;
            };
            if page.upgrade().is_some_and(|page| page.is_mapped()) && view.counts() {
                view.tick();
                return glib::ControlFlow::Continue;
            }
            view.ticking.set(false);
            view.ticks.set(0);
            glib::ControlFlow::Break
        });
        self.tick();
    }

    fn counts(&self) -> bool {
        core().online()
    }

    fn tick(&self) {
        let snapshot = core().snapshot();
        let ticks = self.ticks.replace(self.ticks.get().wrapping_add(1));
        if ticks.is_multiple_of(STATS_EVERY) && snapshot.connection.net_shield.unwrap_or(0) > 0 {
            core().read_blocked();
        }
        self.description.set_label(&look(&snapshot).description);
        self.show_change_server(&snapshot);
        let Some(interface) = &snapshot.connection.interface else {
            return;
        };
        let mut speed = self.speed.borrow_mut();
        if speed.0 != *interface {
            *speed = (interface.clone(), Speedometer::default());
        }
        let Ok((received, sent)) = read_counters(Path::new(SYS_CLASS_NET), interface) else {
            return;
        };
        speed.1.push(received, sent, Instant::now());
        let (down, up) = speed.1.speeds();
        self.details.traffic.set_subtitle(&format!(
            "↓ {}   ↑ {}",
            text::speed(down),
            text::speed(up)
        ));
        self.details.traffic.set_tooltip_text(Some(&t!(
            "%1 Downloaded, %2 Uploaded",
            glib::format_size(received),
            glib::format_size(sent)
        )));
    }
}

/// The name of a recent connection.
fn recent_title(row: &Row) -> String {
    if row.title.is_empty() {
        t!("Fastest Country")
    } else {
        row.title.clone()
    }
}

/// A recent connection: activating it connects there; its menu pins and
/// removes it.
fn recent(row: &Row) -> adw::ActionRow {
    let widget = adw::ActionRow::builder()
        .title(recent_title(row))
        .use_markup(false)
        .activatable(true)
        .build();
    let feature = match row.features {
        1 => Some("Secure Core"),
        2 => Some("Tor"),
        4 => Some("P2P"),
        _ => None,
    };
    let subtitle: Vec<&str> = [Some(row.subtitle.as_str()), feature]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect();
    widget.set_subtitle(&subtitle.join(", "));
    widget.add_prefix(&countries::flag(&row.code));
    if row.pinned {
        let pin = gtk::Image::from_icon_name("view-pin-symbolic");
        pin.set_tooltip_text(Some(&t!("Pinned")));
        widget.add_suffix(&pin);
    }
    widget.add_suffix(&recent_menu(row));
    let target = row.target.clone();
    widget.connect_activated(move |_| actions::connect(target.clone()));
    widget
}

fn recent_menu(row: &Row) -> gtk::MenuButton {
    let menu = gio::Menu::new();
    menu.append(
        Some(&if row.pinned { t!("_Unpin") } else { t!("_Pin") }),
        Some("recent.pin"),
    );
    menu.append(Some(&t!("_Remove")), Some("recent.remove"));
    let button = gtk::MenuButton::builder()
        .icon_name("view-more-symbolic")
        .tooltip_text(t!("Menu"))
        .valign(gtk::Align::Center)
        .menu_model(&menu)
        .css_classes(["flat"])
        .build();
    let group = gio::SimpleActionGroup::new();
    let add = |name: &str, target: Target, request: fn(Target) -> Request| {
        let action = gio::SimpleAction::new(name, None);
        action.connect_activate(move |_, _| actions::send(request(target.clone())));
        group.add_action(&action);
    };
    add(
        "pin",
        row.target.clone(),
        if row.pinned {
            |target| Request::PinRecent(target, false)
        } else {
            |target| Request::PinRecent(target, true)
        },
    );
    add("remove", row.target.clone(), Request::RemoveRecent);
    button.insert_action_group("recent", Some(&group));
    button
}
