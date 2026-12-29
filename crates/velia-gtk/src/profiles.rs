//! The profiles: activating one connects with its settings.

use std::cell::RefCell;

use adw::prelude::*;
use velia_client::lists::{Row, profile_rows};

use crate::core::{Change, core};
use crate::{actions, countries, t};

pub fn view() -> gtk::Stack {
    let empty = adw::StatusPage::builder()
        .icon_name("starred-symbolic")
        .title(t!("No Profiles"))
        .description(t!("Profiles saved with Velia appear here"))
        .build();
    let list = adw::PreferencesGroup::new();
    let clamp = adw::Clamp::builder()
        .maximum_size(600)
        .margin_top(24)
        .margin_bottom(24)
        .margin_start(12)
        .margin_end(12)
        .child(&list)
        .build();
    let scrolled = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .child(&clamp)
        .build();
    let view = gtk::Stack::new();
    view.add_named(&empty, Some("empty"));
    view.add_named(&scrolled, Some("list"));

    let shown: RefCell<(Vec<Row>, Vec<adw::ActionRow>)> = RefCell::default();
    core().watch(&view, move |view, change| {
        if !matches!(change, Change::Profiles | Change::State) {
            return;
        }
        let snapshot = core().snapshot();
        let mut rows = profile_rows(&core().profiles(), snapshot.max_tier, &countries::name);
        let current = snapshot.connection.profile.as_deref();
        for row in &mut rows {
            row.current = current.is_some_and(|id| row.key == format!("profile:{id}"));
        }
        let mut shown = shown.borrow_mut();
        if shown.0 != rows {
            for widget in shown.1.drain(..) {
                list.remove(&widget);
            }
            shown.1 = rows.iter().map(profile).collect();
            for widget in &shown.1 {
                list.add(widget);
            }
            shown.0 = rows;
        }
        view.set_visible_child_name(if shown.0.is_empty() { "empty" } else { "list" });
    });
    view
}

/// The icon of a profile's category.
fn icon(category: &str) -> &'static str {
    match category {
        "streaming" => "camera-video-symbolic",
        "protection" | "security" => "security-high-symbolic",
        "privacy" => "view-conceal-symbolic",
        "anonymous" => "avatar-default-symbolic",
        "terminal" => "utilities-terminal-symbolic",
        "gaming" => "input-gaming-symbolic",
        "download" => "folder-download-symbolic",
        "business" => "x-office-calendar-symbolic",
        "shopping" => "user-bookmarks-symbolic",
        "browsing" => "web-browser-symbolic",
        _ => "power-profile-performance-symbolic",
    }
}

/// The style class of a profile's color.
fn color(color: &str) -> &'static str {
    match color {
        "blue" => "blue",
        "green" => "green",
        "red" => "red",
        "orange" => "orange",
        "yellow" => "yellow",
        _ => "purple",
    }
}

fn profile(row: &Row) -> adw::ActionRow {
    let widget = adw::ActionRow::builder()
        .title(&row.title)
        .use_markup(false)
        .subtitle(if row.locked {
            t!("Requires a paid plan")
        } else if row.subtitle.is_empty() {
            t!("Fastest Country")
        } else {
            row.subtitle.clone()
        })
        .activatable(true)
        .build();
    widget.add_prefix(
        &gtk::Image::builder()
            .icon_name(icon(&row.category))
            .valign(gtk::Align::Center)
            .css_classes(["profile", color(&row.color)])
            .accessible_role(gtk::AccessibleRole::Presentation)
            .build(),
    );
    if row.locked {
        widget.add_suffix(&gtk::Image::from_icon_name("system-lock-screen-symbolic"));
    } else if row.current {
        let connected = gtk::Image::from_icon_name("object-select-symbolic");
        connected.add_css_class("accent");
        connected.set_tooltip_text(Some(&t!("Connected")));
        widget.add_suffix(&connected);
    }
    let row = row.clone();
    widget.connect_activated(move |_| actions::activate(&row));
    widget
}
