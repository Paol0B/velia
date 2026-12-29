//! What more than one page is made of: rows that open a subpage, subpages,
//! radio rows and lists with a remove button on each row.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;
use velia_client::settings_view::KeyStatus;

use crate::core::core;
use crate::{countries, desktop, settings, t};

pub fn page(name: &str, title: &str, icon: &str) -> adw::PreferencesPage {
    adw::PreferencesPage::builder()
        .name(name)
        .title(title)
        .icon_name(icon)
        .build()
}

/// Shows `content` over the pages of the open dialog.
pub fn push(title: &str, content: &impl IsA<gtk::Widget>, top: Option<&gtk::Widget>) {
    let view = adw::ToolbarView::new();
    view.add_top_bar(&adw::HeaderBar::new());
    if let Some(top) = top {
        view.add_top_bar(top);
    }
    view.set_content(Some(content));
    if let Some(dialog) = super::open() {
        dialog.push_subpage(&adw::NavigationPage::new(&view, title));
    }
}

pub fn pop() {
    if let Some(dialog) = super::open() {
        dialog.pop_subpage();
    }
}

/// A row that opens a subpage.
pub fn link(title: &str, activated: impl Fn() + 'static) -> adw::ActionRow {
    let row = adw::ActionRow::builder()
        .title(title)
        .activatable(true)
        .build();
    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    row.connect_activated(move |_| activated());
    row
}

/// A [`link`] that says how many entries are behind it.
pub fn counted_link(title: &str, activated: impl Fn() + 'static) -> (adw::ActionRow, gtk::Label) {
    let row = adw::ActionRow::builder()
        .title(title)
        .activatable(true)
        .build();
    let count = gtk::Label::builder().css_classes(["dimmed"]).build();
    row.add_suffix(&count);
    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    row.connect_activated(move |_| activated());
    (row, count)
}

/// One radio row for each `(value, title, subtitle)` of the text `key`.
/// `choose` asks for the value the user picked.
pub fn radios(
    group: &adw::PreferencesGroup,
    key: &'static str,
    choices: Vec<(&'static str, String, String)>,
    choose: impl Fn(&'static str) + 'static,
) -> Vec<adw::ActionRow> {
    let choose = Rc::new(choose);
    let mut rows = Vec::new();
    let mut checks: Vec<(&'static str, gtk::CheckButton)> = Vec::new();
    for (value, title, subtitle) in choices {
        let check = gtk::CheckButton::builder()
            .valign(gtk::Align::Center)
            .build();
        check.set_group(checks.first().map(|(_, first)| first));
        let row = adw::ActionRow::builder()
            .title(title)
            .subtitle(subtitle)
            .activatable_widget(&check)
            .build();
        row.add_prefix(&check);
        let choose = choose.clone();
        check.connect_toggled(move |check| {
            if check.is_active() && settings::text(key) != value {
                choose(value);
            }
        });
        group.add(&row);
        checks.push((value, check));
        rows.push(row);
    }
    core().watch(group, move |_, _| {
        if settings::editable(key) || core().status(key) == KeyStatus::Locked {
            show_radio(&checks, &settings::text(key));
        }
    });
    rows
}

fn show_radio(checks: &[(&str, gtk::CheckButton)], saved: &str) {
    for (value, check) in checks {
        if *value == saved {
            check.set_active(true);
        }
    }
}

/// Puts the radio rows of `group` back on the saved value of `key`: for a
/// choice the user did not confirm.
pub fn uncheck(rows: &[adw::ActionRow], values: &[&str], key: &str) {
    let saved = settings::text(key);
    for (row, value) in rows.iter().zip(values) {
        if *value == saved
            && let Some(check) = row.activatable_widget().and_downcast::<gtk::CheckButton>()
        {
            check.set_active(true);
        }
    }
}

/// One row of a [`Listing`]: the saved value and what to call it.
#[derive(Clone, PartialEq)]
pub struct Entry {
    pub value: String,
    pub title: String,
    pub icon: Icon,
}

/// What is in front of an entry.
#[derive(Clone, PartialEq)]
pub enum Icon {
    None,
    /// The icon of an installed app.
    App(String),
    /// The flag of a country.
    Flag(String),
}

/// The icon of an installed app, for the start of a row.
pub fn app_icon(name: &str) -> gtk::Image {
    let image = gtk::Image::builder()
        .pixel_size(32)
        .accessible_role(gtk::AccessibleRole::Presentation)
        .build();
    desktop::show_app_icon(&image, name);
    image
}

/// The entries of a saved list, each with a remove button, and after them
/// the rows that add one.
pub struct Listing {
    // Weak: the watcher that shows the entries is often the group's own.
    group: glib::WeakRef<adw::PreferencesGroup>,
    tail: Vec<gtk::Widget>,
    shown: RefCell<Option<Vec<Entry>>>,
    rows: RefCell<Vec<(adw::ActionRow, gtk::Button)>>,
    remove: Rc<dyn Fn(&Entry)>,
}

impl Listing {
    pub fn new(
        group: &adw::PreferencesGroup,
        tail: Vec<gtk::Widget>,
        remove: impl Fn(&Entry) + 'static,
    ) -> Listing {
        Listing {
            group: group.downgrade(),
            tail,
            shown: RefCell::new(None),
            rows: RefCell::default(),
            remove: Rc::new(remove),
        }
    }

    /// Shows `entries`. The rows are made again only when they changed, so
    /// that the focus stays where it is.
    pub fn show(&self, entries: Vec<Entry>, editable: bool) {
        let Some(group) = self.group.upgrade() else {
            return;
        };
        if self.shown.borrow().as_ref() != Some(&entries) {
            for (row, _) in self.rows.take() {
                group.remove(&row);
            }
            // A row taken out while it has the focus makes GTK complain, and
            // the focus would be lost.
            let focused = self
                .tail
                .iter()
                .find(|w| w.state_flags().contains(gtk::StateFlags::FOCUS_WITHIN));
            if focused.is_some()
                && let Some(root) = group.root()
            {
                root.set_focus(None::<&gtk::Widget>);
            }
            if self.shown.borrow().is_some() {
                for widget in &self.tail {
                    group.remove(widget);
                }
            }
            let rows = entries
                .iter()
                .map(|entry| self.row(&group, entry))
                .collect();
            self.rows.replace(rows);
            for widget in &self.tail {
                group.add(widget);
            }
            if let Some(widget) = focused {
                widget.grab_focus();
            }
            self.shown.replace(Some(entries));
        }
        for (_, button) in self.rows.borrow().iter() {
            button.set_sensitive(editable);
        }
    }

    fn row(&self, group: &adw::PreferencesGroup, entry: &Entry) -> (adw::ActionRow, gtk::Button) {
        // The title is a name from outside: never markup.
        let row = adw::ActionRow::builder()
            .use_markup(false)
            .title(&entry.title)
            .build();
        match &entry.icon {
            Icon::None => {}
            Icon::App(name) => row.add_prefix(&app_icon(name)),
            Icon::Flag(code) => row.add_prefix(&countries::flag(code)),
        }
        let button = gtk::Button::builder()
            .icon_name("list-remove-symbolic")
            .tooltip_text(t!("Remove %1", entry.title))
            .valign(gtk::Align::Center)
            .css_classes(["flat"])
            .build();
        let remove = self.remove.clone();
        let entry = entry.clone();
        button.connect_clicked(move |_| remove(&entry));
        row.add_suffix(&button);
        group.add(&row);
        (row, button)
    }
}

/// `list` without `value`.
pub fn without(mut list: Vec<String>, value: &str) -> Vec<String> {
    list.retain(|entry| entry != value);
    list
}

/// An entry row that adds to the list `key`: `valid` says whether the
/// trimmed text may be added. The text stays until the daemon saved it.
pub fn adder(
    key: &'static str,
    title: &str,
    valid: impl Fn(&str, &[String]) -> bool + 'static,
) -> adw::EntryRow {
    let row = adw::EntryRow::builder()
        .title(title)
        .show_apply_button(true)
        .build();
    let valid = Rc::new(valid);
    // What this row asked to save, until it is.
    let asked: Rc<RefCell<Option<String>>> = Rc::default();
    row.connect_changed(glib::clone!(
        #[strong]
        valid,
        move |row| {
            let text = row.text();
            let text = text.trim();
            if text.is_empty() || valid(text, &settings::list(key)) {
                row.remove_css_class("error");
            } else {
                row.add_css_class("error");
            }
        }
    ));
    let wanted = asked.clone();
    row.connect_apply(move |row| {
        let text = row.text().trim().to_string();
        let mut list = settings::list(key);
        if valid(&text, &list) {
            wanted.replace(Some(text.clone()));
            list.push(text);
            settings::set(key, velia_client::client::SettingValue::List(list));
        }
    });
    core().watch(&row, move |row, _| {
        let saved = asked
            .borrow()
            .clone()
            .filter(|asked| settings::list(key).contains(asked));
        if let Some(saved) = saved
            && asked.take().is_some()
            && row.text().trim() == saved
        {
            // Without this the apply button stays on the emptied row.
            row.set_show_apply_button(false);
            row.set_text("");
            row.set_show_apply_button(true);
        }
        // Still usable while its own change is saved: an insensitive row
        // would drop the focus.
        let saving = core().status(key) == KeyStatus::Applying && core().exclusive().is_none();
        row.set_sensitive(saving || settings::editable(key));
    });
    row
}

/// A subpage of `rows` with a search over their names. `warning` is said
/// above them.
pub fn search(
    title: &str,
    placeholder: &str,
    nothing: &str,
    warning: Option<String>,
    rows: Vec<(String, adw::ActionRow)>,
) {
    let entry = gtk::SearchEntry::builder()
        .placeholder_text(placeholder)
        .build();
    let group = adw::PreferencesGroup::builder().build();
    group.set_description(warning.as_deref());
    let mut names = Vec::new();
    for (name, row) in rows {
        group.add(&row);
        names.push((name.to_lowercase(), row));
    }
    let found = adw::PreferencesPage::new();
    found.add(&group);
    let empty = adw::StatusPage::builder()
        .icon_name("edit-find-symbolic")
        .title(nothing)
        .build();
    let stack = gtk::Stack::new();
    stack.add_named(&found, Some("found"));
    stack.add_named(&empty, Some("empty"));
    stack.set_visible_child_name(if names.is_empty() { "empty" } else { "found" });
    entry.connect_search_changed(glib::clone!(
        #[weak]
        stack,
        move |entry| {
            let query = entry.text().trim().to_lowercase();
            let mut any = false;
            for (name, row) in &names {
                let matches = name.contains(&query);
                row.set_visible(matches);
                any |= matches;
            }
            stack.set_visible_child_name(if any { "found" } else { "empty" });
        }
    ));
    // The entry keeps Escape for itself: it still goes back.
    entry.connect_stop_search(|_| pop());
    let top = adw::Clamp::builder()
        .child(&entry)
        .margin_start(12)
        .margin_end(12)
        .margin_bottom(6)
        .build();
    push(title, &stack, Some(top.upcast_ref()));
    entry.grab_focus();
}
