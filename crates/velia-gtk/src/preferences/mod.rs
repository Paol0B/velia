//! The preferences: one `adw::PreferencesDialog`, a module per page.

mod advanced;
mod connection;
mod general;
mod parts;
mod protection;
mod split;

use adw::prelude::*;
use gtk::glib;

use crate::window;

thread_local! {
    static OPEN: glib::WeakRef<adw::PreferencesDialog> = glib::WeakRef::new();
}

/// The dialog on screen. `visible_dialog` would give the confirmation above
/// it, when there is one.
fn open() -> Option<adw::PreferencesDialog> {
    OPEN.with(glib::WeakRef::upgrade)
}

/// Opens the preferences, at the page `page`.
pub fn present(page: Option<&str>) {
    if let Some(dialog) = open() {
        while dialog.pop_subpage() {}
        if let Some(page) = page {
            dialog.set_visible_page_name(page);
        }
        return;
    }
    let dialog = adw::PreferencesDialog::builder()
        .search_enabled(true)
        .content_width(640)
        .content_height(640)
        .build();
    for add in [
        connection::page(),
        protection::page(),
        split::page(),
        advanced::page(),
        general::page(),
    ] {
        dialog.add(&add);
    }
    if let Some(page) = page {
        dialog.set_visible_page_name(page);
    }
    dialog.connect_closed(|_| OPEN.with(|open| open.set(None)));
    OPEN.with(|open| open.set(Some(&dialog)));
    dialog.present(window::current().as_ref());
}
