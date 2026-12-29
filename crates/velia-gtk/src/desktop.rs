//! What this app does not take from the settings of the desktop. Outside
//! GNOME the icon theme often lacks the symbolic icons of GNOME, or draws
//! something else under the same name, and the title bar may ask for the
//! app's icon, which GNOME's header bars never show.

use std::cell::OnceCell;

use adw::prelude::*;

/// The theme GTK and libadwaita are made with; GTK depends on it.
const ICONS: &str = "Adwaita";

thread_local! {
    /// The user's icons, for the apps in the lists of split tunneling.
    static USER_ICONS: OnceCell<gtk::IconTheme> = const { OnceCell::new() };
}

/// `icon:minimize,maximize,close` without the app's icon and menu.
fn without_icon(layout: &str) -> String {
    layout
        .split(':')
        .map(|side| {
            side.split(',')
                .filter(|part| !matches!(*part, "icon" | "menu" | "appmenu"))
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect::<Vec<_>>()
        .join(":")
}

/// Once, before the first window.
pub fn adapt() {
    let Some(settings) = gtk::Settings::default() else {
        return;
    };
    let icons = gtk::IconTheme::new();
    if let Some(name) = settings.gtk_icon_theme_name() {
        icons.set_theme_name(Some(&name));
    }
    USER_ICONS.with(|cell| {
        let _ = cell.set(icons);
    });
    settings.set_gtk_icon_theme_name(Some(ICONS));
    if let Some(layout) = settings.gtk_decoration_layout() {
        settings.set_gtk_decoration_layout(Some(&without_icon(&layout)));
    }
}

/// Shows the icon `name` of an installed app, as the desktop's menu does:
/// a file, or a name of the user's icon theme.
pub fn show_app_icon(image: &gtk::Image, name: &str) {
    const GENERIC: &str = "application-x-executable";
    let size = image.pixel_size();
    if name.starts_with('/') && std::path::Path::new(name).is_file() {
        image.set_from_file(Some(name));
        return;
    }
    USER_ICONS.with(|cell| {
        let Some(theme) = cell.get() else { return };
        // Not as a fallback of the lookup: a theme that has only the generic
        // icon would win over the app's own, which is in hicolor.
        let known = !name.is_empty() && theme.has_icon(name);
        let found = theme.lookup_icon(
            if known { name } else { GENERIC },
            &[],
            size,
            image.scale_factor(),
            image.direction(),
            gtk::IconLookupFlags::empty(),
        );
        image.set_paintable(Some(&found));
    });
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::without_icon;

    /// The names of symbolic icons in the sources under `dir`.
    fn icons(dir: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                icons(&path, found);
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            found.extend(
                source
                    .split('"')
                    .filter(|text| {
                        text.len() > 9
                            && text.ends_with("-symbolic")
                            && text.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                    })
                    .map(str::to_string),
            );
        }
    }

    #[test]
    fn every_icon_is_in_the_theme() {
        let theme = Path::new("/usr/share/icons/Adwaita/symbolic");
        if !theme.is_dir() {
            eprintln!("skipped: the icon theme is not installed");
            return;
        }
        let mut found = Vec::new();
        icons(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut found,
        );
        assert!(found.len() > 20);
        for name in found {
            // libadwaita has its own in the library.
            let known = name.starts_with("adw-")
                || std::fs::read_dir(theme)
                    .unwrap()
                    .flatten()
                    .any(|folder| folder.path().join(format!("{name}.svg")).is_file());
            assert!(known, "{name} is not in the Adwaita icon theme");
        }
    }

    #[test]
    fn only_the_window_buttons_stay() {
        assert_eq!(
            without_icon("icon:minimize,maximize,close"),
            ":minimize,maximize,close"
        );
        assert_eq!(without_icon("close,minimize:menu"), "close,minimize:");
        assert_eq!(without_icon("appmenu:close"), ":close");
        assert_eq!(without_icon("menu,icon,close:"), "close:");
    }
}
