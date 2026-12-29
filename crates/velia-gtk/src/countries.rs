//! The names of the countries, from the system's `iso-codes` (which GTK
//! itself needs), and their flags.

use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

use gtk::prelude::*;
use serde::Deserialize;
use velia_core::i18n::Catalog;

const ISO_CODES: &str = "/usr/share/iso-codes/json/iso_3166-1.json";
const LOCALES: &str = "/usr/share/locale";

#[derive(Deserialize)]
struct File {
    #[serde(rename = "3166-1")]
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    alpha_2: String,
    name: String,
    common_name: Option<String>,
}

/// Code → name in the language of `mo`, else in English.
fn read(iso_codes: &Path, mo: Option<&Path>) -> HashMap<String, String> {
    let Some(file) = std::fs::read(iso_codes)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<File>(&bytes).ok())
    else {
        return HashMap::new();
    };
    let catalog = mo
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| Catalog::parse(&bytes).ok());
    file.entries
        .into_iter()
        .map(|entry| {
            let english = entry.common_name.unwrap_or(entry.name);
            let name = match &catalog {
                Some(catalog) => catalog.get(&english).to_string(),
                None => english,
            };
            (entry.alpha_2, name)
        })
        .collect()
}

/// The name of the country `code` in the user's language; the code itself
/// when it is not known.
pub fn name(code: &str) -> String {
    static NAMES: OnceLock<HashMap<String, String>> = OnceLock::new();
    let names = NAMES.get_or_init(|| {
        let mo = crate::i18n::language().map(|lang| {
            Path::new(LOCALES)
                .join(lang)
                .join("LC_MESSAGES/iso_3166-1.mo")
        });
        read(Path::new(ISO_CODES), mo.as_deref())
    });
    let code = code.to_ascii_uppercase();
    // Proton's code of the United Kingdom.
    let iso = if code == "UK" { "GB" } else { code.as_str() };
    names.get(iso).cloned().unwrap_or(code)
}

/// The width of a flag at the start of a row.
pub const FLAG_SIZE: i32 = 32;
/// An icon in the place of a flag is smaller: it fills its square.
const SYMBOL_SIZE: i32 = 16;

/// Shows the flag of `code` in `image`, or a server without one.
pub fn set_flag(image: &gtk::Image, code: &str) {
    let name = format!("velia-flag-{}", code.to_ascii_lowercase());
    if gtk::IconTheme::for_display(&image.display()).has_icon(&name) {
        image.set_pixel_size(FLAG_SIZE);
        image.set_icon_name(Some(&name));
    } else {
        set_symbol(image, "network-server-symbolic");
    }
}

/// Shows a symbolic icon in the place of a flag.
pub fn set_symbol(image: &gtk::Image, icon: &str) {
    image.set_pixel_size(SYMBOL_SIZE);
    image.set_icon_name(Some(icon));
}

/// The flag of `code`, for the start of a row. The row's title names the
/// country: a screen reader leaves the flag out.
pub fn flag(code: &str) -> gtk::Image {
    let image = gtk::Image::builder()
        .width_request(FLAG_SIZE)
        .accessible_role(gtk::AccessibleRole::Presentation)
        .build();
    set_flag(&image, code);
    image
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_prefer_the_common_one() {
        let dir = tempfile::tempdir().unwrap();
        let json = dir.path().join("iso.json");
        std::fs::write(
            &json,
            r#"{"3166-1": [
                {"alpha_2": "CH", "name": "Switzerland"},
                {"alpha_2": "TW", "name": "Taiwan, Province of China", "common_name": "Taiwan"}
            ]}"#,
        )
        .unwrap();
        let names = read(&json, None);
        assert_eq!(names["CH"], "Switzerland");
        assert_eq!(names["TW"], "Taiwan");
        assert!(read(&dir.path().join("missing"), None).is_empty());
    }
}
