//! The names of the countries for the tray's recent connections,
//! from the system's `iso-codes`: `iso_3166-1.json` for the English name and
//! the locale's `iso_3166-1.mo` for its translation. Read when the menu is
//! built and kept nowhere. Blocking: callers use `spawn_blocking`.

use std::io::Read;
use std::path::Path;

use serde::Deserialize;
use velia_core::i18n::Catalog;

/// The largest file read: `iso_3166-1.json` is about 60 KB, the `.mo` of a
/// language about 40 KB.
const MAX_FILE: u64 = 2 * 1024 * 1024;

#[derive(Deserialize)]
struct Countries {
    #[serde(rename = "3166-1")]
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    alpha_2: String,
    name: String,
    common_name: Option<String>,
}

/// The name of the country `code` (ISO 3166-1 alpha-2, any case), in the
/// language of `iso_mo` when it translates it; `code` itself when the
/// country is not known or a file cannot be read.
pub fn country_name(iso_codes_json: &Path, iso_mo: Option<&Path>, code: &str) -> String {
    let unknown = || code.to_string();
    let Some(bytes) = read(iso_codes_json) else {
        return unknown();
    };
    let Ok(countries) = serde_json::from_slice::<Countries>(&bytes) else {
        return unknown();
    };
    let Some(entry) = countries
        .entries
        .into_iter()
        .find(|entry| entry.alpha_2.eq_ignore_ascii_case(code))
    else {
        return unknown();
    };
    // Switzerland, not "Switzerland, Swiss Confederation": the common name
    // is the one people use, when there is one.
    let english = entry.common_name.unwrap_or(entry.name);
    let catalog = iso_mo
        .and_then(read)
        .and_then(|mo| Catalog::parse(&mo).ok());
    match catalog {
        Some(catalog) => catalog.get(&english).to_string(),
        None => english,
    }
}

fn read(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_FILE)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &str = r#"{"3166-1": [
        {"alpha_2": "CH", "alpha_3": "CHE", "name": "Switzerland", "numeric": "756"},
        {"alpha_2": "TW", "alpha_3": "TWN", "name": "Taiwan, Province of China",
         "common_name": "Taiwan", "numeric": "158"}
    ]}"#;

    fn json(dir: &Path) -> std::path::PathBuf {
        let path = dir.join("iso_3166-1.json");
        std::fs::write(&path, JSON).unwrap();
        path
    }

    #[test]
    fn names_come_from_the_json() {
        let dir = tempfile::tempdir().unwrap();
        let json = json(dir.path());
        assert_eq!(country_name(&json, None, "CH"), "Switzerland");
        assert_eq!(country_name(&json, None, "ch"), "Switzerland");
        assert_eq!(country_name(&json, None, "TW"), "Taiwan");
    }

    #[test]
    fn the_code_stands_in_for_what_is_not_known() {
        let dir = tempfile::tempdir().unwrap();
        let json = json(dir.path());
        assert_eq!(country_name(&json, None, "XX"), "XX");
        assert_eq!(
            country_name(&dir.path().join("none.json"), None, "CH"),
            "CH"
        );
        let broken = dir.path().join("broken.json");
        std::fs::write(&broken, "{").unwrap();
        assert_eq!(country_name(&broken, None, "CH"), "CH");
        // A translation that is missing or broken leaves the English name.
        assert_eq!(
            country_name(&json, Some(&dir.path().join("none.mo")), "CH"),
            "Switzerland"
        );
        let bad_mo = dir.path().join("bad.mo");
        std::fs::write(&bad_mo, "not a catalogue").unwrap();
        assert_eq!(country_name(&json, Some(&bad_mo), "CH"), "Switzerland");
    }
}
