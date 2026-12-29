//! The installed apps, for split tunneling and "Connect and go": the
//! desktop entries of the XDG data folders and of the flatpak exports.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use velia_core::settings::AppId;

/// One app: its desktop id without `.desktop`, its name and icon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub icon: String,
}

/// The most desktop files read, over every folder.
const MAX_FILES: usize = 4000;
/// A larger desktop file is left out.
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// The deepest subfolder of an `applications` folder that is read.
const MAX_DEPTH: usize = 8;

/// The apps of `data_dirs` (`<dir>/applications` and
/// `<dir>/flatpak/exports/share/applications`), in that order: the first
/// folder that has a desktop id wins. Only `Type=Application` entries
/// without `NoDisplay=true` or `Hidden=true`, whose id `AppId` takes; the
/// name is the first `Name[<lang>]` of `languages`, else `Name`. Sorted by
/// name, case folded.
pub fn installed_apps(data_dirs: &[PathBuf], languages: &[String]) -> Vec<AppEntry> {
    let mut found: BTreeMap<String, Option<AppEntry>> = BTreeMap::new();
    let mut budget = MAX_FILES;
    for dir in data_dirs {
        for root in [
            dir.join("applications"),
            dir.join("flatpak/exports/share/applications"),
        ] {
            let mut files = Vec::new();
            walk(&root, "", MAX_DEPTH, &mut files, &mut budget);
            for (id, path) in files {
                if found.contains_key(&id) {
                    continue;
                }
                let entry = read_entry(&path, &id, languages);
                found.insert(id, entry);
            }
        }
    }
    let mut apps: Vec<AppEntry> = found.into_values().flatten().collect();
    apps.sort_by_cached_key(|a| (a.name.to_lowercase(), a.id.clone()));
    apps
}

/// The desktop files under `dir`, with their desktop ids: `prefix` is the
/// subfolder path joined with `-`, as the XDG spec says; at most `depth`
/// folders further down.
fn walk(
    dir: &Path,
    prefix: &str,
    depth: usize,
    files: &mut Vec<(String, PathBuf)>,
    budget: &mut usize,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        if *budget == 0 {
            return;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            if depth > 0 {
                let prefix = format!("{prefix}{name}-");
                walk(&entry.path(), &prefix, depth - 1, files, budget);
            }
        } else if let Some(stem) = name.strip_suffix(".desktop") {
            *budget -= 1;
            files.push((format!("{prefix}{stem}"), entry.path()));
        }
    }
}

fn read_entry(path: &Path, id: &str, languages: &[String]) -> Option<AppEntry> {
    let id: AppId = id.parse().ok()?;
    // Only a regular file, also behind a symlink: opening a FIFO would
    // block for good, and a device has no end.
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    if file.metadata().ok()?.len() > MAX_FILE_BYTES {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return None;
    }
    let fields = desktop_entry(&text);
    let get = |key: &str| fields.get(key).map(String::as_str);
    if get("Type") != Some("Application")
        || get("NoDisplay") == Some("true")
        || get("Hidden") == Some("true")
    {
        return None;
    }
    let name = languages
        .iter()
        .find_map(|lang| get(&format!("Name[{lang}]")))
        .or_else(|| get("Name"))
        .filter(|name| !name.is_empty())?;
    Some(AppEntry {
        id: id.to_string(),
        name: name.to_string(),
        icon: get("Icon").unwrap_or_default().to_string(),
    })
}

/// The keys of the `[Desktop Entry]` group.
fn desktop_entry(text: &str) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == "[Desktop Entry]";
            continue;
        }
        if !inside || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            fields
                .entry(key.trim().to_string())
                .or_insert_with(|| value.trim().to_string());
        }
    }
    fields
}

/// The data folders of the session: `$XDG_DATA_HOME` (or
/// `~/.local/share`), `$XDG_DATA_DIRS` (or `/usr/local/share:/usr/share`),
/// then the system flatpak exports.
pub fn data_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    match std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
        Some(home) if home.is_absolute() => dirs.push(home),
        _ => {
            if let Some(home) = std::env::var_os("HOME") {
                dirs.push(PathBuf::from(home).join(".local/share"));
            }
        }
    }
    let system = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    dirs.extend(
        system
            .split(':')
            .map(PathBuf::from)
            .filter(|p| p.is_absolute()),
    );
    dirs.push(PathBuf::from("/var/lib/flatpak/exports/share"));
    dirs
}

/// The languages for `Name[…]`, from `LANGUAGE`, `LC_ALL`, `LC_MESSAGES`
/// and `LANG`: `it_IT.UTF-8` gives `it_IT` and `it`.
pub fn languages() -> Vec<String> {
    let mut list = Vec::new();
    let mut push = |lang: &str| {
        let lang = lang.split(['.', '@']).next().unwrap_or_default();
        if lang.is_empty() || lang == "C" || lang == "POSIX" {
            return;
        }
        for candidate in [lang, lang.split('_').next().unwrap_or_default()] {
            if !candidate.is_empty() && !list.iter().any(|l| l == candidate) {
                list.push(candidate.to_string());
            }
        }
    };
    if let Ok(language) = std::env::var("LANGUAGE") {
        language.split(':').for_each(&mut push);
    }
    for name in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = std::env::var(name)
            && !value.is_empty()
        {
            push(&value);
            break;
        }
    }
    list
}
