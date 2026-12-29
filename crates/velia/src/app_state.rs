//! What the app remembers between runs that is not the window's size:
//! the welcome and "what's new" windows seen, the sidebar's tab. Kept in
//! `$XDG_STATE_HOME/velia/app.json` (mode 0600, written atomically).

use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppState {
    pub welcome_seen: bool,
    /// The version of Velia whose "what's new" was seen.
    pub whats_new_seen: String,
    pub sidebar_tab: String,
}

impl AppState {
    /// `$XDG_STATE_HOME/velia/app.json`, or `~/.local/state/…`.
    pub fn default_path() -> Option<PathBuf> {
        crate::window_state::WindowState::default_path()
            .map(|window| window.with_file_name("app.json"))
    }

    /// The saved state; the defaults when the file is missing or not valid.
    pub fn load(path: &Path) -> AppState {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<AppState>(&bytes).ok())
            .unwrap_or_default()
    }

    /// Writes the state to a temporary file next to `path`, then renames it
    /// over `path`.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent folder"))?;
        std::fs::create_dir_all(dir)?;
        let json = serde_json::to_vec(self).map_err(io::Error::other)?;
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
        let mut temporary = name.to_os_string();
        temporary.push(format!(".{}.tmp", std::process::id()));
        let temporary = dir.join(temporary);
        let written = (|| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&temporary)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            file.write_all(&json)?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        written
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn defaults_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::load(&dir.path().join("velia/app.json"));
        assert_eq!(state, AppState::default());
        assert!(!state.welcome_seen);
        assert_eq!(state.whats_new_seen, "");
        fs::write(dir.path().join("broken.json"), "{ not json").unwrap();
        assert_eq!(AppState::load(&dir.path().join("broken.json")), state);
        // Keys a newer version left are ignored, missing ones defaulted.
        fs::write(
            dir.path().join("partial.json"),
            r#"{"welcome_seen": true, "other": 1}"#,
        )
        .unwrap();
        let partial = AppState::load(&dir.path().join("partial.json"));
        assert!(partial.welcome_seen);
        assert_eq!(partial.sidebar_tab, "");
    }

    #[test]
    fn save_is_0600_and_atomic() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("velia/app.json");
        let state = AppState {
            welcome_seen: true,
            whats_new_seen: "0.1.0".into(),
            sidebar_tab: "profiles".into(),
        };
        state.save(&path).unwrap();
        assert_eq!(AppState::load(&path), state);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let names: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("app.json")]);
        // A save over an existing file replaces it whole.
        let other = AppState {
            sidebar_tab: "countries".into(),
            ..state
        };
        other.save(&path).unwrap();
        assert_eq!(AppState::load(&path), other);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
