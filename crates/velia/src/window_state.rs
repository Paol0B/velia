//! The size of the main window and of its sidebar, kept in
//! `$XDG_STATE_HOME/velia/window.json` (mode 0600, written atomically).

use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MIN_WIDTH: u32 = 566;
const MIN_HEIGHT: u32 = 609;
const MIN_SIDEBAR: u32 = 240;
const MAX_SIDEBAR: u32 = 480;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowState {
    pub width: u32,
    pub height: u32,
    pub sidebar_width: u32,
    pub sidebar_collapsed: bool,
}

impl Default for WindowState {
    fn default() -> Self {
        WindowState {
            width: 1016,
            height: 659,
            sidebar_width: 280,
            sidebar_collapsed: false,
        }
    }
}

impl WindowState {
    /// `$XDG_STATE_HOME/velia/window.json`, or `~/.local/state/…`.
    pub fn default_path() -> Option<PathBuf> {
        let state = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
            })?;
        Some(state.join("velia").join("window.json"))
    }

    /// The values within their limits.
    pub fn clamped(self) -> WindowState {
        WindowState {
            width: self.width.max(MIN_WIDTH),
            height: self.height.max(MIN_HEIGHT),
            sidebar_width: self.sidebar_width.clamp(MIN_SIDEBAR, MAX_SIDEBAR),
            sidebar_collapsed: self.sidebar_collapsed,
        }
    }

    /// The saved state, clamped; the defaults when the file is missing or
    /// not valid.
    pub fn load(path: &Path) -> WindowState {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<WindowState>(&bytes).ok())
            .unwrap_or_default()
            .clamped()
    }

    /// Writes the clamped state to a temporary file next to `path`, then
    /// renames it over `path`.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no parent folder"))?;
        std::fs::create_dir_all(dir)?;
        let json = serde_json::to_vec(&self.clamped()).map_err(io::Error::other)?;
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
    fn missing_file_gives_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let state = WindowState::load(&dir.path().join("velia/window.json"));
        assert_eq!(
            state,
            WindowState {
                width: 1016,
                height: 659,
                sidebar_width: 280,
                sidebar_collapsed: false,
            }
        );
        assert_eq!(WindowState::default(), state);
        fs::write(dir.path().join("broken.json"), "{ not json").unwrap();
        assert_eq!(WindowState::load(&dir.path().join("broken.json")), state);
    }

    #[test]
    fn values_are_clamped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("window.json");
        fs::write(
            &path,
            r#"{"width": 100, "height": 50, "sidebar_width": 1000, "sidebar_collapsed": true}"#,
        )
        .unwrap();
        assert_eq!(
            WindowState::load(&path),
            WindowState {
                width: 566,
                height: 609,
                sidebar_width: 480,
                sidebar_collapsed: true,
            }
        );
        fs::write(&path, r#"{"sidebar_width": 10}"#).unwrap();
        let state = WindowState::load(&path);
        assert_eq!(state.sidebar_width, 240);
        assert_eq!(state.width, 1016);
    }

    #[test]
    fn saved_file_is_private_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("velia/window.json");
        let state = WindowState {
            width: 1200,
            height: 800,
            sidebar_width: 300,
            sidebar_collapsed: true,
        };
        state.save(&path).unwrap();
        assert_eq!(WindowState::load(&path), state);
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Nothing is left behind next to it.
        let names: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("window.json")]);
    }
}
