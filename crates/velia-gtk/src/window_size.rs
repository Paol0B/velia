//! The size of the window between runs, in `$XDG_STATE_HOME/velia/gtk-window.json`.

use std::path::PathBuf;

use adw::prelude::*;
use gtk::glib;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Size {
    width: i32,
    height: i32,
    maximized: bool,
}

impl Default for Size {
    fn default() -> Self {
        Self {
            width: 1040,
            height: 720,
            maximized: false,
        }
    }
}

fn path() -> PathBuf {
    std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .unwrap_or_else(|| glib::home_dir().join(".local/state"))
        .join("velia")
        .join("gtk-window.json")
}

pub fn restore(window: &adw::ApplicationWindow) {
    let size: Size = std::fs::read(path())
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    window.set_default_size(size.width.max(360), size.height.max(294));
    window.set_maximized(size.maximized);
}

/// A size that cannot be saved is only a default size at the next start.
pub fn save(window: &adw::ApplicationWindow) {
    let (width, height) = window.default_size();
    let size = Size {
        width,
        height,
        maximized: window.is_maximized(),
    };
    let path = path();
    if let Some(dir) = path.parent()
        && std::fs::create_dir_all(dir).is_ok()
        && let Ok(json) = serde_json::to_vec(&size)
    {
        let _ = std::fs::write(path, json);
    }
}
