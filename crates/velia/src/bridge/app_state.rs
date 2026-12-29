//! `AppState`: what the app remembers between runs
//! ([`crate::app_state::AppState`]).

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(bool, welcome_seen, cxx_name = "welcomeSeen")]
        #[qproperty(QString, whats_new_seen, cxx_name = "whatsNewSeen")]
        #[qproperty(QString, sidebar_tab, cxx_name = "sidebarTab")]
        type AppState = super::AppStateRust;

        /// Writes the file, only when something changed since it was read
        /// or last written.
        #[qinvokable]
        fn save(self: Pin<&mut AppState>);
    }
}

use std::pin::Pin;

use cxx_qt::CxxQtType;
use cxx_qt_lib::QString;

use crate::app_state::AppState;

pub struct AppStateRust {
    welcome_seen: bool,
    whats_new_seen: QString,
    sidebar_tab: QString,
    saved: AppState,
}

impl Default for AppStateRust {
    fn default() -> Self {
        let saved = AppState::default_path()
            .map(|path| AppState::load(&path))
            .unwrap_or_default();
        AppStateRust {
            welcome_seen: saved.welcome_seen,
            whats_new_seen: QString::from(saved.whats_new_seen.as_str()),
            sidebar_tab: QString::from(saved.sidebar_tab.as_str()),
            saved,
        }
    }
}

impl qobject::AppState {
    pub fn save(mut self: Pin<&mut Self>) {
        let now = AppState {
            welcome_seen: self.welcome_seen,
            whats_new_seen: self.whats_new_seen.to_string(),
            sidebar_tab: self.sidebar_tab.to_string(),
        };
        if now == self.saved {
            return;
        }
        let Some(path) = AppState::default_path() else {
            return;
        };
        match now.save(&path) {
            Ok(()) => self.as_mut().rust_mut().saved = now,
            Err(e) => eprintln!("velia: cannot save {}: {e}", path.display()),
        }
    }
}
