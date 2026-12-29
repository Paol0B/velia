//! `AppController`: the start mode, the saved window state, and the calls of
//! `App1` (`Activate`, `Quit`) for QML.

use std::pin::Pin;
use std::sync::Arc;

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QString, QVariant};

use super::{CoreEvent, VariantMap, core};
use crate::window_state::WindowState;

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
        include!("cxx-qt-lib/qmap.h");
        type QMap_QString_QVariant = cxx_qt_lib::QMap<cxx_qt_lib::QMapPair_QString_QVariant>;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(bool, compact_requested, cxx_name = "compactRequested", READ, CONSTANT)]
        #[qproperty(QMap_QString_QVariant, window_state, cxx_name = "windowState", READ, NOTIFY = window_state_changed)]
        type AppController = super::AppControllerRust;

        #[qsignal]
        #[cxx_name = "windowStateChanged"]
        fn window_state_changed(self: Pin<&mut AppController>);

        /// `App1.Activate(mode)`: `main` or `compact`.
        #[qsignal]
        #[cxx_name = "activateRequested"]
        fn activate_requested(self: Pin<&mut AppController>, mode: QString);

        /// `App1.Quit()`: close every window.
        #[qsignal]
        #[cxx_name = "quitRequested"]
        fn quit_requested(self: Pin<&mut AppController>);

        /// Saves `width`, `height`, `sidebarWidth` and `sidebarCollapsed`
        /// of `state`; missing keys keep their value.
        #[qinvokable]
        #[cxx_name = "saveWindowState"]
        fn save_window_state(self: Pin<&mut AppController>, state: &QMap_QString_QVariant);
    }

    impl cxx_qt::Threading for AppController {}
    impl cxx_qt::Initialize for AppController {}
}

#[derive(Default)]
pub struct AppControllerRust {
    compact_requested: bool,
    window_state: VariantMap,
    state: WindowState,
    listener: Option<u64>,
}

impl Drop for AppControllerRust {
    fn drop(&mut self) {
        if let Some(id) = self.listener {
            core().unsubscribe(id);
        }
    }
}

fn state_map(state: &WindowState) -> VariantMap {
    let mut map = VariantMap::default();
    let number = |value: u32| QVariant::from(&i32::try_from(value).unwrap_or(i32::MAX));
    map.insert(QString::from("width"), number(state.width));
    map.insert(QString::from("height"), number(state.height));
    map.insert(QString::from("sidebarWidth"), number(state.sidebar_width));
    map.insert(
        QString::from("sidebarCollapsed"),
        QVariant::from(&state.sidebar_collapsed),
    );
    map
}

/// A size from QML, which may come as an int or a double.
fn size(map: &VariantMap, key: &str) -> Option<u32> {
    let value = map.get(&QString::from(key))?;
    let number = match value.type_name() {
        "int" | "qlonglong" | "uint" | "qulonglong" | "double" | "float" => {
            value.value_or_default::<f64>()
        }
        _ => return None,
    };
    (number.is_finite() && number >= 0.0).then(|| number.round().min(f64::from(u32::MAX)) as u32)
}

impl qobject::AppController {
    pub fn save_window_state(mut self: Pin<&mut Self>, map: &VariantMap) {
        let mut state = self.state;
        if let Some(width) = size(map, "width") {
            state.width = width;
        }
        if let Some(height) = size(map, "height") {
            state.height = height;
        }
        if let Some(width) = size(map, "sidebarWidth") {
            state.sidebar_width = width;
        }
        if let Some(collapsed) = map
            .get(&QString::from("sidebarCollapsed"))
            .filter(|v| v.type_name() == "bool")
        {
            state.sidebar_collapsed = collapsed.value_or_default::<bool>();
        }
        let state = state.clamped();
        if let Some(path) = WindowState::default_path()
            && let Err(e) = state.save(&path)
        {
            eprintln!("velia: cannot save the window state: {e}");
        }
        if state != self.state {
            let mut rust = self.as_mut().rust_mut();
            rust.state = state;
            rust.window_state = state_map(&state);
            self.window_state_changed();
        }
    }

    fn on_core(self: Pin<&mut Self>, event: &CoreEvent) {
        match event {
            CoreEvent::Activate(mode) => self.activate_requested(QString::from(mode.as_str())),
            CoreEvent::Quit => self.quit_requested(),
            _ => {}
        }
    }
}

impl cxx_qt::Initialize for qobject::AppController {
    fn initialize(mut self: Pin<&mut Self>) {
        let thread = self.qt_thread();
        let listener = core().subscribe(Box::new(move |event: &Arc<CoreEvent>| {
            if matches!(**event, CoreEvent::Activate(_) | CoreEvent::Quit) {
                let event = event.clone();
                let _ = thread.queue(move |app| app.on_core(&event));
            }
        }));
        let state = WindowState::default_path()
            .map(|path| WindowState::load(&path))
            .unwrap_or_default();
        let mut rust = self.as_mut().rust_mut();
        rust.listener = Some(listener);
        rust.compact_requested = core().compact();
        rust.state = state;
        rust.window_state = state_map(&state);
    }
}
