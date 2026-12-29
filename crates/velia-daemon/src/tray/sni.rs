//! The `org.kde.StatusNotifierItem` object at `/StatusNotifierItem`, and the
//! proxy of the `org.kde.StatusNotifierWatcher` it registers with.
//!
//! The icon and the tooltip are read from the state of the tray, which
//! changes only with the daemon's state; the signals `NewIcon` and
//! `NewToolTip` go out with each such change and at no other time.

use std::sync::Arc;

use velia_core::APP_ID;
use zbus::ObjectPath;
use zbus::object_server::SignalEmitter;

use super::Shared;
use crate::GuiMode;

/// The watcher, which Plasma's tray (the host) listens to.
#[zbus::proxy(
    interface = "org.kde.StatusNotifierWatcher",
    default_service = "org.kde.StatusNotifierWatcher",
    default_path = "/StatusNotifierWatcher"
)]
pub(super) trait StatusNotifierWatcher {
    fn register_status_notifier_item(&self, service: &str) -> zbus::Result<()>;
}

pub(super) const WATCHER: &str = "org.kde.StatusNotifierWatcher";

/// `(sa(iiay)ss)`: icon name, icon pixmaps, title, text.
type ToolTip = (String, Vec<(i32, i32, Vec<u8>)>, String, String);

pub(super) struct Item {
    pub(super) shared: Arc<Shared>,
}

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl Item {
    /// A click on the icon: the compact window.
    fn activate(&self, _x: i32, _y: i32) {
        self.shared.open_in_background(GuiMode::Compact);
    }

    /// A middle click: the main window.
    fn secondary_activate(&self, _x: i32, _y: i32) {
        self.shared.open_in_background(GuiMode::Main);
    }

    /// The host draws the menu from `Menu`.
    fn context_menu(&self, _x: i32, _y: i32) {}

    fn scroll(&self, _delta: i32, _orientation: String) {}

    #[zbus(property)]
    fn category(&self) -> String {
        "ApplicationStatus".to_string()
    }

    #[zbus(property)]
    fn id(&self) -> String {
        APP_ID.to_string()
    }

    #[zbus(property)]
    fn title(&self) -> String {
        "Velia".to_string()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        "Active".to_string()
    }

    #[zbus(property)]
    fn icon_name(&self) -> String {
        self.shared.look().0.icon_name()
    }

    #[zbus(property)]
    fn tool_tip(&self) -> ToolTip {
        (
            String::new(),
            Vec::new(),
            "Velia".to_string(),
            self.shared.look().1,
        )
    }

    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        false
    }

    #[zbus(property)]
    fn menu(&self) -> ObjectPath<'static> {
        ObjectPath::from_static_str_unchecked("/MenuBar")
    }

    #[zbus(signal)]
    pub(super) async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    pub(super) async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}
