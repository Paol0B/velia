//! The `App1` D-Bus contract between `velia-daemon` (the client) and the
//! graphical app (the service).
//!
//! The app owns the name `io.github.paol0b.Velia` on the **session** bus and
//! serves the object `/io/github/paol0b/Velia/App1` with the interface
//! `io.github.paol0b.Velia.App1`. The names derive from the application id in
//! `velia_core::app_id!` (`APP_BUS_NAME`, `APP_OBJECT_PATH`, `APP_INTERFACE`);
//! tests keep them in step. [`CONTRACT_XML`] is the introspection data and
//! [`App1Proxy`] the client side.
//!
//! The daemon calls [`Activate`](App1Proxy::activate) when the tray icon or its
//! menu asks for a window and the app is running, and
//! [`Quit`](App1Proxy::quit) when the menu asks to quit. A second start of
//! the app calls `Activate` on the one that runs and ends.
//!
//! Inside `App1` changes only **add**, as for `Daemon1`.

/// The introspection data of `io.github.paol0b.Velia.App1`.
pub const CONTRACT_XML: &str = include_str!("../data/io.github.paol0b.Velia.App1.xml");

/// The values of the `mode` argument of `Activate`.
pub mod mode {
    /// The main window.
    pub const MAIN: &str = "main";
    /// The compact window.
    pub const COMPACT: &str = "compact";
}

#[zbus::proxy(
    interface = "io.github.paol0b.Velia.App1",
    default_service = "io.github.paol0b.Velia",
    default_path = "/io/github/paol0b/Velia/App1"
)]
pub trait App1 {
    /// Shows the window of `mode`, one of [`mode`]. An unknown mode is
    /// refused with `org.freedesktop.DBus.Error.InvalidArgs`.
    fn activate(&self, mode: &str) -> zbus::Result<()>;

    /// Closes every window; the process exits. The VPN does not change.
    fn quit(&self) -> zbus::Result<()>;
}
