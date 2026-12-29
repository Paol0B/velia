//! Client side of `Daemon1`. The meaning of every member is in the crate
//! documentation.

use std::collections::HashMap;

use zbus::{Fd, OwnedVariant, Variant};

use crate::DaemonError;

/// An `a{sv}` from the daemon, with the keys of [`crate::keys`].
type Dict = HashMap<String, OwnedVariant>;

#[zbus::proxy(
    interface = "io.github.paol0b.Velia.Daemon1",
    default_service = "io.github.paol0b.Velia.Daemon1",
    default_path = "/io/github/paol0b/Velia/Daemon1"
)]
pub trait Daemon1 {
    /// `password` is the read end of a pipe holding the password.
    fn login(
        &self,
        username: &str,
        password: Fd<'_>,
        options: HashMap<&str, Variant<'_>>,
    ) -> Result<(String, Dict), DaemonError>;

    fn submit_totp(&self, code: &str) -> Result<(String, Dict), DaemonError>;

    fn logout(&self) -> Result<(), DaemonError>;

    fn list_countries(&self) -> Result<Vec<Dict>, DaemonError>;

    fn list_servers(&self, filter: HashMap<&str, Variant<'_>>) -> Result<Vec<Dict>, DaemonError>;

    /// Returns the chosen server; the connection goes on in the background.
    fn connect(&self, target: HashMap<&str, Variant<'_>>) -> Result<String, DaemonError>;

    fn disconnect(&self) -> Result<(), DaemonError>;

    /// Returns the keys that apply only from the next connection.
    fn set_settings(&self, changes: HashMap<&str, Variant<'_>>)
    -> Result<Vec<String>, DaemonError>;

    fn list_profiles(&self) -> Result<Vec<Dict>, DaemonError>;

    /// Returns the id of the saved profile.
    fn save_profile(&self, profile: HashMap<&str, Variant<'_>>) -> Result<String, DaemonError>;

    fn delete_profile(&self, id: &str) -> Result<(), DaemonError>;

    fn reconnect(&self) -> Result<(), DaemonError>;

    /// Returns the chosen server.
    fn change_server(&self) -> Result<String, DaemonError>;

    fn net_shield_stats(&self) -> Result<HashMap<String, u32>, DaemonError>;

    /// Takes every rule of the kill switch away and sets `KillSwitch` to
    /// `off`.
    fn disable_kill_switch(&self) -> Result<(), DaemonError>;

    /// Pins or unpins the recent with this target.
    fn pin_recent(
        &self,
        target: HashMap<&str, Variant<'_>>,
        pinned: bool,
    ) -> Result<(), DaemonError>;

    /// Removes the recent with this target.
    fn remove_recent(&self, target: HashMap<&str, Variant<'_>>) -> Result<(), DaemonError>;

    /// Every setting back to its default; returns the pending keys, as
    /// `set_settings`.
    fn reset_settings(&self) -> Result<Vec<String>, DaemonError>;

    /// The profiles changed: read them again with `list_profiles`.
    #[zbus(signal)]
    fn profiles_changed(&self) -> zbus::Result<()>;

    /// The servers or their loads changed: list them again.
    #[zbus(signal)]
    fn servers_changed(&self) -> zbus::Result<()>;

    #[zbus(property)]
    fn version(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn session_state(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn account_name(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn session_persistent(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn connection_state(&self) -> zbus::Result<String>;

    #[zbus(property)]
    fn connection(&self) -> zbus::Result<Dict>;

    #[zbus(property)]
    fn last_error(&self) -> zbus::Result<(String, String)>;

    #[zbus(property)]
    fn settings(&self) -> zbus::Result<Dict>;

    #[zbus(property)]
    fn stealth_available(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn max_tier(&self) -> zbus::Result<i32>;

    #[zbus(property)]
    fn change_server_at(&self) -> zbus::Result<u64>;

    #[zbus(property)]
    fn kill_switch_active(&self) -> zbus::Result<bool>;

    #[zbus(property)]
    fn helper_state(&self) -> zbus::Result<String>;

    ///
    #[zbus(property)]
    fn location(&self) -> zbus::Result<Dict>;

    ///
    #[zbus(property)]
    fn recents(&self) -> zbus::Result<Vec<Dict>>;

    ///
    #[zbus(property)]
    fn protection_applied(&self) -> zbus::Result<Dict>;

    ///
    #[zbus(property)]
    fn pending_settings(&self) -> zbus::Result<Vec<String>>;

    ///
    #[zbus(property)]
    fn wifi(&self) -> zbus::Result<Dict>;
}
