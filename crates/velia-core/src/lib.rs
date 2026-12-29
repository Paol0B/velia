//! Shared core of Velia: application identity, the Proton server model and
//! server selection. No network and no disk access.

pub mod backoff;
pub mod change_server;
pub mod distro;
pub mod geo;
pub mod i18n;
pub mod jitter;
pub mod profiles;
pub mod recents;
pub mod select;
pub mod servers;
pub mod settings;

pub use jitter::jittered;
pub use select::{
    ConnectTarget, SelectError, TargetParseError, is_available, pick_physical, select,
};
pub use servers::{
    CityNames, CountryCode, CountrySummary, Features, LoadUpdate, LogicalServer, ParseError,
    PhysicalServer, ServerList, StateId, TIER_FREE, TIER_PLUS, TIER_PM, natural_cmp, parse_loads,
};

/// The application id, written only here. Every D-Bus name,
/// systemd unit and D-Bus file derives from it or is checked by a test.
#[macro_export]
macro_rules! app_id {
    () => {
        "io.github.paol0b.Velia"
    };
}

pub const APP_ID: &str = app_id!();
pub const DAEMON_BUS_NAME: &str = concat!(app_id!(), ".Daemon1");
pub const DAEMON_INTERFACE: &str = concat!(app_id!(), ".Daemon1");
pub const DAEMON_ERROR_PREFIX: &str = concat!(app_id!(), ".Daemon1.Error");
pub const DAEMON_OBJECT_PATH: &str = "/io/github/paol0b/Velia/Daemon1";
/// The bus name of the graphical app: the app id itself.
pub const APP_BUS_NAME: &str = app_id!();
pub const APP_OBJECT_PATH: &str = "/io/github/paol0b/Velia/App1";
pub const APP_INTERFACE: &str = concat!(app_id!(), ".App1");
/// The icon of the tray for a state is this prefix and the state's name.
pub const TRAY_ICON_PREFIX: &str = concat!(app_id!(), "-tray-");
/// Where "Report a problem" leads.
pub const REPORT_ISSUE_URL: &str = "https://github.com/Paol0B/velia/issues/new";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_names_derive_from_app_id() {
        assert_eq!(DAEMON_BUS_NAME, format!("{APP_ID}.Daemon1"));
        assert_eq!(DAEMON_INTERFACE, format!("{APP_ID}.Daemon1"));
        assert_eq!(DAEMON_ERROR_PREFIX, format!("{APP_ID}.Daemon1.Error"));
        assert_eq!(
            DAEMON_OBJECT_PATH,
            format!("/{}/Daemon1", APP_ID.replace('.', "/"))
        );
    }

    #[test]
    fn app_names_derive_from_app_id() {
        assert_eq!(APP_BUS_NAME, APP_ID);
        assert_eq!(APP_INTERFACE, format!("{APP_ID}.App1"));
        assert_eq!(
            APP_OBJECT_PATH,
            format!("/{}/App1", APP_ID.replace('.', "/"))
        );
        assert_eq!(TRAY_ICON_PREFIX, format!("{APP_ID}-tray-"));
    }
}
