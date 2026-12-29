//! The texts for the values of the daemon: errors, protocols, times and
//! sizes.

use gtk::glib;
use velia_client::client::CallError;

use crate::t;

/// What the user can do about an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Remedy {
    None,
    Retry,
    SignIn,
    Report,
    /// A page of the preferences.
    Preferences(&'static str),
}

/// The title and the remedy of a `LastError` code.
pub fn error(code: &str) -> (String, Remedy) {
    use velia_dbus::last_error as e;
    match code {
        e::NO_SERVER => (t!("No server is available"), Remedy::Retry),
        e::CERTIFICATE => (t!("Could not get a VPN certificate"), Remedy::Retry),
        e::CERTIFICATE_EXPIRED => (t!("The VPN certificate expired"), Remedy::Retry),
        e::NETWORK_MANAGER => (t!("NetworkManager did not respond"), Remedy::Retry),
        e::TUNNEL_LOST => (t!("The connection was lost"), Remedy::None),
        e::API => (t!("The VPN service answered with an error"), Remedy::Retry),
        e::NETWORK => (t!("Cannot reach the VPN service"), Remedy::Retry),
        e::SESSION_EXPIRED => (t!("Your session expired"), Remedy::SignIn),
        e::STEALTH => (
            t!("Stealth could not connect"),
            Remedy::Preferences("connection"),
        ),
        e::VPN_BLOCKED => (
            t!("This network blocks VPN connections"),
            Remedy::Preferences("connection"),
        ),
        e::MAX_SESSIONS => (t!("Device limit reached"), Remedy::Retry),
        e::AGENT => (t!("The server refused the connection"), Remedy::Retry),
        e::PORT_FORWARDING => (
            t!("Port forwarding failed"),
            Remedy::Preferences("protection"),
        ),
        e::ACCOUNT => (t!("Your account was refused"), Remedy::Report),
        e::HELPER => (
            t!("The Velia system service is missing or failed"),
            Remedy::Report,
        ),
        e::NOT_AUTHORIZED => (
            t!("Velia is not allowed to change the firewall"),
            Remedy::Report,
        ),
        e::SETTINGS => (
            t!("Your settings file was not valid"),
            Remedy::Preferences("general"),
        ),
        _ => (t!("Something went wrong"), Remedy::Report),
    }
}

/// One line about a refused call, for a toast.
pub fn refusal(error: &CallError) -> String {
    match error.name.as_str() {
        "NoServer" => t!("No server is available"),
        "NotSupported" => t!("This option is not available"),
        "InvalidState" => t!("That is not possible right now"),
        "Network" => t!("Cannot reach the VPN service"),
        "Timeout" => t!("The Velia service took too long to answer"),
        "NoService" => t!("The Velia service is not running"),
        "NotAuthorized" => t!("The change was not authorized"),
        _ if error.message.is_empty() => t!("Something went wrong"),
        _ => error.message.clone(),
    }
}

/// `WireGuard`, or `WireGuard (Smart)` when Smart chose it.
pub fn protocol(protocol: &str, smart: bool) -> String {
    let name = match protocol {
        "wireguard" => "WireGuard",
        "stealth" => "Stealth",
        other => other,
    };
    if smart {
        t!("%1 (Smart)", name)
    } else {
        name.to_string()
    }
}

/// `1:02:03`, or `02:03` within the first hour.
pub fn duration(seconds: u64) -> String {
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes:02}:{seconds:02}")
    }
}

/// `1.2 MB/s`.
pub fn speed(bytes_per_second: f64) -> String {
    t!("%1/s", glib::format_size(bytes_per_second.max(0.0) as u64))
}

/// Unix time now, in seconds.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(duration(0), "00:00");
        assert_eq!(duration(75), "01:15");
        assert_eq!(duration(3723), "1:02:03");
        assert_eq!(duration(360_000), "100:00:00");
    }

    #[test]
    fn an_unknown_error_can_be_reported() {
        assert_eq!(error("something-new").1, Remedy::Report);
        assert_eq!(error("no-server").1, Remedy::Retry);
    }
}
