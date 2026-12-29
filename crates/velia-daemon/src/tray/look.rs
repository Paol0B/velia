//! What the tray icon looks like for a state of the daemon: the icon and the
//! tooltip. A pure function of the state, so that the tray changes when
//! this changes and never otherwise.

use velia_core::TRAY_ICON_PREFIX;
use velia_dbus::{connection_state, last_error, session_state};

use crate::DaemonState;
use crate::t;

/// The longest message in a tooltip, in characters.
const MAX_MESSAGE: usize = 120;

/// The icon of the tray, `io.github.paol0b.Velia-tray-<state>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayLook {
    Connected,
    Disconnected,
    Error,
    Warning,
    LoggedOut,
}

impl TrayLook {
    /// The icon name in the icon theme.
    pub fn icon_name(self) -> String {
        let state = match self {
            TrayLook::Connected => "connected",
            TrayLook::Disconnected => "disconnected",
            TrayLook::Error => "error",
            TrayLook::Warning => "warning",
            TrayLook::LoggedOut => "logged-out",
        };
        format!("{TRAY_ICON_PREFIX}{state}")
    }
}

/// The icon and the tooltip text for `state`: the first row that applies
/// wins. The tooltip never holds the user's address, only the server's name
/// and the daemon's own message.
pub(crate) fn tray_look(state: &DaemonState) -> (TrayLook, String) {
    if state.session_state != session_state::LOGGED_IN {
        // The advanced kill switch goes on blocking after a sign-out.
        if state.kill_switch_active {
            return (
                TrayLook::Warning,
                t!("Velia: signed out, the kill switch blocks the internet"),
            );
        }
        return (TrayLook::LoggedOut, t!("Velia: signed out"));
    }
    match state.connection_state {
        connection_state::CONNECTED if state.last_error.0 == last_error::HELPER => {
            // The helper that holds the firewall rules is missing or failed.
            return (
                TrayLook::Warning,
                t!("Velia: connected, protection may be incomplete"),
            );
        }
        connection_state::CONNECTED => {
            let text = match &state.connection {
                Some(connection) => t!("Velia: protected, %1", connection.server),
                None => t!("Velia: protected"),
            };
            return (TrayLook::Connected, text);
        }
        connection_state::CONNECTING => {
            return (TrayLook::Warning, t!("Velia: connecting"));
        }
        connection_state::RECONNECTING => {
            return (TrayLook::Warning, t!("Velia: reconnecting"));
        }
        connection_state::DISCONNECTING => {
            return (TrayLook::Warning, t!("Velia: disconnecting"));
        }
        _ => {}
    }
    let (code, message) = &state.last_error;
    if !code.is_empty() && code != last_error::SETTINGS {
        return (
            TrayLook::Error,
            t!("Velia: unprotected, %1", shortened(message)),
        );
    }
    if state.kill_switch_active {
        return (TrayLook::Warning, t!("Velia: kill switch active"));
    }
    (TrayLook::Disconnected, t!("Velia: unprotected"))
}

/// `message` on one line, at most [`MAX_MESSAGE`] characters, then `…`.
fn shortened(message: &str) -> String {
    let one_line = message.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() <= MAX_MESSAGE {
        return one_line;
    }
    let mut cut: String = one_line.chars().take(MAX_MESSAGE).collect();
    cut.push('…');
    cut
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConnectionDetails;

    fn logged_in() -> DaemonState {
        DaemonState {
            session_state: session_state::LOGGED_IN,
            ..DaemonState::default()
        }
    }

    fn connected(server: &str) -> DaemonState {
        DaemonState {
            connection_state: connection_state::CONNECTED,
            connection: Some(ConnectionDetails {
                server: server.to_string(),
                country: None,
                entry_ip: None,
                interface: "velia0".to_string(),
                protocol: "wireguard".to_string(),
                since: None,
                certificate_expires: None,
                smart: None,
                profile: None,
                agent_state: None,
                forwarded_port: None,
                netshield: None,
                next_attempt: None,
                attempt: None,
                ipv6_blocked: None,
                exit_ip: Some("203.0.113.9".to_string()),
                entry_country: None,
                city: None,
                features: None,
                load: None,
                state: None,
                city_name: None,
            }),
            ..logged_in()
        }
    }

    fn look(state: &DaemonState) -> (TrayLook, String) {
        tray_look(state)
    }

    #[test]
    fn the_table_row_by_row() {
        for session in [
            session_state::LOGGED_OUT,
            session_state::RESTORING,
            session_state::TWO_FACTOR_REQUIRED,
        ] {
            let state = DaemonState {
                session_state: session,
                last_error: ("no-server".into(), "x".into()),
                ..connected("CH#1")
            };
            assert_eq!(
                look(&state),
                (TrayLook::LoggedOut, "Velia: signed out".to_string())
            );
        }
        assert_eq!(
            look(&connected("CH#1")),
            (TrayLook::Connected, "Velia: protected, CH#1".to_string())
        );
        // Connected with a helper error is not shown as protected.
        let helper = DaemonState {
            last_error: ("helper".into(), "x".into()),
            ..connected("CH#1")
        };
        assert_eq!(
            look(&helper),
            (
                TrayLook::Warning,
                "Velia: connected, protection may be incomplete".to_string()
            )
        );
        // Another error does not change a connected tunnel's look.
        let other = DaemonState {
            last_error: ("no-server".into(), "x".into()),
            ..connected("CH#1")
        };
        assert_eq!(look(&other).0, TrayLook::Connected);
        // Signed out while the kill switch blocks.
        let blocked = DaemonState {
            kill_switch_active: true,
            ..DaemonState::default()
        };
        assert_eq!(
            look(&blocked),
            (
                TrayLook::Warning,
                "Velia: signed out, the kill switch blocks the internet".to_string()
            )
        );
        for (state, text) in [
            (connection_state::CONNECTING, "Velia: connecting"),
            (connection_state::RECONNECTING, "Velia: reconnecting"),
            (connection_state::DISCONNECTING, "Velia: disconnecting"),
        ] {
            let mut s = logged_in();
            s.connection_state = state;
            s.last_error = ("no-server".into(), "x".into());
            assert_eq!(look(&s), (TrayLook::Warning, text.to_string()));
        }
        let mut s = logged_in();
        s.last_error = ("no-server".into(), "No server.".into());
        s.kill_switch_active = true;
        assert_eq!(
            look(&s),
            (
                TrayLook::Error,
                "Velia: unprotected, No server.".to_string()
            )
        );
        s.last_error = ("settings".into(), "A setting.".into());
        assert_eq!(
            look(&s),
            (TrayLook::Warning, "Velia: kill switch active".to_string())
        );
        s.kill_switch_active = false;
        assert_eq!(
            look(&s),
            (TrayLook::Disconnected, "Velia: unprotected".to_string())
        );
        assert_eq!(look(&logged_in()), look(&s));
    }

    #[test]
    fn the_tooltip_never_holds_the_address() {
        let (_, text) = look(&connected("CH#1"));
        assert!(!text.contains("203.0.113.9"));
    }

    #[test]
    fn a_long_message_is_cut_at_120_characters() {
        let mut s = logged_in();
        s.last_error = ("api".into(), "é".repeat(120));
        assert_eq!(
            look(&s).1,
            format!("Velia: unprotected, {}", "é".repeat(120))
        );
        s.last_error = ("api".into(), format!("{}x", "é".repeat(120)));
        assert_eq!(
            look(&s).1,
            format!("Velia: unprotected, {}…", "é".repeat(120))
        );
        s.last_error = ("api".into(), "two\nlines  here".into());
        assert_eq!(look(&s).1, "Velia: unprotected, two lines here");
    }

    #[test]
    fn icon_names_follow_the_theme() {
        let names: Vec<String> = [
            TrayLook::Connected,
            TrayLook::Disconnected,
            TrayLook::Error,
            TrayLook::Warning,
            TrayLook::LoggedOut,
        ]
        .into_iter()
        .map(TrayLook::icon_name)
        .collect();
        assert_eq!(
            names,
            [
                "io.github.paol0b.Velia-tray-connected",
                "io.github.paol0b.Velia-tray-disconnected",
                "io.github.paol0b.Velia-tray-error",
                "io.github.paol0b.Velia-tray-warning",
                "io.github.paol0b.Velia-tray-logged-out",
            ]
        );
    }
}
