//! The `Wifi` property: the Wi-Fi network of
//! NetworkManager's primary connection, read at start and again at each of
//! NetworkManager's signals, never on a timer. What the daemon does with it
//! (untrusted networks, the warning on open ones) is not decided here. The name of
//! the network never goes into a log.

use std::sync::Arc;

use futures_util::StreamExt;
use tokio::sync::broadcast;
use velia_core::settings::Settings;
use velia_dbus::{connection_state, session_state};
use velia_net::wifi::{changes, primary_wifi, ssid_text};

use crate::state::{WifiShown, trusted};
use crate::{Daemon, DaemonState, connection, protection};

/// What the daemon does on entering a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WifiAction {
    None,
    /// Connect to `DefaultConnection`.
    Connect,
    /// Tell that the network is open (the notification `OpenWifi`).
    Warn,
    ConnectAndWarn,
}

/// What entering `wifi` asks for. A pure function.
///
/// A network is untrusted when it is not in `TrustedNetworks`. The
/// daemon connects (`ConnectOnUntrustedWifi`) from a signed in account with
/// no tunnel, unless `held` is this network: the user disconnected on it
/// and it has not changed since. It warns (`OpenWifiWarning`) of an open
/// network in the same conditions, held or not, and also while a tunnel is
/// coming up, but not once one carries the traffic. Nothing happens signed
/// out.
pub(crate) fn decide(
    wifi: &WifiShown,
    settings: &Settings,
    state: &DaemonState,
    held: Option<&[u8]>,
) -> WifiAction {
    if state.session_state != session_state::LOGGED_IN {
        return WifiAction::None;
    }
    let protected = matches!(
        state.connection_state,
        connection_state::CONNECTED | connection_state::RECONNECTING
    );
    let untrusted = !trusted(settings, &wifi.ssid);
    let connect = settings.connect_on_untrusted_wifi
        && untrusted
        && state.connection_state == connection_state::DISCONNECTED
        && held != Some(wifi.ssid.as_bytes());
    let warn = !wifi.secure && settings.open_wifi_warning && !protected;
    match (connect, warn) {
        (true, true) => WifiAction::ConnectAndWarn,
        (true, false) => WifiAction::Connect,
        (false, true) => WifiAction::Warn,
        (false, false) => WifiAction::None,
    }
}

/// Whether going from `before` to `after` is entering a network: the
/// network changed, or the account just signed in on one.
pub(crate) fn entered(before: &DaemonState, after: &DaemonState) -> bool {
    after.wifi.is_some()
        && (before.wifi != after.wifi
            || (before.session_state != session_state::LOGGED_IN
                && after.session_state == session_state::LOGGED_IN))
}

/// What the daemon remembers of the Wi-Fi for a user's `Disconnect`. The
/// names never go into a log.
#[derive(Default)]
pub(crate) struct Memory {
    /// The Wi-Fi network shown last, kept while none is shown.
    last: Option<Vec<u8>>,
    /// The network where the user disconnected by hand, until another
    /// network shows.
    held: Option<Vec<u8>>,
}

impl Memory {
    /// `shown` is the Wi-Fi now. Only another network ends the hold: no
    /// Wi-Fi for a while (another primary connection, the tunnel itself,
    /// NetworkManager not answering) and back is the same network.
    fn follow(&mut self, shown: Option<&WifiShown>) {
        let Some(wifi) = shown else { return };
        let ssid = wifi.ssid.as_bytes();
        if self.held.as_deref().is_some_and(|held| held != ssid) {
            self.held = None;
        }
        if self.last.as_deref() != Some(ssid) {
            self.last = Some(ssid.to_vec());
        }
    }
}

/// A `Disconnect` by the user: the network they are on, or the one seen
/// last while none is shown, is held, so that the daemon does not connect
/// on it again until another network shows.
pub(crate) fn hold(daemon: &Daemon) {
    let state = daemon.state.snapshot();
    if state.connection_state == connection_state::DISCONNECTED {
        return;
    }
    let mut memory = memory(daemon);
    memory.follow(state.wifi.as_ref());
    memory.held = memory.last.clone();
}

fn memory(daemon: &Daemon) -> std::sync::MutexGuard<'_, Memory> {
    daemon
        .wifi_memory
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Connects on an untrusted network, in a task that waits for the state's
/// changes: no timer. The connection is the daemon's `Connect` with
/// `Default`, as the tray's.
fn act(daemon: &Arc<Daemon>) {
    let daemon = Arc::clone(daemon);
    let mut states = daemon.state.subscribe();
    tokio::spawn(async move {
        // Under a kill switch the first `Apply` comes first.
        protection::started(&daemon).await;
        let mut before = daemon.state.snapshot();
        loop {
            let after = match states.recv().await {
                Ok(after) => after,
                // What was dropped is not acted on: the next state counts.
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return,
            };
            let state = DaemonState::clone(&after);
            memory(&daemon).follow(state.wifi.as_ref());
            if entered(&before, &state)
                && let Some(wifi) = &state.wifi
            {
                let held = memory(&daemon).held.clone();
                let action = decide(wifi, &state.settings, &state, held.as_deref());
                if matches!(action, WifiAction::Connect | WifiAction::ConnectAndWarn) {
                    tokio::spawn(connect_default(Arc::clone(&daemon)));
                }
            }
            before = state;
        }
    });
}

/// The guarded `Connect` of the daemon with `Default: true`.
pub(crate) async fn connect_default(daemon: Arc<Daemon>) {
    if let Err(e) = connection::connect(daemon, connection::default_target()).await {
        tracing::info!("no automatic connection: {e}");
    }
}

/// Follows the Wi-Fi in a task of its own, for the life of the daemon.
pub(crate) fn start(daemon: &Arc<Daemon>) {
    act(daemon);
    let daemon = Arc::clone(daemon);
    tokio::spawn(async move {
        let system = match &daemon.wifi_bus {
            Some(system) => system.clone(),
            None => match zbus::Connection::system().await {
                Ok(system) => system,
                Err(e) => {
                    tracing::warn!("the Wi-Fi is not followed: no system bus ({e})");
                    return;
                }
            },
        };
        // The first item comes once the subscription is in place: the
        // first read follows it, so no change is missed.
        let mut changed = Box::pin(changes(&system));
        while changed.next().await.is_some() {
            show(&daemon, &system).await;
        }
        tracing::warn!("the Wi-Fi is no longer followed: NetworkManager's signals ended");
    });
}

/// Reads the Wi-Fi and shows it; empty when NetworkManager does not answer.
async fn show(daemon: &Daemon, system: &zbus::Connection) {
    let wifi = match primary_wifi(system).await {
        Ok(wifi) => wifi.map(|wifi| WifiShown {
            ssid: ssid_text(&wifi.ssid),
            secure: wifi.secure,
        }),
        Err(e) => {
            tracing::debug!("NetworkManager did not say the Wi-Fi: {e}");
            None
        }
    };
    daemon.state.update(|state| state.wifi = wifi).await;
}

#[cfg(test)]
mod tests {
    use velia_core::settings::parse_trusted_network;

    use super::*;

    fn wifi(ssid: &str, secure: bool) -> WifiShown {
        WifiShown {
            ssid: ssid.to_string(),
            secure,
        }
    }

    fn settings(connect: bool, warn: bool, trusted: &[&str]) -> Settings {
        Settings {
            connect_on_untrusted_wifi: connect,
            open_wifi_warning: warn,
            trusted_networks: trusted
                .iter()
                .map(|name| parse_trusted_network(name).expect("a valid name"))
                .collect(),
            ..Settings::default()
        }
    }

    fn state(session: &'static str, connection: &'static str) -> DaemonState {
        DaemonState {
            session_state: session,
            connection_state: connection,
            ..DaemonState::default()
        }
    }

    const IN: &str = session_state::LOGGED_IN;
    const IDLE: &str = connection_state::DISCONNECTED;

    #[test]
    fn untrusted_means_not_listed() {
        let on = settings(true, false, &["Casa"]);
        let idle = state(IN, IDLE);
        let action = |w: WifiShown| decide(&w, &on, &idle, None);
        assert_eq!(action(wifi("Casa", true)), WifiAction::None);
        assert_eq!(action(wifi("Bar", true)), WifiAction::Connect);
        assert_eq!(action(wifi("Bar", false)), WifiAction::Connect);
        // Listed and open: trusted, as the user said.
        assert_eq!(action(wifi("Casa", false)), WifiAction::None);
    }

    #[test]
    fn only_another_network_ends_a_hold() {
        let mut memory = Memory::default();
        memory.follow(Some(&wifi("Bar", true)));
        memory.held = memory.last.clone();
        memory.follow(None);
        memory.follow(Some(&wifi("Bar", false)));
        assert_eq!(memory.held.as_deref(), Some(&b"Bar"[..]));
        memory.follow(Some(&wifi("Hotel", true)));
        assert_eq!(memory.held, None);
        assert_eq!(memory.last.as_deref(), Some(&b"Hotel"[..]));
    }

    #[test]
    fn the_settings_decide_what_acts() {
        let idle = state(IN, IDLE);
        let open = wifi("Bar", false);
        let secure = wifi("Bar", true);
        let off = settings(false, false, &[]);
        assert_eq!(decide(&open, &off, &idle, None), WifiAction::None);
        assert_eq!(decide(&secure, &off, &idle, None), WifiAction::None);
        let warn = settings(false, true, &[]);
        assert_eq!(decide(&open, &warn, &idle, None), WifiAction::Warn);
        assert_eq!(decide(&secure, &warn, &idle, None), WifiAction::None);
        let both = settings(true, true, &[]);
        assert_eq!(
            decide(&open, &both, &idle, None),
            WifiAction::ConnectAndWarn
        );
        assert_eq!(decide(&secure, &both, &idle, None), WifiAction::Connect);
    }

    #[test]
    fn only_a_signed_in_account_without_a_tunnel_connects() {
        let both = settings(true, true, &[]);
        let open = wifi("Bar", false);
        let decided = |state: &DaemonState| decide(&open, &both, state, None);
        for session in [
            session_state::LOGGED_OUT,
            session_state::RESTORING,
            session_state::TWO_FACTOR_REQUIRED,
        ] {
            assert_eq!(
                decided(&state(session, IDLE)),
                WifiAction::None,
                "{session}"
            );
        }
        // A tunnel up or coming back: protected, nothing to say.
        for connection in [connection_state::CONNECTED, connection_state::RECONNECTING] {
            assert_eq!(decided(&state(IN, connection)), WifiAction::None);
        }
        // One on its way or going away: no second connection, the warning
        // still stands.
        for connection in [
            connection_state::CONNECTING,
            connection_state::DISCONNECTING,
        ] {
            assert_eq!(decided(&state(IN, connection)), WifiAction::Warn);
        }
    }

    #[test]
    fn a_held_network_is_not_connected_again() {
        let both = settings(true, true, &[]);
        let idle = state(IN, IDLE);
        let open = wifi("Bar", false);
        assert_eq!(decide(&open, &both, &idle, Some(b"Bar")), WifiAction::Warn);
        assert_eq!(
            decide(&open, &both, &idle, Some(b"Other")),
            WifiAction::ConnectAndWarn
        );
        let secure = wifi("Bar", true);
        assert_eq!(
            decide(&secure, &both, &idle, Some(b"Bar")),
            WifiAction::None
        );
    }

    #[test]
    fn debug_never_shows_the_name() {
        assert!(!format!("{:?}", wifi("Secret-Name", true)).contains("Secret-Name"));
    }
}
