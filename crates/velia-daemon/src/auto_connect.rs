//! The connection at login: with `AutoConnect` on, a session that
//! the daemon restored at its start connects once, to `DefaultConnection`,
//! through the same `Connect` as any other (`Default: true`).
//!
//! It acts at most once per graphical session: the first start of the
//! daemon in the session decides, and notes it in a file of
//! `$XDG_RUNTIME_DIR`, which the next login of the user empties. A start
//! after a crash or a restart of the daemon, a login by hand, a connection
//! resumed at start and a user's `Disconnect` therefore never lead to a
//! connection of their own. Without a runtime folder to note it in, nothing
//! connects. Nothing here runs on a timer: the task ends after its one
//! decision.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Arc;

use velia_core::settings::Settings;
use velia_dbus::{connection_state, session_state};

use crate::{Daemon, DaemonState, connection, protection};

/// The note that this graphical session had its decision.
const MARKER: &str = "velia-auto-connect";

/// Whether the session at start connects: `AutoConnect` is on, the session
/// is the one restored at start, it is signed in, no tunnel is up or on its
/// way, and the session had no decision yet.
pub(crate) fn should_connect(
    settings: &Settings,
    state: &DaemonState,
    restored: bool,
    marker_exists: bool,
) -> bool {
    settings.auto_connect
        && restored
        && !marker_exists
        && state.session_state == session_state::LOGGED_IN
        && state.connection_state == connection_state::DISCONNECTED
}

/// At start, after the session's: decides once and ends.
pub(crate) fn start(daemon: &Arc<Daemon>) {
    let daemon = Arc::clone(daemon);
    tokio::spawn(async move {
        let Some(runtime) = daemon.config.runtime_dir.clone() else {
            return;
        };
        // The first `Apply` at start, so that nothing reaches the API under
        // a kill switch that is not yet renewed.
        protection::started(&daemon).await;
        let mut phases = daemon.session.phase_changes();
        while daemon.session.is_restoring() {
            if phases.changed().await.is_err() {
                return;
            }
        }
        // A tunnel that ran before the start is taken over first.
        if connection::wait_for_take_over(&daemon).await.is_err() {
            return;
        }
        let restored = matches!(
            (daemon.session.ready(), daemon.session.restored()),
            (Some((epoch, _)), Some(restore)) if epoch == restore
        );
        let marker = runtime.join(MARKER);
        let exists = marker_exists(marker.clone()).await;
        let settings = Arc::clone(&daemon.settings().borrow());
        let state = daemon.state.snapshot();
        let connect = should_connect(&settings, &state, restored, exists);
        if exists {
            return;
        }
        // The decision is noted before the connection starts, whatever it
        // is: a restart of the daemon in this session decides nothing.
        if !note(marker).await {
            tracing::warn!("no automatic connection: cannot note it in the runtime folder");
            return;
        }
        if !connect {
            return;
        }
        tracing::info!("connecting at login");
        crate::wifi::connect_default(daemon).await;
    });
}

async fn marker_exists(marker: PathBuf) -> bool {
    tokio::fs::try_exists(marker).await.unwrap_or(false)
}

/// Creates the marker, mode 0600; `true` when it is there.
async fn note(marker: PathBuf) -> bool {
    tokio::task::spawn_blocking(move || {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(marker)
            .and_then(|mut file| file.write_all(b"1\n"))
            .is_ok()
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logged_in() -> DaemonState {
        DaemonState {
            session_state: session_state::LOGGED_IN,
            ..DaemonState::default()
        }
    }

    fn on() -> Settings {
        Settings {
            auto_connect: true,
            ..Settings::default()
        }
    }

    #[test]
    fn only_a_restored_session_with_the_setting_on_connects() {
        assert!(should_connect(&on(), &logged_in(), true, false));
        // Off by default.
        assert!(!should_connect(
            &Settings::default(),
            &logged_in(),
            true,
            false
        ));
        // Not the restored session: a login by hand.
        assert!(!should_connect(&on(), &logged_in(), false, false));
        // Already decided in this graphical session.
        assert!(!should_connect(&on(), &logged_in(), true, true));
        // Not signed in.
        assert!(!should_connect(&on(), &DaemonState::default(), true, false));
        // A tunnel is up, or on its way.
        for connection in [
            connection_state::CONNECTING,
            connection_state::CONNECTED,
            connection_state::RECONNECTING,
            connection_state::DISCONNECTING,
        ] {
            let state = DaemonState {
                connection_state: connection,
                ..logged_in()
            };
            assert!(!should_connect(&on(), &state, true, false), "{connection}");
        }
    }
}
