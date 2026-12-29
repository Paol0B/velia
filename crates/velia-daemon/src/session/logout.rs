use std::sync::Arc;
use std::time::Duration;

use tokio::sync::OwnedMutexGuard;
use velia_api::{SessionTokens, auth};
use velia_dbus::{DaemonError, last_error};

use super::{Phase, apply_phase, publish, run_to_end};
use crate::Daemon;

/// Longest wait of a logout for the tunnel to go down. The teardown goes on
/// after it.
const LOGOUT_DISCONNECT_WAIT: Duration = Duration::from_secs(30);

/// Longest wait of a logout for the store to delete the saved session, after
/// the forget-session marker. A store that hangs, or a prompt nobody
/// answers, does not hold the reply longer: the marker makes the next start
/// delete the session.
const LOGOUT_STORE_WAIT: Duration = Duration::from_secs(2);

/// `Logout`: the tunnel goes down, the session ends here and the store
/// deletes it, within [`LOGOUT_STORE_WAIT`], and the reply follows.
/// `DELETE /auth` goes on in the background, and its failure changes nothing
///. A `Login` that has sent nothing yet stops.
pub(crate) async fn logout(daemon: Arc<Daemon>) -> Result<(), DaemonError> {
    run_to_end(async move {
        let deadline = tokio::time::Instant::now() + LOGOUT_DISCONNECT_WAIT;
        let already_logged_out = {
            let mut core = daemon.session.core();
            daemon.session.count_logout();
            // A queued login has sent nothing, and the API client holds no
            // session of it: it stops here, and the logout does not wait for
            // a server logout still running.
            let logged_out = matches!(core.phase, Phase::LoggedOut | Phase::LoginQueued);
            if logged_out {
                // The store forgets the session again, without waiting for
                // a server logout still running.
                daemon.session.end(&mut core);
            }
            logged_out
        };
        if already_logged_out {
            // A tunnel taken over at start may run without a session.
            disconnect(&daemon, deadline).await;
            crate::servers::clear_cache(&daemon).await;
            publish(&daemon).await;
            crate::recents::forget_all(&daemon).await;
            deleted_locally(&daemon).await;
            return Ok(());
        }
        // Waits for a login step that is running, then ends what it made.
        let steps = Arc::clone(&daemon.session.steps).lock_owned().await;
        // The tunnel goes down while its session still exists.
        disconnect(&daemon, deadline).await;
        {
            let mut core = daemon.session.core();
            daemon.session.end(&mut core);
        }
        publish(&daemon).await;
        // A Connect that started before the end is cancelled here: a
        // connection needs the session, which is gone now.
        disconnect(&daemon, deadline).await;
        // After the end, so that no recent of this session follows.
        crate::recents::forget_all(&daemon).await;
        tracing::info!("logged out");
        tokio::spawn(end_on_server(Arc::clone(&daemon), steps));
        deleted_locally(&daemon).await;
        Ok(())
    })
    .await
}

/// Waits, at most [`LOGOUT_STORE_WAIT`], for the store to carry out the
/// Delete of the logout.
async fn deleted_locally(daemon: &Daemon) {
    let deadline = tokio::time::Instant::now() + LOGOUT_STORE_WAIT;
    if !daemon.session.drain_store(deadline).await {
        tracing::info!(
            "the saved session is not deleted yet: the store goes on, and the next start \
             deletes it if it cannot"
        );
    }
}

/// Takes the tunnel down for a logout, which goes on whatever happens: at
/// `deadline` the logout stops waiting, and the teardown goes on by itself.
async fn disconnect(daemon: &Arc<Daemon>, deadline: tokio::time::Instant) {
    let teardown = {
        let daemon = Arc::clone(daemon);
        tokio::spawn(async move { crate::connection::disconnect(&daemon).await })
    };
    match tokio::time::timeout_at(deadline, teardown).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => {
            tracing::warn!("logout goes on although the tunnel may still be up: {e}");
        }
        Ok(Err(e)) => tracing::warn!("logout goes on: the teardown task failed: {e}"),
        Err(_) => tracing::warn!(
            "logout goes on: the tunnel is not down after {} s, the teardown continues",
            LOGOUT_DISCONNECT_WAIT.as_secs()
        ),
    }
}

/// Ends on the server, with `DELETE /auth`, a session this daemon drops
/// without a logout of the API client: `what`, whose `tokens` the client may
/// no longer hold. The client's own session is not touched.
pub(super) async fn end_dropped_session(
    daemon: Arc<Daemon>,
    tokens: SessionTokens,
    what: &'static str,
) {
    match auth::end_session(&daemon.api, &tokens).await {
        Ok(()) => tracing::info!("the API ended {what}"),
        Err(e) => tracing::warn!("the API did not end {what}: {e}"),
    }
}

/// `DELETE /auth`, then the session of the API client is cleared whatever
/// the answer. Holds `steps` until then, so a new login waits for it.
async fn end_on_server(daemon: Arc<Daemon>, _steps: OwnedMutexGuard<()>) {
    if daemon.api.session_tokens().is_some() {
        match auth::logout(&daemon.api).await {
            Ok(()) => tracing::info!("the API ended the session"),
            Err(e) => {
                tracing::warn!("the API did not end the session ({e}); it is cleared here anyway");
            }
        }
    }
    daemon.api.clear_session();
}

/// After an API request ended with `Error::SessionExpired`: logged out, the
/// store emptied and `LastError` `session-expired`.
///
/// Only a ready session expires. When the API client holds tokens again, a
/// new login replaced the session the caller saw, and nothing changes.
pub(crate) async fn session_expired(daemon: &Daemon) {
    {
        let mut core = daemon.session.core();
        if !matches!(core.phase, Phase::LoggedIn(_)) || daemon.api.session_tokens().is_some() {
            return;
        }
        daemon.session.end(&mut core);
    }
    daemon
        .state
        .update(|state| {
            apply_phase(state, &daemon.session, &daemon.session.core());
            state.last_error = (
                last_error::SESSION_EXPIRED.to_string(),
                "the session has expired: log in again".to_string(),
            );
        })
        .await;
    // The recents of this account never reach the next.
    crate::recents::forget_all(daemon).await;
    tracing::warn!("the session has expired: log in again");
}
