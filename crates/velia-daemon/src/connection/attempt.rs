//! One attempt of a reconnection (see `reconnect`): NetworkManager first,
//! as the daemon is unsure after the tunnel it replaces, then the session,
//! the server list and the server, and the connection.

use std::sync::Arc;

use tokio::sync::{OwnedMutexGuard, oneshot};
use tokio_util::sync::CancellationToken;
use velia_api::keys::VpnKeys;
use velia_core::settings::Protocol;
use velia_dbus::{DaemonError, last_error};

use super::connect::{Asked, Ended, ask_first, establish};
use super::plan::{ConnectRequest, NO_PLUGIN, plan};
use super::{CONNECT_WAIT, Failure};
use crate::Daemon;
use crate::session::RESTORE_LIMIT;

/// What an attempt starts with.
pub(super) struct Begun {
    pub(super) request: ConnectRequest,
    pub(super) chosen: Option<String>,
    pub(super) cancel: CancellationToken,
    pub(super) first: Option<oneshot::Sender<bool>>,
}

/// How an attempt ended.
pub(super) enum Tried {
    /// While NetworkManager was asked first: a tunnel found running was
    /// taken over, or it failed.
    Asked(Ended),
    /// After the connection was made again.
    Established(Ended),
    /// No session to reconnect with.
    NoSession(OwnedMutexGuard<()>),
    /// The target asks for what the plan does not include, as `Connect`
    /// would refuse with `InvalidArguments`: waiting never changes that.
    OutsidePlan(Failure, OwnedMutexGuard<()>),
}

/// No session, nor one being restored.
fn no_session(daemon: &Daemon) -> bool {
    daemon.session.ready().is_none() && !daemon.session.is_restoring()
}

/// Returns once there is no session, nor one being restored.
pub(super) async fn session_gone(daemon: &Daemon) {
    let mut changes = daemon.session.phase_changes();
    loop {
        changes.borrow_and_update();
        if no_session(daemon) {
            return;
        }
        if changes.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// The session an attempt uses.
enum SessionNow {
    Ready(u64, Arc<VpnKeys>),
    /// None, nor one being restored.
    Gone,
    /// Still being restored after the longest wait for a restore.
    Slow,
    Cancelled,
}

/// The session logged in, once a restore that is loading ends.
async fn session(daemon: &Daemon, cancel: &CancellationToken) -> SessionNow {
    let mut changes = daemon.session.phase_changes();
    let ready = async {
        loop {
            changes.borrow_and_update();
            if let Some((session, keys)) = daemon.session.ready() {
                return SessionNow::Ready(session, keys);
            }
            if !daemon.session.is_restoring() || changes.changed().await.is_err() {
                return SessionNow::Gone;
            }
        }
    };
    tokio::select! {
        now = tokio::time::timeout(RESTORE_LIMIT, ready) => now.unwrap_or(SessionNow::Slow),
        () = cancel.cancelled() => SessionNow::Cancelled,
    }
}

/// One attempt: NetworkManager first, as the daemon is unsure after the
/// tunnel it replaces; then the session, the server list and the server,
/// and the connection.
pub(super) async fn attempt(
    daemon: &Arc<Daemon>,
    epoch: u64,
    begun: &Begun,
    ops: OwnedMutexGuard<()>,
) -> Tried {
    let cancel = &begun.cancel;
    let unsure = daemon.connection.core().unsure;
    let ops = if unsure {
        match ask_first(daemon, epoch, &begun.request, cancel, ops).await {
            Asked::Nothing(ops) => ops,
            // NetworkManager cannot be cleaned up, and no session could
            // reconnect: the daemon stays unsure, with the dead tunnel, for
            // the next command to take down.
            Asked::Ended(Ended::Failed(_, ops)) if no_session(daemon) => {
                return Tried::NoSession(ops);
            }
            Asked::Ended(ended) => return Tried::Asked(ended),
        }
    } else {
        ops
    };
    let cancelled = Tried::Established(Ended::Done(false));
    if cancel.is_cancelled() {
        return cancelled;
    }
    let (session, keys) = match session(daemon, cancel).await {
        SessionNow::Ready(session, keys) => (session, keys),
        SessionNow::Gone => return Tried::NoSession(ops),
        SessionNow::Slow => {
            let failure = (
                last_error::NETWORK,
                "the saved session is still being restored".to_string(),
            );
            return Tried::Established(Ended::Failed(failure, ops));
        }
        SessionNow::Cancelled => return cancelled,
    };
    // Waits on the server list only, never on a request to the API.
    let view = tokio::select! {
        view = daemon.catalog(CONNECT_WAIT) => view,
        () = cancel.cancelled() => return cancelled,
    };
    let view = match view {
        Ok(view) => view,
        Err(e) => return Tried::Established(Ended::Failed(plan_failure(e), ops)),
    };
    let settings = Arc::clone(&daemon.settings().borrow());
    let mut plan = match plan(&view, &begun.request, settings, begun.chosen.as_deref()) {
        Ok(plan) => plan,
        Err(DaemonError::InvalidArguments(message)) => {
            return Tried::OutsidePlan((last_error::NO_SERVER, message), ops);
        }
        Err(e) => return Tried::Established(Ended::Failed(plan_failure(e), ops)),
    };
    // Opened at a `Connect` only.
    plan.connect_and_go = None;
    if plan.protocol == Protocol::Stealth && !daemon.stealth_available().await {
        let failure = (last_error::STEALTH, NO_PLUGIN.to_string());
        return Tried::Established(Ended::Failed(failure, ops));
    }
    if cancel.is_cancelled() {
        return cancelled;
    }
    tracing::info!(
        "connecting to {} with {}",
        plan.peer.server,
        plan.protocol.as_str()
    );
    Tried::Established(establish(daemon, epoch, session, keys, plan, cancel, ops).await)
}

/// `LastError` of an attempt that found no server, or none it may use.
fn plan_failure(error: DaemonError) -> Failure {
    match error {
        DaemonError::NotSupported(message) => (last_error::STEALTH, message),
        DaemonError::NoServer(message)
        | DaemonError::InvalidArguments(message)
        | DaemonError::InvalidState(message) => (last_error::NO_SERVER, message),
        other => (last_error::NO_SERVER, other.to_string()),
    }
}
