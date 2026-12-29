//! The health check of the tunnel: after a resume, a change of the
//! network or its return, NetworkManager must still list the tunnel, and
//! the TCP probe of the local agent must pass. Otherwise the daemon reconnects (see
//! `connection::reconnect`). A probe that fails while NetworkManager has no
//! network, as just after a resume, is tried once more once the network is
//! back, after at most 30 s, before the tunnel is replaced.

use std::sync::Arc;
use std::time::Duration;

use velia_dbus::last_error;
use velia_net::TunnelHandle;

use crate::Daemon;
use crate::connection::{self, listed};

/// How long a failed probe waits for the network to come back.
const NETWORK_WAIT: Duration = Duration::from_secs(30);

/// What a health check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Health {
    /// Listed, and it carries traffic.
    Ok,
    /// NetworkManager no longer lists it.
    TunnelMissing,
    /// It carries no traffic.
    ProbeFailed,
}

impl Health {
    /// The `result` field of the `health check` log line.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Health::Ok => "ok",
            Health::TunnelMissing => "tunnel-missing",
            Health::ProbeFailed => "probe-failed",
        }
    }
}

/// After a resume or a change of the network, for `reason`: checks the
/// tunnel in `Connected`, in a task of its own, and reconnects when
/// NetworkManager no longer lists it or it carries no traffic.
pub(crate) fn check_tunnel(daemon: &Arc<Daemon>, reason: &'static str) {
    let Some((epoch, handle, stop)) = daemon.connection.connected() else {
        return;
    };
    let daemon = Arc::clone(daemon);
    tokio::spawn(async move {
        let health = tokio::select! {
            health = check_waiting(&daemon, &handle) => health,
            () = stop.cancelled() => return,
        };
        let result = health.as_str();
        tracing::info!(result, "health check: {result}");
        let why = match health {
            Health::Ok => return,
            Health::TunnelMissing => "NetworkManager no longer lists the tunnel",
            Health::ProbeFailed => "the tunnel carries no traffic",
        };
        let failure = (
            last_error::TUNNEL_LOST,
            format!("{why} after a {}", event_text(reason)),
        );
        connection::lost(&daemon, epoch, reason, failure).await;
    });
}

/// The network is back: an attempt at once, from attempt 0, while
/// reconnecting; a health check while connected.
pub(crate) async fn network_up(daemon: &Arc<Daemon>) {
    if !connection::try_now(daemon, "network-up").await {
        check_tunnel(daemon, "network-up");
    }
}

fn event_text(reason: &str) -> &str {
    match reason {
        "network-up" => "return of the network",
        "network-change" => "change of the network",
        other => other,
    }
}

/// [`check`], and once more when the probe failed while NetworkManager had
/// no network, once the network is back or after [`NETWORK_WAIT`].
async fn check_waiting(daemon: &Daemon, handle: &TunnelHandle) -> Health {
    let health = check(daemon, handle).await;
    if health != Health::ProbeFailed || daemon.network_is_up() {
        return health;
    }
    tracing::info!("the tunnel probe failed while the network is down: waiting for the network");
    let mut network = daemon.network_changes();
    let back = matches!(
        tokio::time::timeout(NETWORK_WAIT, network.wait_for(|up| *up)).await,
        Ok(Ok(_))
    );
    if !back {
        tracing::info!(
            "the network is not back after {} s: the tunnel is probed again",
            NETWORK_WAIT.as_secs()
        );
    }
    check(daemon, handle).await
}

/// Checks the tunnel `handle`. When NetworkManager cannot say, the probe
/// alone decides.
async fn check(daemon: &Daemon, handle: &TunnelHandle) -> Health {
    match listed(&daemon.connection).await {
        Ok(Some(found)) if found.active_connection == handle.active_connection => {}
        Ok(_) => return Health::TunnelMissing,
        Err(e) => tracing::warn!("cannot ask NetworkManager for the tunnel: {e}"),
    }
    if daemon.probe.passes_traffic().await {
        Health::Ok
    } else {
        Health::ProbeFailed
    }
}
