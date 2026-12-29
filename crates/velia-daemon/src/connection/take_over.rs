use std::sync::Arc;
use std::time::Duration;

use tokio::sync::OwnedMutexGuard;
use velia_dbus::{DaemonError, last_error};
use velia_net::NetError;

use super::follow::follow;
use super::plan::ConnectRequest;
use super::reconnect;
use super::{
    CONNECT_WAIT, Core, Kind, Live, Phase, TAKE_OVER_RETRY_FIRST, TAKE_OVER_TRIES, found_session,
    listed, set_last_error, sweep, transition, velia_only,
};
use crate::Daemon;

/// After an `up` that timed out, NetworkManager is asked again once, this
/// long after.
const LATE_ACTIVATION_WAIT: Duration = Duration::from_secs(30);

/// At start, once the daemon signals its changes: looks for a Velia tunnel
/// that NetworkManager runs, as after a restart of the daemon, and takes it
/// over. Until then `Connect` waits, and the location is not read.
pub(crate) fn start(daemon: &Arc<Daemon>) {
    let connection = &daemon.connection;
    let Ok(ops) = Arc::clone(&connection.ops).try_lock_owned() else {
        return;
    };
    {
        let mut core = connection.core();
        if !matches!(core.phase, Phase::Disconnected) {
            return;
        }
        connection.enter(&mut core, Phase::TakingOver);
    }
    tokio::spawn(take_over(Arc::clone(daemon), ops));
}

/// Deletes the inactive Velia profiles a stop of the daemon may have left
/// in the middle of a Stealth connection, then asks NetworkManager for a
/// running Velia tunnel, again after a failure. When it never answers, or
/// is gone although the daemon reached it at its start, the daemon is
/// unsure, with `LastError` `network-manager`. The tunnel it lists is
/// probed: one that carries no traffic is never `Connected`, and the
/// daemon reconnects instead.
async fn take_over(daemon: Arc<Daemon>, ops: OwnedMutexGuard<()>) {
    let connection = &daemon.connection;
    // Before anything else, while no `up` can run.
    sweep(connection).await;
    let mut wait = TAKE_OVER_RETRY_FIRST;
    let mut tries = 1;
    let found = loop {
        match connection.tunnel.find_existing().await {
            Ok(found) => {
                let velia = velia_only(found.clone());
                if found.is_some() && velia.is_none() {
                    tracing::info!("the running tunnel is not Velia's: it is left alone");
                }
                break Ok(velia);
            }
            Err(NetError::NetworkManagerMissing) if !connection.network_manager => {
                tracing::warn!("NetworkManager is not available: connections will fail");
                break Ok(None);
            }
            Err(e) if tries < TAKE_OVER_TRIES => {
                tracing::warn!(
                    "cannot look for a running tunnel, next try in {} ms: {e}",
                    wait.as_millis()
                );
                tokio::time::sleep(wait).await;
                wait *= 2;
                tries += 1;
            }
            Err(e) => {
                tracing::warn!("NetworkManager did not say whether a Velia tunnel runs: {e}");
                break Err(e);
            }
        }
    };

    let (phase, unsure, failure, watch) = match found {
        Ok(Some(handle)) => {
            let session = found_session(&daemon, &connection.core());
            let live = Live::taken_over(handle, session);
            if !daemon.probe.passes_traffic().await {
                let server = live.details.server.clone();
                tracing::warn!("the running tunnel to {server} carries no traffic");
                let failure = (
                    last_error::TUNNEL_LOST,
                    format!("the running tunnel to {server} carried no traffic"),
                );
                return replace_dead(&daemon, live, failure, ops).await;
            }
            tracing::info!("took over the running tunnel to {}", live.details.server);
            let watch = live.watch();
            (Phase::Connected(Box::new(live)), false, None, Some(watch))
        }
        Ok(None) => (Phase::Disconnected, false, None, None),
        Err(e) => (
            Phase::Disconnected,
            true,
            Some((
                last_error::NETWORK_MANAGER,
                format!("NetworkManager did not say whether a Velia tunnel runs: {e}"),
            )),
            None,
        ),
    };
    let mut ops = Some(ops);
    let settled = transition(&daemon, |core, state| {
        if !matches!(core.phase, Phase::TakingOver) {
            return None;
        }
        core.epoch += 1;
        core.unsure = unsure;
        connection.enter(core, phase);
        set_last_error(state, failure);
        drop(ops.take());
        Some(core.epoch)
    })
    .await;
    match (settled, watch) {
        (Some(epoch), Some(watch)) => follow(&daemon, epoch, watch),
        // The location was not read while it was unknown whether a tunnel
        // runs. When unsure, it still is not.
        (Some(_), None) => daemon.refresh_location_if_stale().await,
        (None, _) => {}
    }
}

/// The tunnel taken over at start carries no traffic: the daemon
/// reconnects, and the first attempt takes it down.
async fn replace_dead(
    daemon: &Arc<Daemon>,
    live: Live,
    failure: super::Failure,
    ops: OwnedMutexGuard<()>,
) {
    let mut ops = Some(ops);
    let mut live = Some(live);
    let begun = transition(daemon, |core, state| {
        if !matches!(core.phase, Phase::TakingOver) {
            return None;
        }
        let live = live.take().expect("taken once");
        let epoch = reconnect::enter(daemon, core, live, None, None, "take-over");
        set_last_error(state, Some(failure));
        drop(ops.take());
        Some(epoch)
    })
    .await;
    if let Some(epoch) = begun {
        reconnect::spawn(daemon, epoch);
    }
}

/// NetworkManager may finish an activation
/// whose `up` timed out, and the daemon is unsure. Once, 30 s later, while
/// the connection of `epoch` is still the last thing that happened, it asks
/// NetworkManager again: a Velia tunnel it lists that carries traffic is
/// taken over, kept for `request`, with `LastError` `network-manager`; with
/// none, the daemon is sure again. Anything else waits for the next
/// command. It only reads, as the health check does: `ops` stays free for a
/// `Connect`, whose new epoch makes this change nothing, except for the
/// sweep, which needs it.
pub(super) fn ask_again_later(daemon: &Arc<Daemon>, epoch: u64, request: ConnectRequest) {
    let daemon = Arc::clone(daemon);
    tokio::spawn(async move {
        tokio::time::sleep(LATE_ACTIVATION_WAIT).await;
        let connection = &daemon.connection;
        let still_unsure = |core: &Core| {
            core.epoch == epoch && core.unsure && matches!(core.phase, Phase::Disconnected)
        };
        if !still_unsure(&connection.core()) {
            return;
        }
        let handle = match listed(connection).await {
            Ok(Some(handle)) if !connection.core().is_dead(&handle) => handle,
            Ok(None) => {
                let Ok(_ops) = Arc::clone(&connection.ops).try_lock_owned() else {
                    return;
                };
                if !still_unsure(&connection.core()) {
                    return;
                }
                sweep(connection).await;
                let mut core = connection.core();
                if still_unsure(&core) {
                    core.dead = None;
                    connection.set_unsure(&mut core, false);
                }
                return;
            }
            Ok(Some(_)) | Err(_) => return,
        };
        if !daemon.probe.passes_traffic().await {
            return;
        }
        let server = handle.server_name().to_string();
        let session = found_session(&daemon, &connection.core());
        let live = Live {
            request: Some(request),
            ..Live::taken_over(handle, session)
        };
        let watch = live.watch();
        let mut live = Some(live);
        let settled = transition(&daemon, |core, state| {
            if !still_unsure(core) {
                return None;
            }
            core.epoch += 1;
            core.unsure = false;
            core.dead = None;
            let live = live.take().expect("taken once");
            connection.enter(core, Phase::Connected(Box::new(live)));
            state.last_error = (
                last_error::NETWORK_MANAGER.to_string(),
                format!(
                    "NetworkManager brought up the tunnel to {server} after the time limit: it \
                     was taken over"
                ),
            );
            Some(core.epoch)
        })
        .await;
        if let Some(epoch) = settled {
            tracing::warn!("NetworkManager brought up the tunnel to {server} late: taken over");
            let handle = watch.handle.clone();
            follow(&daemon, epoch, watch);
            // The connection that failed was released: this one is engaged.
            if let Err(failure) = crate::protection::adopt(&daemon, &handle).await {
                // The index was not taken: lost, reconnected.
                super::reconnect::lost(&daemon, epoch, "index", failure).await;
            }
        }
    });
}

/// Waits for the take-over at start, so that a second tunnel never comes up
/// beside the one NetworkManager runs.
pub(crate) async fn wait_for_take_over(daemon: &Daemon) -> Result<(), DaemonError> {
    let mut mark = daemon.connection.mark.subscribe();
    let settled = mark.wait_for(|m| m.kind != Kind::TakingOver);
    match tokio::time::timeout(CONNECT_WAIT, settled).await {
        Ok(Ok(_)) => Ok(()),
        _ => Err(DaemonError::InvalidState(
            "NetworkManager has not said whether a tunnel runs: try again".into(),
        )),
    }
}
