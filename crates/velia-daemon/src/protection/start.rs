//! The start of the protection: once the take-over is
//! settled, one `Apply` when the kill switch is on, a marker is there or a
//! tunnel runs; the resumption of an engaged connection without a tunnel;
//! then the settings watcher and the API client's follower. With the kill
//! switch on or a marker there, nothing talks to the API before that first
//! `Apply` answered: the API exception is bound to the daemon's new control
//! group at that `Apply`. When nothing is sent at start, the
//! service's `State` is read once, silently, so that rules already in the
//! kernel show in `KillSwitchActive`.

use std::sync::Arc;

use velia_core::settings::{KillSwitchMode, Protocol};
use velia_dbus::{helper_state, last_error};

use super::{
    APPLY_LIMIT, Facts, Inner, Sending, adopt_locked, boot_failure, marker, send, settings_changed,
    settle_blocking, show, sync_network,
};
use crate::Daemon;
use crate::connection::{self, Failure};

/// Whether the work that talks to the API waits for the first `Apply`: the
/// kill switch is on, or a marker is there. Read before the take-over
/// starts.
pub(crate) async fn must_wait(daemon: &Daemon) -> bool {
    daemon.settings().borrow().kill_switch != KillSwitchMode::Off
        || marker::exists(daemon.protection.marker.clone()).await
}

/// Nothing waits for the first `Apply`.
pub(crate) fn mark_started(daemon: &Daemon) {
    daemon.protection.started.send_replace(true);
}

/// Returns once the first `Apply` at start answered, or none was needed:
/// the background work and `Login` wait here.
pub(crate) async fn started(daemon: &Daemon) {
    let mut started = daemon.protection.started.subscribe();
    let _ = started.wait_for(|started| *started).await;
}

/// At start, after `connection::start`.
pub(crate) fn start(daemon: &Arc<Daemon>) {
    let daemon = Arc::clone(daemon);
    // Subscribed now: a change during the start is sent after it.
    let mut settings = daemon.protection_settings();
    settings.borrow_and_update();
    tokio::spawn(async move {
        // The first Apply sends the settings of its moment: every change
        // published before it is covered.
        let covered = daemon.settings_store.protection_changes();
        first_apply(&daemon).await;
        daemon.protection.followed.send_replace(covered);
        mark_started(&daemon);
        tokio::spawn(follow_network(Arc::clone(&daemon)));
        tokio::spawn(follow_helper(Arc::clone(&daemon)));
        tokio::spawn(follow_plan(Arc::clone(&daemon)));
        tokio::spawn(follow_recovery(Arc::clone(&daemon)));
        while settings.changed().await.is_ok() {
            // The latest value counts: the watch keeps only that. Its number
            // is read after it, so it covers every change already seen.
            settings.borrow_and_update();
            let change = daemon.settings_store.protection_changes();
            settings_changed(&daemon).await;
            daemon.protection.followed.send_replace(change);
        }
    });
}

/// A policy that could not be sent goes again when the service's name
/// appears on the bus.
async fn follow_helper(daemon: Arc<Daemon>) {
    let helper = Arc::clone(&daemon.protection.helper);
    loop {
        helper.appeared().await;
        super::helper_appeared(&daemon).await;
    }
}

/// `State` is read again at each hint of `velia-helper --recover`.
async fn follow_recovery(daemon: Arc<Daemon>) {
    let helper = Arc::clone(&daemon.protection.helper);
    loop {
        helper.recovered().await;
        super::helper_recovered(&daemon).await;
    }
}

/// A tunnel taken over at start follows the account's plan.
async fn follow_plan(daemon: Arc<Daemon>) {
    let mut account = daemon.account();
    // A plan read before this point is covered: the check runs once first.
    account.borrow_and_update();
    loop {
        super::plan_known(&daemon).await;
        if account.changed().await.is_err() {
            return;
        }
    }
}

async fn follow_network(daemon: Arc<Daemon>) {
    let mut phases = daemon.connection.phase_changes();
    let mut blocking = daemon.protection.blocking.subscribe();
    loop {
        sync_network(&daemon);
        tokio::select! {
            changed = phases.changed() => if changed.is_err() { return },
            changed = blocking.changed() => if changed.is_err() { return },
        }
    }
}

/// The `LastError` of an engagement that cannot be resumed, by the kill
/// switch mode.
fn not_resumed(code: &'static str, why: &str, kill_switch: KillSwitchMode) -> Failure {
    let tail = match kill_switch {
        KillSwitchMode::Off => "",
        _ => ", and the kill switch keeps blocking until you connect or disconnect",
    };
    (
        code,
        format!("{why}: the last connection is not resumed{tail}"),
    )
}

async fn first_apply(daemon: &Arc<Daemon>) {
    let settled = connection::wait_for_take_over(daemon).await.is_ok();
    let found = marker::read(daemon.protection.marker.clone()).await;
    let kill_switch = daemon.settings().borrow().kill_switch;
    let mut resume = None;
    let mut failure = None;
    let mut unpinned = None;
    {
        let mut inner = daemon.protection.inner.lock().await;
        if let marker::Found::Marker(marker) = &found {
            inner.marker = Some(marker.clone());
        }
        let running = settled
            .then(|| daemon.connection.connected_handle())
            .flatten();
        let blocked_unknown = |code, why| {
            // Present with an unknown server: the block stays as the
            // mode says, and nothing is resumed.
            (
                Facts {
                    engaged: kill_switch != KillSwitchMode::Off,
                    ..Facts::default()
                },
                Some(not_resumed(code, why, kill_switch)),
            )
        };
        if let Some(handle) = running {
            unpinned = adopt_locked(daemon, &mut inner, &handle).await.err();
        } else if settled && daemon.connection.tunnel_wanted() {
            // A reconnection already, as for a tunnel without traffic: its
            // attempts put the server in.
            inner.facts = Facts {
                engaged: true,
                ..Facts::default()
            };
            let _ = send(daemon, &mut inner, Sending::default()).await;
        } else {
            let (facts, shown) = match &found {
                marker::Found::None => (Facts::default(), None),
                marker::Found::Marker(_) if !settled => blocked_unknown(
                    last_error::NETWORK_MANAGER,
                    "NetworkManager did not say whether a tunnel runs",
                ),
                marker::Found::Marker(marker) => {
                    resume = Some(marker.clone());
                    (
                        Facts {
                            engaged: true,
                            ..Facts::default()
                        },
                        None,
                    )
                }
                marker::Found::Corrupt => blocked_unknown(
                    last_error::TUNNEL_LOST,
                    "the record of the last connection cannot be read",
                ),
            };
            inner.facts = facts;
            let _ = send(daemon, &mut inner, Sending::default()).await;
            if inner.sent.is_none() && !inner.stale {
                read_state(daemon, &mut inner).await;
            }
            failure = shown;
        }
    }
    if let Some(failure) = failure {
        tracing::warn!("{}", failure.1);
        show(daemon, None, None, None, Some(failure), None).await;
    }
    // The adopted tunnel's index was not taken: it counts as lost, and
    // the reconnection brings a tunnel up again.
    if let Some(failure) = unpinned
        && let Some((epoch, _, _)) = daemon.connection.connected()
    {
        connection::lost(daemon, epoch, "index", failure).await;
    }
    if let Some(marker) = resume {
        let protocol = marker.protocol.parse::<Protocol>().ok();
        tracing::info!(
            "the connection to {} was engaged: it is resumed",
            marker.server
        );
        connection::resume(daemon, marker.server, protocol).await;
    }
}

/// Nothing was sent at start: the service's `State`, read once, says
/// whether rules are in the kernel already. Silent: a service that is not
/// there or does not answer changes nothing, and no error shows.
async fn read_state(daemon: &Daemon, inner: &mut Inner) {
    let helper = &*daemon.protection.helper;
    let Ok(Ok(state)) = tokio::time::timeout(APPLY_LIMIT, helper.state()).await else {
        return;
    };
    inner.known_blocking = state.blocking;
    inner.used = state.anything();
    settle_blocking(daemon, inner);
    let boot = boot_failure(inner, &state);
    show(
        daemon,
        Some(state.blocking),
        Some(state.ipv6_blocked),
        Some(helper_state::READY),
        boot,
        None,
    )
    .await;
}
