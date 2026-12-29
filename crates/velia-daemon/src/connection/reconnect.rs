//! The reconnection.
//!
//! A reconnection begins when the tunnel goes down without a command, when
//! a health check after a resume or a change of the network finds it gone
//! or without traffic (see `crate::health`), when the tunnel taken over at
//! start carries no traffic, and on `Reconnect` (and `ChangeServer`,
//! through [`Daemon::reconnect_to`]). It leaves `Connected` for `Reconnecting` in
//! one transition, with a new epoch: the tasks of the tunnel stop, the
//! tunnel is dead (see the module documentation of `connection`) and the
//! daemon unsure, so that the first attempt takes it down, if it is still
//! there, before it brings up another.
//!
//! Each attempt makes the whole connection again with the request kept:
//! the fastest server is chosen again, a `Server` stays that server, a
//! profile is used as it is saved now. The first attempt may go to a server
//! chosen already, without a new choice. An attempt comes at once, then a
//! failed one waits `reconnect_delay(attempt)` (2^n s, at most 256 s, by a
//! factor between 0.9 and 1.1) on the calendar, and counts. The network
//! coming back, or `Reconnect`, makes an attempt at once, from attempt 0.
//! An attempt that brings a tunnel up is `Connected`, with `LastError` as it
//! is (a failed attempt sets it). While the network is down, Smart does not
//! try Stealth after WireGuard: the attempt fails and waits (see
//! `connect::establish`).
//!
//! It stops, `Disconnected`, with a `Disconnect` or a `Logout` (a teardown
//! cancels it), when the session expires (`session-expired`) or is gone,
//! when Proton refuses this client (`account`), and when the target asks
//! for what the plan does not include (`no-server`), which no wait changes. Without a session it
//! stops also when NetworkManager cannot take the old tunnel down: the
//! daemon stays unsure, with the tunnel known dead, for the next command.
//! The end of the session cuts a wait short only once, so that attempts
//! never follow each other without a wait. The agent's refusals and the end
//! of the certificate are not reasons to reconnect: they end
//! `Disconnected`, as before.
//!
//! One task runs the reconnection of an epoch, one attempt at a time, each
//! under `ops`: it waits without `ops`.

use std::mem;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedMutexGuard, oneshot};
use tokio_util::sync::CancellationToken;
use velia_core::backoff::reconnect_delay;
use velia_core::settings::Protocol;
use velia_dbus::{DaemonError, last_error};
use velia_net::TUNNEL_INTERFACE;

use super::attempt::{Begun, Tried, attempt, session_gone};
use super::connect::Ended;
use super::plan::ConnectRequest;
use super::{Core, Failure, Live, Phase, Reconnection, set_last_error, transition};
use crate::Daemon;
use crate::protocol::Transport;
use crate::session::run_to_end;
use crate::state::ConnectionDetails;

/// What a reconnection asks for, given: a request, and the server of its
/// first attempt, if chosen already.
pub(crate) type Given = (ConnectRequest, Option<String>);

/// `Reconnect` on D-Bus.
pub(crate) async fn reconnect_command(daemon: Arc<Daemon>) -> Result<(), DaemonError> {
    run_to_end(async move { daemon.reconnect("reconnect").await }).await
}

/// A reconnection from `Connected` with `given`, or the request the tunnel
/// keeps, for `reason`; from `Reconnecting`, an attempt at once, from
/// attempt 0, with `given` if any. Clears `LastError`, as an action. Returns
/// once `ConnectionState` is `reconnecting`, with what tells whether the
/// next attempt brings up the tunnel it chose, the chosen server if any: a
/// tunnel it finds running and takes over does not count. `InvalidState`
/// in any other phase, and from `Connected` without a session, which would
/// leave no tunnel.
pub(crate) async fn reconnect_to(
    daemon: &Arc<Daemon>,
    given: Option<Given>,
    reason: &'static str,
) -> Result<oneshot::Receiver<bool>, DaemonError> {
    let (first, outcome) = oneshot::channel();
    let mut first = Some(first);
    let mut given = Some(given);
    let begun = transition(daemon, |core, state| {
        if let Some(reconnection) = reconnection(core) {
            if let Some((request, chosen)) = given.take().flatten() {
                reconnection.request = request;
                reconnection.chosen = chosen;
            }
            reconnection.first = first.take();
            retry_now(daemon, reconnection, reason);
            state.last_error = (String::new(), String::new());
            return Ok(None);
        }
        if !matches!(core.phase, Phase::Connected(_)) {
            return Err(DaemonError::InvalidState(
                "not connected: connect first".into(),
            ));
        }
        if daemon.session.ready().is_none() && !daemon.session.is_restoring() {
            return Err(DaemonError::InvalidState("not logged in".into()));
        }
        let Some(live) = take_connected(core, None) else {
            return Err(DaemonError::InvalidState(
                "not connected: connect first".into(),
            ));
        };
        let epoch = enter(
            daemon,
            core,
            *live,
            given.take().flatten(),
            first.take(),
            reason,
        );
        state.last_error = (String::new(), String::new());
        Ok(Some(epoch))
    })
    .await?;
    if let Some(epoch) = begun {
        spawn(daemon, epoch);
    }
    Ok(outcome)
}

/// The tunnel of `epoch` went down without a command, or failed a health
/// check, for `reason`: the daemon reconnects, with `LastError` `failure`.
pub(crate) async fn lost(daemon: &Arc<Daemon>, epoch: u64, reason: &'static str, failure: Failure) {
    let mut failure = Some(failure);
    let begun = transition(daemon, |core, state| {
        let live = take_connected(core, Some(epoch))?;
        let epoch = enter(daemon, core, *live, None, None, reason);
        set_last_error(state, failure.take());
        Some(epoch)
    })
    .await;
    if let Some(epoch) = begun {
        spawn(daemon, epoch);
    }
}

/// While reconnecting: an attempt at once, from attempt 0, for `reason`.
/// Whether the daemon is reconnecting.
pub(crate) async fn try_now(daemon: &Daemon, reason: &'static str) -> bool {
    transition(daemon, |core, _| match reconnection(core) {
        Some(reconnection) => {
            retry_now(daemon, reconnection, reason);
            true
        }
        None => false,
    })
    .await
}

/// Leaves `Connected` for `Reconnecting`, in the caller's transition, with
/// a new epoch, which it returns: `live`'s tasks stop, and it is dead, to be
/// taken down before the next `up`. `given`, or what `live` keeps, is what
/// every attempt asks for. `first` is told whether the first attempt ends
/// `Connected`.
pub(super) fn enter(
    daemon: &Daemon,
    core: &mut Core,
    live: Live,
    given: Option<Given>,
    first: Option<oneshot::Sender<bool>>,
    reason: &'static str,
) -> u64 {
    live.stop.cancel();
    let (request, chosen) = given.unwrap_or_else(|| kept(&live));
    core.epoch += 1;
    core.dead = Some(live.handle);
    core.unsure = true;
    let server = live.details.server.clone();
    // What only a running tunnel has is left out.
    let details = ConnectionDetails {
        since: None,
        certificate_expires: None,
        agent_state: None,
        forwarded_port: None,
        netshield: None,
        next_attempt: None,
        attempt: None,
        ..live.details
    };
    let cancel = CancellationToken::new();
    let reconnection = Reconnection {
        request,
        chosen,
        reason,
        attempt: 0,
        next_at: daemon.now(),
        wake: cancel.child_token(),
        cancel,
        again: false,
        first,
        details: Box::new(details),
    };
    daemon
        .connection
        .enter(core, Phase::Reconnecting(Box::new(reconnection)));
    tracing::info!(
        reason,
        attempt = 0,
        "reconnecting ({reason}): the tunnel to {server} is replaced"
    );
    core.epoch
}

/// Runs the reconnection of `epoch`.
pub(super) fn spawn(daemon: &Arc<Daemon>, epoch: u64) {
    tokio::spawn(run(Arc::clone(daemon), epoch));
}

/// What a reconnection asks for when nothing is given: the request of the
/// tunnel; for a tunnel taken over, whose target is not known, its server
/// first, then the fastest server.
fn kept(live: &Live) -> Given {
    match &live.request {
        Some(request) => (request.clone(), None),
        None => (ConnectRequest::default(), Some(live.details.server.clone())),
    }
}

/// The reconnection in progress.
fn reconnection(core: &mut Core) -> Option<&mut Reconnection> {
    match &mut core.phase {
        Phase::Reconnecting(reconnection) => Some(reconnection),
        _ => None,
    }
}

/// The tunnel in `Connected`, of `epoch` if given, out of the phase, which
/// the caller sets next.
fn take_connected(core: &mut Core, epoch: Option<u64>) -> Option<Box<Live>> {
    if epoch.is_some_and(|epoch| epoch != core.epoch) {
        return None;
    }
    match mem::replace(&mut core.phase, Phase::Disconnected) {
        Phase::Connected(live) => Some(live),
        other => {
            core.phase = other;
            None
        }
    }
}

/// An attempt at once, from attempt 0: the wait ends now, and an attempt in
/// flight that fails is followed by another at once.
fn retry_now(daemon: &Daemon, reconnection: &mut Reconnection, reason: &'static str) {
    reconnection.attempt = 0;
    reconnection.next_at = daemon.now();
    reconnection.again = true;
    reconnection.wake.cancel();
    tracing::info!(
        reason,
        attempt = 0,
        "reconnecting ({reason}): an attempt at once"
    );
}

/// The reconnection of `epoch`: an attempt at once, then after each failed
/// one its wait, until one is `Connected`, a stop condition ends it, or a
/// teardown cancels it. The end of the session cuts a wait short once: the
/// next attempt then stops.
async fn run(daemon: Arc<Daemon>, epoch: u64) {
    let mut wait: Option<(Duration, CancellationToken)> = None;
    let mut session_watched = true;
    loop {
        if let Some((delay, wake)) = wait.take() {
            if session_watched {
                tokio::select! {
                    _ = daemon.sleep_for(delay, &wake) => {}
                    () = session_gone(&daemon) => session_watched = false,
                }
            } else {
                daemon.sleep_for(delay, &wake).await;
            }
        }
        let ops = Arc::clone(&daemon.connection.ops).lock_owned().await;
        let Some(begun) = begin(&daemon, epoch).await else {
            return;
        };
        let tried = attempt(&daemon, epoch, &begun, ops).await;
        if let Some(first) = begun.first {
            // Only a tunnel this attempt brought up counts, never one it
            // found running and took over.
            let _ = first.send(matches!(tried, Tried::Established(Ended::Done(true))));
        }
        let ended = match tried {
            Tried::Asked(ended) | Tried::Established(ended) => ended,
            Tried::NoSession(ops) => {
                stop(&daemon, epoch, ops, None, "no session to reconnect with").await;
                return;
            }
            Tried::OutsidePlan(failure, ops) => {
                let why = "the target asks for what the plan does not include";
                stop(&daemon, epoch, ops, Some(failure), why).await;
                return;
            }
        };
        let (ops, failure, why) = match ended {
            Ended::Done(_) => return,
            Ended::Failed(failure, ops) => match failed(&daemon, epoch, failure, ops).await {
                Some(next) => {
                    wait = Some(next);
                    continue;
                }
                None => return,
            },
            // `LastError` says so already.
            Ended::SessionExpired(ops) => (ops, None, "the session expired"),
            Ended::Stopped(failure, ops) => (
                ops,
                Some(failure),
                "the kill switch blocks the API and alternative routing is off",
            ),
            Ended::Rejected(error, ops) => (
                ops,
                Some((
                    last_error::ACCOUNT,
                    format!(
                        "Proton refused this client while reconnecting ({error}): an update may \
                         be needed"
                    ),
                )),
                "Proton refuses this client",
            ),
        };
        stop(&daemon, epoch, ops, failure, why).await;
        return;
    }
}

/// The start of an attempt of the reconnection of `epoch`, unless it has
/// ended.
async fn begin(daemon: &Daemon, epoch: u64) -> Option<Begun> {
    transition(daemon, |core, _| {
        if core.epoch != epoch {
            return None;
        }
        let reconnection = reconnection(core)?;
        reconnection.again = false;
        reconnection.next_at = daemon.now();
        let reason = reconnection.reason;
        let attempt = reconnection.attempt;
        tracing::info!(
            reason,
            attempt,
            "reconnecting ({reason}): attempt {attempt}"
        );
        Some(Begun {
            request: reconnection.request.clone(),
            chosen: reconnection.chosen.take(),
            cancel: reconnection.cancel.clone(),
            first: reconnection.first.take(),
        })
    })
    .await
}

/// A failed attempt of the reconnection of `epoch`, with `failure`: the
/// next waits `reconnect_delay(attempt)`, which counts, or comes at once
/// when asked for meanwhile. Lets `ops` go, and returns the wait and what
/// ends it early, unless the reconnection has ended.
async fn failed(
    daemon: &Daemon,
    epoch: u64,
    failure: Failure,
    ops: OwnedMutexGuard<()>,
) -> Option<(Duration, CancellationToken)> {
    tracing::warn!("the reconnection attempt failed: {}", failure.1);
    let mut ops = Some(ops);
    let mut failure = Some(failure);
    let next = transition(daemon, |core, state| {
        if core.epoch != epoch {
            return None;
        }
        let reconnection = reconnection(core)?;
        let delay = if reconnection.again {
            reconnection.again = false;
            reconnection.attempt = 0;
            Duration::ZERO
        } else {
            let delay = reconnect_delay(reconnection.attempt, &mut rand::rng());
            reconnection.attempt = reconnection.attempt.saturating_add(1);
            delay
        };
        let seconds =
            i64::try_from(delay.as_millis().saturating_add(500) / 1000).unwrap_or(i64::MAX);
        reconnection.next_at = daemon.now().saturating_add(seconds);
        reconnection.wake = reconnection.cancel.child_token();
        set_last_error(state, failure.take());
        drop(ops.take());
        Some((delay, reconnection.wake.clone()))
    })
    .await;
    if let Some((delay, _)) = &next {
        tracing::info!("next reconnection attempt in {} ms", delay.as_millis());
    }
    next
}

/// The end of the reconnection of `epoch`, `Disconnected`, with `failure`
/// if any, because of `why`.
async fn stop(
    daemon: &Daemon,
    epoch: u64,
    ops: OwnedMutexGuard<()>,
    failure: Option<Failure>,
    why: &str,
) {
    let mut ops = Some(ops);
    let mut failure = Some(failure);
    let stopped = transition(daemon, |core, state| {
        if core.epoch != epoch || !matches!(core.phase, Phase::Reconnecting(_)) {
            return false;
        }
        core.epoch += 1;
        daemon.connection.enter(core, Phase::Disconnected);
        set_last_error(state, failure.take().flatten());
        drop(ops.take());
        true
    })
    .await;
    if stopped {
        tracing::warn!("the reconnection stops: {why}");
        // An end without reconnection: the teardown is done, then the
        // release.
        crate::protection::release(daemon).await;
        daemon.refresh_location_if_stale().await;
    }
}

/// At start, an engaged connection without a tunnel: from
/// `Disconnected`, a reconnection to `server`, its first attempt with no new
/// choice, then as a reconnection asks with `protocol`. Whether it began.
pub(crate) async fn resume(
    daemon: &Arc<Daemon>,
    server: String,
    protocol: Option<Protocol>,
) -> bool {
    let begun = transition(daemon, |core, _| {
        if !matches!(core.phase, Phase::Disconnected) {
            return None;
        }
        let details = ConnectionDetails {
            server: server.clone(),
            country: None,
            entry_ip: None,
            interface: TUNNEL_INTERFACE.to_string(),
            protocol: Transport::first(protocol.unwrap_or(Protocol::Smart))
                .as_str()
                .to_string(),
            since: None,
            certificate_expires: None,
            smart: protocol.map(|p| p == Protocol::Smart),
            profile: None,
            agent_state: None,
            forwarded_port: None,
            netshield: None,
            next_attempt: None,
            attempt: None,
            ipv6_blocked: None,
            exit_ip: None,
            entry_country: None,
            city: None,
            features: None,
            load: None,
            state: None,
            city_name: None,
        };
        let cancel = CancellationToken::new();
        let reconnection = Reconnection {
            request: ConnectRequest {
                protocol,
                ..ConnectRequest::default()
            },
            chosen: Some(server.clone()),
            reason: "restart",
            attempt: 0,
            next_at: daemon.now(),
            wake: cancel.child_token(),
            cancel,
            again: false,
            first: None,
            details: Box::new(details),
        };
        core.epoch += 1;
        daemon
            .connection
            .enter(core, Phase::Reconnecting(Box::new(reconnection)));
        tracing::info!(
            reason = "restart",
            attempt = 0,
            "reconnecting (restart) to {server}"
        );
        Some(core.epoch)
    })
    .await;
    match begun {
        Some(epoch) => {
            spawn(daemon, epoch);
            true
        }
        None => false,
    }
}
