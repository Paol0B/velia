use std::mem;
use std::sync::Arc;

use tokio::sync::OwnedMutexGuard;
use tokio_util::sync::CancellationToken;
use velia_dbus::{DaemonError, last_error};
use velia_net::{NetError, TunnelHandle};

use super::follow::follow;
use super::{
    Connection, Core, Failure, Kind, Live, Phase, found_session, is_stealth, listed,
    set_last_error, sweep, transition,
};
use crate::Daemon;
use crate::session::run_to_end;

/// `Disconnect` on D-Bus.
pub(crate) async fn disconnect_command(daemon: Arc<Daemon>) -> Result<(), DaemonError> {
    crate::wifi::hold(&daemon);
    run_to_end(async move { disconnect(&daemon).await }).await
}

/// Takes the tunnel down, or cancels the connection in progress, and returns
/// once NetworkManager no longer lists a Velia tunnel; while unsure, it asks
/// NetworkManager and takes down the Velia tunnel it lists. Idempotent.
/// `NetworkManager` when it still lists one, or cannot say: the phase is then
/// `Connected` again, or unsure.
pub(crate) async fn disconnect(daemon: &Arc<Daemon>) -> Result<(), DaemonError> {
    let done = teardown(daemon, Cause::Command).await.map(|_| ());
    // Also with nothing to take down, as with an engagement left from an
    // unreadable `engaged.json`: teardown, then release.
    crate::protection::release(daemon).await;
    done
}

/// Why a tunnel is taken down.
#[derive(Clone)]
pub(super) enum Cause {
    /// `Disconnect` or `Logout`: whatever there is.
    Command,
    /// The certificate of the tunnel of this epoch expired.
    Expired(u64),
    /// The server's local agent refused the tunnel of this epoch, for this
    /// `LastError`.
    Agent(u64, Failure),
}

impl Cause {
    /// The epoch of the only tunnel to take down, if not any.
    fn only(&self) -> Option<u64> {
        match self {
            Cause::Command => None,
            Cause::Expired(epoch) | Cause::Agent(epoch, _) => Some(*epoch),
        }
    }

    /// `LastError` once the tunnel is gone.
    fn failure(&self) -> Option<Failure> {
        match self {
            Cause::Command => None,
            Cause::Agent(_, failure) => Some(failure.clone()),
            Cause::Expired(_) => Some((
                last_error::CERTIFICATE_EXPIRED,
                "the VPN certificate expired and the tunnel was taken down: connect again"
                    .to_string(),
            )),
        }
    }
}

/// What a teardown does next.
enum Step {
    /// Nothing to take down.
    Done,
    /// Take this tunnel down, then settle the epoch.
    Down(Box<Live>, u64),
    /// Wait for `ops`, take down what a cancelled connection left, or what
    /// NetworkManager lists while the daemon is unsure, then settle the
    /// epoch.
    Settle(u64),
    /// A take-over or another teardown of this epoch runs: wait for its end.
    Wait(u64),
}

/// Takes down the tunnel `cause` names. Whether it took a tunnel down or
/// stopped a connection.
pub(super) async fn teardown(daemon: &Arc<Daemon>, cause: Cause) -> Result<bool, DaemonError> {
    let connection = &daemon.connection;
    loop {
        match transition(daemon, |core, _| next_step(connection, core, cause.only())).await {
            Step::Done => return Ok(false),
            Step::Wait(epoch) => {
                let mut mark = connection.mark.subscribe();
                let seen = mark.wait_for(|m| m.epoch != epoch).await.map(|m| *m);
                match seen {
                    // Gone.
                    Ok(m) if m.kind == Kind::Disconnected && !m.unsure => return Ok(false),
                    // What it waited for left a tunnel up, could not tell, or
                    // was followed by more, such as a reconnection: a watch
                    // may skip values, so the phase is read again. This
                    // teardown tries again, and replies with its own end.
                    Ok(_) => {}
                    Err(_) => return Ok(false),
                }
            }
            Step::Down(live, epoch) => {
                let ops = Arc::clone(&connection.ops).lock_owned().await;
                let down = Some(connection.tunnel.down(&live.handle).await);
                return settle(daemon, epoch, ops, Some(*live), down, &cause).await;
            }
            Step::Settle(epoch) => {
                // A cancelled connection lets `ops` go once it is done.
                let ops = Arc::clone(&connection.ops).lock_owned().await;
                let leftover = connection.core().leftover.take();
                let down = match &leftover {
                    Some(live) => Some(connection.tunnel.down(&live.handle).await),
                    None => None,
                };
                return settle(daemon, epoch, ops, leftover, down, &cause).await;
            }
        }
    }
}

fn next_step(connection: &Connection, core: &mut Core, only: Option<u64>) -> Step {
    let any = only.is_none();
    let wanted = only.is_none_or(|epoch| epoch == core.epoch);
    let (phase, step) = match mem::replace(&mut core.phase, Phase::Disconnected) {
        Phase::Connected(live) if wanted => {
            live.stop.cancel();
            core.epoch += 1;
            let details = Some(Box::new(live.details.clone()));
            (
                Phase::Disconnecting { details },
                Step::Down(live, core.epoch),
            )
        }
        Phase::Connecting { cancel } if any => {
            cancel.cancel();
            core.epoch += 1;
            (
                Phase::Disconnecting { details: None },
                Step::Settle(core.epoch),
            )
        }
        // Its attempt in flight, if any, hands over what it brought up; the
        // tunnel it replaces is dead, and the daemon unsure.
        Phase::Reconnecting(reconnection) if any => {
            reconnection.cancel.cancel();
            core.epoch += 1;
            (
                Phase::Disconnecting { details: None },
                Step::Settle(core.epoch),
            )
        }
        // NetworkManager may hold a Velia tunnel the daemon does not know.
        Phase::Disconnected if any && core.unsure => {
            core.epoch += 1;
            (
                Phase::Disconnecting { details: None },
                Step::Settle(core.epoch),
            )
        }
        phase @ (Phase::TakingOver | Phase::Disconnecting { .. }) if any => {
            (phase, Step::Wait(core.epoch))
        }
        phase => (phase, Step::Done),
    };
    connection.enter(core, phase);
    step
}

/// Where a teardown ends, by what NetworkManager says.
enum Outcome {
    /// No Velia tunnel is listed.
    Gone,
    /// A Velia tunnel is listed: this one, or another.
    Listed(TunnelHandle),
    /// `down` failed and NetworkManager cannot say more: the tunnel is
    /// taken as still up.
    KeptUp,
    /// NetworkManager cannot say whether a tunnel is left.
    Unknown(NetError),
    /// The tunnel known to carry no traffic may still be up: its `down`
    /// failed, or NetworkManager still lists it. Never `Connected`:
    /// the daemon stays unsure and keeps it known as dead.
    StillDead,
}

/// What NetworkManager says once `previous`, if any, was taken down. While
/// the daemon is unsure and has no tunnel of its own, a `Disconnect` takes
/// down the Velia tunnel NetworkManager lists, as one taken over with the
/// keys of `session`, and sets `previous` and `down` for it. A Stealth
/// tunnel whose `down` failed, or was lost, may leave its profile, with the
/// private key, inactive in NetworkManager: it is swept first, as the caller
/// holds `ops`, and so is what NetworkManager may hold when the daemon is
/// unsure and it lists no tunnel. The tunnel known to carry no traffic is `StillDead` while
/// it may still be up, whatever else NetworkManager lists.
async fn ask(
    connection: &Connection,
    previous: &mut Option<Live>,
    down: &mut Option<Result<(), NetError>>,
    cause: &Cause,
    session: Option<u64>,
) -> Outcome {
    let mut dead = false;
    if previous.is_none() {
        if !connection.core().unsure {
            return Outcome::Gone;
        }
        match listed(connection).await {
            Ok(None) => {
                // What a lost or failed Stealth tunnel left behind, as the
                // attempt of a reconnection would have swept it.
                sweep(connection).await;
                return Outcome::Gone;
            }
            Ok(Some(handle)) if matches!(cause, Cause::Command) => {
                dead = connection.core().is_dead(&handle);
                if dead {
                    tracing::warn!(
                        "the tunnel that carries no traffic is still up: it is taken down"
                    );
                } else {
                    tracing::warn!(
                        "a Velia tunnel this daemon did not follow runs: it is taken down"
                    );
                }
                *down = Some(connection.tunnel.down(&handle).await);
                *previous = Some(Live::taken_over(handle, session));
            }
            Ok(Some(handle)) => return Outcome::Listed(handle),
            Err(e) => return Outcome::Unknown(e),
        }
    }
    let down_failed = matches!(down, Some(Err(_)));
    let profile_left = previous
        .as_ref()
        .is_some_and(|live| is_stealth(&live.handle))
        && !matches!(down, Some(Ok(())));
    if profile_left {
        sweep(connection).await;
    }
    let outcome = match listed(connection).await {
        Ok(None) => Outcome::Gone,
        Ok(Some(handle)) => Outcome::Listed(handle),
        Err(_) if down_failed => Outcome::KeptUp,
        Err(e) => Outcome::Unknown(e),
    };
    let still_listed =
        matches!(&outcome, Outcome::Listed(handle) if connection.core().is_dead(handle));
    if (dead && down_failed) || still_listed {
        return Outcome::StillDead;
    }
    outcome
}

/// The end of a teardown of `epoch`: NetworkManager says whether a Velia
/// tunnel is still there, and only when it lists none is the phase
/// `Disconnected`. `previous` is the tunnel taken down, `down` how its `down`
/// went.
async fn settle(
    daemon: &Arc<Daemon>,
    epoch: u64,
    ops: OwnedMutexGuard<()>,
    mut previous: Option<Live>,
    mut down: Option<Result<(), NetError>>,
    cause: &Cause,
) -> Result<bool, DaemonError> {
    let connection = &daemon.connection;
    // For a tunnel this daemon did not follow.
    let session = found_session(daemon, &connection.core());
    let outcome = ask(connection, &mut previous, &mut down, cause, session).await;
    let down_error = down.and_then(Result::err);
    if let Some(e) = &down_error {
        tracing::warn!("NetworkManager did not take the tunnel down: {e}");
    }

    let had_tunnel = previous.is_some();
    // A tunnel the agent refused stays up: its next agent waits longer
    // before it connects, so that refusals and failed teardowns never loop.
    let refusals = previous.as_ref().map_or(0, |live| live.agent_refusals);
    let count_refusal = |live: &mut Live| {
        if matches!(cause, Cause::Agent(..)) {
            live.agent_refusals = refusals.saturating_add(1);
        }
    };
    let still_up = |down_error: &Option<NetError>| match down_error {
        Some(e) => format!("NetworkManager did not take the tunnel down: {e}"),
        None => "NetworkManager still lists a Velia tunnel".to_string(),
    };
    let (phase, unsure, failure, reply, watch) = match outcome {
        Outcome::Gone => (Phase::Disconnected, false, cause.failure(), Ok(true), None),
        Outcome::Listed(handle) => {
            let mut live = match previous {
                Some(previous) if previous.handle.connection_id == handle.connection_id => Live {
                    handle,
                    stop: CancellationToken::new(),
                    ..previous
                },
                _ => Live::taken_over(handle, session),
            };
            count_refusal(&mut live);
            let message = still_up(&down_error);
            tracing::warn!("{message}: it stays connected");
            let watch = live.watch();
            (
                Phase::Connected(Box::new(live)),
                false,
                Some((last_error::NETWORK_MANAGER, message.clone())),
                Err(DaemonError::NetworkManager(message)),
                Some(watch),
            )
        }
        Outcome::KeptUp => {
            let mut live = Live {
                stop: CancellationToken::new(),
                ..previous.expect("only a tunnel that was taken down can stay up")
            };
            count_refusal(&mut live);
            let message = still_up(&down_error);
            let watch = live.watch();
            (
                Phase::Connected(Box::new(live)),
                false,
                Some((last_error::NETWORK_MANAGER, message.clone())),
                Err(DaemonError::NetworkManager(message)),
                Some(watch),
            )
        }
        Outcome::StillDead => {
            let message = match &down_error {
                Some(e) => {
                    format!(
                        "NetworkManager did not take down the tunnel that carries no traffic: {e}"
                    )
                }
                None => "NetworkManager still lists the tunnel that carries no traffic".to_string(),
            };
            tracing::warn!("{message}: it is taken down again before the next connection");
            (
                Phase::Disconnected,
                true,
                Some((last_error::NETWORK_MANAGER, message.clone())),
                Err(DaemonError::NetworkManager(message)),
                None,
            )
        }
        Outcome::Unknown(e) => {
            let message = format!("cannot ask NetworkManager whether a tunnel is up: {e}");
            tracing::warn!("{message}");
            let failure = match cause {
                Cause::Command => Some((last_error::NETWORK_MANAGER, message.clone())),
                Cause::Expired(_) | Cause::Agent(..) => cause.failure(),
            };
            (
                Phase::Disconnected,
                true,
                failure,
                Err(DaemonError::NetworkManager(message)),
                None,
            )
        }
    };

    let gone = matches!(phase, Phase::Disconnected) && !unsure;
    // A Disconnect that is done answers a `network-manager` error of an
    // earlier try.
    let resolved = gone && matches!(cause, Cause::Command);
    let mut ops = Some(ops);
    let settled = transition(daemon, |core, state| {
        if core.epoch != epoch {
            return None;
        }
        core.epoch += 1;
        core.unsure = unsure;
        if !unsure {
            core.dead = None;
        }
        connection.enter(core, phase);
        if resolved && state.last_error.0 == last_error::NETWORK_MANAGER {
            state.last_error = (String::new(), String::new());
        }
        set_last_error(state, failure);
        drop(ops.take());
        Some(core.epoch)
    })
    .await;
    let Some(settled) = settled else {
        return Ok(false);
    };
    if let Some(watch) = watch {
        follow(daemon, settled, watch);
    } else if matches!(cause, Cause::Command) {
        // No tunnel is kept, and no reconnection follows a teardown: the
        // engagement ends here, after the teardown.
        crate::protection::release(daemon).await;
    } else {
        // An expiry or a refusal of the agent is not a Disconnect: the kill
        // switch keeps blocking until one.
        crate::protection::hold(daemon).await;
    }
    if gone {
        tracing::info!("disconnected");
        if had_tunnel {
            // The location is read again after every disconnection.
            daemon.refresh_location().await;
        } else {
            daemon.refresh_location_if_stale().await;
        }
    }
    reply
}
