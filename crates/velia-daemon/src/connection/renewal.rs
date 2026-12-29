//! The renewal of the tunnel's certificate.
//!
//! Each tunnel has a renewal task, which asks for a certificate at
//! [`renew_at`], at once for a tunnel taken over, which has none in memory,
//! and again after a failure. At the end of the certificate the expiry timer
//! of `follow` tries once more before it takes the tunnel down.
//!
//! A connection has at most one try in flight: two would race on
//! `CertificateExpires` and on the `Update2` of NetworkManager. Whoever finds
//! a try in flight waits for it. A try runs in a task of its own, and is
//! never cancelled: see the crate documentation.
//!
//! Only the keys of the session that brought the tunnel up renew its
//! certificate: a certificate for other keys would leave the tunnel's own
//! expiring. See `Live::session`. The new certificate has the features the
//! tunnel uses now: see `Setup::certificate_features`.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use velia_api::keys::VpnKeys;
use velia_api::vpn::VpnCertificate;

use super::{Core, Live, Phase, live_of, transition};
use crate::Daemon;
use crate::certificate::{self, Cached, renew_at};
use crate::features::Setup;
use crate::session::{RESTORE_LIMIT, SessionKeys};

/// After a failure, the next try comes after 1 s, then twice as long each
/// time up to 5 min, and never after the expiry.
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_LAST: Duration = Duration::from_secs(300);

/// A try that ended less than this many seconds ago answers for the end of
/// the certificate, and for a renewal asked for at once.
const RECENT_SECS: i64 = 30;

/// The tries of a connection, in its `Core`.
#[derive(Default)]
pub(super) struct Attempts {
    running: Option<Running>,
    /// The epoch of the tunnel of the last try that ended, and when it
    /// ended, in [`Daemon::now`] time.
    ended: Option<(u64, i64)>,
}

/// The try in flight.
struct Running {
    /// The epoch of the tunnel it is for.
    epoch: u64,
    outcome: watch::Receiver<Option<Outcome>>,
}

/// How a try ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// The tunnel has a new certificate.
    Renewed,
    /// Another try may work.
    Failed,
    /// No session holds the keys of the tunnel.
    NoSession,
    /// The session expired: no try works any more, and the tunnel stays
    /// until its certificate expires.
    SessionExpired,
    /// The tunnel is gone.
    Gone,
}

/// Renews the certificate of the tunnel of `epoch` until it ends, no
/// session can renew it, or the session expires.
pub(super) async fn keep_renewed(daemon: Arc<Daemon>, epoch: u64, stop: CancellationToken) {
    let mut changes = daemon.connection.certificate_changes();
    loop {
        changes.borrow_and_update();
        let Some(seen) = certificate_of(&daemon, epoch) else {
            return;
        };
        let due = seen.as_ref().map_or_else(
            || daemon.now(),
            |cached| renew_at(&cached.certificate, cached.received_at),
        );
        if !daemon.sleep_until_unix(due, &stop).await {
            return;
        }
        let mut wait = RETRY_FIRST;
        loop {
            let outcome = tokio::select! {
                outcome = renew_due(&daemon, epoch, seen.as_ref()) => outcome,
                () = stop.cancelled() => return,
            };
            match outcome {
                Outcome::Renewed => break,
                Outcome::Failed => {}
                Outcome::NoSession | Outcome::SessionExpired | Outcome::Gone => return,
            }
            let next = daemon
                .now()
                .saturating_add(i64::try_from(wait.as_secs()).unwrap_or(i64::MAX));
            let Some(expires) = expiry_of(&daemon, epoch) else {
                return;
            };
            if expires.is_some_and(|expires| next >= expires) {
                // The end of the certificate has the last try.
                tracing::info!("no more renewal tries before the VPN certificate expires");
                if !another_certificate(&daemon, epoch, seen.as_ref(), &mut changes, &stop).await {
                    return;
                }
                break;
            }
            tracing::info!(
                "next try to renew the VPN certificate in {} s",
                wait.as_secs()
            );
            if !daemon.sleep_until_unix(next, &stop).await {
                return;
            }
            wait = (wait * 2).min(RETRY_LAST);
        }
    }
}

/// The try of [`Daemon::renew_certificate_now`]: waits for the try in
/// flight, or makes one unless a try for the tunnel of `epoch` ended in the
/// last 30 s.
pub(crate) async fn renew_now(daemon: &Arc<Daemon>, epoch: u64) {
    attempt(daemon, epoch, |core, _| {
        let now = daemon.now();
        let recent = core.renewal.ended.is_some_and(|(ended_for, at)| {
            ended_for == epoch && now.saturating_sub(at) < RECENT_SECS
        });
        recent.then_some(Outcome::Failed)
    })
    .await;
}

/// When the certificate of the tunnel of `epoch` expires, Unix time in
/// seconds, if known; `None` once the tunnel is gone.
pub(super) fn expiry_of(daemon: &Daemon, epoch: u64) -> Option<Option<i64>> {
    let core = daemon.connection.core();
    live_of(&core, epoch).map(|live| {
        live.details
            .certificate_expires
            .map(|expires| i64::try_from(expires).unwrap_or(i64::MAX))
    })
}

/// The certificate of the tunnel of `epoch`; `None` once it is gone.
fn certificate_of(daemon: &Daemon, epoch: u64) -> Option<Option<Cached>> {
    let core = daemon.connection.core();
    live_of(&core, epoch).map(|live| live.certificate.clone())
}

fn same(a: Option<&Cached>, b: Option<&Cached>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(&a.certificate, &b.certificate),
        (a, b) => a.is_none() && b.is_none(),
    }
}

/// A try for the tunnel of `epoch`, whose certificate `seen` is due; none
/// if it has another one by now.
async fn renew_due(daemon: &Arc<Daemon>, epoch: u64, seen: Option<&Cached>) -> Outcome {
    attempt(daemon, epoch, |_, live| {
        (!same(live.certificate.as_ref(), seen)).then_some(Outcome::Renewed)
    })
    .await
}

/// Waits until the tunnel of `epoch` has a certificate other than `seen`.
/// `false` once the tunnel is gone or `stop` ends the wait.
async fn another_certificate(
    daemon: &Daemon,
    epoch: u64,
    seen: Option<&Cached>,
    changes: &mut watch::Receiver<Option<Arc<VpnCertificate>>>,
    stop: &CancellationToken,
) -> bool {
    loop {
        changes.borrow_and_update();
        match certificate_of(daemon, epoch) {
            None => return false,
            Some(current) if !same(current.as_ref(), seen) => return true,
            Some(_) => {}
        }
        tokio::select! {
            changed = changes.changed() => if changed.is_err() {
                return false;
            },
            () = stop.cancelled() => return false,
        }
    }
}

/// Waits for the try in flight, or starts one for the tunnel of `epoch`
/// unless `answer` gives the outcome without one. A try for an earlier
/// tunnel does not count: one for this tunnel follows it.
async fn attempt(
    daemon: &Arc<Daemon>,
    epoch: u64,
    answer: impl Fn(&Core, &Live) -> Option<Outcome>,
) -> Outcome {
    loop {
        let (for_epoch, mut outcome) = {
            let mut guard = daemon.connection.core();
            let core = &mut *guard;
            let Some(live) = live_of(core, epoch) else {
                return Outcome::Gone;
            };
            if let Some(running) = &core.renewal.running {
                (running.epoch, running.outcome.clone())
            } else {
                if let Some(outcome) = answer(core, live) {
                    return outcome;
                }
                let session = live.session;
                let setup = live.setup.clone();
                let (done, outcome) = watch::channel(None);
                core.renewal.running = Some(Running {
                    epoch,
                    outcome: outcome.clone(),
                });
                tokio::spawn(run(Arc::clone(daemon), epoch, session, setup, done));
                (epoch, outcome)
            }
        };
        let ended = outcome
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|o| *o);
        match ended {
            Some(ended) if for_epoch == epoch => return ended,
            Some(_) => {}
            // The try's task died without an outcome: it is no longer in
            // flight.
            None => {
                let mut core = daemon.connection.core();
                if core
                    .renewal
                    .running
                    .as_ref()
                    .is_some_and(|running| running.outcome.same_channel(&outcome))
                {
                    core.renewal.running = None;
                }
                if for_epoch == epoch {
                    return Outcome::Failed;
                }
            }
        }
    }
}

/// One try, in a task of its own, for the tunnel of `epoch` with the keys
/// of `session`, and the features of `setup`.
async fn run(
    daemon: Arc<Daemon>,
    epoch: u64,
    session: Option<u64>,
    setup: Setup,
    done: watch::Sender<Option<Outcome>>,
) {
    let outcome = renew(&daemon, epoch, session, &setup).await;
    {
        let mut core = daemon.connection.core();
        core.renewal.running = None;
        core.renewal.ended = Some((epoch, daemon.now()));
    }
    done.send_replace(Some(outcome));
}

async fn renew(daemon: &Arc<Daemon>, epoch: u64, session: Option<u64>, setup: &Setup) -> Outcome {
    let Some(keys) = session_keys(daemon, session).await else {
        tracing::info!("no session holds the keys of the tunnel: its certificate is not renewed");
        return Outcome::NoSession;
    };
    let features = {
        let plan = daemon.account().borrow().as_ref().map(|a| a.max_tier);
        setup.certificate_features(&daemon.settings().borrow(), plan)
    };
    let cached = match certificate::request(daemon, &keys, features).await {
        Ok(cached) => cached,
        Err(velia_api::Error::SessionExpired) => {
            daemon.session_expired().await;
            return Outcome::SessionExpired;
        }
        Err(e) => {
            tracing::warn!("cannot renew the VPN certificate: {e}");
            return Outcome::Failed;
        }
    };
    drop(keys);
    apply(daemon, epoch, cached).await
}

/// The keys of the session of epoch `session`, once its restore, if one is
/// loading, ends, waiting at most as long as a restore may take.
async fn session_keys(daemon: &Daemon, session: Option<u64>) -> Option<Arc<VpnKeys>> {
    let session = session?;
    let mut changes = daemon.session.phase_changes();
    let keys = async {
        loop {
            changes.borrow_and_update();
            match daemon.session.keys_of(session) {
                SessionKeys::Ready(keys) => return Some(keys),
                SessionKeys::Gone => return None,
                SessionKeys::Restoring => {}
            }
            if changes.changed().await.is_err() {
                return None;
            }
        }
    };
    tokio::time::timeout(RESTORE_LIMIT, keys)
        .await
        .ok()
        .flatten()
}

/// `cached` becomes the certificate of the tunnel of `epoch`:
/// `CertificateExpires`, then the profile in NetworkManager, then
/// `certificate_changes`.
async fn apply(daemon: &Daemon, epoch: u64, cached: Cached) -> Outcome {
    let expires = u64::try_from(cached.certificate.expiration_time).ok();
    let applied = transition(daemon, |core, _| {
        if core.epoch != epoch {
            return None;
        }
        let Phase::Connected(live) = &mut core.phase else {
            return None;
        };
        live.details.certificate_expires = expires;
        live.certificate = Some(cached);
        Some((live.handle.clone(), live.details.server.clone()))
    })
    .await;
    let Some((handle, server)) = applied else {
        return Outcome::Gone;
    };
    if let Some(expires) = expires
        && let Err(e) = daemon
            .connection
            .tunnel
            .set_certificate_expires(&handle, expires)
            .await
    {
        // The expiry in memory holds.
        tracing::warn!("NetworkManager did not take the new certificate expiry: {e}");
    }
    {
        let core = daemon.connection.core();
        daemon.connection.publish_certificate(&core);
    }
    tracing::info!("renewed the VPN certificate of the tunnel to {server}");
    Outcome::Renewed
}
