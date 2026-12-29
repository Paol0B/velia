use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use velia_dbus::last_error;
use velia_net::TunnelHandle;

use super::plan::Facts;
use super::reconnect;
use super::renewal::{expiry_of, keep_renewed};
use super::teardown::{Cause, teardown};
use super::{FOLLOW_RETRY_FIRST, FOLLOW_RETRY_LAST, Phase, Watch, transition};
use crate::{Daemon, agent};

/// Starts the tasks that follow the tunnel of `epoch`: its loss, the renewal
/// and the end of its certificate, the country of a tunnel taken over, and
/// the server's local agent.
pub(super) fn follow(daemon: &Arc<Daemon>, epoch: u64, watch: Watch) {
    tokio::spawn(expire(Arc::clone(daemon), epoch, watch.stop.clone()));
    tokio::spawn(keep_renewed(Arc::clone(daemon), epoch, watch.stop.clone()));
    tokio::spawn(agent::run(Arc::clone(daemon), epoch, watch.agent));
    if watch.complete {
        tokio::spawn(complete_details(
            Arc::clone(daemon),
            epoch,
            watch.server.clone(),
            watch.stop.clone(),
        ));
    }
    tokio::spawn(follow_tunnel(
        Arc::clone(daemon),
        epoch,
        watch.handle,
        watch.server,
        watch.stop,
    ));
}

/// A tunnel that goes down without a Disconnect: the daemon reconnects,
/// with `tunnel-lost`. A tunnel that cannot be followed is followed again
/// later.
async fn follow_tunnel(
    daemon: Arc<Daemon>,
    epoch: u64,
    handle: TunnelHandle,
    server: String,
    stop: CancellationToken,
) {
    let mut wait = FOLLOW_RETRY_FIRST;
    loop {
        let ended = tokio::select! {
            ended = daemon.connection.tunnel.wait_down(&handle) => ended,
            () = stop.cancelled() => return,
        };
        match ended {
            Ok(reason) => {
                tracing::warn!("the tunnel to {server} went down (NetworkManager reason {reason})");
                let failure = (
                    last_error::TUNNEL_LOST,
                    "the tunnel went down without a Disconnect".to_string(),
                );
                reconnect::lost(&daemon, epoch, "tunnel-lost", failure).await;
                return;
            }
            Err(e) => tracing::warn!(
                "cannot follow the tunnel, next try in {} s: {e}",
                wait.as_secs()
            ),
        }
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = stop.cancelled() => return,
        }
        wait = (wait * 2).min(FOLLOW_RETRY_LAST);
    }
}

/// Takes the tunnel down when its certificate expires: `certificate-expired`.
/// At the expiry, by its timer or at a wake-up of the system, it first waits
/// for the renewal in flight, or tries once more unless a try ended in the
/// last 30 s. A tunnel whose expiry is not known waits for a certificate.
async fn expire(daemon: Arc<Daemon>, epoch: u64, stop: CancellationToken) {
    let mut changes = daemon.connection.certificate_changes();
    loop {
        changes.borrow_and_update();
        let Some(expires) = expiry_of(&daemon, epoch) else {
            return;
        };
        let Some(expires) = expires else {
            tokio::select! {
                changed = changes.changed() => if changed.is_err() {
                    return;
                },
                () = stop.cancelled() => return,
            }
            continue;
        };
        if !daemon.sleep_until_unix(expires, &stop).await {
            return;
        }
        match expired(&daemon, epoch) {
            None => return,
            // Renewed meanwhile.
            Some(false) => continue,
            Some(true) => {}
        }
        daemon.renew_certificate_now(epoch).await;
        match expired(&daemon, epoch) {
            None => return,
            Some(false) => {}
            Some(true) => break,
        }
    }
    tracing::warn!("the VPN certificate expired: the tunnel is taken down");
    let _ = teardown(&daemon, Cause::Expired(epoch)).await;
}

/// Whether the certificate of the tunnel of `epoch` has expired; `None` once
/// the tunnel is gone.
fn expired(daemon: &Daemon, epoch: u64) -> Option<bool> {
    let expires = expiry_of(daemon, epoch)?;
    Some(expires.is_none_or(|expires| daemon.now() >= expires))
}

/// `Country`, `EntryCountry`, `City`, `Features` and `Load`, and `EntryIp`
/// and `ExitIp` when the server has a single physical server in service, for
/// a tunnel taken over, from the server list once logged in,
/// however late it comes. They stay unknown if the server is not in the
/// list.
async fn complete_details(
    daemon: Arc<Daemon>,
    epoch: u64,
    server: String,
    stop: CancellationToken,
) {
    let mut logged_in = daemon.logged_in();
    let view = tokio::select! {
        view = async {
            loop {
                logged_in.wait_for(|on| *on).await.ok()?;
                // `catalog` fails only when the session ended meanwhile:
                // the next one is awaited.
                if let Ok(view) = daemon.catalog(Duration::MAX).await {
                    return Some(view);
                }
            }
        } => view,
        () = stop.cancelled() => return,
    };
    let Some(view) = view else {
        return;
    };
    let Some(logical) = view
        .list
        .servers
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(&server))
    else {
        tracing::info!("{server} is not in the server list: its country stays unknown");
        return;
    };
    let country = logical.exit_country.to_string();
    let mut in_service = logical.servers.iter().filter(|p| p.enabled);
    let only = match (in_service.next(), in_service.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    };
    let entry_ip = only.map(|physical| physical.entry_ip.to_string());
    let facts = Facts::of(&view, logical, only);
    transition(&daemon, |core, _| {
        if core.epoch != epoch {
            return;
        }
        if let Phase::Connected(live) = &mut core.phase {
            live.details.country = Some(country);
            live.details.entry_ip = entry_ip;
            facts.show(&mut live.details);
        }
    })
    .await;
}
