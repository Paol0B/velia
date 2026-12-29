//! The system events: sleep and resume from logind, and the network from
//! NetworkManager. A resume wakes every wait for a calendar time
//! ([`Daemon::wake_ups`]), so that a certificate that expired while the
//! system slept is seen at once. A resume, a change of the network and its
//! return check the health of the tunnel; the return of the network makes a
//! reconnection try at once.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use tokio::time::Instant;
use velia_net::events::{SystemEvent, SystemEvents};

use crate::{Daemon, health};

/// A failed subscription is tried again after 1 s, then twice as long each
/// time, up to 1 min. A stream that lasted at least that long starts over
/// from 1 s once it ends.
const SUBSCRIBE_RETRY_FIRST: Duration = Duration::from_secs(1);
const SUBSCRIBE_RETRY_LAST: Duration = Duration::from_secs(60);

/// Follows the system events, if the daemon has any, once it signals its
/// changes.
pub(crate) fn start(daemon: &Arc<Daemon>) {
    if let Some(events) = daemon.events.clone() {
        tokio::spawn(follow(Arc::clone(daemon), events));
    }
}

/// Subscribes, again after a failure or once the stream ends, for as long
/// as the daemon runs.
async fn follow(daemon: Arc<Daemon>, events: Arc<dyn SystemEvents>) {
    let mut wait = SUBSCRIBE_RETRY_FIRST;
    loop {
        match events.subscribe().await {
            Ok(mut stream) => {
                let since = Instant::now();
                while let Some(event) = stream.next().await {
                    handle(&daemon, event).await;
                }
                if since.elapsed() >= SUBSCRIBE_RETRY_LAST {
                    wait = SUBSCRIBE_RETRY_FIRST;
                }
                tracing::warn!(
                    "the system events stopped, next subscription in {} s",
                    wait.as_secs()
                );
            }
            Err(e) => tracing::warn!(
                "cannot follow the system events, next try in {} s: {e}",
                wait.as_secs()
            ),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(SUBSCRIBE_RETRY_LAST);
    }
}

async fn handle(daemon: &Arc<Daemon>, event: SystemEvent) {
    match event {
        SystemEvent::Sleeping => tracing::info!("system sleeping"),
        SystemEvent::Resumed => {
            tracing::info!("system resumed");
            daemon
                .wake_ups
                .send_modify(|count| *count = count.wrapping_add(1));
            health::check_tunnel(daemon, "resume");
        }
        // Each subscription starts with the network as it is: only a change
        // of the flag is news.
        SystemEvent::NetworkUp => {
            if !daemon.network.send_replace(true) {
                tracing::info!("network up");
                health::network_up(daemon).await;
            }
        }
        SystemEvent::NetworkChanged => {
            tracing::info!("network changed");
            health::check_tunnel(daemon, "network-change");
        }
        SystemEvent::NetworkDown => {
            if daemon.network.send_replace(false) {
                tracing::info!("network down");
            }
        }
    }
}
