//! Port forwarding through the NAT-PMP gateway of the tunnel's server.
//!
//! The agent task says when a port is wanted: while port forwarding is in
//! effect, the agent's last status has it and the tunnel is not jailed. Then
//! a TCP mapping is asked of [`AgentEndpoints::nat_pmp`] at once, then every
//! [`AgentEndpoints::mapping_interval`], and `ForwardedPort` shows the port.
//! A failure removes `ForwardedPort`, and the first of a series sets
//! `LastError` `port-forwarding`. When the port is no longer wanted, the
//! loop stops and `ForwardedPort` goes.
//!
//! [`AgentEndpoints::nat_pmp`]: crate::AgentEndpoints::nat_pmp
//! [`AgentEndpoints::mapping_interval`]: crate::AgentEndpoints::mapping_interval

use std::sync::Arc;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use velia_agent::request_tcp_mapping;
use velia_dbus::last_error;

use crate::Daemon;
use crate::connection;

/// A NAT-PMP request is sent again twice when no reply comes, as Proton.
const MAPPING_RETRIES: u32 = 2;

/// Maps a port while `wanted`, and shows it in `ForwardedPort`, until
/// `stop`.
pub(super) async fn run(
    daemon: Arc<Daemon>,
    epoch: u64,
    mut wanted: watch::Receiver<bool>,
    stop: CancellationToken,
) {
    // A NAT-PMP request dropped half-way is harmless: it is a datagram.
    tokio::select! {
        () = forward(&daemon, epoch, &mut wanted) => {}
        () = stop.cancelled() => {}
    }
}

async fn forward(daemon: &Daemon, epoch: u64, wanted: &mut watch::Receiver<bool>) {
    let endpoints = &daemon.config.agent;
    loop {
        if wanted.wait_for(|on| *on).await.is_err() {
            return;
        }
        tracing::info!("port forwarding starts");
        let mut failing = false;
        loop {
            let mapped = tokio::select! {
                mapped = request_tcp_mapping(
                    endpoints.nat_pmp,
                    endpoints.interface.as_deref(),
                    endpoints.connect_timeout,
                    MAPPING_RETRIES,
                ) => mapped,
                off = wanted.wait_for(|on| !*on) => {
                    if off.is_err() {
                        return;
                    }
                    break;
                }
            };
            let shown = match mapped {
                Ok(mapping) => {
                    failing = false;
                    connection::show_agent(daemon, epoch, |details, _| {
                        details.forwarded_port = Some(mapping.port);
                    })
                    .await
                }
                Err(e) => {
                    let first = !failing;
                    failing = true;
                    if first {
                        tracing::warn!("port forwarding failed: {e}");
                    } else {
                        tracing::info!("port forwarding failed again: {e}");
                    }
                    connection::show_agent(daemon, epoch, |details, error| {
                        details.forwarded_port = None;
                        if first {
                            *error = (
                                last_error::PORT_FORWARDING.to_string(),
                                format!("port forwarding failed: {e}"),
                            );
                        }
                    })
                    .await
                }
            };
            if !shown {
                return;
            }
            tokio::select! {
                () = tokio::time::sleep(endpoints.mapping_interval) => {}
                off = wanted.wait_for(|on| !*on) => {
                    if off.is_err() {
                        return;
                    }
                    break;
                }
            }
        }
        tracing::info!("port forwarding stops");
        let cleared = connection::show_agent(daemon, epoch, |details, _| {
            details.forwarded_port = None;
        })
        .await;
        if !cleared {
            return;
        }
    }
}
