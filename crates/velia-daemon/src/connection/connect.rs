use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::OwnedMutexGuard;
use tokio_util::sync::CancellationToken;
use velia_api::keys::VpnKeys;
use velia_api::{Verdict, classify};
use velia_core::settings::Protocol;
use velia_dbus::{DaemonError, agent_state, keys, last_error};
use velia_net::{NetError, TUNNEL_INTERFACE, TunnelHandle};
use zbus::OwnedVariant;

use super::follow::follow;
use super::plan::{ConnectRequest, NO_PLUGIN, Plan, connect_request, plan, resolve_default};
use super::take_over::{ask_again_later, wait_for_take_over};
use super::{
    CONNECT_WAIT, Failure, Live, Phase, found_session, is_stealth, listed, set_last_error, sweep,
    transition,
};
use crate::Daemon;
use crate::certificate::{Cached, certificate};
use crate::launch::open_in_background;
use crate::protocol::{Transport, is_probed, tunnel_profile};
use crate::session::run_to_end;
use crate::state::ConnectionDetails;

/// The target `{Default: true}`: where the setting `DefaultConnection`
/// says. The tray, the open Wi-Fi notice and the automatic connections use
/// it, so that they go through `Connect` as any client does.
pub(crate) fn default_target() -> HashMap<String, OwnedVariant> {
    HashMap::from([(
        keys::DEFAULT.to_string(),
        OwnedVariant::try_from(zbus::Variant::from(true)).expect("a boolean is a variant"),
    )])
}

/// `Connect`. Session, phase and target are checked and the server chosen
/// before the reply; the connection then goes on in the background. With
/// `Switch` from `Connected` or `Reconnecting`, a reconnection to the new
/// target (see [`switch`]).
pub(crate) async fn connect(
    daemon: Arc<Daemon>,
    mut target: HashMap<String, OwnedVariant>,
) -> Result<String, DaemonError> {
    let switch_wanted = target
        .remove(keys::SWITCH)
        .map(|value| crate::variant::flag(keys::SWITCH, &value))
        .transpose()
        .map_err(|why| DaemonError::InvalidArguments(format!("target: {why}")))?
        .unwrap_or(false);
    let target = resolve_default(&daemon, target).await?;
    let request = connect_request(target)?;
    if switch_wanted && switching(&daemon) {
        return run_to_end(async move { switch(&daemon, request).await }).await;
    }
    run_to_end(async move {
        if daemon.vpn_keys().is_none() {
            return Err(not_logged_in());
        }
        wait_for_take_over(&daemon).await?;
        refusal(&daemon.connection.core().phase)?;
        let view = daemon.catalog(CONNECT_WAIT).await?;
        let settings = Arc::clone(&daemon.settings().borrow());
        let plan = plan(&view, &request, settings, None)?;
        // Stealth needs Proton's plugin, looked for again now.
        if plan.protocol == Protocol::Stealth && !daemon.stealth_available().await {
            return Err(DaemonError::NotSupported(NO_PLUGIN.into()));
        }

        let cancel = CancellationToken::new();
        let (epoch, session, keys, ops) = transition(&daemon, |core, state| {
            refusal(&core.phase)?;
            // The session may have ended while the list was awaited.
            let (session, keys) = daemon.session.ready().ok_or_else(not_logged_in)?;
            let ops = Arc::clone(&daemon.connection.ops)
                .try_lock_owned()
                .map_err(|_| DaemonError::InvalidState("the tunnel is busy: try again".into()))?;
            core.epoch += 1;
            daemon.connection.enter(
                core,
                Phase::Connecting {
                    cancel: cancel.clone(),
                },
            );
            state.last_error = (String::new(), String::new());
            Ok::<_, DaemonError>((core.epoch, session, keys, ops))
        })
        .await?;
        tracing::info!(
            "connecting to {} with {}",
            plan.peer.server,
            plan.protocol.as_str()
        );
        let server = plan.peer.server.clone();
        tokio::spawn(connect_steps(
            Arc::clone(&daemon),
            epoch,
            session,
            keys,
            plan,
            cancel,
            ops,
        ));
        Ok(server)
    })
    .await
}

/// A tunnel is up, or a reconnection runs: what `Switch` changes.
fn switching(daemon: &Daemon) -> bool {
    matches!(
        daemon.connection.core().phase,
        Phase::Connected(_) | Phase::Reconnecting(_)
    )
}

/// `Connect` with `Switch` from `Connected` or `Reconnecting`: the path of
/// `ChangeServer` (`Daemon::reconnect_to`). The server is chosen for
/// `request` before the reply, as by `Connect`; the reconnection's first
/// attempt goes to it, and every later attempt asks for `request`. There is
/// no teardown in between: the protection stays engaged, and the attempt
/// gives `velia-helper` the new server before its `up` (`establish`).
/// Returns once `ConnectionState` is `reconnecting`.
async fn switch(daemon: &Arc<Daemon>, request: ConnectRequest) -> Result<String, DaemonError> {
    if daemon.vpn_keys().is_none() {
        return Err(not_logged_in());
    }
    let view = daemon.catalog(CONNECT_WAIT).await?;
    let settings = Arc::clone(&daemon.settings().borrow());
    let chosen = plan(&view, &request, settings, None)?;
    if chosen.protocol == Protocol::Stealth && !daemon.stealth_available().await {
        return Err(DaemonError::NotSupported(NO_PLUGIN.into()));
    }
    let server = chosen.peer.server;
    tracing::info!("switching to {server}");
    // Whether the first attempt brings it up is not needed here.
    let _first = daemon
        .reconnect_to(request, Some(server.clone()), "switch")
        .await?;
    Ok(server)
}

fn not_logged_in() -> DaemonError {
    DaemonError::InvalidState("not logged in".into())
}

/// Why `Connect` cannot start in `phase`, if it cannot.
fn refusal(phase: &Phase) -> Result<(), DaemonError> {
    let why = match phase {
        Phase::Disconnected => return Ok(()),
        Phase::TakingOver => "still looking for a running tunnel: try again",
        Phase::Connecting { .. } => "a connection is in progress",
        Phase::Connected(_) => "already connected: disconnect first",
        Phase::Disconnecting { .. } => "a disconnection is in progress",
        Phase::Reconnecting(_) => "reconnecting: disconnect first, or call Reconnect",
    };
    Err(DaemonError::InvalidState(why.into()))
}

/// What one transport gave.
enum Attempt {
    /// The tunnel is up and, when it was probed, carries traffic.
    Up(TunnelHandle),
    /// NetworkManager did not bring it up.
    Failed(NetError),
    /// It carried no traffic, and was taken down with `down`.
    NoTraffic {
        handle: TunnelHandle,
        down: Result<(), NetError>,
    },
    /// A Disconnect came while it was probed: the teardown takes it down.
    Cancelled(TunnelHandle),
    /// velia-helper did not take its interface index: it
    /// would carry nothing, and was taken down with `down`.
    Refused {
        handle: TunnelHandle,
        down: Result<(), NetError>,
        failure: Failure,
    },
}

/// What every transport of a connection uses.
struct Steps<'a> {
    daemon: &'a Daemon,
    plan: &'a Plan,
    keys: &'a VpnKeys,
    certificate_expires: u64,
    cancel: &'a CancellationToken,
}

impl Steps<'_> {
    /// Brings up a tunnel of `transport` and, when the protocol wants it,
    /// probes it; a tunnel that carries no traffic goes down at once.
    async fn bring_up(&self, transport: Transport) -> Attempt {
        let tunnel = &self.daemon.connection.tunnel;
        let profile = tunnel_profile(
            &self.plan.peer,
            transport,
            self.keys.x25519_private().to_base64(),
            &self.daemon.config.login_name,
            self.certificate_expires,
        );
        let up = tunnel.up(&profile).await;
        drop(profile);
        let handle = match up {
            Ok(handle) => handle,
            Err(e) => return Attempt::Failed(e),
        };
        // Before the probe, which needs the tunnel to pass. A
        // tunnel whose index the service did not take carries nothing.
        if let Err(failure) = crate::protection::tunnel_up(self.daemon, &handle).await {
            let down = tunnel.down(&handle).await;
            return Attempt::Refused {
                handle,
                down,
                failure,
            };
        }
        if !is_probed(self.plan.protocol, transport) {
            return Attempt::Up(handle);
        }
        if self.cancel.is_cancelled() {
            return Attempt::Cancelled(handle);
        }
        let passes = tokio::select! {
            passes = self.daemon.probe.passes_traffic() => passes,
            () = self.cancel.cancelled() => return Attempt::Cancelled(handle),
        };
        if passes {
            return Attempt::Up(handle);
        }
        let server = &self.plan.peer.server;
        match transport {
            // Only Smart probes WireGuard.
            Transport::WireGuard => {
                tracing::warn!("smart probe failed: WireGuard to {server} carries no traffic");
            }
            Transport::Stealth => {
                tracing::warn!("the Stealth tunnel to {server} carries no traffic");
            }
        }
        let down = tunnel.down(&handle).await;
        Attempt::NoTraffic { handle, down }
    }
}

/// How the steps of a connection, or of an attempt of a reconnection,
/// ended, for the caller to finish.
pub(super) enum Ended {
    /// `Connected`, or not: a teardown cancelled it, and finishes it.
    Done(bool),
    /// It failed with this `LastError`; another try may work. `ops` is
    /// still held.
    Failed(Failure, OwnedMutexGuard<()>),
    /// The session expired, and `LastError` says so already.
    SessionExpired(OwnedMutexGuard<()>),
    /// Proton refuses this client: the API error.
    Rejected(String, OwnedMutexGuard<()>),
    /// No try can work as things are set, with this `LastError`: the kill
    /// switch blocks the API and alternative routing is off.
    Stopped(Failure, OwnedMutexGuard<()>),
}

/// The background part of a connection: NetworkManager when the daemon is
/// unsure, the certificate, then the tunnel, with the `keys` of the session
/// of epoch `session`. Smart tries WireGuard, then Stealth. Holds
/// `ops` until it has left `Connecting`, or, once cancelled, until it has
/// handed the tunnel it brought up to the teardown.
async fn connect_steps(
    daemon: Arc<Daemon>,
    epoch: u64,
    session: u64,
    keys: Arc<VpnKeys>,
    plan: Plan,
    cancel: CancellationToken,
    ops: OwnedMutexGuard<()>,
) {
    if cancel.is_cancelled() {
        return;
    }
    // Engaged from `Connect`, before anything else of the connection.
    if let Err(failure) =
        crate::protection::engage_peer(&daemon, &plan.peer, plan.protocol, &plan.setup).await
    {
        return finish(&daemon, epoch, Ended::Failed(failure, ops)).await;
    }
    let unsure = daemon.connection.core().unsure;
    let ops = if unsure {
        match ask_first(&daemon, epoch, &plan.request, &cancel, ops).await {
            Asked::Nothing(ops) => ops,
            Asked::Ended(ended) => return finish(&daemon, epoch, ended).await,
        }
    } else {
        ops
    };
    if cancel.is_cancelled() {
        return;
    }
    let ended = establish(&daemon, epoch, session, keys, plan, &cancel, ops).await;
    finish(&daemon, epoch, ended).await;
}

/// The end of a `Connect` that did not reach `Connected`.
async fn finish(daemon: &Daemon, epoch: u64, ended: Ended) {
    let (ops, failure) = match ended {
        Ended::Done(_) => return,
        Ended::Failed(failure, ops) => (ops, Some(failure)),
        Ended::SessionExpired(ops) => (ops, None),
        Ended::Rejected(error, ops) => (
            ops,
            Some((
                last_error::CERTIFICATE,
                format!("cannot get the VPN certificate: {error}"),
            )),
        ),
        Ended::Stopped(failure, ops) => (ops, Some(failure)),
    };
    connect_failed(daemon, epoch, ops, failure).await;
}

/// What asking NetworkManager first, while the daemon is unsure, decided.
pub(super) enum Asked {
    /// No Velia tunnel is left: the connection goes on.
    Nothing(OwnedMutexGuard<()>),
    /// The connection ended there.
    Ended(Ended),
}

/// While the daemon is unsure: asks NetworkManager for a Velia tunnel
/// before an `up`, so that a second one never comes up. One that carries
/// traffic becomes the connection's, kept for `request`; one that does not
/// is taken down first.
pub(super) async fn ask_first(
    daemon: &Arc<Daemon>,
    epoch: u64,
    request: &ConnectRequest,
    cancel: &CancellationToken,
    ops: OwnedMutexGuard<()>,
) -> Asked {
    let connection = &daemon.connection;
    match running(daemon, cancel).await {
        Running::Nothing => {
            // What a failed `down` of a Stealth tunnel left behind.
            sweep(connection).await;
            let mut core = connection.core();
            core.dead = None;
            connection.set_unsure(&mut core, false);
            Asked::Nothing(ops)
        }
        Running::Unknown(handle) => {
            let connected = found_running(daemon, epoch, handle, request.clone(), ops).await;
            Asked::Ended(Ended::Done(connected))
        }
        Running::Failed(failure) => {
            tracing::warn!("{}", failure.1);
            Asked::Ended(Ended::Failed(failure, ops))
        }
        Running::Cancelled => Asked::Ended(Ended::Done(false)),
    }
}

/// The certificate, then the tunnel, with the `keys` of the session of
/// epoch `session`, for the connection of `epoch`, `Connecting` or
/// `Reconnecting`. Smart tries WireGuard, then Stealth, except in a
/// reconnection while the network is down. Holds `ops` until it has left
/// its phase, or hands it back with a failure.
pub(super) async fn establish(
    daemon: &Arc<Daemon>,
    epoch: u64,
    session: u64,
    keys: Arc<VpnKeys>,
    mut plan: Plan,
    cancel: &CancellationToken,
    ops: OwnedMutexGuard<()>,
) -> Ended {
    let connection = &daemon.connection;
    // The server goes in before anything is brought up: for a `Connect`
    // this is the policy of `connect_steps` again, which changes nothing;
    // for an attempt of a reconnection, the new server replaces the old.
    if let Err(failure) =
        crate::protection::engage_peer(daemon, &plan.peer, plan.protocol, &plan.setup).await
    {
        return Ended::Failed(failure, ops);
    }
    if cancel.is_cancelled() {
        return Ended::Done(false);
    }
    let certificate = match certificate(daemon, &keys, plan.features).await {
        Ok(certificate) => certificate,
        Err(velia_api::Error::SessionExpired) => {
            daemon.session_expired().await;
            return Ended::SessionExpired(ops);
        }
        Err(e @ velia_api::Error::KillSwitchBlocked)
            if !daemon.settings().borrow().alternative_routing =>
        {
            // As set, no certificate can come: never retried (ruling on
            // the kill switch with alternative routing off). With the
            // setting on, the refusal is passing (the API client follows
            // the setting a moment later): an ordinary failure below,
            // tried again within the usual limits.
            tracing::warn!("cannot get the VPN certificate: {e}");
            return Ended::Stopped((last_error::API, e.to_string()), ops);
        }
        Err(e) => {
            tracing::warn!("cannot get the VPN certificate: {e}");
            if let Verdict::Rejected { .. } = classify(&e) {
                return Ended::Rejected(e.to_string(), ops);
            }
            let failure = (
                last_error::CERTIFICATE,
                format!("cannot get the VPN certificate: {e}"),
            );
            return Ended::Failed(failure, ops);
        }
    };
    if cancel.is_cancelled() {
        return Ended::Done(false);
    }

    let steps = Steps {
        daemon,
        plan: &plan,
        keys: &keys,
        certificate_expires: u64::try_from(certificate.certificate.expiration_time)
            .unwrap_or_default(),
        cancel,
    };
    remove_stray_device(daemon, epoch, cancel).await;
    if cancel.is_cancelled() {
        return Ended::Done(false);
    }
    let first = Transport::first(plan.protocol);
    let (transport, outcome) = match steps.bring_up(first).await {
        Attempt::NoTraffic { handle, down } if plan.protocol == Protocol::Smart => {
            if down.is_err() {
                // Never a second tunnel beside one NetworkManager may run.
                (first, Attempt::NoTraffic { handle, down })
            } else if cancel.is_cancelled() {
                return Ended::Done(false);
            } else if reconnecting(daemon, epoch) && !daemon.network_is_up() {
                // The network, not WireGuard, may be what is missing: the
                // attempt fails and waits, without Stealth.
                let failure = (
                    last_error::NETWORK,
                    "WireGuard carries no traffic while the network is down: Stealth is not \
                     tried"
                        .to_string(),
                );
                return Ended::Failed(failure, ops);
            } else if !daemon.stealth_available().await {
                return Ended::Failed(no_traffic_failure(first, None), ops);
            } else if cancel.is_cancelled() {
                return Ended::Done(false);
            } else {
                tracing::info!("stealth attempt to {}", plan.peer.server);
                (Transport::Stealth, steps.bring_up(Transport::Stealth).await)
            }
        }
        outcome => (first, outcome),
    };
    drop(keys);

    match outcome {
        // A cancelled connection hands its tunnel to the teardown there.
        Attempt::Up(handle) | Attempt::Cancelled(handle) => {
            let connect_and_go = plan.connect_and_go.take();
            let live = brought_up(daemon, plan, handle, transport, certificate, session);
            let connected = enter_connected(daemon, epoch, live, ops, None).await;
            if connected && let Some(target) = connect_and_go {
                open_in_background(daemon, target);
            }
            Ended::Done(connected)
        }
        Attempt::Failed(e) => {
            tracing::warn!(
                "NetworkManager did not bring the {} tunnel up: {e}",
                transport.as_str()
            );
            if matches!(e, NetError::Timeout | NetError::DBus(_)) {
                // NetworkManager may bring it up all the same.
                {
                    let mut core = connection.core();
                    core.uncertain_up = Some(session);
                    connection.set_unsure(&mut core, true);
                }
                ask_again_later(daemon, epoch, plan.request.clone());
            }
            if transport == Transport::Stealth {
                // velia-net deletes the profile, unless that failed too.
                sweep(connection).await;
            }
            let failure = match transport {
                Transport::WireGuard => (
                    last_error::NETWORK_MANAGER,
                    format!("NetworkManager did not bring the tunnel up: {e}"),
                ),
                Transport::Stealth => (
                    last_error::STEALTH,
                    format!("Stealth did not bring the tunnel up: {e}"),
                ),
            };
            Ended::Failed(failure, ops)
        }
        Attempt::Refused {
            handle,
            down,
            failure,
        } => {
            if let Err(e) = &down {
                tracing::warn!("NetworkManager did not take down the refused tunnel: {e}");
                let mut core = connection.core();
                core.uncertain_up = Some(session);
                core.dead = Some(handle);
                connection.set_unsure(&mut core, true);
            }
            if transport == Transport::Stealth {
                sweep(connection).await;
            }
            Ended::Failed(failure, ops)
        }
        Attempt::NoTraffic { handle, down } => {
            let failure = no_traffic_failure(transport, down.as_ref().err());
            if let Err(e) = &down {
                tracing::warn!(
                    "NetworkManager did not take down the tunnel that carries no traffic: {e}"
                );
                {
                    // Taken down before the next `up`, never taken over.
                    let mut core = connection.core();
                    core.uncertain_up = Some(session);
                    core.dead = Some(handle);
                    connection.set_unsure(&mut core, true);
                }
                if transport == Transport::Stealth {
                    // What is left of its profile holds the private key.
                    sweep(connection).await;
                }
            }
            Ended::Failed(failure, ops)
        }
    }
}

/// The longest wait for the removal of a stray `velia0`.
const STRAY_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Before an `up`, while `ops` is held and no Velia tunnel is listed: a
/// `velia0` device that no connection uses goes. It is what a Stealth
/// plugin leaves when it outlives a crash of NetworkManager, and while it
/// is there every `up` fails. When it
/// cannot go, the `up` fails with NetworkManager's own error, as before.
///
/// At most [`STRAY_LIMIT`], and no longer than the connection of `epoch`:
/// its cancellation ends the wait. The calls are NetworkManager's queries
/// and its `Device.Delete`; one dropped midway changes nothing the next
/// attempt does not check again. A failure is a warning once per
/// connection or reconnection (`epoch`), then a debug line.
async fn remove_stray_device(daemon: &Daemon, epoch: u64, cancel: &CancellationToken) {
    let connection = &daemon.connection;
    let removal = tokio::time::timeout(STRAY_LIMIT, connection.tunnel.remove_stray_device());
    let outcome = tokio::select! {
        outcome = removal => outcome,
        () = cancel.cancelled() => return,
    };
    let why = match outcome {
        Ok(Ok(true)) => {
            tracing::warn!(
                "removed a network device velia0 that no connection used, as a VPN plugin \
                 leaves it after a crash of NetworkManager"
            );
            return;
        }
        Ok(Ok(false) | Err(NetError::NetworkManagerMissing)) => return,
        Ok(Err(e)) => e.to_string(),
        Err(_) => format!("no answer within {} s", STRAY_LIMIT.as_secs()),
    };
    let first = {
        let mut core = connection.core();
        let first = core.stray_warned != Some(epoch);
        core.stray_warned = Some(epoch);
        first
    };
    if first {
        tracing::warn!("cannot remove the unused network device velia0: {why}");
    } else {
        tracing::debug!("cannot remove the unused network device velia0: {why}");
    }
}

/// Whether the connection of `epoch` is an attempt of a reconnection.
fn reconnecting(daemon: &Daemon, epoch: u64) -> bool {
    let core = daemon.connection.core();
    core.epoch == epoch && matches!(core.phase, Phase::Reconnecting(_))
}

/// `LastError` of a tunnel of `transport` that carried no traffic, and
/// whose `down` failed with `down_error`, if it did. A WireGuard tunnel
/// taken down is Smart's, with no Stealth to try.
fn no_traffic_failure(transport: Transport, down_error: Option<&NetError>) -> Failure {
    match (transport, down_error) {
        (Transport::Stealth, None) => (
            last_error::STEALTH,
            "the Stealth tunnel carries no traffic: the server cannot be reached through it"
                .to_string(),
        ),
        (Transport::Stealth, Some(e)) => (
            last_error::STEALTH,
            format!(
                "the Stealth tunnel carries no traffic, and NetworkManager did not take it \
                 down: {e}"
            ),
        ),
        (Transport::WireGuard, None) => (
            last_error::VPN_BLOCKED,
            format!("WireGuard carries no traffic, and {NO_PLUGIN}"),
        ),
        (Transport::WireGuard, Some(e)) => (
            last_error::NETWORK_MANAGER,
            format!(
                "the WireGuard tunnel carries no traffic, and NetworkManager did not take it \
                 down: {e}"
            ),
        ),
    }
}

/// What NetworkManager runs while the daemon is unsure.
enum Running {
    /// No Velia tunnel: the connection goes on.
    Nothing,
    /// A Velia tunnel this daemon does not follow, which carries traffic:
    /// it is taken over.
    Unknown(TunnelHandle),
    /// NetworkManager cannot say, or keeps up a tunnel that carries no
    /// traffic.
    Failed(Failure),
    /// A teardown cancelled the connection during the probe.
    Cancelled,
}

/// How many Velia tunnels that carry no traffic one connection takes down
/// before it gives up.
const DEAD_TUNNELS: usize = 3;

/// Asks NetworkManager for a Velia tunnel. One the daemon does not know is
/// probed first: one that carries no traffic is dead, as is the one
/// a connection found to carry none, or a reconnection replaces: not to be
/// used. A dead tunnel is taken down now and never taken over, as
/// `Disconnect` takes down what it finds.
async fn running(daemon: &Daemon, cancel: &CancellationToken) -> Running {
    let connection = &daemon.connection;
    let cannot_ask = |e: NetError| {
        Running::Failed((
            last_error::NETWORK_MANAGER,
            format!("cannot ask NetworkManager whether a Velia tunnel runs: {e}"),
        ))
    };
    let mut handle = match listed(connection).await {
        Ok(None) => return Running::Nothing,
        Ok(Some(handle)) => handle,
        Err(e) => return cannot_ask(e),
    };
    for _ in 0..DEAD_TUNNELS {
        let server = handle.server_name().to_string();
        if connection.core().is_dead(&handle) {
            tracing::warn!(
                "the tunnel to {server}, which is not to be used, is still up: it is taken down"
            );
        } else {
            let passes = tokio::select! {
                passes = daemon.probe.passes_traffic() => passes,
                () = cancel.cancelled() => return Running::Cancelled,
            };
            if passes {
                return Running::Unknown(handle);
            }
            tracing::warn!(
                "a Velia tunnel to {server} runs and carries no traffic: it is taken down"
            );
            connection.core().dead = Some(handle.clone());
        }
        let down = connection.tunnel.down(&handle).await;
        if let Err(e) = down {
            if is_stealth(&handle) {
                sweep(connection).await;
            }
            return Running::Failed((
                last_error::NETWORK_MANAGER,
                format!(
                    "NetworkManager did not take down the tunnel to {server}, which is not \
                     to be used: {e}"
                ),
            ));
        }
        handle = match listed(connection).await {
            Ok(None) => return Running::Nothing,
            Ok(Some(next)) if connection.core().is_dead(&next) => {
                return Running::Failed((
                    last_error::NETWORK_MANAGER,
                    format!(
                        "NetworkManager still lists the tunnel to {server}, which is not to \
                         be used"
                    ),
                ));
            }
            Ok(Some(next)) => next,
            Err(e) => return cannot_ask(e),
        };
    }
    Running::Failed((
        last_error::NETWORK_MANAGER,
        "NetworkManager keeps listing Velia tunnels that carry no traffic".to_string(),
    ))
}

/// The tunnel of `transport` that this daemon brought up for `plan`.
fn brought_up(
    daemon: &Daemon,
    plan: Plan,
    handle: TunnelHandle,
    transport: Transport,
    certificate: Cached,
    session: u64,
) -> Live {
    let mut details = ConnectionDetails {
        server: plan.peer.server,
        country: Some(plan.country),
        entry_ip: Some(plan.peer.entry_ip.to_string()),
        interface: handle
            .interface
            .clone()
            .unwrap_or_else(|| TUNNEL_INTERFACE.to_string()),
        protocol: transport.as_str().to_string(),
        since: u64::try_from(daemon.now()).ok(),
        certificate_expires: u64::try_from(certificate.certificate.expiration_time).ok(),
        smart: Some(plan.protocol == Protocol::Smart),
        profile: plan.profile,
        agent_state: Some(agent_state::CONNECTING),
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
    plan.facts.show(&mut details);
    Live {
        handle,
        details,
        stop: CancellationToken::new(),
        certificate: Some(certificate),
        session: Some(session),
        setup: plan.setup,
        node: Some(plan.node),
        agent: None,
        agent_refusals: 0,
        request: Some(plan.request),
        changed_unknown: Vec::new(),
    }
}

/// The end of a connection, or of an attempt of a reconnection, that has a
/// tunnel: `Connected`, unless a teardown cancelled it, which then takes the
/// tunnel down. Whether it is `Connected`.
pub(super) async fn enter_connected(
    daemon: &Arc<Daemon>,
    epoch: u64,
    live: Live,
    ops: OwnedMutexGuard<()>,
    failure: Option<Failure>,
) -> bool {
    let mut live = live;
    let recent = live
        .request
        .as_mut()
        .and_then(|request| request.recent.take());
    let watch = live.watch();
    let mut live = Some(live);
    let mut ops = Some(ops);
    let connected = transition(daemon, |core, state| {
        let in_progress = matches!(
            core.phase,
            Phase::Connecting { .. } | Phase::Reconnecting(_)
        );
        if core.epoch != epoch || !in_progress {
            return false;
        }
        core.unsure = false;
        core.dead = None;
        let live = Box::new(live.take().expect("taken once"));
        daemon.connection.enter(core, Phase::Connected(live));
        set_last_error(state, failure);
        drop(ops.take());
        true
    })
    .await;
    if connected {
        tracing::info!("connected to {}", watch.server);
        if let Some(target) = recent {
            crate::recents::record(daemon, target);
        }
        follow(daemon, epoch, watch);
    } else {
        // `ops` goes once the tunnel is handed over.
        let mut core = daemon.connection.core();
        if let Some(session) = live.as_ref().and_then(|live| live.session) {
            core.uncertain_up = Some(session);
        }
        core.leftover = live.take();
    }
    connected
}

/// Before `up`, NetworkManager listed a Velia tunnel the daemon did not
/// know, which carries traffic: it becomes the connection, kept for
/// `request`, so that no second one comes up. Whether it is `Connected`.
async fn found_running(
    daemon: &Arc<Daemon>,
    epoch: u64,
    handle: TunnelHandle,
    request: ConnectRequest,
    ops: OwnedMutexGuard<()>,
) -> bool {
    let server = handle.server_name().to_string();
    tracing::warn!("a Velia tunnel to {server} runs already: it is taken over");
    let failure = (
        last_error::NETWORK_MANAGER,
        format!("a Velia tunnel to {server} was running already: disconnect to choose another"),
    );
    let session = found_session(daemon, &daemon.connection.core());
    let live = Live {
        request: Some(request),
        ..Live::taken_over(handle.clone(), session)
    };
    let connected = enter_connected(daemon, epoch, live, ops, Some(failure)).await;
    if connected && let Err(failure) = crate::protection::adopt(daemon, &handle).await {
        // The index was not taken: lost, reconnected.
        super::reconnect::lost(daemon, epoch, "index", failure).await;
    }
    connected
}

/// A connection that failed goes back to `Disconnected` with `failure`,
/// unless a Disconnect cancelled it: then the Disconnect finishes it.
async fn connect_failed(
    daemon: &Daemon,
    epoch: u64,
    ops: OwnedMutexGuard<()>,
    failure: Option<Failure>,
) {
    let mut ops = Some(ops);
    let failed = transition(daemon, |core, state| {
        if core.epoch != epoch || !matches!(core.phase, Phase::Connecting { .. }) {
            return false;
        }
        daemon.connection.enter(core, Phase::Disconnected);
        set_last_error(state, failure);
        drop(ops.take());
        true
    })
    .await;
    if failed {
        // An end without reconnection: nothing was brought up.
        crate::protection::release(daemon).await;
        daemon.refresh_location_if_stale().await;
    }
}
