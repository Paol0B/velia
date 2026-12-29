//! The tunnel, WireGuard or Stealth: `Connect` and `Disconnect`, the
//! take-over of a running tunnel at start, the renewal and the end of the
//! certificate, and the reconnection after a loss of the tunnel, a failed
//! health check or `Reconnect` (see `reconnect`). `crate::protocol` says
//! which transports a connection tries and when a tunnel counts as up.
//!
//! # Phases
//!
//! `Disconnected`, `Connecting` (a `Connect`), `Connected`, `Disconnecting`
//! (a teardown), `TakingOver` (the start) and `Reconnecting`: the daemon
//! tries again by itself, with waits that grow, until a tunnel is up or a
//! stop condition ends it `Disconnected`. A tunnel taken over is probed
//! before it is `Connected`: never `Connected` without traffic.
//!
//! # NetworkManager has the last word
//!
//! A tunnel counts as gone only once NetworkManager no longer lists a Velia
//! tunnel. After every teardown, whether `down` worked or not, the daemon
//! asks it again (`find_existing`, filtered once more with
//! `is_velia_connection`). A Velia tunnel still listed makes the phase
//! `Connected` again, with `LastError` `network-manager`. When NetworkManager
//! does not answer, or is gone while a tunnel may run, the daemon is
//! *unsure*: it reads no location, asks again before the next `up`, so that a
//! second tunnel never comes up, and asks again on `Disconnect` and `Logout`,
//! which take down a Velia tunnel it lists.
//!
//! A tunnel that a connection found to carry no traffic, and could not take
//! down, is *dead* (`Core::dead`): it is never `Connected`. While it
//! may still be up the daemon stays unsure, and the next `Connect`,
//! `Disconnect` or `Logout` takes it down first. A reconnection makes the
//! tunnel it replaces dead, and the daemon unsure: its attempt takes that
//! tunnel down before it brings up another.
//!
//! # Concurrency
//!
//! `Connection::core` holds the phase of the tunnel. Every change of the
//! phase happens under it inside [`StateHandle::update`], together with the
//! properties that show it, so a phase and its signal never part. Every
//! connection, teardown, settled teardown or take-over, reconnection and
//! end of a reconnection changes the epoch; work that started under one
//! epoch and finds another one changes nothing. A connection keeps its
//! epoch into `Connected`, and so does a reconnection: its attempts share
//! it, one at a time, and the tunnel one brings up is `Connected` with it.
//!
//! `Connection::ops` is held by whatever talks to NetworkManager about the
//! tunnel: the take-over at start, with its sweep of leftover profiles, a
//! connection from its start to its end, every transport Smart tries
//! included, an attempt of a reconnection, and a teardown until it is
//! settled. Each of them lets it go in the same step that leaves its phase
//! or, for an attempt, that ends it, so it is free whenever the phase is
//! `Disconnected` or `Connected`, and while a reconnection waits. A new
//! connection takes it at once; a teardown waits on it for the connection
//! or the attempt it cancelled, and then takes down the tunnel that one
//! left behind. The health check only reads: it never takes it.
//!
//! Nothing here cancels a request to the API or to NetworkManager once sent.
//! A connection checks its `CancellationToken` between its steps; only the
//! probe of a tunnel, which is neither, stops at once.
//!
//! Lock order: `ops`, which is never taken under a lock, then the state
//! lock of the `StateHandle`, then `core`, then the session's own lock
//! (through [`Daemon::vpn_keys`]).
//!
//! # The certificate
//!
//! A tunnel's certificate is renewed while the tunnel runs: at most one try
//! at a time, and the end of the certificate waits for the try in flight
//! before it takes the tunnel down. See `renewal`.
//!
//! # The local agent
//!
//! Each tunnel in `Connected` has an agent task (see `crate::agent`), which
//! shows the agent in the tunnel's details through [`show_agent`], and takes
//! the tunnel down only through [`refused_by_agent`].
//!
//! [`StateHandle::update`]: crate::StateHandle::update

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use velia_api::vpn::VpnCertificate;
use velia_core::settings::{Overrides, Settings, effective};
use velia_dbus::{DaemonError, agent_state, connection_state};
use velia_net::{
    BoxFuture, NetError, PROTUN_SERVICE, TUNNEL_INTERFACE, Tunnel, TunnelHandle, TunnelProfile,
    is_velia_connection,
};

use crate::Daemon;
use crate::agent::{self, Node, StatsReply};
use crate::certificate::Cached;
use crate::features::Setup;
use crate::state::{ConnectionDetails, DaemonState};
use teardown::{Cause, teardown};

mod attempt;
mod connect;
mod follow;
mod plan;
mod reconnect;
mod renewal;
mod take_over;
mod teardown;

pub(crate) use connect::{connect, default_target};
pub(crate) use plan::{ConnectRequest, connect_request};
pub(crate) use reconnect::{lost, reconnect_command, reconnect_to, resume, try_now};
pub(crate) use renewal::renew_now;
pub(crate) use take_over::{start, wait_for_take_over};
pub(crate) use teardown::{disconnect, disconnect_command};

/// How long `Connect` waits for the take-over at start, then for the server
/// list.
const CONNECT_WAIT: Duration = Duration::from_secs(30);
/// The take-over at start asks NetworkManager this many times, waiting
/// 0.5 s, then twice as long each time, before it gives up.
const TAKE_OVER_TRIES: u32 = 5;
const TAKE_OVER_RETRY_FIRST: Duration = Duration::from_millis(500);
/// A tunnel that cannot be followed is followed again after 1 s, doubled up
/// to 1 min.
const FOLLOW_RETRY_FIRST: Duration = Duration::from_secs(1);
const FOLLOW_RETRY_LAST: Duration = Duration::from_secs(60);

/// A value of `LastError`: a code of `velia_dbus::last_error` and a message.
pub(crate) type Failure = (&'static str, String);

/// The phase without its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    TakingOver,
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    Reconnecting,
}

/// What tasks wait on, without the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mark {
    kind: Kind,
    epoch: u64,
    unsure: bool,
}

enum Phase {
    /// The start looks for a Velia tunnel that NetworkManager runs.
    TakingOver,
    Disconnected,
    /// A connection runs. Cancelling the token stops it between its steps.
    Connecting {
        cancel: CancellationToken,
    },
    Connected(Box<Live>),
    /// A teardown runs. The tunnel stays shown until it is settled.
    Disconnecting {
        details: Option<Box<ConnectionDetails>>,
    },
    /// A reconnection: an attempt in flight, or a wait for the next one.
    Reconnecting(Box<Reconnection>),
}

/// The state of a reconnection: see `reconnect`.
struct Reconnection {
    /// What every attempt asks for.
    request: ConnectRequest,
    /// The server of the next attempt, chosen already; then `request`
    /// chooses.
    chosen: Option<String>,
    /// Why the reconnection began, for the log.
    reason: &'static str,
    /// The attempts that failed so far.
    attempt: u32,
    /// When the next attempt starts, Unix time in seconds; while one is in
    /// flight, when it started.
    next_at: i64,
    /// Ends the reconnection: a teardown cancels it.
    cancel: CancellationToken,
    /// Ends the current wait, a child of `cancel`.
    wake: CancellationToken,
    /// The attempt in flight is followed by another at once, from attempt
    /// 0: the network came back, or `Reconnect` asked for it.
    again: bool,
    /// Told whether the next attempt ends `Connected`.
    first: Option<oneshot::Sender<bool>>,
    /// The tunnel it replaces, as `Connection` shows it meanwhile.
    details: Box<ConnectionDetails>,
}

impl Phase {
    fn kind(&self) -> Kind {
        match self {
            Phase::TakingOver => Kind::TakingOver,
            Phase::Disconnected => Kind::Disconnected,
            Phase::Connecting { .. } => Kind::Connecting,
            Phase::Connected(_) => Kind::Connected,
            Phase::Disconnecting { .. } => Kind::Disconnecting,
            Phase::Reconnecting(_) => Kind::Reconnecting,
        }
    }
}

struct Live {
    handle: TunnelHandle,
    details: ConnectionDetails,
    /// Ends the tasks that follow this tunnel.
    stop: CancellationToken,
    /// The certificate of the tunnel; `None` for a tunnel taken over, until
    /// it is renewed.
    certificate: Option<Cached>,
    /// The epoch of the session whose key pair the tunnel uses: only its
    /// keys renew the certificate. `None` when no session can.
    session: Option<u64>,
    /// What the connection chose; nothing for a tunnel taken over.
    setup: Setup,
    /// The physical server of a tunnel this daemon brought up.
    node: Option<Node>,
    /// The agent task, for `NetShieldStats`, once it runs.
    agent: Option<mpsc::Sender<StatsReply>>,
    /// How many times the agent refused this tunnel and NetworkManager did
    /// not take it down: its next agent waits before it connects.
    agent_refusals: u32,
    /// What a reconnection asks for; nothing for a tunnel taken over, whose
    /// target is not known.
    request: Option<ConnectRequest>,
    /// For a tunnel taken over, whose settings are not known: the keys of
    /// the next connection changed since, in `pending`'s order.
    changed_unknown: Vec<&'static str>,
}

/// The session a Velia tunnel this daemon finds running may use: the one of
/// this daemon's last `up` that may have left a tunnel, else the session
/// restored at start, else none. Never a later login's, which has new keys
/// and did not bring that tunnel up.
fn found_session(daemon: &Daemon, core: &Core) -> Option<u64> {
    core.uncertain_up.or_else(|| daemon.session.restored())
}

impl Live {
    /// A tunnel this daemon did not bring up: only its server, its interface
    /// and the expiry of its certificate, which the connection keeps, are
    /// known. It uses the keys of `session`, if any: see [`found_session`].
    fn taken_over(handle: TunnelHandle, session: Option<u64>) -> Live {
        if handle.certificate_expires.is_none() {
            tracing::info!(
                "the tunnel to {} carries no certificate expiry",
                handle.server_name()
            );
        }
        let details = ConnectionDetails {
            server: handle.server_name().to_string(),
            country: None,
            entry_ip: None,
            interface: handle
                .interface
                .clone()
                .unwrap_or_else(|| TUNNEL_INTERFACE.to_string()),
            protocol: handle.protocol().to_string(),
            since: None,
            certificate_expires: handle.certificate_expires,
            smart: None,
            profile: None,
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
        Live {
            handle,
            details,
            stop: CancellationToken::new(),
            certificate: None,
            session,
            setup: Setup::default(),
            node: None,
            agent: None,
            agent_refusals: 0,
            request: None,
            changed_unknown: Vec::new(),
        }
    }

    /// What the tasks that follow it need.
    fn watch(&self) -> Watch {
        Watch {
            handle: self.handle.clone(),
            server: self.details.server.clone(),
            complete: self.details.country.is_none(),
            stop: self.stop.clone(),
            agent: agent::Tunnel {
                server: self.details.server.clone(),
                node: self.node.clone(),
                endpoint: self.handle.endpoint,
                session: self.session,
                setup: self.setup.clone(),
                refusals: self.agent_refusals,
                stop: self.stop.clone(),
            },
        }
    }
}

/// The part of a [`Live`] the tasks that follow it use.
struct Watch {
    handle: TunnelHandle,
    server: String,
    /// `Country` and `EntryIp` are still to be learnt.
    complete: bool,
    stop: CancellationToken,
    agent: agent::Tunnel,
}

struct Core {
    phase: Phase,
    epoch: u64,
    /// NetworkManager may hold a Velia tunnel the daemon does not know: no
    /// location is read, and the next connection asks NetworkManager first.
    unsure: bool,
    /// A tunnel that a cancelled connection brought up, for the teardown
    /// that cancelled it.
    leftover: Option<Live>,
    /// The session of this daemon's last `up` that may have left a tunnel
    /// behind: one that timed out or failed on D-Bus, or that a `Disconnect`
    /// cancelled.
    uncertain_up: Option<u64>,
    /// While unsure: the tunnel a connection found to carry no traffic and
    /// could not take down. Never taken over: the next connection takes it
    /// down first.
    dead: Option<TunnelHandle>,
    /// The renewal of the certificate in flight, and the end of the last.
    renewal: renewal::Attempts,
    /// `Ipv6Blocked` of `Connection`, as the last `Apply` of `velia-helper`
    /// says: shown in every phase with details (see `apply`).
    ipv6_blocked: Option<bool>,
    /// The epoch whose failure to remove a stray `velia0` was a warning
    /// already: once per connection or reconnection.
    stray_warned: Option<u64>,
}

pub(crate) struct Connection {
    tunnel: Arc<dyn Tunnel>,
    /// The daemon reached NetworkManager at its start: without it, no
    /// tunnel can run, and `NetworkManagerMissing` at the take-over means
    /// none does.
    network_manager: bool,
    /// Never held across an `.await`.
    core: Mutex<Core>,
    mark: watch::Sender<Mark>,
    /// See the module documentation.
    ops: Arc<tokio::sync::Mutex<()>>,
    /// The certificate of the tunnel in `Connected`.
    certificate_changes: watch::Sender<Option<Arc<VpnCertificate>>>,
}

impl Core {
    /// Whether `handle` is the tunnel known to carry no traffic.
    fn is_dead(&self, handle: &TunnelHandle) -> bool {
        self.dead.as_ref().is_some_and(|dead| {
            dead.active_connection == handle.active_connection
                && dead.connection_id == handle.connection_id
        })
    }
}

impl Connection {
    /// `tunnel` is NetworkManager's, if the daemon reached it.
    pub(crate) fn new(tunnel: Option<Arc<dyn Tunnel>>) -> Self {
        let network_manager = tunnel.is_some();
        let tunnel = tunnel.unwrap_or_else(|| Arc::new(UnavailableTunnel));
        Self {
            tunnel,
            network_manager,
            core: Mutex::new(Core {
                phase: Phase::Disconnected,
                epoch: 0,
                unsure: false,
                leftover: None,
                uncertain_up: None,
                dead: None,
                renewal: renewal::Attempts::default(),
                ipv6_blocked: None,
                stray_warned: None,
            }),
            mark: watch::Sender::new(Mark {
                kind: Kind::Disconnected,
                epoch: 0,
                unsure: false,
            }),
            ops: Arc::new(tokio::sync::Mutex::new(())),
            certificate_changes: watch::Sender::new(None),
        }
    }

    pub(crate) fn certificate_changes(&self) -> watch::Receiver<Option<Arc<VpnCertificate>>> {
        self.certificate_changes.subscribe()
    }

    /// What the profile of the tunnel in `Connected` replaces; nothing
    /// without one.
    pub(crate) fn overrides(&self) -> Overrides {
        match &self.core().phase {
            Phase::Connected(live) => live.setup.overrides.clone(),
            _ => Overrides::default(),
        }
    }

    /// What a reconnection keeps of the tunnel in `Connected`, and its
    /// server: the request of its connection, the fastest server for a
    /// tunnel taken over. `None` in any other phase.
    pub(crate) fn held(&self) -> Option<(ConnectRequest, String)> {
        match &self.core().phase {
            Phase::Connected(live) => Some((
                live.request.clone().unwrap_or_default(),
                live.details.server.clone(),
            )),
            _ => None,
        }
    }

    /// The tunnel in `Connected`: its epoch, its handle, and what ends its
    /// tasks.
    pub(crate) fn connected(&self) -> Option<(u64, TunnelHandle, CancellationToken)> {
        let core = self.core();
        match &core.phase {
            Phase::Connected(live) => Some((core.epoch, live.handle.clone(), live.stop.clone())),
            _ => None,
        }
    }

    /// The phase is `Connected`.
    pub(crate) fn is_connected(&self) -> bool {
        self.mark.borrow().kind == Kind::Connected
    }

    /// A tunnel is wanted: a connection, a tunnel up or a reconnection.
    pub(crate) fn tunnel_wanted(&self) -> bool {
        matches!(
            self.mark.borrow().kind,
            Kind::Connecting | Kind::Connected | Kind::Reconnecting
        )
    }

    /// The tunnel in `Connected`, if any.
    /// The interface index of the tunnel of `handle` now.
    pub(crate) async fn interface_index(
        &self,
        handle: &TunnelHandle,
    ) -> Result<Option<u32>, velia_net::NetError> {
        self.tunnel.interface_index(handle).await
    }

    pub(crate) fn connected_handle(&self) -> Option<TunnelHandle> {
        match &self.core().phase {
            Phase::Connected(live) => Some(live.handle.clone()),
            _ => None,
        }
    }

    /// Changes at every change of the phase.
    pub(crate) fn phase_changes(&self) -> watch::Receiver<Mark> {
        self.mark.subscribe()
    }

    /// No tunnel, none being looked for, made or taken down, and none that
    /// NetworkManager may hold unknown.
    pub(crate) fn is_disconnected(&self) -> bool {
        let mark = *self.mark.borrow();
        mark.kind == Kind::Disconnected && !mark.unsure
    }

    fn core(&self) -> MutexGuard<'_, Core> {
        lock(&self.core)
    }

    /// Sets the phase. The caller holds `core`, and changes the epoch first
    /// when it must.
    fn enter(&self, core: &mut Core, phase: Phase) {
        core.phase = phase;
        self.show(core);
    }

    fn set_unsure(&self, core: &mut Core, unsure: bool) {
        core.unsure = unsure;
        self.show(core);
    }

    fn show(&self, core: &Core) {
        let mark = Mark {
            kind: core.phase.kind(),
            epoch: core.epoch,
            unsure: core.unsure,
        };
        let changed = self.mark.send_if_modified(|current| {
            let changed = *current != mark;
            *current = mark;
            changed
        });
        if changed {
            self.publish_certificate(core);
        }
    }

    /// Shows the certificate of the tunnel in `Connected` in
    /// `certificate_changes`, if it is another one.
    fn publish_certificate(&self, core: &Core) {
        let current = match &core.phase {
            Phase::Connected(live) => live
                .certificate
                .as_ref()
                .map(|cached| Arc::clone(&cached.certificate)),
            _ => None,
        };
        self.certificate_changes.send_if_modified(|shown| {
            let same = match (shown.as_ref(), current.as_ref()) {
                (Some(shown), Some(current)) => Arc::ptr_eq(shown, current),
                (shown, current) => shown.is_none() && current.is_none(),
            };
            if !same {
                *shown = current;
            }
            !same
        });
    }
}

/// A poisoned lock still holds a whole value: every change under these locks
/// is a set of assignments without a panic in between.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `ConnectionState` and `Connection` of `core`. `Connection` is rebuilt
/// from the phase's details every time, with `Ipv6Blocked` of the core: a
/// field set only in `state.connection` is dropped here.
fn apply(state: &mut DaemonState, core: &Core) {
    let (shown, details) = match &core.phase {
        Phase::TakingOver | Phase::Disconnected => (connection_state::DISCONNECTED, None),
        Phase::Connecting { .. } => (connection_state::CONNECTING, None),
        Phase::Connected(live) => (connection_state::CONNECTED, Some(live.details.clone())),
        Phase::Disconnecting { details } => {
            (connection_state::DISCONNECTING, details.as_deref().cloned())
        }
        Phase::Reconnecting(reconnection) => (
            connection_state::RECONNECTING,
            Some(ConnectionDetails {
                next_attempt: Some(u64::try_from(reconnection.next_at).unwrap_or_default()),
                attempt: Some(reconnection.attempt),
                ..(*reconnection.details).clone()
            }),
        ),
    };
    state.connection_state = shown;
    state.connection = details.map(|details| ConnectionDetails {
        ipv6_blocked: core.ipv6_blocked,
        ..details
    });
    state.pending_settings = pending(core, &state.settings);
}

/// `PendingSettings` of the tunnel of `core` with `settings` saved: the keys
/// among `CustomDns`, `Ipv6` and `Protocol` (in the order of `SetSettings`'
/// `pending`) whose value in effect differs from the one the tunnel came up
/// with. Only a `Connected` tunnel has them: while connecting and
/// reconnecting an attempt uses the saved settings. A tunnel taken over has
/// no known settings: every key changed since is pending.
fn pending(core: &Core, settings: &Settings) -> Vec<&'static str> {
    let Phase::Connected(live) = &core.phase else {
        return Vec::new();
    };
    let (Some(at_start), Some(max_tier)) = (&live.setup.settings, live.setup.max_tier) else {
        return live.changed_unknown.clone();
    };
    let overrides = &live.setup.overrides;
    // A target or a profile that sets `Protocol` wins over the setting.
    let fixed_protocol = overrides.protocol.is_some()
        || live
            .request
            .as_ref()
            .is_some_and(|request| request.protocol.is_some());
    let then = effective(at_start, overrides, max_tier);
    let now = effective(settings, overrides, max_tier);
    let mut keys = Vec::new();
    if then.custom_dns != now.custom_dns {
        keys.push(velia_dbus::keys::CUSTOM_DNS);
    }
    if then.ipv6 != now.ipv6 {
        keys.push(velia_dbus::keys::IPV6);
    }
    if !fixed_protocol && at_start.protocol != settings.protocol {
        keys.push(velia_dbus::keys::PROTOCOL);
    }
    keys
}

/// `PendingSettings` with `settings` just saved over `before`, for the
/// update that shows them. A tunnel taken over first notes the keys of the
/// next connection that changed. Takes `core`: call it inside
/// `StateHandle::update`, as the lock order says.
pub(crate) fn pending_settings(
    daemon: &Daemon,
    before: &Settings,
    settings: &Settings,
) -> Vec<&'static str> {
    let mut core = daemon.connection.core();
    if let Phase::Connected(live) = &mut core.phase
        && live.setup.settings.is_none()
    {
        let fixed_protocol = live
            .request
            .as_ref()
            .is_some_and(|request| request.protocol.is_some());
        let changed = [
            (
                velia_dbus::keys::CUSTOM_DNS,
                before.custom_dns != settings.custom_dns,
            ),
            (velia_dbus::keys::IPV6, before.ipv6 != settings.ipv6),
            (
                velia_dbus::keys::PROTOCOL,
                !fixed_protocol && before.protocol != settings.protocol,
            ),
        ];
        let known = std::mem::take(&mut live.changed_unknown);
        live.changed_unknown = changed
            .into_iter()
            .filter(|(key, changed)| *changed || known.contains(key))
            .map(|(key, _)| key)
            .collect();
    }
    pending(&core, settings)
}

/// The details the phase shows, if it shows a tunnel.
fn shown_details(core: &mut Core) -> Option<&mut ConnectionDetails> {
    match &mut core.phase {
        Phase::Connected(live) => Some(&mut live.details),
        Phase::Disconnecting { details } => details.as_deref_mut(),
        Phase::Reconnecting(reconnection) => Some(&mut reconnection.details),
        Phase::TakingOver | Phase::Disconnected | Phase::Connecting { .. } => None,
    }
}

/// Shows in `Connection` the load of its server that `list` has, after a
/// refresh of the loads or of the list.
pub(crate) async fn show_load(daemon: &Daemon, list: &velia_core::ServerList) {
    transition(daemon, |core, _| {
        let Some(details) = shown_details(core) else {
            return;
        };
        if let Some(server) = list.servers.iter().find(|s| *s.name == details.server) {
            details.load = Some(u32::from(server.load));
        }
    })
    .await;
}

/// Runs `change` on `Ipv6Blocked` and the properties of the protection, in
/// one update with the phase.
pub(crate) async fn show_protection(
    daemon: &Daemon,
    change: impl FnOnce(&mut Option<bool>, &mut DaemonState),
) {
    transition(daemon, |core, state| change(&mut core.ipv6_blocked, state)).await;
}

/// Runs `change` on the phase, then shows the phase in the properties, in
/// one signal. `change` must not call back into the `StateHandle`.
async fn transition<T>(
    daemon: &Daemon,
    change: impl FnOnce(&mut Core, &mut DaemonState) -> T,
) -> T {
    let mut result = None;
    daemon
        .state
        .update(|state| {
            let mut core = daemon.connection.core();
            result = Some(change(&mut core, state));
            apply(state, &core);
        })
        .await;
    result.expect("StateHandle::update runs its closure")
}

/// The tunnel of `epoch`, while it is the one `Connected`.
fn live_of(core: &Core, epoch: u64) -> Option<&Live> {
    match &core.phase {
        Phase::Connected(live) if core.epoch == epoch => Some(live),
        _ => None,
    }
}

fn live_mut(core: &mut Core, epoch: u64) -> Option<&mut Live> {
    match &mut core.phase {
        Phase::Connected(live) if core.epoch == epoch => Some(live),
        _ => None,
    }
}

/// The start of the agent task of the tunnel of `epoch`: `AgentState`
/// `connecting`, neither `ForwardedPort` nor `NetShield`, and `requests` for
/// `NetShieldStats`. `false` once the tunnel is gone.
pub(crate) async fn agent_started(
    daemon: &Daemon,
    epoch: u64,
    requests: mpsc::Sender<StatsReply>,
) -> bool {
    transition(daemon, |core, _| {
        let Some(live) = live_mut(core, epoch) else {
            return false;
        };
        live.agent = Some(requests);
        live.details.agent_state = Some(agent_state::CONNECTING);
        live.details.forwarded_port = None;
        live.details.netshield = None;
        true
    })
    .await
}

/// Runs `change` on the details of the tunnel of `epoch` and on `LastError`,
/// then shows them in one signal. `false` once the tunnel is gone.
pub(crate) async fn show_agent(
    daemon: &Daemon,
    epoch: u64,
    change: impl FnOnce(&mut ConnectionDetails, &mut (String, String)),
) -> bool {
    transition(daemon, |core, state| {
        let Some(live) = live_mut(core, epoch) else {
            return false;
        };
        change(&mut live.details, &mut state.last_error);
        true
    })
    .await
}

/// The certificate of the tunnel of `epoch`; `None` once the tunnel is
/// gone.
pub(crate) fn tunnel_certificate(
    daemon: &Daemon,
    epoch: u64,
) -> Option<Option<Arc<VpnCertificate>>> {
    let core = daemon.connection.core();
    live_of(&core, epoch).map(|live| {
        live.certificate
            .as_ref()
            .map(|cached| Arc::clone(&cached.certificate))
    })
}

/// The agent refused the tunnel of `epoch`: it goes down with `failure`, in
/// a task of its own, as a teardown is never cut short.
pub(crate) fn refused_by_agent(daemon: &Arc<Daemon>, epoch: u64, failure: Failure) {
    let daemon = Arc::clone(daemon);
    tokio::spawn(async move {
        let _ = teardown(&daemon, Cause::Agent(epoch, failure)).await;
    });
}

/// Where `NetShieldStats` asks: the agent task of the tunnel, while
/// `AgentState` is `connected`.
pub(crate) fn agent_requests(daemon: &Daemon) -> Result<mpsc::Sender<StatsReply>, DaemonError> {
    let core = daemon.connection.core();
    match &core.phase {
        Phase::Connected(live) if live.details.agent_state == Some(agent_state::CONNECTED) => live
            .agent
            .clone()
            .ok_or_else(|| DaemonError::InvalidState("the local agent is not connected".into())),
        _ => Err(DaemonError::InvalidState(
            "the local agent is not connected".into(),
        )),
    }
}

fn set_last_error(state: &mut DaemonState, failure: Option<Failure>) {
    if let Some((code, message)) = failure {
        state.last_error = (code.to_string(), message);
    }
}

/// The Velia tunnel NetworkManager lists, filtered here again: only a Velia
/// tunnel is ever taken over or taken down. It is asked only when a tunnel is
/// known or may run, so a NetworkManager that went away is no answer: the
/// WireGuard device it made may still be there.
pub(crate) async fn listed(connection: &Connection) -> Result<Option<TunnelHandle>, NetError> {
    connection.tunnel.find_existing().await.map(velia_only)
}

/// Deletes the inactive Velia profiles NetworkManager holds, which hold the
/// private key: what a Stealth `up` cut short, as by a stop of the daemon,
/// or a failed Stealth `down` may leave behind. Called only while `ops` is
/// held, so that no `up` is in progress: the profile an `up` has just added
/// is inactive too.
async fn sweep(connection: &Connection) {
    match connection.tunnel.sweep().await {
        Ok(0) | Err(NetError::NetworkManagerMissing) => {}
        Ok(count) => tracing::info!("deleted {count} inactive Velia profiles from NetworkManager"),
        Err(e) => {
            tracing::warn!("cannot delete the inactive Velia profiles from NetworkManager: {e}");
        }
    }
}

/// A Stealth tunnel, whose in-memory profile holds the private key until it
/// is deleted.
fn is_stealth(handle: &TunnelHandle) -> bool {
    handle.vpn_service.as_deref() == Some(PROTUN_SERVICE)
}

fn velia_only(found: Option<TunnelHandle>) -> Option<TunnelHandle> {
    found.filter(|handle| {
        is_velia_connection(
            &handle.connection_id,
            &handle.conn_type,
            handle.interface.as_deref(),
            handle.vpn_service.as_deref(),
        )
    })
}

/// No NetworkManager: every operation fails with
/// [`NetError::NetworkManagerMissing`].
pub(crate) struct UnavailableTunnel;

impl Tunnel for UnavailableTunnel {
    fn up<'a>(
        &'a self,
        _profile: &'a TunnelProfile,
    ) -> BoxFuture<'a, Result<TunnelHandle, NetError>> {
        Box::pin(async { Err(NetError::NetworkManagerMissing) })
    }

    fn down<'a>(&'a self, _handle: &'a TunnelHandle) -> BoxFuture<'a, Result<(), NetError>> {
        Box::pin(async { Err(NetError::NetworkManagerMissing) })
    }

    fn find_existing(&self) -> BoxFuture<'_, Result<Option<TunnelHandle>, NetError>> {
        Box::pin(async { Err(NetError::NetworkManagerMissing) })
    }

    fn wait_down<'a>(&'a self, _handle: &'a TunnelHandle) -> BoxFuture<'a, Result<u32, NetError>> {
        Box::pin(async { Err(NetError::NetworkManagerMissing) })
    }

    fn set_certificate_expires<'a>(
        &'a self,
        _handle: &'a TunnelHandle,
        _expires: u64,
    ) -> BoxFuture<'a, Result<(), NetError>> {
        Box::pin(async { Err(NetError::NetworkManagerMissing) })
    }

    fn sweep(&self) -> BoxFuture<'_, Result<usize, NetError>> {
        Box::pin(async { Err(NetError::NetworkManagerMissing) })
    }
}
