//! The protection: the daemon drives `velia-helper` in the order that never
//! lets traffic out, and shows the truth in `Daemon1`.
//!
//! # Order
//!
//! - `Connect`: [`engage`] before the certificate and `tunnel.up`. Where the
//!   policy needs the service and the service refuses or is missing, no
//!   tunnel comes up: `LastError` `helper` or `not-authorized`. A marker
//!   that cannot be written fails the engagement too.
//! - A reconnection, "Cambia server" included, stays engaged: each attempt
//!   puts its server in with an `Apply` before its `up`, in the place of the
//!   old one. The old tunnel is dead by then and taken down before the new
//!   `up`, so there is no window in which the tunnel is expected to work
//!   and its server is not allowed, and never both servers for good.
//! - The end (`Disconnect`, `Logout`, an error without reconnection): the
//!   teardown, then [`release`] (`Engaged` false), then `engaged.json` goes.
//!   Never while a reconnection is pending. An expiry of the certificate or
//!   a refusal of the agent is not an end: [`hold`] keeps the engagement
//!   without a server until `Disconnect` or `Logout`.
//! - The API client stops using the system resolver
//!   (`ApiClient::set_network_blocked(true)`) before an `Apply` that blocks,
//!   and uses it again only once the rules are gone or the tunnel is up:
//!   blocked = the kernel blocks (as last known, or about to) and the phase
//!   is not `connected`. A call that applied nothing leaves the last known
//!   value.
//! - Start: see `start`.
//!
//! # What `Daemon1` shows
//!
//! `KillSwitchActive` and `Connection.Ipv6Blocked` come from the last
//! `Apply` that worked; after a failed call, from the service's `State`
//! when it can be read, and otherwise they keep the last known value: never
//! a guess. `HelperState`, `KillSwitchActive` and `Connection.Ipv6Blocked`
//! change in one update.
//!
//! All the daemon's `Apply` calls run under one lock, so the last one sent
//! is the daemon's current policy. `DisableKillSwitch` runs outside it (it
//! may wait for a password): once it answered, the state counts as unknown
//! and the current policy is sent again, whatever it is.

mod marker;
mod policy;
mod start;
mod system;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use velia_core::settings::{
    Effective, KillSwitchMode, Overrides, Protocol, Settings, SplitMode, effective,
};
use velia_dbus::helper::{HelperError, ServerEndpoint};
use velia_dbus::{DaemonError, helper_state, last_error};
use velia_net::TunnelHandle;

use crate::connection::{self, Failure};
use crate::features::Setup;
use crate::protocol::{Peer, stealth_ports};
use crate::{BoxFuture, Daemon, HelperBus};

pub(crate) use marker::EngagedMarker;
pub use policy::{Applied, HelperPolicy};
pub(crate) use policy::{Facts, endpoint, needs_helper, policy};
pub(crate) use start::{mark_started, must_wait, start, started};
pub use system::SystemHelper;

/// The longest an `Apply` takes, with its one repeat and the read of
/// `State` after a failure.
const APPLY_LIMIT: Duration = Duration::from_secs(10);
/// The longest `DisableKillSwitch` takes: it may ask for a password, and
/// the service gives the dialog 120 s (`INTERACTIVE_LIMIT`); D-Bus
/// activation of an idle service comes on top.
const DISABLE_LIMIT: Duration = Duration::from_secs(130);
/// What a call that did not answer in time is: it may still run, for
/// example behind an administrator's password dialog.
const NO_ANSWER: &str =
    "it did not answer in time; it may be busy, for example waiting for an administrator";
/// An exiting service is called again after this pause.
const RETRY_PAUSE: Duration = Duration::from_millis(300);
/// The service's answer while it exits: call again.
const EXITING: &str = "the service is exiting: call again";

/// The privileged service `velia-helper` (`velia_dbus::helper`).
pub trait Helper: Send + Sync {
    /// `Apply`; the daemon gives it 10 s.
    fn apply(&self, policy: HelperPolicy) -> BoxFuture<'_, Result<Applied, HelperError>>;
    /// `DisableKillSwitch`; the daemon gives it 120 s.
    fn disable_kill_switch(&self) -> BoxFuture<'_, Result<(), HelperError>>;
    /// The `State` property, within what is left of the 10 s.
    fn state(&self) -> BoxFuture<'_, Result<Applied, HelperError>>;
    /// Resolves when the service's name gets an owner on the bus: it was
    /// started. A policy that could not be sent goes again then. The
    /// default never resolves.
    fn appeared(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
    /// Resolves at the hint of `velia-helper --recover`
    /// (`velia_dbus::helper::RECOVERED`): `State` is read again then. The
    /// default never resolves.
    fn recovered(&self) -> BoxFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

/// No service: every call is `Unavailable`. It shows nothing it did not do.
struct NoHelper;

fn no_helper<T>() -> BoxFuture<'static, Result<T, HelperError>> {
    Box::pin(async {
        Err(HelperError::Unavailable(
            "no velia-helper configured".into(),
        ))
    })
}

impl Helper for NoHelper {
    fn apply(&self, _policy: HelperPolicy) -> BoxFuture<'_, Result<Applied, HelperError>> {
        no_helper()
    }

    fn disable_kill_switch(&self) -> BoxFuture<'_, Result<(), HelperError>> {
        no_helper()
    }

    fn state(&self) -> BoxFuture<'_, Result<Applied, HelperError>> {
        no_helper()
    }
}

/// The helper of `bus`.
pub(crate) fn helper_of(bus: &HelperBus) -> Arc<dyn Helper> {
    match bus {
        HelperBus::System => Arc::new(SystemHelper::new()),
        HelperBus::None => Arc::new(NoHelper),
        #[cfg(any(test, feature = "test-support"))]
        HelperBus::InMemoryForTests => Arc::new(system::MemoryHelper::default()),
        #[cfg(feature = "insecure-test-transport")]
        HelperBus::Address(address) => Arc::new(SystemHelper::at_address_for_tests(address)),
    }
}

#[derive(Default)]
struct Inner {
    facts: Facts,
    /// What the engaged connection was planned with.
    setup: Option<Setup>,
    /// The last policy the service took.
    sent: Option<HelperPolicy>,
    /// The last call failed, or a disable answered: the next send carries
    /// the whole policy again.
    stale: bool,
    /// The service may hold something of this daemon's.
    used: bool,
    /// Whether the kernel blocks, as last known: `KillSwitchActive`.
    known_blocking: bool,
    /// The marker on disk, as far as this daemon knows.
    marker: Option<EngagedMarker>,
    /// A tunnel adopted before the ports of `clientconfig` were
    /// known: its server goes in again once they are.
    adopted: Option<TunnelHandle>,
    /// `BootFailed` was shown once already.
    boot_failure_shown: bool,
}

pub(crate) struct Protection {
    helper: Arc<dyn Helper>,
    marker: PathBuf,
    inner: tokio::sync::Mutex<Inner>,
    /// The kernel blocks, or is about to: what the API client follows.
    blocking: watch::Sender<bool>,
    /// The first `Apply` at start answered, or none was needed.
    started: watch::Sender<bool>,
    /// Counts the refusals shown in `LastError`: a `SetSettings` knows
    /// whether one came for its own change.
    refusals: std::sync::atomic::AtomicU64,
    /// The last change of the settings (as numbered by the settings store)
    /// that the follower sent to `velia-helper`.
    followed: watch::Sender<u64>,
}

impl Protection {
    pub(crate) fn new(helper: Arc<dyn Helper>, state_dir: &std::path::Path) -> Self {
        Self {
            helper,
            marker: marker::path(state_dir),
            inner: tokio::sync::Mutex::default(),
            blocking: watch::Sender::new(false),
            started: watch::Sender::new(false),
            refusals: std::sync::atomic::AtomicU64::new(0),
            followed: watch::Sender::new(0),
        }
    }
}

/// The first answer of the service that says `BootFailed`
/// gives this `LastError`, once per daemon.
fn boot_failure(inner: &mut Inner, applied: &Applied) -> Option<Failure> {
    if !applied.boot_failed || inner.boot_failure_shown {
        return None;
    }
    inner.boot_failure_shown = true;
    tracing::warn!(
        blocked = applied.boot_blocked,
        "velia-helper says the advanced kill switch failed at boot"
    );
    // Say what nft did, never a block that is not there.
    let what = if applied.boot_blocked {
        "the network stayed blocked until Velia wrote its rules"
    } else {
        "nft failed for the fallback too: the network was open until Velia wrote its rules"
    };
    Some((
        last_error::HELPER,
        format!(
            "the advanced kill switch could not be put in place at boot: {what} (see `journalctl \
             -b -u velia-helper-boot.service`)"
        ),
    ))
}

/// The name of an error's kind, for the log: the texts stay out of it.
fn kind(error: &HelperError) -> &'static str {
    match error {
        HelperError::InvalidArgs(_) => "InvalidArgs",
        HelperError::NotAuthorized(_) => "NotAuthorized",
        HelperError::NotOwner(_) => "NotOwner",
        HelperError::Failed(_) => "Failed",
        HelperError::Unavailable(_) => "Unavailable",
    }
}

/// Why the policy needs the service, for the text of a refusal.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    Protection,
    /// Only the IPv6 table of the engaged server: the kill switch and
    /// split tunneling are off.
    Ipv6,
    /// Nothing is wanted any more: what Velia put in place goes.
    Cleanup,
}

fn need_of(effective: &Effective, facts: &Facts) -> Need {
    if effective.kill_switch != KillSwitchMode::Off
        || (facts.engaged && effective.split != SplitMode::Off)
    {
        Need::Protection
    } else if facts.engaged {
        Need::Ipv6
    } else {
        Need::Cleanup
    }
}

/// `LastError` when the service is missing and the kill switch or split
/// tunneling needs it.
pub(crate) const UNAVAILABLE: &str = "the privileged service velia-helper is not installed (or \
     cannot be reached): it is needed for the kill switch and split tunneling";

/// `LastError` when the service is missing and only the IPv6 protection of
/// this server needs it.
pub(crate) const UNAVAILABLE_FOR_IPV6: &str = "the privileged service velia-helper is not \
     installed (or cannot be reached): it is needed to block IPv6 outside the tunnel, because \
     this server has no IPv6 or IPv6 is off";

/// `LastError` when the service is missing and only the removal of what
/// Velia put in place needs it.
pub(crate) const UNAVAILABLE_FOR_CLEANUP: &str = "the privileged service velia-helper cannot be \
     reached, so the rules Velia put in place cannot be removed now";

/// `HelperState` and `LastError` of a refusal.
fn refusal(error: &HelperError, need: Need) -> (&'static str, Failure) {
    match error {
        HelperError::Unavailable(_) => (
            helper_state::UNAVAILABLE,
            (
                last_error::HELPER,
                match need {
                    Need::Ipv6 => UNAVAILABLE_FOR_IPV6,
                    Need::Protection => UNAVAILABLE,
                    Need::Cleanup => UNAVAILABLE_FOR_CLEANUP,
                }
                .to_string(),
            ),
        ),
        HelperError::NotAuthorized(_) => (
            helper_state::NOT_AUTHORIZED,
            (
                last_error::NOT_AUTHORIZED,
                "the system did not allow Velia to change the firewall for the kill switch, \
                 split tunneling or the IPv6 protection"
                    .to_string(),
            ),
        ),
        HelperError::NotOwner(_) => (
            helper_state::NOT_AUTHORIZED,
            (
                last_error::NOT_AUTHORIZED,
                "another user of this computer, or an earlier session, holds the kill switch \
                 rules: an administrator must disable them first"
                    .to_string(),
            ),
        ),
        HelperError::InvalidArgs(_) => (
            helper_state::FAILED,
            (
                last_error::HELPER,
                "velia-helper refused the policy as invalid: this is a bug in Velia".to_string(),
            ),
        ),
        HelperError::Failed(text) => (
            helper_state::FAILED,
            (last_error::HELPER, format!("velia-helper failed: {text}")),
        ),
    }
}

fn log_refusal(error: &HelperError, what: &str) {
    match error {
        HelperError::InvalidArgs(_) => {
            tracing::error!(
                kind = kind(error),
                "velia-helper refused {what}: a bug in Velia"
            );
        }
        _ => tracing::warn!(kind = kind(error), "velia-helper refused {what}"),
    }
}

/// `call` until `deadline`, once more while the service exits. The service
/// says "exiting" before any check, so the repeat never shows a dialog
/// twice.
async fn until_deadline<T, F, Fut>(deadline: Instant, call: F) -> Result<T, HelperError>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, HelperError>>,
{
    let mut again = true;
    loop {
        let answer = tokio::time::timeout_at(deadline, call())
            .await
            // Not `Unavailable`: the service may be there and still run
            // the call.
            .unwrap_or_else(|_| Err(HelperError::Failed(NO_ANSWER.into())));
        match answer {
            Err(HelperError::Failed(text))
                if again && text == EXITING && Instant::now() + RETRY_PAUSE < deadline =>
            {
                again = false;
                tokio::time::sleep(RETRY_PAUSE).await;
            }
            other => return other,
        }
    }
}

/// The settings in effect for `inner`: those of the engaged connection's
/// plan, with the settings saved now; otherwise the saved settings, with no
/// split (which applies only while engaged).
fn current_effective(daemon: &Daemon, inner: &Inner) -> Effective {
    let settings = Arc::clone(&daemon.settings().borrow());
    effective_with(daemon, inner, &settings)
}

/// [`current_effective`] with `settings` saved.
fn effective_with(daemon: &Daemon, inner: &Inner, settings: &Arc<Settings>) -> Effective {
    let plan = daemon.account().borrow().as_ref().map(|a| a.max_tier);
    let engaged = inner.facts.engaged;
    inner
        .setup
        .as_ref()
        .filter(|_| engaged)
        .and_then(|setup| setup.effective(settings, plan))
        // A plan not known is taken as free here: no split, so everything
        // stays in the tunnel.
        .unwrap_or_else(|| effective(settings, &Overrides::default(), 0))
}

/// Tells the API client whether the network is blocked for it.
fn sync_network(daemon: &Daemon) {
    let blocked = *daemon.protection.blocking.borrow() && !daemon.connection.is_connected();
    if daemon.api.network_blocked() != blocked {
        daemon.api.set_network_blocked(blocked);
    }
}

/// The API client follows what the kernel is known to hold.
fn settle_blocking(daemon: &Daemon, inner: &Inner) {
    daemon
        .protection
        .blocking
        .send_replace(inner.known_blocking);
    sync_network(daemon);
}

/// Shows `active`, `ipv6`, `state`, `failure` as `LastError` and `applied`
/// as `ProtectionApplied`, each if given, in one update.
async fn show(
    daemon: &Daemon,
    active: Option<bool>,
    ipv6: Option<bool>,
    state: Option<&'static str>,
    failure: Option<Failure>,
    applied: Option<Arc<Settings>>,
) {
    connection::show_protection(daemon, |ipv6_blocked, shown| {
        if let Some(applied) = applied {
            shown.protection_applied = applied;
        }
        if let Some(active) = active {
            shown.kill_switch_active = active;
        }
        if let Some(ipv6) = ipv6 {
            *ipv6_blocked = Some(ipv6);
        }
        if let Some(state) = state {
            shown.helper_state = state;
        }
        if let Some((code, message)) = failure {
            shown.last_error = (code.to_string(), message);
        }
    })
    .await;
}

/// `ProtectionApplied` once a read of `State` says that nothing of Velia is
/// in the kernel: the kill switch and split
/// tunneling off, the rest as shown. `None` when the read says otherwise:
/// what was accepted last still stands.
fn nothing_applied(daemon: &Daemon, read: Applied) -> Option<Arc<Settings>> {
    if read.anything() {
        return None;
    }
    let shown = daemon.state.snapshot().protection_applied;
    if shown.kill_switch == KillSwitchMode::Off && shown.split_tunneling == SplitMode::Off {
        return None;
    }
    let mut settings = (*shown).clone();
    settings.kill_switch = KillSwitchMode::Off;
    settings.split_tunneling = SplitMode::Off;
    Some(Arc::new(settings))
}

/// How a send goes.
#[derive(Clone, Copy, Default)]
struct Sending {
    /// A refusal is `LastError`, in the same update.
    report: bool,
    /// Sent whatever: the kernel's state is not known (after a disable).
    force: bool,
}

/// Sends the current policy when the service is needed or may hold
/// something of ours, unless it took this very policy last.
async fn send(daemon: &Daemon, inner: &mut Inner, how: Sending) -> Result<(), Failure> {
    let protection = &daemon.protection;
    let settings = Arc::clone(&daemon.settings().borrow());
    let effective = effective_with(daemon, inner, &settings);
    if !how.force && !needs_helper(&effective, &inner.facts) && !inner.used {
        settle_blocking(daemon, inner);
        // Nothing needs the service and it holds nothing of ours: what is
        // in effect is what the settings say.
        show(daemon, None, None, None, None, Some(settings)).await;
        return Ok(());
    }
    let wanted = policy(&effective, &inner.facts);
    if !how.force && !inner.stale && inner.sent.as_ref() == Some(&wanted) {
        settle_blocking(daemon, inner);
        // The service holds this very policy: these settings give it too.
        show(daemon, None, None, None, None, Some(settings)).await;
        return Ok(());
    }
    let deadline = Instant::now() + APPLY_LIMIT;
    if wanted.policy().wants_tables() {
        // Before the rules block.
        protection.blocking.send_replace(true);
        sync_network(daemon);
    }
    let helper = &*protection.helper;
    match until_deadline(deadline, || helper.apply(wanted.clone())).await {
        Ok(applied) => {
            inner.sent = Some(wanted);
            inner.stale = false;
            inner.used = applied.anything();
            inner.known_blocking = applied.blocking;
            settle_blocking(daemon, inner);
            let boot = boot_failure(inner, &applied);
            show(
                daemon,
                Some(applied.blocking),
                Some(applied.ipv6_blocked),
                Some(helper_state::READY),
                boot,
                Some(settings),
            )
            .await;
            Ok(())
        }
        Err(error) => {
            log_refusal(&error, "the policy");
            inner.stale = true;
            if matches!(error, HelperError::Failed(_)) {
                // It may have changed part of it.
                inner.used = true;
            }
            let read = match error {
                HelperError::Unavailable(_) => None,
                _ => tokio::time::timeout_at(deadline, helper.state())
                    .await
                    .ok()
                    .and_then(Result::ok),
            };
            if let Some(read) = read {
                inner.known_blocking = read.blocking;
                inner.used |= read.anything();
            }
            // Nothing applied that is not known: the last known value.
            settle_blocking(daemon, inner);
            let (state, failure) = refusal(&error, need_of(&effective, &inner.facts));
            show(
                daemon,
                read.map(|r| r.blocking),
                read.map(|r| r.ipv6_blocked),
                Some(state),
                how.report.then(|| {
                    protection
                        .refusals
                        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    failure.clone()
                }),
                // A refusal leaves `ProtectionApplied` as it was, unless the
                // read says nothing of ours is left.
                read.and_then(|read| nothing_applied(daemon, read)),
            )
            .await;
            Err(failure)
        }
    }
}

/// Writes the marker, unless it says that already.
async fn keep_marker(
    daemon: &Daemon,
    inner: &mut Inner,
    target: EngagedMarker,
) -> std::io::Result<()> {
    if inner.marker.as_ref() != Some(&target) {
        marker::write(daemon.protection.marker.clone(), target.clone()).await?;
        inner.marker = Some(target);
    }
    Ok(())
}

/// `LastError` of a marker that cannot be written: without it a restart
/// could lift the block outside the tunnel, so no tunnel comes up.
fn marker_failure(error: &std::io::Error) -> Failure {
    tracing::warn!("cannot write {}: {error}", marker::FILE_NAME);
    (
        last_error::HELPER,
        format!(
            "the connection was not started: {}, which keeps the protection across a restart, \
             cannot be written ({error})",
            marker::FILE_NAME
        ),
    )
}

/// Engages the connection to `server`: the policy goes in before
/// the tunnel; then the marker is written. An error leaves no tunnel for
/// the caller to bring up.
pub(crate) async fn engage(
    daemon: &Daemon,
    server: ServerEndpoint,
    tunnel_ipv6: bool,
    setup: &Setup,
    target: EngagedMarker,
) -> Result<(), Failure> {
    let mut inner = daemon.protection.inner.lock().await;
    // Before `up`: no tunnel index yet, [`tunnel_up`] adds it.
    inner.facts = Facts {
        engaged: true,
        tunnel_ipv6,
        server: Some(server),
        tunnel_index: None,
    };
    inner.setup = Some(setup.clone());
    inner.adopted = None;
    send(daemon, &mut inner, Sending::default()).await?;
    keep_marker(daemon, &mut inner, target)
        .await
        .map_err(|e| marker_failure(&e))
}

/// [`engage`] with what a plan chose.
pub(crate) async fn engage_peer(
    daemon: &Daemon,
    peer: &Peer,
    protocol: Protocol,
    setup: &Setup,
) -> Result<(), Failure> {
    let target = EngagedMarker {
        server: peer.server.clone(),
        protocol: protocol.as_str().to_string(),
    };
    engage(daemon, endpoint(peer, protocol), peer.ipv6, setup, target).await
}

/// The server of a tunnel this daemon did not bring up: its address with
/// the Stealth ports for Stealth, the WireGuard ports of `clientconfig`
/// (or its defaults until it is read) for WireGuard, whose port the
/// connection's settings do not say. The kill switch lets WireGuard's
/// marked packets out only towards these.
fn found_endpoint(handle: &TunnelHandle, tls: &[u16], wireguard: &[u16]) -> Option<ServerEndpoint> {
    let ip = handle.endpoint?;
    let stealth = handle.protocol() == velia_dbus::protocol::STEALTH;
    let mut udp: Vec<u16> = Vec::new();
    if !stealth {
        for port in wireguard {
            if *port != 0 && !udp.contains(port) {
                udp.push(*port);
            }
        }
    }
    udp.truncate(velia_dbus::helper::MAX_SERVER_PORTS);
    Some(ServerEndpoint {
        ips: vec![std::net::IpAddr::V4(ip)],
        udp_ports: udp,
        tcp_ports: if stealth {
            stealth_ports(tls).tls
        } else {
            Vec::new()
        },
    })
}

/// The WireGuard ports of `clientconfig`, or its defaults.
fn wireguard_ports(daemon: &Daemon) -> Vec<u16> {
    daemon
        .servers
        .wireguard_udp_ports()
        .unwrap_or_else(|| velia_api::servers::ClientConfig::default().wireguard_udp_ports)
}

/// The interface index of the tunnel of `handle`, as NetworkManager says it
/// now; `None` when it cannot say (no device is accepted then).
async fn interface_index(daemon: &Daemon, handle: &TunnelHandle) -> Option<u32> {
    match daemon.connection.interface_index(handle).await {
        Ok(index) => index,
        Err(e) => {
            tracing::warn!("the tunnel's interface index cannot be read: {e}");
            None
        }
    }
}

/// The tunnel of `handle` is up. Its interface index goes
/// to the service, so that the kill switch accepts that device and no
/// other `velia0`; until then the tunnel's traffic waits (it is refused),
/// and nothing leaks.
///
/// The step belongs to the attempt. A refused or unread index is read
/// and sent once more; when that fails too and the kill switch table is in
/// place, the attempt fails with the cause as `LastError` `helper`, and the
/// caller takes the tunnel down: never "Connected" while the tunnel carries
/// nothing. With the IPv6 block alone (a tunnel without IPv6), IPv4 works
/// without the index: the failure is logged and the attempt goes on. Nothing is needed
/// when the engagement ended meanwhile. When no rule of the service is in
/// play (the kill switch, the IPv6 block and split off), the index is read
/// and kept without an `Apply`, so that a policy sent later while this
/// tunnel is up carries it.
pub(crate) async fn tunnel_up(daemon: &Daemon, handle: &TunnelHandle) -> Result<(), Failure> {
    let mut inner = daemon.protection.inner.lock().await;
    pin_tunnel_locked(daemon, &mut inner, handle).await
}

/// [`tunnel_up`] with the protection lock held. While the service is in
/// play, the index enters the facts only once the service took it: a
/// refusal leaves the facts as they were.
async fn pin_tunnel_locked(
    daemon: &Daemon,
    inner: &mut Inner,
    handle: &TunnelHandle,
) -> Result<(), Failure> {
    let mut cause = String::new();
    for _ in 0..2 {
        if !inner.facts.engaged {
            return Ok(());
        }
        let wanted = needs_helper(&current_effective(daemon, inner), &inner.facts) || inner.used;
        let Some(index) = interface_index(daemon, handle).await else {
            cause = "the tunnel's interface index cannot be read".to_string();
            continue;
        };
        if !wanted {
            // Nothing to send now: kept for the next policy.
            inner.facts.tunnel_index = Some(index);
            return Ok(());
        }
        if inner.facts.tunnel_index == Some(index) && !inner.stale {
            return Ok(());
        }
        let before = inner.facts.tunnel_index.replace(index);
        match send(daemon, inner, Sending::default()).await {
            Ok(()) => return Ok(()),
            Err((_, text)) => {
                inner.facts.tunnel_index = before;
                cause = text;
            }
        }
    }
    tracing::warn!("velia-helper did not take the tunnel's interface index: {cause}");
    // Without the kill switch table only the IPv6 block uses the index, and
    // this tunnel carries no IPv6: IPv4 works without it.
    let effective = current_effective(daemon, inner);
    if !policy(&effective, &inner.facts).policy().wants_tables() {
        return Ok(());
    }
    Err((
        last_error::HELPER,
        format!("velia-helper did not take the tunnel's interface index: {cause}"),
    ))
}

/// A tunnel found running is the connection now: it is engaged with its
/// server. The marker keeps what it said for the same server.
/// `Err`: the service did not take the tunnel's index; the caller
/// treats the tunnel as lost, and the reconnection brings one up again.
pub(crate) async fn adopt(daemon: &Daemon, handle: &TunnelHandle) -> Result<(), Failure> {
    let mut inner = daemon.protection.inner.lock().await;
    adopt_locked(daemon, &mut inner, handle).await
}

async fn adopt_locked(
    daemon: &Daemon,
    inner: &mut Inner,
    handle: &TunnelHandle,
) -> Result<(), Failure> {
    let known = daemon.servers.tls_ports();
    // Until `clientconfig` is read, 443; then the real ports go in.
    inner.adopted = known.is_none().then(|| handle.clone());
    inner.facts = Facts {
        engaged: true,
        // Not known: the IPv6 table is the safe reading.
        tunnel_ipv6: false,
        server: found_endpoint(handle, &known.unwrap_or_default(), &wireguard_ports(daemon)),
        // Only once the service took it. Until then the kernel holds
        // the previous daemon's rules, pinned to the same device.
        tunnel_index: None,
    };
    // Taken over, the saved settings and the account's
    // plan stand in; until the plan is read, no split ([`plan_known`]).
    inner.setup = Some(Setup::default());
    let pinned = pin_tunnel_locked(daemon, inner, handle).await;
    // Sent once: unchanged since the pin's own send, this sends nothing.
    let _ = send(daemon, inner, Sending::default()).await;
    let server = handle.server_name().to_string();
    let target = match &inner.marker {
        Some(marker) if marker.server == server => marker.clone(),
        _ => EngagedMarker {
            server,
            protocol: handle.protocol().to_string(),
        },
    };
    if let Err(e) = keep_marker(daemon, inner, target).await {
        // The tunnel runs already: it stays, and the log says why.
        let _ = marker_failure(&e);
    }
    pinned
}

/// `clientconfig` was read: a tunnel adopted before gets the TLS ports
/// (Stealth) or the WireGuard ports it really uses.
pub(crate) async fn client_config_known(daemon: &Daemon) {
    let mut inner = daemon.protection.inner.lock().await;
    let Some(handle) = inner.adopted.take() else {
        return;
    };
    let same = daemon
        .connection
        .connected_handle()
        .is_some_and(|now| now.active_connection == handle.active_connection);
    if same && let Some(tls) = daemon.servers.tls_ports() {
        inner.facts.server = found_endpoint(&handle, &tls, &wireguard_ports(daemon));
        let _ = send(daemon, &mut inner, Sending::default()).await;
    }
}

/// The account's plan changed: a tunnel taken over at start gets split
/// tunneling once the plan is read. A connection of this daemon keeps
/// the plan it was planned with: nothing goes for it.
pub(crate) async fn plan_known(daemon: &Daemon) {
    let mut inner = daemon.protection.inner.lock().await;
    let taken_over = inner.facts.engaged
        && inner
            .setup
            .as_ref()
            .is_some_and(|setup| setup.max_tier.is_none());
    if taken_over {
        let _ = send(daemon, &mut inner, Sending::default()).await;
    }
}

/// The end of the engagement, after the teardown: `Engaged` false, then the
/// marker goes. Nothing while a connection is wanted again: a newer
/// `Connect` or a reconnection owns the engagement then.
pub(crate) async fn release(daemon: &Daemon) {
    let mut inner = daemon.protection.inner.lock().await;
    if daemon.connection.tunnel_wanted() {
        return;
    }
    inner.facts = Facts::default();
    inner.setup = None;
    inner.adopted = None;
    let _ = send(daemon, &mut inner, Sending::default()).await;
    inner.marker = None;
    marker::remove(daemon.protection.marker.clone()).await;
}

/// The tunnel ended without a `Disconnect` (its certificate expired, the
/// agent refused it): the engagement stays, without a server or a tunnel,
/// as at start for an unknown server, so the standard kill switch
/// blocks until `Disconnect` or `Logout` releases it. Any other mode ends as
/// with [`release`]: off blocks nothing, advanced blocks without it.
pub(crate) async fn hold(daemon: &Daemon) {
    let mut inner = daemon.protection.inner.lock().await;
    if daemon.connection.tunnel_wanted() {
        return;
    }
    if current_effective(daemon, &inner).kill_switch != KillSwitchMode::Standard {
        drop(inner);
        return release(daemon).await;
    }
    inner.facts = Facts {
        engaged: true,
        ..Facts::default()
    };
    inner.adopted = None;
    let _ = send(daemon, &mut inner, Sending::default()).await;
}

/// How long `SetSettings` waits for the protection to follow its change:
/// above an `Apply` (about 50 ms), well below the call's limits, and short
/// while a disable waits for a password or the service hangs (the change
/// still goes, later).
const SETTLE: Duration = Duration::from_secs(1);

/// Waits, at most [`SETTLE`], until the follower of the settings has sent
/// `velia-helper` the change numbered `change` (or a later one), whatever
/// the answer. The follower stays the only sender, so a change goes once.
/// Before the first `Apply` at start there is nothing to wait for: the
/// start sends the settings of its moment, then follows every change.
/// `false` when the wait ran out (the caller logs it).
pub(crate) async fn followed(daemon: &Daemon, change: u64) -> bool {
    if !*daemon.protection.started.borrow() {
        return true;
    }
    let mut followed = daemon.protection.followed.subscribe();
    tokio::time::timeout(SETTLE, followed.wait_for(|done| *done >= change))
        .await
        .is_ok()
}

/// A key that applies at once changed: the policy follows now.
/// An error leaves the connection as it is, with `LastError`.
async fn settings_changed(daemon: &Daemon) {
    let mut inner = daemon.protection.inner.lock().await;
    let how = Sending {
        report: true,
        force: false,
    };
    let _ = send(daemon, &mut inner, how).await;
}

/// After a disable whose answer is lost: the kernel's state is not known,
/// so the current policy goes again. When that fails too, and the
/// service's `State` cannot be read either, the kill switch is not claimed:
/// `KillSwitchActive` false, the state stays stale, and `LastError` says
/// `helper`. The policy goes again at the next occasion.
async fn resend_after_lost_disable(daemon: &Daemon) {
    let mut inner = daemon.protection.inner.lock().await;
    inner.sent = None;
    inner.stale = true;
    inner.used = true;
    // The lost disable removed everything: nothing is known to block until
    // a read says so (the failed send's own read included).
    inner.known_blocking = false;
    let how = Sending {
        report: true,
        force: true,
    };
    if send(daemon, &mut inner, how).await.is_ok() {
        return;
    }
    let helper = &*daemon.protection.helper;
    let read = tokio::time::timeout(APPLY_LIMIT, helper.state())
        .await
        .ok()
        .and_then(Result::ok);
    // A read that fails keeps what the send's own read said.
    let blocking = read.map_or(inner.known_blocking, |state| state.blocking);
    inner.known_blocking = blocking;
    settle_blocking(daemon, &inner);
    show(
        daemon,
        Some(blocking),
        // From the read; with none, nothing is known: false.
        Some(read.is_some_and(|state| state.ipv6_blocked)),
        None,
        None,
        read.and_then(|read| nothing_applied(daemon, read)),
    )
    .await;
}

/// The number of refusals shown in `LastError` so far.
pub(crate) fn refusals(daemon: &Daemon) -> u64 {
    daemon
        .protection
        .refusals
        .load(std::sync::atomic::Ordering::SeqCst)
}

/// The service was started: a policy that could not be sent goes now.
pub(crate) async fn helper_appeared(daemon: &Daemon) {
    let mut inner = daemon.protection.inner.lock().await;
    if inner.stale {
        let how = Sending {
            report: true,
            force: false,
        };
        let _ = send(daemon, &mut inner, how).await;
    }
}

/// The hint of `velia-helper --recover`: the
/// kernel may have changed behind this daemon, so `State` is read again and
/// shown. A service that cannot be reached (`--recover` masks it) holds
/// nothing: `KillSwitchActive` false, and `HelperState` says so. Nothing is
/// sent because of the hint; the next policy goes whole, at the next
/// occasion. Anyone may fake the hint: it only causes this read.
pub(crate) async fn helper_recovered(daemon: &Daemon) {
    let mut inner = daemon.protection.inner.lock().await;
    let read = tokio::time::timeout(APPLY_LIMIT, daemon.protection.helper.state()).await;
    let (applied, state) = match read {
        Ok(Ok(applied)) => (applied, helper_state::READY),
        Ok(Err(HelperError::Unavailable(_))) => (Applied::default(), helper_state::UNAVAILABLE),
        Ok(Err(error)) => {
            log_refusal(&error, "to say its state after a recovery");
            return;
        }
        Err(_) => {
            tracing::warn!("velia-helper did not say its state after a recovery");
            return;
        }
    };
    tracing::info!(
        blocking = applied.blocking,
        "velia-helper was recovered by an administrator: its state was read again"
    );
    if !applied.anything() || applied.blocking != inner.known_blocking {
        // The kernel no longer holds what was sent last: the next send goes
        // whole. Not `stale`, which would send again as soon as the read
        // started the service.
        inner.sent = None;
        inner.stale = false;
    }
    inner.used = applied.anything();
    inner.known_blocking = applied.blocking;
    settle_blocking(daemon, &inner);
    show(
        daemon,
        Some(applied.blocking),
        Some(applied.ipv6_blocked),
        Some(state),
        None,
        nothing_applied(daemon, applied),
    )
    .await;
}

/// `DisableKillSwitch`: the service first, which may ask an
/// administrator; then `kill_switch = "off"` in the settings, then the
/// current policy once more, whatever it is. Refused by polkit or
/// the owner rule, or with invalid arguments: nothing changed. Any other
/// error may come after the service did it (an answer lost or late): the
/// current policy goes again, so the kernel ends as the settings, still
/// unchanged, say. Holds no lock of the protection while the service
/// answers.
pub(crate) async fn disable_kill_switch(daemon: Arc<Daemon>) -> Result<(), DaemonError> {
    let helper = Arc::clone(&daemon.protection.helper);
    let deadline = Instant::now() + DISABLE_LIMIT;
    if let Err(error) = until_deadline(deadline, || helper.disable_kill_switch()).await {
        log_refusal(&error, "to disable the kill switch");
        return Err(match &error {
            HelperError::NotAuthorized(_) | HelperError::NotOwner(_) => DaemonError::NotAuthorized(
                "the kill switch was not disabled: the system did not allow it".into(),
            ),
            // Never reached (not installed, not activatable), or refused
            // before any change: nothing changed.
            HelperError::InvalidArgs(_) | HelperError::Unavailable(_) => {
                let (state, (_, message)) = refusal(&error, Need::Protection);
                show(&daemon, None, None, Some(state), None, None).await;
                DaemonError::Internal(message)
            }
            // Sent, and the answer is lost or late: it may have been done.
            HelperError::Failed(_) => {
                resend_after_lost_disable(&daemon).await;
                let (_, (_, message)) = refusal(&error, Need::Protection);
                DaemonError::Internal(message)
            }
        });
    }
    {
        // An `Apply` the service queued behind the disable may have put
        // rules back: the kernel's state is not known until the next send.
        let mut inner = daemon.protection.inner.lock().await;
        inner.sent = None;
        inner.stale = true;
        inner.used = true;
    }
    tracing::info!("the kill switch was disabled");
    let written = crate::settings::change(Arc::clone(&daemon), |file| {
        file.settings.kill_switch = KillSwitchMode::Off;
        Ok(crate::settings::Edit {
            value: (),
            keep_old: false,
            profiles_changed: false,
        })
    })
    .await;
    // The kernel ends as the settings now say, and `KillSwitchActive` and
    // `Ipv6Blocked` come from that answer.
    {
        let mut inner = daemon.protection.inner.lock().await;
        let how = Sending {
            report: true,
            force: true,
        };
        let _ = send(&daemon, &mut inner, how).await;
    }
    written
}
