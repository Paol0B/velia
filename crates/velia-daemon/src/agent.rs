//! The server's local agent beside each tunnel, and port forwarding through
//! its NAT-PMP gateway.
//!
//! Each tunnel in `Connected` has an agent task, which ends with it. The
//! task reaches the agent at [`AgentEndpoints::agent`] with the tunnel's
//! certificate and the session's Ed25519 key, under the name of the tunnel's
//! physical server, sends the features of a paid plan (none on the free
//! plan, as Python), and shows the agent in `AgentState` and `NetShield`. The
//! tunnel never waits for the agent: `connected` comes before it, and an
//! agent that does not answer leaves the tunnel up, `unreachable`. The agent
//! takes the tunnel down only as this table says:
//!
//! | The agent says | Action |
//! | --- | --- |
//! | `connected` | `AgentState` `connected` |
//! | `hard-jailed`, 86101 (certificate expired) | `AgentState` `jailed`, the certificate renewed at once, then a new session |
//! | `hard-jailed`, 86102, 86103, 86105, 86106 | the same; the same code again within 60 s takes the tunnel down with `agent` |
//! | `hard-jailed`, 86110-86115 (session limit) | the tunnel goes down with `max-sessions` |
//! | `hard-jailed`, 86120-86122 (2FA), or any other `final` | the tunnel goes down with `agent` and the agent's description |
//! | `hard-jailed`, any other | `AgentState` `jailed`, until the next status |
//! | an `error` | `LastError` `agent` with its description; the tunnel stays, and the `NetShieldStats` calls waiting fail |
//!
//! The agent's descriptions come from the network: `LastError` gets them
//! without control characters and cut at 512 characters, and the logs never.
//!
//! A session that drops after the agent said `connected` is made again
//! after a random wait up to [`AgentEndpoints::drop_retry_max`], as Python.
//! A connection that fails, or a session that ends before `connected`, is
//! tried again after 1 s, then twice as long each time up to 60 s: an agent
//! that does not answer, or keeps the tunnel jailed, is reached at most once
//! a minute. The agent of a tunnel it refused, which NetworkManager did not
//! take down, waits as long before its first connection, so that a refusal
//! and a failed teardown never loop. A new certificate of the tunnel ends the
//! session and makes a new one at once. A change of NetShield, VPN
//! Accelerator, moderate NAT or port forwarding sends the features again,
//! without touching the tunnel. A message the agent sends that cannot be read
//! is skipped; a length over 64 KiB ends the session.
//!
//! Port forwarding is in `forwarding`.
//!
//! Nothing here asks the API: the renewal runs in a task of its own.
//!
//! [`AgentEndpoints::agent`]: crate::AgentEndpoints::agent
//! [`AgentEndpoints::drop_retry_max`]: crate::AgentEndpoints::drop_retry_max

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use rand::RngExt;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use velia_agent::{
    AgentConnection, AgentCredentials, AgentError, AgentFeatures, AgentWriter, NetShieldStats,
    Reason, ReasonCode, Request, Response, State, Status,
};
use velia_api::keys::VpnKeys;
use velia_api::vpn::VpnCertificate;
use velia_dbus::{DaemonError, agent_state, keys, last_error};

use crate::Daemon;
use crate::connection::{self, Failure};
use crate::features::{Setup, agent_features};
use crate::session::SessionKeys;

mod forwarding;

/// A `NetShieldStats` call waiting for the agent's counters.
pub(crate) type StatsReply = oneshot::Sender<Result<NetShieldStats, DaemonError>>;

/// `NetShieldStats` calls waiting at once, at most.
const STATS_CALLS: usize = 4;
/// How long `NetShieldStats` waits for the agent.
const STATS_WAIT: Duration = Duration::from_secs(10);
/// A connection that failed is tried again after 1 s, then twice as long
/// each time up to 60 s.
const FAILED_RETRY_FIRST: Duration = Duration::from_secs(1);
const FAILED_RETRY_LAST: Duration = Duration::from_secs(60);
/// A jail a new certificate may fix, met again within this long, ends the
/// tunnel.
const SAME_JAIL: Duration = Duration::from_secs(60);
/// The longest text of the agent shown in `LastError`, in characters.
const MAX_AGENT_TEXT: usize = 512;
/// How long a session that ends may take to say so to the agent.
const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// The physical server of a tunnel: the name the agent's certificate
/// carries, and its label, which the agent calls `bouncing`.
#[derive(Clone, Debug)]
pub(crate) struct Node {
    pub(crate) domain: String,
    pub(crate) label: String,
}

/// What the agent task of a tunnel starts from.
pub(crate) struct Tunnel {
    /// The logical server.
    pub(crate) server: String,
    /// Known for a tunnel this daemon brought up. For one taken over, it is
    /// looked up by `endpoint` in the server list.
    pub(crate) node: Option<Node>,
    pub(crate) endpoint: Option<Ipv4Addr>,
    /// The epoch of the session whose keys the tunnel uses.
    pub(crate) session: Option<u64>,
    pub(crate) setup: Setup,
    /// How many times the agent refused this tunnel and NetworkManager did
    /// not take it down.
    pub(crate) refusals: u32,
    /// Ends the task with the tunnel.
    pub(crate) stop: CancellationToken,
}

/// The agent task of the tunnel of `epoch`, until it is stopped.
pub(crate) async fn run(daemon: Arc<Daemon>, epoch: u64, tunnel: Tunnel) {
    let (requests, mut calls) = mpsc::channel(STATS_CALLS);
    if !connection::agent_started(&daemon, epoch, requests).await {
        return;
    }
    let (forwarding, wanted) = watch::channel(false);
    let stop = tunnel.stop.clone();
    tokio::spawn(forwarding::run(
        Arc::clone(&daemon),
        epoch,
        wanted,
        stop.clone(),
    ));
    let agent = Agent {
        daemon,
        epoch,
        tunnel,
        forwarding,
        agent_forwards: false,
        jailed: false,
        last_jail: None,
        failures: 0,
    };
    // Nothing below needs to run to its end: a request to the agent cut
    // short drops its connection, and the renewal runs in a task of its own.
    tokio::select! {
        () = agent.follow(&mut calls) => {}
        () = stop.cancelled() => {}
    }
}

/// `NetShieldStats`: NetShield's counters from the agent of the tunnel,
/// within 10 s. `InvalidState` unless `AgentState` is `connected`.
pub(crate) async fn net_shield_stats(daemon: &Daemon) -> Result<HashMap<String, u32>, DaemonError> {
    let requests = connection::agent_requests(daemon)?;
    let (reply, answer) = oneshot::channel();
    requests.try_send(reply).map_err(|_| busy())?;
    let stats = match tokio::time::timeout(STATS_WAIT, answer).await {
        Ok(Ok(stats)) => stats?,
        Ok(Err(_)) => return Err(session_ended()),
        Err(_) => {
            return Err(DaemonError::InvalidState(format!(
                "the local agent did not answer within {} s",
                STATS_WAIT.as_secs()
            )));
        }
    };
    Ok(HashMap::from([
        (keys::MALWARE.to_string(), stats.malware.unwrap_or(0)),
        (keys::ADS.to_string(), stats.ads.unwrap_or(0)),
        (keys::TRACKERS.to_string(), stats.trackers.unwrap_or(0)),
    ]))
}

fn busy() -> DaemonError {
    DaemonError::InvalidState("the local agent is busy with other calls: try again".into())
}

fn session_ended() -> DaemonError {
    DaemonError::InvalidState("the local agent connection ended".into())
}

/// How a session with the agent ended.
enum End {
    /// It dropped or broke; `heard`: after the agent said `connected`.
    Dropped { heard: bool },
    /// The tunnel has a new certificate.
    NewCertificate,
    /// The agent wants a new certificate.
    Renew,
    /// The agent refused the tunnel, which goes down with this.
    Refused(Failure),
    /// The tunnel is gone.
    Gone,
}

struct Agent {
    daemon: Arc<Daemon>,
    epoch: u64,
    tunnel: Tunnel,
    /// Whether to map a port: see `forwarding`.
    forwarding: watch::Sender<bool>,
    /// Port forwarding, as the agent's last status had it.
    agent_forwards: bool,
    jailed: bool,
    /// The last jail a new certificate may fix, and when it came.
    last_jail: Option<(ReasonCode, Instant)>,
    /// Connections in a row that failed or did not reach `connected`.
    failures: u32,
}

impl Agent {
    async fn follow(mut self, calls: &mut mpsc::Receiver<StatsReply>) {
        let Some(keys) = self.keys().await else {
            tracing::info!(
                "no session holds the keys of the tunnel: its local agent is not reached"
            );
            self.show_state(agent_state::UNREACHABLE).await;
            return;
        };
        let Some(node) = self.node().await else {
            self.show_state(agent_state::UNREACHABLE).await;
            return;
        };
        let refusals = self.tunnel.refusals;
        if refusals > 0 {
            self.failures = refusals - 1;
            let wait = self.failed();
            tracing::warn!(
                "the local agent refused this tunnel, which stays up: next try in {} s",
                wait.as_secs()
            );
            tokio::time::sleep(wait).await;
        }
        loop {
            let Some(certificate) = self.certificate().await else {
                return;
            };
            let wait = match self.connect(&node, &certificate, &keys).await {
                Ok(agent) => match self.session(agent, &node, &certificate, calls).await {
                    End::Gone => return,
                    End::Refused(failure) => {
                        connection::refused_by_agent(&self.daemon, self.epoch, failure);
                        return;
                    }
                    End::NewCertificate => Duration::ZERO,
                    End::Renew => {
                        self.daemon.renew_certificate_now(self.epoch).await;
                        self.failed()
                    }
                    End::Dropped { heard } => {
                        if !self.show_state(agent_state::UNREACHABLE).await {
                            return;
                        }
                        if heard {
                            self.after_drop()
                        } else {
                            self.failed()
                        }
                    }
                },
                Err(e) => {
                    let wait = self.failed();
                    self.log_failure(&e, wait);
                    if !self.show_state(agent_state::UNREACHABLE).await {
                        return;
                    }
                    if e == AgentError::CertificateExpired {
                        self.daemon.renew_certificate_now(self.epoch).await;
                    }
                    wait
                }
            };
            if !self.pause(wait, &certificate).await {
                return;
            }
        }
    }

    /// The physical server of the tunnel. For a tunnel taken over, the one
    /// with its address in the server list, once there is a list; `None`
    /// when there is none.
    async fn node(&self) -> Option<Node> {
        if let Some(node) = &self.tunnel.node {
            return Some(node.clone());
        }
        let server = &self.tunnel.server;
        let Some(endpoint) = self.tunnel.endpoint else {
            tracing::info!(
                "the tunnel to {server} has no known address: its local agent is not reached"
            );
            return None;
        };
        let mut logged_in = self.daemon.logged_in();
        let view = loop {
            logged_in.wait_for(|on| *on).await.ok()?;
            // `catalog` fails only when the session ended meanwhile: the
            // next one is awaited.
            if let Ok(view) = self.daemon.catalog(Duration::MAX).await {
                break view;
            }
        };
        let physical_servers = |named: bool| {
            view.list
                .servers
                .iter()
                .filter(move |logical| !named || logical.name.eq_ignore_ascii_case(server))
                .flat_map(|logical| logical.servers.iter())
                .find(|physical| physical.entry_ip == endpoint)
        };
        match physical_servers(true).or_else(|| physical_servers(false)) {
            Some(physical) => Some(Node {
                domain: physical.domain.to_string(),
                label: physical.label.to_string(),
            }),
            None => {
                tracing::info!(
                    "the address of the tunnel to {server} is not in the server list: its local agent is not reached"
                );
                None
            }
        }
    }

    /// The certificate of the tunnel, once it has one; `None` once it is
    /// gone. A tunnel taken over has one once it is renewed.
    async fn certificate(&self) -> Option<Arc<VpnCertificate>> {
        let mut changes = self.daemon.certificate_changes();
        loop {
            changes.borrow_and_update();
            if let Some(certificate) = connection::tunnel_certificate(&self.daemon, self.epoch)? {
                return Some(certificate);
            }
            changes.changed().await.ok()?;
        }
    }

    /// The keys of the tunnel's session, once its restore, if one is
    /// loading, ends; `None` when it has none. They are kept from then on:
    /// the tunnel keeps them after its session expires.
    async fn keys(&self) -> Option<Arc<VpnKeys>> {
        let session = self.tunnel.session?;
        let mut changes = self.daemon.session.phase_changes();
        loop {
            changes.borrow_and_update();
            match self.daemon.session.keys_of(session) {
                SessionKeys::Ready(keys) => return Some(keys),
                SessionKeys::Gone => return None,
                SessionKeys::Restoring => {}
            }
            changes.changed().await.ok()?;
        }
    }

    async fn connect(
        &self,
        node: &Node,
        certificate: &VpnCertificate,
        keys: &VpnKeys,
    ) -> Result<AgentConnection, AgentError> {
        let endpoints = &self.daemon.config.agent;
        let credentials = AgentCredentials {
            certificate_pem: certificate.pem.clone(),
            ed25519_seed: keys.seed(),
        };
        AgentConnection::connect(
            endpoints.agent,
            endpoints.interface.as_deref(),
            &node.domain,
            &credentials,
            &endpoints.roots,
            endpoints.connect_timeout,
        )
        .await
    }

    /// One session with the agent: the features, then its statuses, until
    /// it ends.
    async fn session(
        &mut self,
        agent: AgentConnection,
        node: &Node,
        certificate: &Arc<VpnCertificate>,
        calls: &mut mpsc::Receiver<StatsReply>,
    ) -> End {
        let (mut reader, mut writer) = agent.split();
        let mut settings = self.daemon.settings();
        let mut account = self.daemon.account();
        let mut certificates = self.daemon.certificate_changes();
        settings.borrow_and_update();
        account.borrow_and_update();
        certificates.borrow_and_update();
        let mut sent = None;
        let mut waiting: Vec<StatsReply> = Vec::new();
        let mut heard = false;
        let mut skipped: u32 = 0;
        let end = 'session: {
            if let Some(end) = self.another_certificate(certificate) {
                break 'session end;
            }
            self.want_forwarding();
            if let Err(e) = self.send_features(&mut writer, node, &mut sent).await {
                tracing::warn!("cannot send the features to the local agent: {e}");
                break 'session End::Dropped { heard };
            }
            loop {
                tokio::select! {
                    read = reader.read() => match read {
                        Ok(Response::Status(status)) => {
                            if status.state == State::Connected {
                                heard = true;
                                self.failures = 0;
                            }
                            if let Some(stats) = &status.statistics {
                                for call in waiting.drain(..) {
                                    let _ = call.send(Ok(stats.clone()));
                                }
                            }
                            if let Some(end) = self.status(status).await {
                                break end;
                            }
                        }
                        Ok(Response::Error { code, description }) => {
                            tracing::warn!("the local agent answered with error {code}");
                            let message = agent_text(&description, || {
                                format!("the local agent answered with error {code}")
                            });
                            // It may be the answer to the question for the
                            // counters: the calls waiting fail at once.
                            for call in waiting.drain(..) {
                                let _ = call.send(Err(DaemonError::InvalidState(format!(
                                    "the local agent answered with an error: {message}"
                                ))));
                            }
                            let shown = connection::show_agent(&self.daemon, self.epoch, |_, error| {
                                *error = (last_error::AGENT.to_string(), message);
                            })
                            .await;
                            if !shown {
                                break End::Gone;
                            }
                        }
                        // The stream is still whole: the next message is read.
                        Err(AgentError::Protocol(e)) => {
                            if skipped == 0 {
                                tracing::warn!("skipped a message of the local agent: {e}");
                            } else {
                                tracing::debug!("skipped a message of the local agent: {e}");
                            }
                            skipped = skipped.saturating_add(1);
                        }
                        Err(e) => {
                            tracing::warn!("the local agent connection dropped: {e}");
                            break End::Dropped { heard };
                        }
                    },
                    changed = settings.changed() => {
                        if changed.is_err() {
                            break End::Gone;
                        }
                        self.want_forwarding();
                        if let Err(e) = self.send_features(&mut writer, node, &mut sent).await {
                            tracing::warn!("cannot send the features to the local agent: {e}");
                            break End::Dropped { heard };
                        }
                    }
                    changed = account.changed() => {
                        if changed.is_err() {
                            break End::Gone;
                        }
                        self.want_forwarding();
                        if let Err(e) = self.send_features(&mut writer, node, &mut sent).await {
                            tracing::warn!("cannot send the features to the local agent: {e}");
                            break End::Dropped { heard };
                        }
                    }
                    changed = certificates.changed() => {
                        if changed.is_err() {
                            break End::Gone;
                        }
                        if let Some(end) = self.another_certificate(certificate) {
                            break end;
                        }
                    }
                    call = calls.recv() => {
                        let Some(call) = call else {
                            break End::Gone;
                        };
                        // One question at a time: the next status answers all.
                        waiting.retain(|call| !call.is_closed());
                        if waiting.len() >= STATS_CALLS {
                            let _ = call.send(Err(busy()));
                            continue;
                        }
                        let ask = waiting.is_empty();
                        waiting.push(call);
                        let question = Request::StatusGet { features_statistics: true };
                        if ask && let Err(e) = writer.send(&question).await {
                            tracing::warn!("cannot ask the local agent for NetShield's counters: {e}");
                            break End::Dropped { heard };
                        }
                    }
                }
            }
        };
        if skipped > 1 {
            tracing::warn!("skipped {skipped} messages of the local agent in this session");
        }
        for call in waiting {
            let _ = call.send(Err(session_ended()));
        }
        if !matches!(end, End::Gone) {
            let _ = tokio::time::timeout(CLOSE_WAIT, writer.close()).await;
        }
        end
    }

    /// `NewCertificate` when the tunnel has a certificate other than
    /// `used`, `Gone` once the tunnel is gone.
    fn another_certificate(&self, used: &Arc<VpnCertificate>) -> Option<End> {
        match connection::tunnel_certificate(&self.daemon, self.epoch) {
            None => Some(End::Gone),
            Some(Some(current)) if !Arc::ptr_eq(&current, used) => Some(End::NewCertificate),
            Some(_) => None,
        }
    }

    /// Shows `status`, and how the session ends because of it, if it does.
    async fn status(&mut self, status: Status) -> Option<End> {
        match status.state {
            State::Connected => {
                self.jailed = false;
                let features = status.features.as_ref();
                if let Some(forwards) = features.and_then(|f| f.port_forwarding) {
                    self.agent_forwards = forwards;
                }
                let netshield = features.and_then(|f| f.netshield_level);
                let shown = connection::show_agent(&self.daemon, self.epoch, |details, _| {
                    details.agent_state = Some(agent_state::CONNECTED);
                    if netshield.is_some() {
                        details.netshield = netshield;
                    }
                })
                .await;
                if !shown {
                    return Some(End::Gone);
                }
                self.want_forwarding();
                None
            }
            State::HardJailed => {
                self.jailed = true;
                self.want_forwarding();
                if !self.show_state(agent_state::JAILED).await {
                    return Some(End::Gone);
                }
                match status.reason {
                    Some(reason) => self.jail(&reason),
                    None => {
                        tracing::warn!("the local agent holds the tunnel back, without a reason");
                        None
                    }
                }
            }
            State::Other(_) => {
                tracing::warn!("the local agent is in a state this version does not know");
                None
            }
        }
    }

    /// What a jail for `reason` does: see [`judge`].
    fn jail(&mut self, reason: &Reason) -> Option<End> {
        let code = reason.code.0;
        tracing::warn!(
            "the local agent holds the tunnel back, reason {code}{}",
            if reason.is_final { ", final" } else { "" }
        );
        match judge(reason, &mut self.last_jail, Instant::now()) {
            Verdict::Renew => Some(End::Renew),
            Verdict::Wait => None,
            Verdict::Refuse(error) => {
                let message = agent_text(&reason.description, || {
                    format!("the local agent refused the tunnel, reason {code}")
                });
                Some(End::Refused((error, message)))
            }
        }
    }

    /// The features the agent should have now; none on the free plan, and
    /// while the plan is not known.
    fn features(&self, node: &Node) -> Option<AgentFeatures> {
        let plan = self.plan();
        if self.tunnel.setup.max_tier(plan)? == 0 {
            return None;
        }
        let effective = self
            .tunnel
            .setup
            .effective(&self.daemon.settings().borrow(), plan)?;
        Some(agent_features(&effective, &node.label))
    }

    /// Sends the features, unless the agent has them from this session.
    async fn send_features(
        &self,
        writer: &mut AgentWriter,
        node: &Node,
        sent: &mut Option<AgentFeatures>,
    ) -> Result<(), AgentError> {
        let Some(features) = self.features(node) else {
            return Ok(());
        };
        if sent.as_ref() == Some(&features) {
            return Ok(());
        }
        writer.send(&Request::FeaturesSet(features.clone())).await?;
        *sent = Some(features);
        Ok(())
    }

    /// Port forwarding while it is in effect, the agent has it and the
    /// tunnel is not jailed.
    fn want_forwarding(&self) {
        let in_effect = self
            .tunnel
            .setup
            .effective(&self.daemon.settings().borrow(), self.plan())
            .is_some_and(|effective| effective.port_forwarding);
        let wanted = in_effect && self.agent_forwards && !self.jailed;
        self.forwarding.send_if_modified(|current| {
            let changed = *current != wanted;
            *current = wanted;
            changed
        });
    }

    /// The account's plan now.
    fn plan(&self) -> Option<u8> {
        self.daemon
            .account()
            .borrow()
            .as_ref()
            .map(|account| account.max_tier)
    }

    async fn show_state(&self, state: &'static str) -> bool {
        connection::show_agent(&self.daemon, self.epoch, |details, _| {
            details.agent_state = Some(state);
        })
        .await
    }

    /// The wait after a connection that failed: 1 s, then twice as long
    /// each time up to 60 s.
    fn failed(&mut self) -> Duration {
        let wait = FAILED_RETRY_FIRST
            .saturating_mul(1 << self.failures.min(6))
            .min(FAILED_RETRY_LAST);
        self.failures = self.failures.saturating_add(1);
        wait
    }

    /// The wait after a drop: at random, up to `drop_retry_max`.
    fn after_drop(&self) -> Duration {
        let max = self.daemon.config.agent.drop_retry_max;
        let millis = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
        Duration::from_millis(rand::rng().random_range(0..=millis))
    }

    fn log_failure(&self, error: &AgentError, wait: Duration) {
        if self.failures <= 1 {
            tracing::warn!(
                "cannot reach the local agent, next try in {} s: {error}",
                wait.as_secs()
            );
        } else {
            tracing::info!(
                "cannot reach the local agent, next try in {} s: {error}",
                wait.as_secs()
            );
        }
    }

    /// Waits `wait`, or less when the tunnel gets a certificate other than
    /// `used`. `false` once the tunnel is gone.
    async fn pause(&self, wait: Duration, used: &Arc<VpnCertificate>) -> bool {
        let mut changes = self.daemon.certificate_changes();
        let sleep = tokio::time::sleep(wait);
        tokio::pin!(sleep);
        loop {
            changes.borrow_and_update();
            match self.another_certificate(used) {
                Some(End::Gone) => return false,
                Some(_) => return true,
                None => {}
            }
            tokio::select! {
                () = &mut sleep => return true,
                changed = changes.changed() => if changed.is_err() {
                    return false;
                },
            }
        }
    }
}

/// What a jail asks for.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// A new certificate, then a new session.
    Renew,
    /// The tunnel goes down with this `LastError` code.
    Refuse(&'static str),
    /// `jailed` until the next status.
    Wait,
}

/// The table of the module documentation, for a jail for `reason` at `now`.
/// `last` is the last jail a new certificate may fix, and when it came.
fn judge(reason: &Reason, last: &mut Option<(ReasonCode, Instant)>, now: Instant) -> Verdict {
    let code = reason.code;
    if code == ReasonCode::CERTIFICATE_EXPIRED {
        return Verdict::Renew;
    }
    if code.is_certificate_problem() {
        let again = last.is_some_and(|(seen, at)| {
            seen == code && now.saturating_duration_since(at) < SAME_JAIL
        });
        *last = Some((code, now));
        return if again {
            Verdict::Refuse(last_error::AGENT)
        } else {
            Verdict::Renew
        };
    }
    if code.is_max_sessions() {
        return Verdict::Refuse(last_error::MAX_SESSIONS);
    }
    if code.is_two_factor() || reason.is_final {
        return Verdict::Refuse(last_error::AGENT);
    }
    Verdict::Wait
}

/// The agent's `description` for `LastError`: without control characters,
/// and at most [`MAX_AGENT_TEXT`] characters; `fallback` when nothing is
/// left to show.
fn agent_text(description: &str, fallback: impl FnOnce() -> String) -> String {
    let text: String = description
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_AGENT_TEXT)
        .collect();
    if text.trim().is_empty() {
        fallback()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(code: i64, is_final: bool) -> Reason {
        Reason {
            code: ReasonCode(code),
            is_final,
            description: String::new(),
        }
    }

    #[test]
    fn jail_table() {
        let now = Instant::now();
        let mut last = None;
        for is_final in [false, true] {
            assert_eq!(
                judge(&reason(86101, is_final), &mut last, now),
                Verdict::Renew
            );
        }
        for code in [86102, 86103, 86105, 86106] {
            let mut last = None;
            assert_eq!(judge(&reason(code, false), &mut last, now), Verdict::Renew);
            let soon = now + Duration::from_secs(59);
            assert_eq!(
                judge(&reason(code, false), &mut last, soon),
                Verdict::Refuse(last_error::AGENT)
            );

            // Another code, or the same one 60 s later, renews again.
            let mut last = None;
            assert_eq!(judge(&reason(code, true), &mut last, now), Verdict::Renew);
            let other = if code == 86102 { 86103 } else { 86102 };
            assert_eq!(judge(&reason(other, false), &mut last, now), Verdict::Renew);
            let later = now + Duration::from_secs(60);
            assert_eq!(
                judge(&reason(other, false), &mut last, later),
                Verdict::Renew
            );
        }
        for code in 86110..=86115 {
            for is_final in [false, true] {
                assert_eq!(
                    judge(&reason(code, is_final), &mut None, now),
                    Verdict::Refuse(last_error::MAX_SESSIONS)
                );
            }
        }
        for code in 86120..=86122 {
            assert_eq!(
                judge(&reason(code, false), &mut None, now),
                Verdict::Refuse(last_error::AGENT)
            );
        }
        for code in [86100, 86104, 86150, 86154, 86199, 0, -1] {
            assert_eq!(judge(&reason(code, false), &mut None, now), Verdict::Wait);
            assert_eq!(
                judge(&reason(code, true), &mut None, now),
                Verdict::Refuse(last_error::AGENT)
            );
        }
    }

    #[test]
    fn agent_text_is_cleaned_and_capped() {
        let fallback = || "fallback".to_string();
        assert_eq!(agent_text("max sessions", fallback), "max sessions");
        assert_eq!(
            agent_text("a\u{1b}[31mb\r\nc\u{7f}\u{85}d", fallback),
            "a[31mbcd"
        );
        let long = "é".repeat(1000);
        let text = agent_text(&long, fallback);
        assert_eq!(text.chars().count(), MAX_AGENT_TEXT);
        assert_eq!(MAX_AGENT_TEXT, 512);
        for empty in ["", "  ", "\n\t\u{0}"] {
            assert_eq!(agent_text(empty, fallback), "fallback");
        }
    }
}
