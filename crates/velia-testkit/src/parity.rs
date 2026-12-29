//! One script, two daemons: the same steps run against the real
//! `velia-daemon` (with its test doubles for the service, the tunnel and the
//! API) and against [`FakeDaemon`](crate::FakeDaemon), and after each step
//! the same [`Observed`] must come out of both. `velia-daemon`'s
//! `tests/fake_parity.rs` holds the scripts: every behaviour of the daemon
//! that a page of the app uses has one.
//!
//! A step is observed once the daemon is quiet: 300 ms without
//! `PropertiesChanged` while `ConnectionState` is not `connecting`,
//! `reconnecting` or `disconnecting`, at most 5 s after the step. Every value
//! is in D-Bus text form, dictionaries with their keys in order.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use velia_core::recents::TargetValue;
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_dbus::{Daemon1Proxy, DaemonError, connection_state, keys};
use zbus::{DBusError, OwnedVariant, Variant};

pub use crate::fake_daemon::FakeHelperMode;

/// A future of a [`Rig`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The quiet that ends a step.
const QUIET: Duration = Duration::from_millis(300);
/// The longest a step is waited for.
const STEP_LIMIT: Duration = Duration::from_secs(5);
/// The account of every script.
pub const USERNAME: &str = "velia-test";

/// What a client sees of a daemon after a step.
#[derive(Clone, Debug, PartialEq)]
pub struct Observed {
    pub session_state: String,
    pub connection_state: String,
    pub kill_switch_active: bool,
    pub helper_state: String,
    /// The code of `LastError`, or `call:<Name>` when the step's call
    /// failed with the error `<Name>`.
    pub last_error_code: String,
    pub settings: BTreeMap<String, String>,
    pub protection_applied: BTreeMap<String, String>,
    pub pending: Vec<String>,
    pub recents: Vec<String>,
    pub wifi: BTreeMap<String, String>,
    /// `Server` of `Connection`, empty without one. The rig of the real
    /// daemon serves the fake's servers ([`proton_servers`]), so the
    /// choices compare.
    pub server: String,
    /// The reply of the step: of `Login` its result, then its `Methods`; of
    /// `SetSettings` and `ResetSettings` the `pending` keys; empty for the
    /// other steps and after an error.
    pub reply: String,
    /// The values of `ConnectionState` signalled during the step, each
    /// change once.
    pub states: Vec<String>,
    /// Each change of `ConnectionState`, `KillSwitchActive` or
    /// `HelperState` signalled during the step, as the three values after
    /// that signal, such as `connecting ks=true helper=ready` (the
    /// kill switch in the transitions).
    pub transitions: Vec<String>,
}

/// One step of a script.
#[derive(Clone, Debug)]
pub enum Step {
    /// `Login` of [`USERNAME`] with this password.
    Login(&'static str),
    /// `Login` with this password, after a CAPTCHA solved with this token.
    LoginWithToken(&'static str, &'static str),
    Connect(BTreeMap<String, TargetValue>),
    Disconnect,
    Reconnect,
    Logout,
    SetSettings(Vec<(&'static str, OwnedVariant)>),
    ResetSettings,
    DisableKillSwitch,
    /// The service changes its mode.
    Helper(FakeHelperMode),
    /// The tunnel goes down without a `Disconnect`.
    TunnelLost,
    /// An administrator ran `velia-helper --recover`: nothing of Velia is
    /// left in the kernel, and the service sends its hint.
    Recovered,
}

/// A daemon a script runs against.
pub trait Rig: Sync {
    /// A client of the daemon that reads every property from it, never
    /// from a cache.
    fn proxy(&self) -> &Daemon1Proxy<'static>;
    /// The service takes `mode` from now on.
    fn helper(&self, mode: FakeHelperMode) -> BoxFuture<'_, ()>;
    /// The tunnel goes down without a `Disconnect`.
    fn tunnel_lost(&self) -> BoxFuture<'_, ()>;
    /// `velia-helper --recover` removed every rule and sent its hint.
    fn recovered(&self) -> BoxFuture<'_, ()>;
}

/// The servers of the fake daemon's logged-in scenarios as raw logical
/// servers of the fake Proton API, for the rig of the real daemon.
pub fn proton_servers() -> Vec<serde_json::Value> {
    crate::fake_daemon::SERVERS
        .iter()
        .enumerate()
        .map(
            |(i, &(name, exit, entry, city, state, tier, features, load, score))| {
                let last = u8::try_from(i + 10).unwrap_or(250);
                let mut server = crate::located_logical(
                    name,
                    exit,
                    city.unwrap_or_default(),
                    state,
                    score,
                    std::net::Ipv4Addr::new(198, 18, 78, last),
                );
                server["EntryCountry"] = serde_json::json!(entry);
                server["City"] = serde_json::json!(city);
                server["Tier"] = serde_json::json!(tier);
                server["Features"] = serde_json::json!(features);
                server["Load"] = serde_json::json!(load);
                server
            },
        )
        .collect()
}

/// A target of [`Step::Connect`] from its pairs.
pub fn target(pairs: &[(&str, TargetValue)]) -> BTreeMap<String, TargetValue> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), value.clone()))
        .collect()
}

/// `value` in D-Bus text form, the entries of a dictionary in the order of
/// their keys, at any depth.
fn shown(value: &OwnedVariant) -> String {
    if let Ok(dict) = HashMap::<String, OwnedVariant>::try_from(value.clone()) {
        return shown_dict(&dict);
    }
    if let Ok(list) = Vec::<HashMap<String, OwnedVariant>>::try_from(value.clone()) {
        let items: Vec<String> = list.iter().map(shown_dict).collect();
        return format!("[{}]", items.join(", "));
    }
    value.to_string()
}

fn shown_dict(dict: &HashMap<String, OwnedVariant>) -> String {
    let sorted: BTreeMap<&String, String> = dict.iter().map(|(k, v)| (k, shown(v))).collect();
    let items: Vec<String> = sorted
        .into_iter()
        .map(|(key, value)| format!("{key}: {value}"))
        .collect();
    format!("{{{}}}", items.join(", "))
}

fn shown_map(dict: &HashMap<String, OwnedVariant>) -> BTreeMap<String, String> {
    dict.iter().map(|(k, v)| (k.clone(), shown(v))).collect()
}

/// What `proxy` shows now.
pub async fn observe(proxy: &Daemon1Proxy<'_>) -> Observed {
    let connection = proxy.connection().await.unwrap_or_default();
    let server = connection
        .get(keys::SERVER)
        .and_then(|v| String::try_from(v.clone()).ok())
        .unwrap_or_default();
    Observed {
        session_state: proxy.session_state().await.unwrap_or_default(),
        connection_state: proxy.connection_state().await.unwrap_or_default(),
        kill_switch_active: proxy.kill_switch_active().await.unwrap_or_default(),
        helper_state: proxy.helper_state().await.unwrap_or_default(),
        last_error_code: proxy.last_error().await.unwrap_or_default().0,
        settings: shown_map(&proxy.settings().await.unwrap_or_default()),
        protection_applied: shown_map(&proxy.protection_applied().await.unwrap_or_default()),
        pending: proxy.pending_settings().await.unwrap_or_default(),
        recents: proxy
            .recents()
            .await
            .unwrap_or_default()
            .iter()
            .map(shown_dict)
            .collect(),
        wifi: shown_map(&proxy.wifi().await.unwrap_or_default()),
        server,
        reply: String::new(),
        states: Vec::new(),
        transitions: Vec::new(),
    }
}

/// A state with the kill switch and the service, as in
/// [`Observed::transitions`].
fn transition(state: &str, active: bool, helper: &str) -> String {
    format!("{state} ks={active} helper={helper}")
}

/// The short name of a `Daemon1` error, such as `InvalidState`.
fn error_name(error: &DaemonError) -> String {
    let name = error.name();
    name.as_str()
        .rsplit('.')
        .next()
        .unwrap_or(name.as_str())
        .to_string()
}

/// The read end of a pipe that holds `password`.
fn password_fd(password: &str) -> OwnedFd {
    use std::io::Write;
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer
        .write_all(password.as_bytes())
        .expect("write the password");
    drop(writer);
    reader.into()
}

/// `Login`'s reply as text: the result, then the methods.
fn login_reply(reply: (String, HashMap<String, OwnedVariant>)) -> String {
    let (result, details) = reply;
    let methods = details
        .get(keys::METHODS)
        .and_then(|v| Vec::<String>::try_from(v.clone()).ok())
        .unwrap_or_default();
    if methods.is_empty() {
        result
    } else {
        format!("{result} {methods:?}")
    }
}

/// Runs `step` on `rig`: the reply, or the error's name.
async fn perform(rig: &dyn Rig, step: &Step) -> Result<String, String> {
    let proxy = rig.proxy();
    let failed = |e: DaemonError| error_name(&e);
    match step {
        Step::Login(password) => proxy
            .login(USERNAME, password_fd(password).into(), HashMap::new())
            .await
            .map(login_reply)
            .map_err(failed),
        Step::LoginWithToken(password, token) => {
            let options = HashMap::from([
                (keys::HUMAN_VERIFICATION_TOKEN, Variant::from(*token)),
                (keys::HUMAN_VERIFICATION_TYPE, Variant::from("captcha")),
            ]);
            proxy
                .login(USERNAME, password_fd(password).into(), options)
                .await
                .map(login_reply)
                .map_err(failed)
        }
        Step::Connect(target) => {
            let target: HashMap<&str, Variant<'_>> = target
                .iter()
                .map(|(key, value)| {
                    let value = match value {
                        TargetValue::Text(text) => Variant::from(text.as_str()),
                        TargetValue::Flag(flag) => Variant::from(*flag),
                    };
                    (key.as_str(), value)
                })
                .collect();
            proxy.connect(target).await.map(drop).map_err(failed)?;
            Ok(String::new())
        }
        Step::Disconnect => proxy
            .disconnect()
            .await
            .map(|()| String::new())
            .map_err(failed),
        Step::Reconnect => proxy
            .reconnect()
            .await
            .map(|()| String::new())
            .map_err(failed),
        Step::Logout => proxy.logout().await.map(|()| String::new()).map_err(failed),
        Step::SetSettings(pairs) => {
            let changes: HashMap<&str, Variant<'_>> = pairs
                .iter()
                .map(|(key, value)| (*key, Variant::from(value.clone())))
                .collect();
            proxy
                .set_settings(changes)
                .await
                .map(|pending| format!("pending {pending:?}"))
                .map_err(failed)
        }
        Step::ResetSettings => proxy
            .reset_settings()
            .await
            .map(|pending| format!("pending {pending:?}"))
            .map_err(failed),
        Step::DisableKillSwitch => proxy
            .disable_kill_switch()
            .await
            .map(|()| String::new())
            .map_err(failed),
        Step::Helper(mode) => {
            rig.helper(*mode).await;
            Ok(String::new())
        }
        Step::TunnelLost => {
            rig.tunnel_lost().await;
            Ok(String::new())
        }
        Step::Recovered => {
            rig.recovered().await;
            Ok(String::new())
        }
    }
}

/// Whether `state` is on its way somewhere: a step is not over then.
fn moving(state: &str) -> bool {
    [
        connection_state::CONNECTING,
        connection_state::RECONNECTING,
        connection_state::DISCONNECTING,
    ]
    .contains(&state)
}

/// Runs `script` on `rig`: one [`Observed`] per step, once the daemon is
/// quiet.
pub async fn run(rig: &dyn Rig, script: &[Step]) -> Vec<Observed> {
    let connection = rig.proxy().inner().connection().clone();
    let properties = zbus::fdo::PropertiesProxy::builder(&connection)
        .destination(DAEMON_BUS_NAME)
        .path(DAEMON_OBJECT_PATH)
        .build()
        .await
        .expect("a Properties proxy");
    let mut observed = Vec::with_capacity(script.len());
    for step in script {
        // Subscribed before the step, so that no change is missed.
        let mut changes = properties
            .receive_properties_changed()
            .await
            .expect("the PropertiesChanged stream");
        let mut active = rig.proxy().kill_switch_active().await.unwrap_or_default();
        let mut helper = rig.proxy().helper_state().await.unwrap_or_default();
        let mut current = rig.proxy().connection_state().await.unwrap_or_default();
        let mut last = transition(&current, active, &helper);
        let outcome = perform(rig, step).await;
        let started = Instant::now();
        let mut states: Vec<String> = Vec::new();
        let mut transitions: Vec<String> = Vec::new();
        loop {
            let left = STEP_LIMIT.saturating_sub(started.elapsed());
            if left.is_zero() {
                break;
            }
            match tokio::time::timeout(QUIET.min(left), changes.next()).await {
                Ok(Some(signal)) => {
                    let Ok(args) = signal.args() else { continue };
                    let changed = args.changed_properties();
                    let value = |name: &str| {
                        changed
                            .get(name)
                            .and_then(|value| OwnedVariant::try_from(value.clone()).ok())
                    };
                    if let Some(value) = value("KillSwitchActive")
                        && let Ok(value) = bool::try_from(value)
                    {
                        active = value;
                    }
                    if let Some(value) = value("HelperState")
                        && let Ok(value) = String::try_from(value)
                    {
                        helper = value;
                    }
                    if let Some(state) = value("ConnectionState")
                        && let Ok(state) = String::try_from(state)
                    {
                        if states.last() != Some(&state) {
                            states.push(state.clone());
                        }
                        current = state;
                    }
                    let now = transition(&current, active, &helper);
                    if now != last {
                        transitions.push(now.clone());
                        last = now;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let state = rig.proxy().connection_state().await.unwrap_or_default();
                    if !moving(&state) {
                        break;
                    }
                }
            }
        }
        let mut seen = observe(rig.proxy()).await;
        // A change whose signal was still on its way when the quiet ended.
        if !states.is_empty() && states.last() != Some(&seen.connection_state) {
            states.push(seen.connection_state.clone());
        }
        let now = transition(
            &seen.connection_state,
            seen.kill_switch_active,
            &seen.helper_state,
        );
        if now != last {
            transitions.push(now);
        }
        seen.states = states;
        seen.transitions = transitions;
        match outcome {
            Ok(reply) => seen.reply = reply,
            Err(name) => seen.last_error_code = format!("call:{name}"),
        }
        observed.push(seen);
    }
    observed
}

/// The value of a `Step::SetSettings` pair.
pub fn value<'a>(value: impl Into<Variant<'a>>) -> OwnedVariant {
    value
        .into()
        .try_into_owned()
        .expect("a value without a file descriptor")
}
