//! A `velia-helper` in memory, in place of the privileged service: it keeps
//! the policy it was given and answers as the real service does where the
//! daemon depends on it, and it writes what it is asked for into an
//! [`EventLog`] that a fake tunnel shares, so a test sees one order of
//! events.
//!
//! It never touches a bus, the kernel or polkit. The owner rule of the real
//! service is not modelled: a test that needs `NotOwner` sets it with
//! [`FakeHelper::fail_next`].

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use velia_dbus::helper::{HelperError, Policy};

/// One entry of an [`EventLog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A call of the [`FakeHelper`], once it answered, and whether it worked.
    Helper { call: FakeHelperCall, ok: bool },
    /// What a fake tunnel did, such as `up-start wireguard`, `up wireguard`
    /// or `down`.
    Tunnel(String),
    /// Anything else a test writes, such as what a hook saw.
    Note(String),
}

/// The events of several fakes, in the order they happened.
#[derive(Clone, Default)]
pub struct EventLog(Arc<Mutex<Vec<Event>>>);

impl EventLog {
    pub fn push(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }

    pub fn note(&self, text: impl Into<String>) {
        self.push(Event::Note(text.into()));
    }

    pub fn events(&self) -> Vec<Event> {
        self.0.lock().unwrap().clone()
    }
}

/// What a [`FakeHelper`] was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FakeHelperCall {
    Apply(Policy),
    DisableKillSwitch,
    /// A read of the `State` property.
    State,
}

/// The `Apply` reply and the `State` property, without `Owner`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FakeApplied {
    pub blocking: bool,
    pub ipv6_blocked: bool,
    pub split: bool,
    pub api_exception: bool,
    /// `BootFailed`: true until the next boot, whatever is written.
    pub boot_failed: bool,
    /// `BootBlocked`: with `boot_failed`, the static block went in.
    pub boot_blocked: bool,
}

impl FakeApplied {
    /// What the real service puts in place for `policy`, for a caller that
    /// is `velia-daemon.service`.
    pub fn of(policy: &Policy) -> FakeApplied {
        FakeApplied {
            blocking: policy.wants_tables(),
            ipv6_blocked: policy.wants_ipv6_table(),
            split: policy.wants_split(),
            api_exception: policy.wants_tables(),
            boot_failed: false,
            boot_blocked: false,
        }
    }
}

type Hook = Box<dyn Fn(&FakeHelperCall) + Send + Sync>;

/// A copy of `error`: `HelperError` is not `Clone`.
fn copy_of(error: &HelperError) -> HelperError {
    match error {
        HelperError::InvalidArgs(text) => HelperError::InvalidArgs(text.clone()),
        HelperError::NotAuthorized(text) => HelperError::NotAuthorized(text.clone()),
        HelperError::NotOwner(text) => HelperError::NotOwner(text.clone()),
        HelperError::Failed(text) => HelperError::Failed(text.clone()),
        HelperError::Unavailable(text) => HelperError::Unavailable(text.clone()),
    }
}

pub struct FakeHelper {
    log: EventLog,
    calls: Arc<Mutex<Vec<FakeHelperCall>>>,
    failures: Mutex<VecDeque<HelperError>>,
    /// Errors of the next `Apply` calls only.
    apply_failures: Mutex<VecDeque<HelperError>>,
    /// Errors of the next `Apply` calls that carry a `TunnelIndex` only.
    index_failures: Mutex<VecDeque<HelperError>>,
    /// Errors of calls that took effect before they failed.
    lost_answers: Mutex<VecDeque<HelperError>>,
    state_failures: Mutex<VecDeque<HelperError>>,
    /// While set, every call fails with this error, as a service that is
    /// missing (`Unavailable`: the reads of `State` too) or that polkit
    /// refuses.
    failing: Mutex<Option<HelperError>>,
    state: Mutex<FakeApplied>,
    /// While `true`, `Apply` and `DisableKillSwitch` wait.
    held: watch::Sender<bool>,
    /// While `true`, `Apply` alone waits, after `held`.
    applies_held: watch::Sender<bool>,
    delay_ms: AtomicU64,
    started: AtomicUsize,
    hook: Mutex<Option<Hook>>,
    /// Counts the times the service's name appeared on the bus.
    appearances: watch::Sender<u64>,
    /// Counts the hints of `--recover`.
    recoveries: watch::Sender<u64>,
}

impl FakeHelper {
    /// A service with nothing in place, writing into `log`.
    pub fn new(log: EventLog) -> Arc<Self> {
        Arc::new(Self {
            log,
            calls: Arc::default(),
            failures: Mutex::default(),
            apply_failures: Mutex::default(),
            index_failures: Mutex::default(),
            lost_answers: Mutex::default(),
            state_failures: Mutex::default(),
            failing: Mutex::default(),
            state: Mutex::default(),
            held: watch::Sender::new(false),
            applies_held: watch::Sender::new(false),
            delay_ms: AtomicU64::new(0),
            started: AtomicUsize::new(0),
            hook: Mutex::default(),
            appearances: watch::Sender::new(0),
            recoveries: watch::Sender::new(0),
        })
    }

    pub fn log(&self) -> EventLog {
        self.log.clone()
    }

    /// Every call, as it started.
    pub fn calls(&self) -> Vec<FakeHelperCall> {
        self.calls.lock().unwrap().clone()
    }

    /// The policy of every `Apply`, as it started.
    pub fn applies(&self) -> Vec<Policy> {
        self.calls()
            .into_iter()
            .filter_map(|call| match call {
                FakeHelperCall::Apply(policy) => Some(policy),
                _ => None,
            })
            .collect()
    }

    /// How many `Apply` and `DisableKillSwitch` calls started.
    pub fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }

    /// The next `Apply` or `DisableKillSwitch` fails with `error`, after its
    /// delay, and changes nothing. Several calls queue several failures.
    pub fn fail_next(&self, error: HelperError) {
        self.failures.lock().unwrap().push_back(error);
    }

    /// The next `Apply` fails with `error` and changes nothing; a
    /// `DisableKillSwitch` does not take it.
    pub fn fail_next_apply(&self, error: HelperError) {
        self.apply_failures.lock().unwrap().push_back(error);
    }

    /// The next `Apply` that carries a `TunnelIndex` fails with `error`,
    /// nothing changed: the service refused the tunnel's index.
    pub fn fail_next_index_apply(&self, error: HelperError) {
        self.index_failures.lock().unwrap().push_back(error);
    }

    /// The next `Apply` or `DisableKillSwitch` does what it was asked, then
    /// fails with `error`, as a call whose answer is lost or late.
    pub fn lose_next_answer(&self, error: HelperError) {
        self.lost_answers.lock().unwrap().push_back(error);
    }

    fn lost_answer(&self) -> Option<HelperError> {
        self.lost_answers.lock().unwrap().pop_front()
    }

    /// The next read of `State` fails with `error`.
    pub fn fail_next_state(&self, error: HelperError) {
        self.state_failures.lock().unwrap().push_back(error);
    }

    /// From now on every `Apply` and `DisableKillSwitch` fails with
    /// `error`, and so does every read of `State` when it is `Unavailable`;
    /// `None` ends it.
    pub fn set_failing(&self, error: Option<HelperError>) {
        *self.failing.lock().unwrap() = error;
    }

    fn failing(&self) -> Option<HelperError> {
        self.failing.lock().unwrap().as_ref().map(copy_of)
    }

    /// What is in place now, as the kernel would say.
    pub fn state_now(&self) -> FakeApplied {
        *self.state.lock().unwrap()
    }

    /// Puts `state` in place, as a call that failed halfway, or another
    /// user, would.
    pub fn set_state(&self, state: FakeApplied) {
        *self.state.lock().unwrap() = state;
    }

    /// `Apply` and `DisableKillSwitch` wait until [`Self::release`], as on a
    /// password dialog or a slow kernel.
    pub fn hold(&self) {
        self.held.send_replace(true);
    }

    pub fn release(&self) {
        self.held.send_replace(false);
    }

    /// `Apply` alone waits until [`Self::release_applies`]: a call can then
    /// answer after a `DisableKillSwitch` that started later, as the real
    /// service's queue may let happen.
    pub fn hold_applies(&self) {
        self.applies_held.send_replace(true);
    }

    pub fn release_applies(&self) {
        self.applies_held.send_replace(false);
    }

    /// Every `Apply` and `DisableKillSwitch` takes `delay`.
    pub fn set_delay(&self, delay: Duration) {
        let millis = u64::try_from(delay.as_millis()).expect("a short delay");
        self.delay_ms.store(millis, Ordering::SeqCst);
    }

    /// The service's name appears on the bus, as when D-Bus starts it.
    pub fn announce(&self) {
        self.appearances.send_modify(|count| *count += 1);
    }

    /// Returns at the next [`Self::announce`].
    pub async fn appeared(&self) {
        let mut appearances = self.appearances.subscribe();
        appearances.borrow_and_update();
        let _ = appearances.changed().await;
    }

    /// The hint `velia-helper --recover` sends when it is done.
    pub fn announce_recovery(&self) {
        self.recoveries.send_modify(|count| *count += 1);
    }

    /// Returns at the next [`Self::announce_recovery`].
    pub async fn recovered(&self) {
        let mut recoveries = self.recoveries.subscribe();
        recoveries.borrow_and_update();
        let _ = recoveries.changed().await;
    }

    /// `hook` runs at the start of every call, before any wait: a test
    /// writes there what it sees at that moment.
    pub fn on_call(&self, hook: impl Fn(&FakeHelperCall) + Send + Sync + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }

    fn begin(&self, call: &FakeHelperCall) {
        self.calls.lock().unwrap().push(call.clone());
        if let Some(hook) = self.hook.lock().unwrap().as_ref() {
            hook(call);
        }
    }

    async fn wait(&self) {
        self.started.fetch_add(1, Ordering::SeqCst);
        let mut held = self.held.subscribe();
        held.wait_for(|held| !held)
            .await
            .expect("the fake helper is alive");
        let delay = self.delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
    }

    fn failure(&self) -> Option<HelperError> {
        self.failures.lock().unwrap().pop_front()
    }

    fn done(&self, call: FakeHelperCall, ok: bool) {
        self.log.push(Event::Helper { call, ok });
    }

    /// `Apply`: puts `policy` in place and answers what is in place.
    pub async fn apply(&self, policy: Policy) -> Result<FakeApplied, HelperError> {
        let call = FakeHelperCall::Apply(policy.clone());
        self.begin(&call);
        self.wait().await;
        let mut held = self.applies_held.subscribe();
        held.wait_for(|held| !held)
            .await
            .expect("the fake helper is alive");
        if let Err(e) = policy.validate() {
            self.done(call, false);
            return Err(HelperError::InvalidArgs(e.0));
        }
        let index_failure = policy
            .tunnel_index
            .and_then(|_| self.index_failures.lock().unwrap().pop_front());
        let apply_failure =
            index_failure.or_else(|| self.apply_failures.lock().unwrap().pop_front());
        if let Some(error) = apply_failure
            .or_else(|| self.failure())
            .or_else(|| self.failing())
        {
            self.done(call, false);
            return Err(error);
        }
        let applied = {
            let mut state = self.state.lock().unwrap();
            *state = FakeApplied {
                boot_failed: state.boot_failed,
                boot_blocked: state.boot_blocked,
                ..FakeApplied::of(&policy)
            };
            *state
        };
        if let Some(error) = self.lost_answer() {
            self.done(call, false);
            return Err(error);
        }
        self.done(call, true);
        Ok(applied)
    }

    /// `DisableKillSwitch`: removes everything.
    pub async fn disable_kill_switch(&self) -> Result<(), HelperError> {
        let call = FakeHelperCall::DisableKillSwitch;
        self.begin(&call);
        self.wait().await;
        if let Some(error) = self.failure().or_else(|| self.failing()) {
            self.done(call, false);
            return Err(error);
        }
        {
            let mut state = self.state.lock().unwrap();
            *state = FakeApplied {
                boot_failed: state.boot_failed,
                boot_blocked: state.boot_blocked,
                ..FakeApplied::default()
            };
        }
        if let Some(error) = self.lost_answer() {
            self.done(call, false);
            return Err(error);
        }
        self.done(call, true);
        Ok(())
    }

    /// The `State` property.
    pub async fn state(&self) -> Result<FakeApplied, HelperError> {
        let call = FakeHelperCall::State;
        self.begin(&call);
        let missing = self
            .failing()
            .filter(|error| matches!(error, HelperError::Unavailable(_)));
        if let Some(error) = self.state_failures.lock().unwrap().pop_front().or(missing) {
            self.done(call, false);
            return Err(error);
        }
        self.done(call, true);
        Ok(self.state_now())
    }
}
