//! The account session: login with the password, the second factor and the
//! human verification relay, logout, the restore at start, and the copy kept
//! in the [`SessionStore`].
//!
//! # Concurrency
//!
//! `Session::core` holds the phase of the session. Every check and change of
//! the phase happens under it, without an `.await`. `SessionState`,
//! `AccountName` and `SessionPersistent` are derived from the phase each time
//! the state is published, so the last publish always shows the current phase.
//!
//! `Session::steps` is held by every step that changes the session of the API
//! client: the API part of `Login` and `SubmitTotp`, and `Logout` with its
//! server logout, which goes on in the background after the reply. A second
//! login is refused by the phase before it would wait for `steps`. The one
//! change without it: a `Login` that drops a pending second factor clears
//! that session, which no step uses then. Work that started under one epoch
//! and finds another one is stale and changes nothing.
//!
//! A `Logout` cancels a `Login` that has sent nothing yet: one that reads its
//! password, through `logouts`, and one that waits for `steps`, through the
//! phase. It waits only for a login step that talks to the API.
//!
//! Store operations may never finish (an unlock prompt nobody answers), so
//! they run in a task of their own, in order, and nothing waits for them but
//! [`Session::shutdown`] at exit, for a bounded time.
//!
//! Lock order: the state lock of the `StateHandle`, then `core`, then `saved`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use velia_api::keys::VpnKeys;
use velia_api::{ApiClient, SessionTokens};
use velia_dbus::{DaemonError, last_error, session_state};
use zbus::Variant;

use crate::Daemon;
use crate::state::DaemonState;
use crate::store::{SessionStore, StoredSession};

mod inputs;
mod login;
mod logout;
mod marker;
mod restore;

pub(crate) use login::{login, submit_totp};
use login::{login_cancelled, login_refusal};
pub(crate) use logout::{logout, session_expired};
use marker::ForgetMarker;
pub use restore::RESTORE_LIMIT;
use restore::{Queued, StoreCommand};
pub(crate) use restore::{begin_restore, start};

/// The store's share of a stop: a store call that never finishes, as on an
/// unanswered unlock prompt, holds a stop no longer than this.
const STORE_WAIT: Duration = Duration::from_secs(10);

/// The details of a `Login` or `SubmitTotp` reply.
pub(crate) type Details = HashMap<&'static str, Variant<'static>>;

/// `(result, details)` of a `Login` or `SubmitTotp` reply.
pub(crate) type Reply = (&'static str, Details);

/// What the account may use, from `GET /vpn/v2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    /// Highest server tier the account may use; 0 is the free plan.
    pub max_tier: u8,
    pub plan_name: Option<String>,
}

enum Phase {
    LoggedOut,
    /// The saved session is loading. Replacing the phase drops the sender,
    /// which stops the restore; [`Session::end`] sends on it first, so that
    /// the restore ends on the server the session it may still read.
    Restoring {
        stop: oneshot::Sender<()>,
    },
    /// A `Login` waits for `steps` and has sent nothing yet.
    LoginQueued,
    /// A `Login` talks to the API.
    LoggingIn,
    /// The password was accepted and a second factor is due.
    TwoFactor {
        account_name: String,
    },
    /// A `SubmitTotp` talks to the API; it keeps the account name.
    SubmittingTotp,
    LoggedIn(Account),
}

struct Account {
    name: String,
    keys: Arc<VpnKeys>,
    /// The store holds the current tokens.
    persistent: bool,
}

struct Core {
    phase: Phase,
    /// Changed by the start of every login, restore, logout and expiry.
    epoch: u64,
    /// The number of the last Delete queued for the store.
    last_delete: u64,
    /// The epoch of the restore begun at start, if one began.
    restore: Option<u64>,
}

/// What the session of an epoch holds for a tunnel that uses its keys.
pub(crate) enum SessionKeys {
    Ready(Arc<VpnKeys>),
    /// Its restore is loading.
    Restoring,
    /// It ended, or never came.
    Gone,
}

pub(crate) struct Session {
    store: Arc<dyn SessionStore>,
    /// Never held across an `.await`.
    core: Mutex<Core>,
    /// Held by every step that changes the session of the API client.
    steps: Arc<tokio::sync::Mutex<()>>,
    logged_in: watch::Sender<bool>,
    account: watch::Sender<Option<AccountInfo>>,
    store_commands: watch::Sender<Queued>,
    /// The number of the last store command done.
    store_done: watch::Sender<u64>,
    /// The session generation of the API client whose tokens the token
    /// watcher has handled.
    tokens_handled: watch::Sender<u64>,
    /// Counts the `Logout` calls: a `Login` reading its password stops at
    /// the next one.
    logouts: watch::Sender<u64>,
    /// Counts the changes of the phase.
    phase_changes: watch::Sender<u64>,
    /// What the store holds, as far as this daemon knows. Never held across
    /// an `.await`.
    saved: Mutex<Option<Arc<StoredSession>>>,
    forget_marker: ForgetMarker,
}

impl Session {
    pub(crate) fn new(store: Arc<dyn SessionStore>) -> Self {
        Self {
            store,
            core: Mutex::new(Core {
                phase: Phase::LoggedOut,
                epoch: 0,
                last_delete: 0,
                restore: None,
            }),
            steps: Arc::new(tokio::sync::Mutex::new(())),
            logged_in: watch::Sender::new(false),
            account: watch::Sender::new(None),
            store_commands: watch::Sender::new(Queued {
                number: 0,
                command: StoreCommand::Idle,
            }),
            store_done: watch::Sender::new(0),
            tokens_handled: watch::Sender::new(0),
            logouts: watch::Sender::new(0),
            phase_changes: watch::Sender::new(0),
            saved: Mutex::new(None),
            forget_marker: ForgetMarker::new(),
        }
    }

    pub(crate) fn logged_in(&self) -> watch::Receiver<bool> {
        self.logged_in.subscribe()
    }

    pub(crate) fn account(&self) -> watch::Receiver<Option<AccountInfo>> {
        self.account.subscribe()
    }

    pub(crate) fn vpn_keys(&self) -> Option<Arc<VpnKeys>> {
        match &self.core().phase {
            Phase::LoggedIn(account) => Some(Arc::clone(&account.keys)),
            _ => None,
        }
    }

    /// The epoch of the ready session, which it keeps until it ends, and its
    /// key pair.
    pub(crate) fn ready(&self) -> Option<(u64, Arc<VpnKeys>)> {
        let core = self.core();
        match &core.phase {
            Phase::LoggedIn(account) => Some((core.epoch, Arc::clone(&account.keys))),
            _ => None,
        }
    }

    /// Whether the saved session is loading, as at start.
    pub(crate) fn is_restoring(&self) -> bool {
        matches!(self.core().phase, Phase::Restoring { .. })
    }

    /// What the session of `epoch` holds now, read under one lock.
    pub(crate) fn keys_of(&self, epoch: u64) -> SessionKeys {
        let core = self.core();
        if core.epoch != epoch {
            return SessionKeys::Gone;
        }
        match &core.phase {
            Phase::LoggedIn(account) => SessionKeys::Ready(Arc::clone(&account.keys)),
            Phase::Restoring { .. } => SessionKeys::Restoring,
            _ => SessionKeys::Gone,
        }
    }

    /// Changes at every change of the phase, such as the end of a restore,
    /// with or without a session.
    pub(crate) fn phase_changes(&self) -> watch::Receiver<u64> {
        self.phase_changes.subscribe()
    }

    /// The epoch of the restore begun at start, if one began: the session a
    /// tunnel that ran before the start may use, if it was restored.
    pub(crate) fn restored(&self) -> Option<u64> {
        self.core().restore
    }

    /// At a stop: waits for a token refresh in flight, then for the token
    /// watcher to hand the newest tokens to the store, then for the store to
    /// carry out every command queued, for at most 10 s, and for the writer
    /// of the forget-session marker to put the latest wish on disk, even
    /// when the store hangs. A refresh that started meanwhile makes it begin
    /// again. All within `limit`; whether it all happened.
    pub(crate) async fn shutdown(&self, api: &ApiClient, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || !api.wait_refresh_idle(left).await {
                return false;
            }
            let generation = *api.session_changes().borrow();
            let mut handled = self.tokens_handled.subscribe();
            let wait = handled.wait_for(|handled| *handled >= generation);
            // The answer is a borrow of the channel: dropped at once.
            let handed = matches!(tokio::time::timeout_at(deadline, wait).await, Ok(Ok(_)));
            let store_deadline = deadline.min(Instant::now() + STORE_WAIT);
            let drained = handed && self.drain_store(store_deadline).await;
            // On disk even when the store hangs.
            let marked = self.forget_marker.written(deadline).await;
            if !(drained && marked) {
                return false;
            }
            let settled = *api.session_changes().borrow() == generation
                && api.wait_refresh_idle(Duration::ZERO).await;
            if settled {
                return true;
            }
        }
    }

    /// Waits until `deadline` for the store task to carry out every command
    /// queued so far; whether it did.
    pub(super) async fn drain_store(&self, deadline: Instant) -> bool {
        let queued = self.store_commands.borrow().number;
        let mut done = self.store_done.subscribe();
        let wait = done.wait_for(|done| *done >= queued);
        matches!(tokio::time::timeout_at(deadline, wait).await, Ok(Ok(_)))
    }

    fn core(&self) -> MutexGuard<'_, Core> {
        lock(&self.core)
    }

    /// Queues `command` for the store task; its number. Called under `core`.
    fn queue(&self, command: StoreCommand) -> u64 {
        let mut number = 0;
        self.store_commands.send_modify(|queued| {
            queued.number += 1;
            queued.command = command;
            number = queued.number;
        });
        number
    }

    fn is_current(&self, epoch: u64) -> bool {
        self.core().epoch == epoch
    }

    /// Sets `phase` if no other work started since `epoch`.
    fn set_phase(&self, epoch: u64, phase: Phase) {
        let mut core = self.core();
        if core.epoch == epoch {
            core.phase = phase;
            self.phase_changed();
        }
    }

    /// Tells `phase_changes`. Called under `core`, with the phase changed or
    /// about to change.
    fn phase_changed(&self) {
        self.phase_changes
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// Notifies the watchers only of a real change.
    fn set_logged_in(&self, value: bool) {
        self.logged_in.send_if_modified(|current| {
            let changed = *current != value;
            *current = value;
            changed
        });
    }

    fn set_account(&self, account: Option<AccountInfo>) {
        self.account.send_if_modified(|current| {
            let changed = *current != account;
            *current = account;
            changed
        });
    }

    /// Ends whatever session there is: logged out, a new epoch, and the store
    /// forgets the session. A restore still loading ends on the server the
    /// session it reads.
    fn end(&self, core: &mut Core) {
        core.epoch += 1;
        if let Phase::Restoring { stop } = std::mem::replace(&mut core.phase, Phase::LoggedOut) {
            // The restore is gone if the send fails.
            let _ = stop.send(());
        }
        self.phase_changed();
        self.set_logged_in(false);
        self.set_account(None);
        // Before the Delete is queued: the store task may reach it at once,
        // or only behind a save that never finishes.
        self.forget_marker.want();
        core.last_delete = self.queue(StoreCommand::Delete);
    }

    /// After the store carried out command `number`: a session the user
    /// logged out of is no longer saved, unless a later Delete waits.
    fn store_done_with(&self, number: u64) {
        let core = self.core();
        if core.last_delete <= number {
            self.forget_marker.release();
        }
    }

    /// Counts a `Logout`: a `Login` that reads its password stops. Called
    /// under `core`, as [`Self::begin_login`] reads the count.
    fn count_logout(&self) {
        self.logouts.send_modify(|count| *count += 1);
    }

    /// Asks the store task to save the current tokens, while logged in.
    fn queue_save(&self, core: &Core, api: &ApiClient) {
        let Phase::LoggedIn(account) = &core.phase else {
            return;
        };
        let Some(tokens) = api.session_tokens() else {
            return;
        };
        let session = StoredSession {
            uid: tokens.uid,
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            account_name: account.name.clone(),
            vpn_key_seed: account.keys.seed(),
        };
        self.queue(StoreCommand::Save(Arc::new(session)));
    }

    /// Refuses a login while logged in or while another login step runs.
    fn login_allowed(&self) -> Result<(), DaemonError> {
        login_refusal(&self.core().phase)
    }

    /// Queues a login, unless [`Self::login_allowed`] refuses it or a
    /// `Logout` came after `logouts` was read. A restore stops, and a pending
    /// second factor is dropped: its tokens are returned, to end that session
    /// on the server.
    fn begin_login(
        &self,
        api: &ApiClient,
        logouts: &watch::Receiver<u64>,
    ) -> Result<(u64, Option<SessionTokens>), DaemonError> {
        let mut core = self.core();
        if logouts.has_changed().unwrap_or(true) {
            return Err(login_cancelled());
        }
        login_refusal(&core.phase)?;
        let dropped = match core.phase {
            Phase::TwoFactor { .. } => {
                let tokens = api.session_tokens();
                // A login that a logout cancels leaves no dead session behind.
                api.clear_session();
                tokens
            }
            _ => None,
        };
        core.epoch += 1;
        core.phase = Phase::LoginQueued;
        self.phase_changed();
        Ok((core.epoch, dropped))
    }

    /// Lets the login of `epoch` talk to the API, unless a logout cancelled
    /// it while it waited for `steps`.
    fn begin_login_step(&self, epoch: u64) -> Result<(), DaemonError> {
        let mut core = self.core();
        if core.epoch != epoch {
            return Err(login_cancelled());
        }
        core.phase = Phase::LoggingIn;
        self.phase_changed();
        Ok(())
    }

    /// Starts sending a second factor code: only while it is due.
    fn begin_totp(&self) -> Result<(u64, String), DaemonError> {
        let mut core = self.core();
        let Phase::TwoFactor { account_name } = &mut core.phase else {
            return Err(DaemonError::InvalidState(
                "no second factor is due: log in first".into(),
            ));
        };
        let account_name = std::mem::take(account_name);
        core.phase = Phase::SubmittingTotp;
        self.phase_changed();
        Ok((core.epoch, account_name))
    }
}

/// A poisoned lock still holds a whole value: every change under these locks
/// is a set of assignments without a panic in between.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `SessionState`, `AccountName`, `SessionPersistent` and `MaxTier` of
/// `core` and of the plan the session read.
fn apply_phase(state: &mut DaemonState, session: &Session, core: &Core) {
    state.session_state = match &core.phase {
        Phase::LoggedOut | Phase::LoginQueued | Phase::LoggingIn => session_state::LOGGED_OUT,
        Phase::Restoring { .. } => session_state::RESTORING,
        Phase::TwoFactor { .. } | Phase::SubmittingTotp => session_state::TWO_FACTOR_REQUIRED,
        Phase::LoggedIn(_) => session_state::LOGGED_IN,
    };
    let account = match &core.phase {
        Phase::LoggedIn(account) => Some(account),
        _ => None,
    };
    state.account_name = account.map(|a| a.name.clone()).unwrap_or_default();
    state.session_persistent = account.is_some_and(|a| a.persistent);
    state.max_tier = match (account, &*session.account.borrow()) {
        (Some(_), Some(info)) => Some(info.max_tier),
        _ => None,
    };
}

/// Shows the current phase in the properties.
async fn publish(daemon: &Daemon) {
    daemon
        .state
        .update(|state| apply_phase(state, &daemon.session, &daemon.session.core()))
        .await;
}

/// Shows the current phase after a login or a restore: once logged in, a
/// `session-expired` in `LastError` is over.
async fn publish_ready(daemon: &Daemon) {
    daemon
        .state
        .update(|state| {
            let core = daemon.session.core();
            apply_phase(state, &daemon.session, &core);
            if matches!(core.phase, Phase::LoggedIn(_))
                && state.last_error.0 == last_error::SESSION_EXPIRED
            {
                state.last_error = (String::new(), String::new());
            }
        })
        .await;
}

/// Runs `work` in a task of its own: a dropped caller never cancels an API
/// request or leaves a step half done.
pub(crate) async fn run_to_end<T: Send + 'static>(
    work: impl Future<Output = Result<T, DaemonError>> + Send + 'static,
) -> Result<T, DaemonError> {
    tokio::spawn(work).await.unwrap_or_else(|e| {
        Err(DaemonError::Internal(format!(
            "the session task failed: {e}"
        )))
    })
}
