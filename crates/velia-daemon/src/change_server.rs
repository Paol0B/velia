//! "Cambia server" on the free plan.
//!
//! `ChangeServer` picks a free server at random, never the current one,
//! outside the excluded locations, and reconnects to it with
//! [`Daemon::reconnect_to`]: the first attempt goes to the server chosen,
//! without `select_query` (which refuses a named server on the free plan),
//! and the request the connection kept stays what every later attempt asks
//! for. Only an attempt that brings that server up counts; one that fails,
//! or ends on another tunnel, or is replaced, does not.
//!
//! # The plan
//!
//! Only `MaxTier` 0 changes server. A plan not read yet is not 0: the call
//! is refused with `InvalidState` ("the plan is not known yet"), as is the
//! call on a paid plan, and never waits for the plan.
//!
//! # A change not counted yet
//!
//! `ConnectionState` turns `connected` before the change is counted, so a
//! call sent on that signal would read the count from before it and could
//! skip the limit. A change therefore sets a pending mark, with a token,
//! under the same lock as the check of the wait; a call while it is set is
//! refused. The mark ends with the outcome of the first attempt, whatever it
//! is, and with `reset`.
//!
//! # The state
//!
//! The count and the time of the last change are `Servers::change_server`
//! (a [`Memory`]), and `change-server.json` in the cache folder holds them
//! across a restart.
//! Every change of either holds `Servers::cache` and checks the generation
//! of the session, so a logout never leaves a count behind: the login reads
//! the file, the logout deletes it with the rest of the cache, and `reset`
//! empties the memory under the same lock. `ChangeServerAt` is worked out
//! from them at every change of the count, of the limits of the account
//! (`clientconfig`) and of the plan, all inside one `StateHandle::update`.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::oneshot;
use velia_core::change_server::ChangeServerState;
use velia_core::select::{Location, ServerQuery, select_query};
use velia_dbus::DaemonError;

use crate::Daemon;
use crate::cache::Cache;
use crate::servers::lock;
use crate::session::run_to_end;

/// What `Servers::change_server` holds.
#[derive(Default)]
pub(crate) struct Memory {
    pub(crate) state: ChangeServerState,
    /// The token of the change made and not counted yet.
    pending: Option<u64>,
    tokens: u64,
}

/// `ChangeServer` on D-Bus.
pub(crate) async fn change_server(daemon: Arc<Daemon>) -> Result<String, DaemonError> {
    run_to_end(async move { change(&daemon).await }).await
}

async fn change(daemon: &Arc<Daemon>) -> Result<String, DaemonError> {
    let Some((held, current)) = daemon.connection.held() else {
        return Err(DaemonError::InvalidState(
            "not connected: connect first".into(),
        ));
    };
    // Never waits: a plan or a list that is not there yet is refused.
    if daemon.account().borrow().is_none() {
        return Err(DaemonError::InvalidState(
            "the plan is not known yet".into(),
        ));
    }
    let view = daemon.catalog(Duration::ZERO).await?;
    if view.max_tier != 0 {
        return Err(DaemonError::InvalidState(
            "change server is only for the free plan".into(),
        ));
    }
    let generation = daemon.servers.generation();
    let now = u64::try_from(daemon.now()).unwrap_or_default();
    let token = {
        let mut memory = lock(&daemon.servers.change_server);
        if memory.pending.is_some() {
            return Err(DaemonError::InvalidState(
                "the last change server is not counted yet: try again in a moment".into(),
            ));
        }
        let available_at = memory.state.available_at(&view.change_server);
        if now < available_at {
            return Err(DaemonError::InvalidState(format!(
                "change server available in {} s",
                available_at - now
            )));
        }
        memory.tokens += 1;
        let token = memory.tokens;
        memory.pending = Some(token);
        token
    };
    match begin(daemon, &view, held, &current).await {
        Ok((chosen, outcome)) => {
            tokio::spawn(record_when_connected(
                Arc::clone(daemon),
                outcome,
                generation,
                token,
            ));
            Ok(chosen)
        }
        Err(e) => {
            clear_pending(daemon, token);
            Err(e)
        }
    }
}

fn clear_pending(daemon: &Daemon, token: u64) {
    let mut memory = lock(&daemon.servers.change_server);
    if memory.pending == Some(token) {
        memory.pending = None;
    }
}

/// Chooses the server and begins the reconnection to it.
async fn begin(
    daemon: &Arc<Daemon>,
    view: &crate::CatalogView,
    held: crate::connection::ConnectRequest,
    current: &str,
) -> Result<(String, oneshot::Receiver<bool>), DaemonError> {
    let excluded = daemon.settings().borrow().excluded_locations.clone();
    let chosen = {
        let query = ServerQuery {
            location: Location::Random,
            feature: None,
            state: None,
        };
        select_query(
            &view.list,
            &query,
            0,
            &excluded,
            Some(current),
            &mut rand::rng(),
        )
        .map(|server| server.name.to_string())
        .map_err(|e| DaemonError::NoServer(e.to_string()))?
    };
    let outcome = daemon
        .reconnect_to(held, Some(chosen.clone()), "change-server")
        .await?;
    Ok((chosen, outcome))
}

/// Counts the change once the first attempt brought the chosen server up:
/// an attempt that failed, ended on another tunnel or was replaced is not
/// counted.
async fn record_when_connected(
    daemon: Arc<Daemon>,
    outcome: oneshot::Receiver<bool>,
    generation: u64,
    token: u64,
) {
    if outcome.await != Ok(true) {
        clear_pending(&daemon, token);
        return;
    }
    {
        let _held = daemon.servers.cache.lock().await;
        if !daemon.servers.is_current(generation) {
            clear_pending(&daemon, token);
            return;
        }
        let limits = daemon.servers.change_server_limits();
        let now = u64::try_from(daemon.now()).unwrap_or_default();
        let state = {
            let mut memory = lock(&daemon.servers.change_server);
            memory.state.record(&limits, now);
            if memory.pending == Some(token) {
                memory.pending = None;
            }
            memory.state.clone()
        };
        let dir = daemon.config.cache_dir.clone();
        match tokio::task::spawn_blocking(move || Cache::new(&dir).write_change_server(&state))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!("cannot write the change server state: {e}"),
            Err(e) => tracing::warn!("cannot write the change server state: {e}"),
        }
    }
    daemon.publish_change_server_at().await;
}

/// Reads `change-server.json` for the session of `generation`, which begins.
pub(crate) async fn load(daemon: &Daemon, generation: u64) {
    {
        let _held = daemon.servers.cache.lock().await;
        if !daemon.servers.is_current(generation) {
            return;
        }
        let dir = daemon.config.cache_dir.clone();
        let read = tokio::task::spawn_blocking(move || Cache::new(&dir).read_change_server())
            .await
            .ok()
            .flatten();
        if let Some(mut state) = read {
            // A time ahead of now, from a clock set back or an edited file,
            // would block the change for good.
            let now = u64::try_from(daemon.now()).unwrap_or_default();
            state.last_attempt = state.last_attempt.map(|last| last.min(now));
            lock(&daemon.servers.change_server).state = state;
        }
    }
    daemon.publish_change_server_at().await;
}

/// Forgets the count: a new generation begins.
pub(crate) async fn reset(daemon: &Daemon) {
    {
        let _held = daemon.servers.cache.lock().await;
        let mut memory = lock(&daemon.servers.change_server);
        memory.state = ChangeServerState::default();
        memory.pending = None;
    }
    daemon.publish_change_server_at().await;
}

impl Daemon {
    /// Shows in `ChangeServerAt` when the next change is allowed: the end of
    /// the wait the count says, on the free plan; 0 with no change made, on
    /// any other plan and logged out. A time in the past means allowed now.
    pub(crate) async fn publish_change_server_at(&self) {
        self.state
            .update(|state| {
                let account = self.account();
                let free = account
                    .borrow()
                    .as_ref()
                    .is_some_and(|account| account.max_tier == 0);
                state.change_server_at = if free {
                    let limits = self.servers.change_server_limits();
                    lock(&self.servers.change_server)
                        .state
                        .available_at(&limits)
                } else {
                    0
                };
            })
            .await;
    }
}

/// Shows `ChangeServerAt` again whenever the plan changes.
pub(crate) fn start(daemon: &Arc<Daemon>) {
    tokio::spawn(follow_plan(Arc::clone(daemon)));
}

async fn follow_plan(daemon: Arc<Daemon>) {
    let mut account = daemon.account();
    loop {
        daemon.publish_change_server_at().await;
        if account.changed().await.is_err() {
            return;
        }
    }
}
