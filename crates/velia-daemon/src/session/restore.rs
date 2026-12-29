use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::{oneshot, watch};
use tokio::time::Instant;
use velia_api::SessionTokens;
use velia_api::keys::VpnKeys;

use super::login::read_account;
use super::logout::{end_dropped_session, session_expired};
use super::marker::ForgetMarker;
use super::{Account, Phase, apply_phase, lock, publish, publish_ready};
use crate::Daemon;
use crate::store::{BoxFuture, StoreError, StoredSession};

/// Longest wait for the saved session at start.
pub const RESTORE_LIMIT: Duration = Duration::from_secs(60);

/// A failed delete of the saved session is tried again after 1 s, then after
/// 2 s. After the third failure, or once the user dismissed the unlock
/// prompt, the forget-session marker asks the next start to delete it.
const DELETE_RETRY_FIRST: Duration = Duration::from_secs(1);
const DELETE_ATTEMPTS: u32 = 3;

/// Longest wait of a delete for the marker to be on disk before it starts.
const MARKER_WAIT: Duration = Duration::from_secs(5);

/// A wish for the store, carried out by the store task.
#[derive(Clone)]
pub(super) enum StoreCommand {
    Idle,
    Save(Arc<StoredSession>),
    Delete,
}

/// The latest store command and its number: the store task carries out the
/// latest one only.
#[derive(Clone)]
pub(super) struct Queued {
    pub(super) number: u64,
    pub(super) command: StoreCommand,
}

/// How the store task left a command.
enum Outcome {
    Done,
    /// A newer command arrived first.
    Superseded,
    /// The daemon is gone.
    Closed,
}

/// The restore of the saved session, begun by `serve` before the bus name is
/// taken and continued by [`start`].
pub(crate) struct Restore(RestoreStep);

enum RestoreStep {
    /// The store answered at once; the epoch of a restored session.
    Done(Option<u64>),
    Pending {
        load: BoxFuture<'static, Result<Option<StoredSession>, StoreError>>,
        stop: oneshot::Receiver<()>,
        epoch: u64,
    },
}

/// Starts loading the saved session. A store that answers at once, such as
/// no store at all, never shows `restoring`. With the forget-session marker,
/// the saved session is deleted instead.
pub(crate) async fn begin_restore(daemon: &Arc<Daemon>) -> Restore {
    let session = &daemon.session;
    if ForgetMarker::found(&daemon.config.state_dir).await {
        tracing::info!("a logout left the saved session behind: deleting it");
        session.end(&mut session.core());
        publish(daemon).await;
        return Restore(RestoreStep::Done(None));
    }
    let store = Arc::clone(&daemon.session.store);
    let mut load: BoxFuture<'static, _> = Box::pin(async move { store.load().await });
    let (stop_sender, stop) = oneshot::channel();
    let epoch = {
        let mut core = daemon.session.core();
        core.epoch += 1;
        core.phase = Phase::Restoring { stop: stop_sender };
        core.restore = Some(core.epoch);
        daemon.session.phase_changed();
        core.epoch
    };
    // Polling with a no-op waker is allowed: the task that finishes the
    // load polls it again with its own waker.
    let step = match load.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(loaded) => {
            match apply_restore(daemon, epoch, loaded.map_err(|e| e.to_string())) {
                Restored::Ready(epoch) => RestoreStep::Done(Some(epoch)),
                // Nothing replaced the restore: it just began.
                Restored::Nothing | Restored::Replaced(_) => RestoreStep::Done(None),
            }
        }
        Poll::Pending => RestoreStep::Pending { load, stop, epoch },
    };
    publish_ready(daemon).await;
    Restore(step)
}

/// Starts the background work of the session, once the daemon signals its
/// changes: the writer of the forget-session marker, the store task, the
/// token watcher and the rest of the restore.
pub(crate) fn start(daemon: &Arc<Daemon>, restore: Restore) {
    let writer = Arc::clone(daemon);
    tokio::spawn(async move {
        let state_dir = &writer.config.state_dir;
        writer.session.forget_marker.keep(state_dir).await;
    });
    tokio::spawn(keep_store(
        Arc::clone(daemon),
        daemon.session.store_commands.subscribe(),
    ));
    // The tokens so far are the restored ones, which the store holds.
    let changes = daemon.api.session_changes();
    daemon
        .session
        .tokens_handled
        .send_replace(*changes.borrow());
    tokio::spawn(follow_tokens(Arc::clone(daemon), changes));
    match restore.0 {
        RestoreStep::Done(Some(epoch)) => {
            tokio::spawn(read_account(Arc::clone(daemon), epoch));
        }
        RestoreStep::Done(None) => {}
        RestoreStep::Pending { load, stop, epoch } => {
            tokio::spawn(finish_restore(Arc::clone(daemon), load, stop, epoch));
        }
    }
}

async fn finish_restore(
    daemon: Arc<Daemon>,
    mut load: BoxFuture<'static, Result<Option<StoredSession>, StoreError>>,
    mut stop: oneshot::Receiver<()>,
    epoch: u64,
) {
    let deadline = Instant::now() + RESTORE_LIMIT;
    let loaded = tokio::select! {
        // A logout that ended the session wins over a load that is ready too.
        biased;
        ended = &mut stop => {
            // A logout ended the session (`Ok`), or a login replaced the
            // restore.
            if ended.is_ok() {
                let loaded = tokio::time::timeout_at(deadline, load).await;
                if let Ok(Ok(Some(stored))) = loaded {
                    end_loaded_session(daemon, stored).await;
                }
            }
            return;
        }
        loaded = tokio::time::timeout_at(deadline, &mut load) => loaded,
    };
    let loaded = match loaded {
        Ok(loaded) => loaded.map_err(|e| e.to_string()),
        Err(_) => Err(format!(
            "the Secret Service did not answer within {} s",
            RESTORE_LIMIT.as_secs()
        )),
    };
    match apply_restore(&daemon, epoch, loaded) {
        Restored::Ready(epoch) => {
            publish_ready(&daemon).await;
            tokio::spawn(read_account(daemon, epoch));
        }
        Restored::Nothing => publish_ready(&daemon).await,
        // A logout came between the load and its use: it sent on `stop`
        // under the lock that `apply_restore` found changed.
        Restored::Replaced(Some(stored)) if stop.try_recv().is_ok() => {
            end_loaded_session(daemon, stored).await;
        }
        Restored::Replaced(_) => {}
    }
}

/// After a logout during the restore: ends on the server the saved session
/// that the load read. The store deletes it meanwhile.
async fn end_loaded_session(daemon: Arc<Daemon>, stored: StoredSession) {
    let tokens = SessionTokens {
        uid: stored.uid,
        access_token: stored.access_token,
        refresh_token: stored.refresh_token,
    };
    end_dropped_session(daemon, tokens, "the saved session").await;
}

/// What became of a loaded session.
enum Restored {
    /// Restored: the epoch of the session.
    Ready(u64),
    /// Nothing saved, or the load failed.
    Nothing,
    /// A login or a logout replaced the restore first; what the load read.
    Replaced(Option<StoredSession>),
}

/// Applies the loaded session if the restore is still current.
fn apply_restore(
    daemon: &Daemon,
    epoch: u64,
    loaded: Result<Option<StoredSession>, String>,
) -> Restored {
    let mut core = daemon.session.core();
    if core.epoch != epoch || !matches!(core.phase, Phase::Restoring { .. }) {
        return Restored::Replaced(loaded.ok().flatten());
    }
    // The phase changes below, under the same lock.
    daemon.session.phase_changed();
    let stored = match loaded {
        Ok(Some(stored)) => stored,
        Ok(None) => {
            tracing::info!("no saved session");
            core.phase = Phase::LoggedOut;
            return Restored::Nothing;
        }
        Err(why) => {
            tracing::warn!("cannot restore the saved session: {why}");
            core.phase = Phase::LoggedOut;
            return Restored::Nothing;
        }
    };
    daemon.api.set_session(SessionTokens {
        uid: stored.uid.clone(),
        access_token: stored.access_token.clone(),
        refresh_token: stored.refresh_token.clone(),
    });
    core.phase = Phase::LoggedIn(Account {
        name: stored.account_name.clone(),
        keys: Arc::new(VpnKeys::from_ed25519_seed(stored.vpn_key_seed.clone())),
        persistent: true,
    });
    *lock(&daemon.session.saved) = Some(Arc::new(stored));
    daemon.session.set_logged_in(true);
    tracing::info!("restored the saved session");
    Restored::Ready(epoch)
}

/// Saves the latest tokens whenever the API client changes its session.
/// Changes outside `logged-in`, such as the clear at the start of every
/// login, save nothing. A ready session whose tokens are gone was refused by
/// the API: it expires here, whether or not the request's caller reports it.
/// Each generation handled is told in `tokens_handled`.
async fn follow_tokens(daemon: Arc<Daemon>, mut changes: watch::Receiver<u64>) {
    while changes.changed().await.is_ok() {
        // Read before the tokens: they are at least this new.
        let generation = *changes.borrow_and_update();
        let expired = {
            let core = daemon.session.core();
            let logged_in = matches!(core.phase, Phase::LoggedIn(_));
            if logged_in && daemon.api.session_tokens().is_none() {
                true
            } else {
                daemon.session.queue_save(&core, &daemon.api);
                false
            }
        };
        if expired {
            session_expired(&daemon).await;
        }
        daemon.session.tokens_handled.send_replace(generation);
    }
}

/// Carries out the store commands in order, the latest one only. A store
/// call that never finishes holds back the later ones, and nothing else.
async fn keep_store(daemon: Arc<Daemon>, mut commands: watch::Receiver<Queued>) {
    loop {
        let Queued { number, command } = commands.borrow_and_update().clone();
        let outcome = match command {
            StoreCommand::Idle => Outcome::Done,
            StoreCommand::Save(wanted) => {
                save(&daemon, &commands, number, wanted).await;
                Outcome::Done
            }
            StoreCommand::Delete => delete(&daemon, &mut commands, number).await,
        };
        match outcome {
            Outcome::Done => {
                daemon.session.store_done.send_replace(number);
                if commands.changed().await.is_err() {
                    return;
                }
            }
            Outcome::Superseded => {}
            Outcome::Closed => return,
        }
    }
}

/// Saves the session of command `number`.
async fn save(
    daemon: &Daemon,
    commands: &watch::Receiver<Queued>,
    number: u64,
    wanted: Arc<StoredSession>,
) {
    let session = &daemon.session;
    let known = lock(&session.saved)
        .as_ref()
        .is_some_and(|saved| saved.same_as(&wanted));
    if known {
        // The store holds these tokens already, perhaps from a save whose
        // mark this newer command held back.
        mark_persistent(daemon, commands, true).await;
        return;
    }
    let saved = match session.store.save(&wanted).await {
        Ok(()) => {
            *lock(&session.saved) = Some(wanted);
            // The new item replaced any forgotten one, unless a logout
            // already ended this session too.
            session.store_done_with(number);
            true
        }
        Err(e) => {
            tracing::warn!("cannot save the session: {e}");
            *lock(&session.saved) = None;
            false
        }
    };
    mark_persistent(daemon, commands, saved).await;
}

/// Deletes the saved session for command `number`: three tries, 1 s and 2 s
/// apart, unless the user dismisses the unlock prompt or a newer command
/// takes over. The forget-session marker, asked for when the Delete was
/// queued, is on disk first, and stays until a delete works or a later save
/// replaces the item.
async fn delete(daemon: &Daemon, commands: &mut watch::Receiver<Queued>, number: u64) -> Outcome {
    let session = &daemon.session;
    // Whatever happens, the tokens of the ended session leave memory.
    *lock(&session.saved) = None;
    // A disk that does not answer only loses the marker's head start.
    session
        .forget_marker
        .written(Instant::now() + MARKER_WAIT)
        .await;
    let mut wait = DELETE_RETRY_FIRST;
    let mut attempt = 1;
    loop {
        let failure = match session.store.delete().await {
            Ok(()) => {
                session.store_done_with(number);
                return Outcome::Done;
            }
            Err(e) => e,
        };
        // A new try would show the prompt again.
        if matches!(failure, StoreError::Dismissed(_)) || attempt == DELETE_ATTEMPTS {
            tracing::warn!(
                "cannot delete the saved session ({failure}): the next start deletes it"
            );
            return Outcome::Done;
        }
        tracing::warn!(
            "cannot delete the saved session, next try in {} s: {failure}",
            wait.as_secs()
        );
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            // The marker stays until the newer command replaces the item.
            changed = commands.changed() => {
                return if changed.is_ok() { Outcome::Superseded } else { Outcome::Closed };
            }
        }
        wait *= 2;
        attempt += 1;
    }
}

/// Shows in `SessionPersistent` whether the save worked, unless a newer
/// command waits: then the save belongs to a session that is gone.
async fn mark_persistent(daemon: &Daemon, commands: &watch::Receiver<Queued>, saved: bool) {
    daemon
        .state
        .update(|state| {
            let mut core = daemon.session.core();
            if commands.has_changed().unwrap_or(true) {
                return;
            }
            if let Phase::LoggedIn(account) = &mut core.phase {
                account.persistent = saved;
            }
            apply_phase(state, &daemon.session, &core);
        })
        .await;
}
