//! The recent connections: the rules of `velia_core::recents`, the
//! list in `$XDG_STATE_HOME/velia/recents.json` (mode 0600) and the
//! `Recents` property.
//!
//! The list lives in [`DaemonState::recents`](crate::DaemonState). Every
//! change holds `Daemon::recents` from the read of the list to its signal, so
//! that changes never overlap: the change is made on a copy, written, then
//! shown. `PinRecent` and `RemoveRecent` change nothing when the file cannot
//! be written; a recent recorded after a connection is shown all the same,
//! with a warning.

use std::collections::{BTreeMap, HashMap};
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use velia_core::recents::{Recents, RecentsError, TargetValue};
use velia_dbus::{DaemonError, keys};
use zbus::OwnedVariant;

use crate::Daemon;
use crate::cache::write_atomically;

/// The file name in `Config::state_dir`.
const FILE: &str = "recents.json";
/// A larger file is not read: 26 recents take a few KiB.
const MAX_FILE: u64 = 256 * 1024;

fn path(daemon: &Daemon) -> PathBuf {
    daemon.config.state_dir.join(FILE)
}

/// Reads `recents.json` at start. A file that is missing gives no recents;
/// one that cannot be read or is not valid gives none either, with a
/// warning, and the next change replaces it.
pub(crate) async fn load(daemon: &Daemon) {
    let path = path(daemon);
    let read = tokio::task::spawn_blocking(move || read(&path)).await;
    let recents = match read {
        Ok(Ok(Some(recents))) => recents,
        Ok(Ok(None)) => return,
        Ok(Err(e)) => {
            tracing::warn!("cannot read {FILE}, the recent connections start empty: {e}");
            return;
        }
        Err(e) => {
            tracing::warn!("cannot read {FILE}: {e}");
            return;
        }
    };
    daemon.state.update(|state| state.recents = recents).await;
}

fn read(path: &Path) -> std::io::Result<Option<Recents>> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if metadata.len() > MAX_FILE {
        return Err(std::io::Error::other("the file is too large"));
    }
    let text = std::fs::read(path)?;
    let recents: Recents = serde_json::from_slice(&text).map_err(std::io::Error::other)?;
    Ok(Some(recents.sanitized()))
}

/// Writes `recents` in place of the file, mode 0600, in a folder of mode
/// 0700.
async fn write(daemon: &Daemon, recents: &Recents) -> std::io::Result<()> {
    let text = serde_json::to_vec(recents).map_err(std::io::Error::other)?;
    let dir = daemon.config.state_dir.clone();
    let path = path(daemon);
    tokio::task::spawn_blocking(move || {
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        write_atomically(&path, &text)
    })
    .await
    .unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

/// Runs `change` on a copy of the recents and, when it changed them, writes
/// and shows the copy. With `must_write`, a failed write changes nothing and
/// is `Internal`; without, the copy is shown all the same.
async fn change(
    daemon: &Daemon,
    must_write: bool,
    change: impl FnOnce(&mut Recents) -> Result<bool, DaemonError>,
) -> Result<(), DaemonError> {
    let _held = daemon.recents.lock().await;
    let mut recents = daemon.state.snapshot().recents;
    if !change(&mut recents)? {
        return Ok(());
    }
    if let Err(e) = write(daemon, &recents).await {
        if must_write {
            return Err(DaemonError::Internal(format!("cannot write {FILE}: {e}")));
        }
        tracing::warn!("cannot write {FILE}: {e}");
    }
    daemon.state.update(|state| state.recents = recents).await;
    Ok(())
}

/// Records `target` of a connection that is `connected`, in a task of its
/// own. Nothing while logged out: a `Logout` empties the list, and what
/// comes after it is not recorded.
pub(crate) fn record(daemon: &Arc<Daemon>, target: BTreeMap<String, TargetValue>) {
    let daemon = Arc::clone(daemon);
    tokio::spawn(async move {
        let recorded = change(&daemon, false, |recents| {
            Ok(*daemon.logged_in().borrow() && recents.record(target))
        })
        .await;
        if let Err(e) = recorded {
            tracing::warn!("cannot record the recent connection: {e}");
        }
    });
}

/// `PinRecent`.
pub(crate) async fn pin(
    daemon: &Daemon,
    target: HashMap<String, OwnedVariant>,
    pinned: bool,
) -> Result<(), DaemonError> {
    let target = target_of(target)?;
    change(daemon, true, |recents| {
        let before = recents.clone();
        recents.pin(&target, pinned).map_err(refusal)?;
        Ok(*recents != before)
    })
    .await
}

/// `RemoveRecent`.
pub(crate) async fn remove(
    daemon: &Daemon,
    target: HashMap<String, OwnedVariant>,
) -> Result<(), DaemonError> {
    let target = target_of(target)?;
    change(daemon, true, |recents| {
        recents.remove(&target).map_err(refusal)?;
        Ok(true)
    })
    .await
}

/// After a `DeleteProfile`: the recents of profile `id` go.
pub(crate) async fn forget_profile(daemon: &Daemon, id: &str) {
    let forgotten = change(daemon, false, |recents| Ok(recents.forget_profile(id))).await;
    if let Err(e) = forgotten {
        tracing::warn!("cannot forget the recents of a profile: {e}");
    }
}

/// At `Logout`: the list is emptied and the file deleted.
pub(crate) async fn forget_all(daemon: &Daemon) {
    let _held = daemon.recents.lock().await;
    let path = path(daemon);
    let removed = tokio::task::spawn_blocking(move || match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    })
    .await
    .unwrap_or_else(|e| Err(std::io::Error::other(e)));
    if let Err(e) = removed {
        tracing::warn!("cannot delete {FILE}: {e}");
    }
    daemon
        .state
        .update(|state| state.recents = Recents::default())
        .await;
}

/// The target of `PinRecent` or `RemoveRecent`, without `Protocol` and
/// `Switch`, which a recent never holds.
fn target_of(
    target: HashMap<String, OwnedVariant>,
) -> Result<BTreeMap<String, TargetValue>, DaemonError> {
    target
        .into_iter()
        .filter(|(key, _)| key != keys::PROTOCOL && key != keys::SWITCH)
        .map(|(key, value)| {
            let value = match String::try_from(value.clone()) {
                Ok(text) => TargetValue::Text(text),
                Err(_) => TargetValue::Flag(bool::try_from(value).map_err(|_| {
                    DaemonError::InvalidArguments(format!(
                        "target: {key} must be a string or a boolean"
                    ))
                })?),
            };
            Ok((key, value))
        })
        .collect()
}

fn refusal(error: RecentsError) -> DaemonError {
    match error {
        RecentsError::Unknown => DaemonError::InvalidArguments(error.to_string()),
        RecentsError::TooManyPinned => DaemonError::InvalidState(error.to_string()),
    }
}
