//! The forget-session marker: an empty file,
//! `<state_dir>/forget-session`, mode 0600 in a 0700 directory, that asks the
//! next start to delete the saved session instead of restoring it.
//!
//! It is asked for as soon as a Delete is queued, and a writer task of its
//! own puts it on disk then, even while the store task waits on a save: a
//! stop, a crash or a delete that never finishes leaves it. It goes once a
//! delete works, or a save of a session that no later Delete ended. The file
//! operations run in `spawn_blocking`, one at a time, in the order asked,
//! and each syncs the folder, so that a power loss keeps the last one.

use std::fs::{DirBuilder, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use tokio::sync::watch;
use tokio::time::Instant;

use crate::cache::sync_folder_of;

const FILE_NAME: &str = "forget-session";

/// What the file should be.
#[derive(Clone, Copy)]
struct Wish {
    /// Grows with every change.
    version: u64,
    forget: bool,
}

/// The marker's wishes, and how far its writer got.
pub(super) struct ForgetMarker {
    wish: watch::Sender<Wish>,
    /// The version of the last wish the writer carried out, or tried to.
    written: watch::Sender<u64>,
}

impl ForgetMarker {
    pub(super) fn new() -> Self {
        Self {
            wish: watch::Sender::new(Wish {
                version: 0,
                forget: false,
            }),
            written: watch::Sender::new(0),
        }
    }

    /// Whether the marker is in `state_dir`, read at start. A marker that
    /// cannot be read counts as one: the cost is a login, where a wrong
    /// restore would bring back a session the user logged out of.
    pub(super) async fn found(state_dir: &Path) -> bool {
        let path = state_dir.join(FILE_NAME);
        blocking(move || path.try_exists())
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(
                    "cannot read the forget-session marker ({e}): the saved session is deleted"
                );
                true
            })
    }

    /// Asks for the marker: the store may hold a session the user logged
    /// out of. Called under `core`, with the Delete it covers.
    pub(super) fn want(&self) {
        self.wish.send_modify(|wish| {
            wish.version += 1;
            wish.forget = true;
        });
    }

    /// Asks for no marker, if one was asked for. Called under `core`.
    pub(super) fn release(&self) {
        self.wish.send_if_modified(|wish| {
            let change = wish.forget;
            if change {
                wish.version += 1;
                wish.forget = false;
            }
            change
        });
    }

    /// Waits until `deadline` for the writer to carry out the latest wish;
    /// whether it did.
    pub(super) async fn written(&self, deadline: Instant) -> bool {
        let version = self.wish.borrow().version;
        let mut written = self.written.subscribe();
        let wait = written.wait_for(|written| *written >= version);
        matches!(tokio::time::timeout_at(deadline, wait).await, Ok(Ok(_)))
    }

    /// The writer: carries out the latest wish, then waits for the next one.
    pub(super) async fn keep(&self, state_dir: &Path) {
        let mut wishes = self.wish.subscribe();
        loop {
            let wish = *wishes.borrow_and_update();
            // Version 0: nothing was asked for since the start.
            if wish.version > 0 {
                if wish.forget {
                    write(state_dir).await;
                } else {
                    remove(state_dir).await;
                }
            }
            self.written.send_replace(wish.version);
            if wishes.changed().await.is_err() {
                return;
            }
        }
    }
}

async fn write(state_dir: &Path) {
    let dir = state_dir.to_path_buf();
    let written = blocking(move || {
        DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        let path = dir.join(FILE_NAME);
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        // The marker is an empty file: its folder's entry is all there is.
        sync_folder_of(&path)
    })
    .await;
    if let Err(e) = written {
        tracing::warn!("cannot write the forget-session marker: {e}");
    }
}

async fn remove(state_dir: &Path) {
    let path = state_dir.join(FILE_NAME);
    let removed = blocking(move || match std::fs::remove_file(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(()) => sync_folder_of(&path),
    })
    .await;
    if let Err(e) = removed {
        tracing::warn!("cannot remove the forget-session marker: {e}");
    }
}

/// Runs file work off the runtime threads.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)?
}
