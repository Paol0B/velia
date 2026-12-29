//! A session store that connects when first needed, such as to a Secret
//! Service that starts after the daemon at boot.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::{BoxFuture, SessionStore, StoreError, StoredSession};

/// A try to connect starts every 2 s; `save` and `delete` try for up to 5 s.
const CONNECT_RETRY: Duration = Duration::from_secs(2);
const CONNECT_WAIT: Duration = Duration::from_secs(5);

/// Makes the store a [`LazyStore`] uses, such as a
/// [`SecretServiceStore`](super::SecretServiceStore).
type Connect =
    Arc<dyn Fn() -> BoxFuture<'static, Result<Arc<dyn SessionStore>, StoreError>> + Send + Sync>;

/// A store that connects on first use and tries again while it has no
/// connection, so that a Secret Service that starts after the daemon, as at
/// boot, still gives the saved session. `load` tries every 2 s for up to its
/// load limit, `save` and `delete` every 2 s for up to 5 s each time. The
/// first store that connects is kept until it fails with
/// [`StoreError::Other`] or [`StoreError::Unavailable`], which a restarted
/// keyring gives: the next call connects again.
pub struct LazyStore {
    connect: Connect,
    load_limit: Duration,
    /// Never held across an `.await`.
    connected: Mutex<Option<Arc<dyn SessionStore>>>,
}

impl LazyStore {
    /// `load_limit` bounds the tries of `load`, such as
    /// [`RESTORE_LIMIT`](crate::RESTORE_LIMIT).
    pub fn new(connect: Connect, load_limit: Duration) -> Self {
        Self {
            connect,
            load_limit,
            connected: Mutex::new(None),
        }
    }

    /// The connected store, connecting for up to `limit`. A try that fails
    /// is followed by the next one 2 s after it began.
    async fn store(&self, limit: Duration) -> Result<Arc<dyn SessionStore>, StoreError> {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(store) = self.connected() {
                return Ok(store);
            }
            let next_try = Instant::now() + CONNECT_RETRY;
            let failure = match tokio::time::timeout_at(deadline, (self.connect)()).await {
                Ok(Ok(store)) => {
                    let mut connected = self
                        .connected
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    return Ok(Arc::clone(connected.get_or_insert(store)));
                }
                Ok(Err(e)) => e,
                Err(_) => StoreError::Unavailable(format!(
                    "the Secret Service did not answer within {} s",
                    limit.as_secs()
                )),
            };
            if next_try >= deadline {
                return Err(failure);
            }
            tracing::debug!("no session store yet, next try in 2 s: {failure}");
            tokio::time::sleep_until(next_try).await;
        }
    }

    fn connected(&self) -> Option<Arc<dyn SessionStore>> {
        self.connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Passes on the `result` of `store`, which is forgotten after a failure
    /// that may come from a broken connection.
    fn checked<T>(
        &self,
        store: &Arc<dyn SessionStore>,
        result: Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        if let Err(StoreError::Other(_) | StoreError::Unavailable(_)) = &result {
            let mut connected = self
                .connected
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Not a newer connection that another call made.
            if connected.as_ref().is_some_and(|c| Arc::ptr_eq(c, store)) {
                *connected = None;
            }
        }
        result
    }
}

impl SessionStore for LazyStore {
    fn load(&self) -> BoxFuture<'_, Result<Option<StoredSession>, StoreError>> {
        Box::pin(async move {
            let store = self.store(self.load_limit).await?;
            let loaded = store.load().await;
            self.checked(&store, loaded)
        })
    }

    fn save<'a>(&'a self, session: &'a StoredSession) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let store = self.store(CONNECT_WAIT).await?;
            let saved = store.save(session).await;
            self.checked(&store, saved)
        })
    }

    fn delete(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move {
            let store = self.store(CONNECT_WAIT).await?;
            let deleted = store.delete().await;
            self.checked(&store, deleted)
        })
    }
}
