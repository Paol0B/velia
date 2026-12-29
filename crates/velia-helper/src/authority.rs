//! polkit. The subject is the caller's process, given as its
//! pidfd and uid (the service, a system user, may ask about another
//! uid because the policy file names it the actions' owner). Only
//! `disable-kill-switch` from another user is interactive, for at most
//! [`INTERACTIVE_LIMIT`]; every other check is not. An error or a timeout is
//! never a yes.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use velia_dbus::helper::HelperError;
use zbus_polkit::policykit1::{AuthorityProxy, CheckAuthorizationFlags, Subject};

use crate::caller::Caller;

/// How long an interactive check may wait for the password.
pub const INTERACTIVE_LIMIT: Duration = Duration::from_secs(120);
/// How long polkit may take to answer a check without interaction.
pub const CHECK_LIMIT: Duration = Duration::from_secs(5);

/// Decides whether a caller may do an action.
pub trait Authority: Send + Sync {
    /// `Ok(true)` only when the caller is authorized for `action`. The
    /// service reads anything else, `Err` included, as a no.
    fn allowed(
        &self,
        caller: &Caller,
        action: &str,
        interactive: bool,
    ) -> impl Future<Output = Result<bool, HelperError>> + Send;
}

impl<A: Authority> Authority for Arc<A> {
    fn allowed(
        &self,
        caller: &Caller,
        action: &str,
        interactive: bool,
    ) -> impl Future<Output = Result<bool, HelperError>> + Send {
        (**self).allowed(caller, action, interactive)
    }
}

fn no(why: &str) -> HelperError {
    HelperError::NotAuthorized(why.to_owned())
}

/// The system's polkit, asked on the system bus.
#[derive(Debug)]
pub struct PolkitAuthority {
    connection: zbus::Connection,
    cancellations: AtomicU64,
}

impl PolkitAuthority {
    /// Asks the polkit behind `connection` (the system bus).
    pub fn new(connection: &zbus::Connection) -> Self {
        PolkitAuthority {
            connection: connection.clone(),
            cancellations: AtomicU64::new(0),
        }
    }
}

impl Authority for PolkitAuthority {
    async fn allowed(
        &self,
        caller: &Caller,
        action: &str,
        interactive: bool,
    ) -> Result<bool, HelperError> {
        let subject = Subject::new_for_owner(caller.pidfd.as_ref(), caller.uid)
            .map_err(|_| no("no polkit subject for the caller"))?;
        let authority = AuthorityProxy::new(&self.connection)
            .await
            .map_err(|_| no("polkit cannot be reached"))?;
        let (flags, limit, cancellation) = if interactive {
            let n = self.cancellations.fetch_add(1, Ordering::Relaxed);
            (
                CheckAuthorizationFlags::ALLOW_USER_INTERACTION,
                INTERACTIVE_LIMIT,
                format!("velia-helper-{n}"),
            )
        } else {
            (CheckAuthorizationFlags::empty(), CHECK_LIMIT, String::new())
        };
        let details = HashMap::new();
        let check = authority.check_authorization(&subject, action, &details, flags, &cancellation);
        match tokio::time::timeout(limit, check).await {
            Ok(Ok(result)) => Ok(result.is_authorized),
            Ok(Err(_)) => Err(no("polkit refused the check")),
            Err(_) => {
                if interactive {
                    // Best effort: the dialog goes away with the check.
                    let _ = authority.cancel_check_authorization(&cancellation).await;
                }
                Err(no("polkit did not answer in time"))
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use fake::{AuthorityCall, FakeAuthority};

/// The fake, for tests only (`test-support`).
#[cfg(any(test, feature = "test-support"))]
mod fake {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    use velia_dbus::helper::HelperError;

    use super::{Authority, no};
    use crate::caller::Caller;

    /// One question to [`FakeAuthority`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AuthorityCall {
        pub uid: u32,
        pub action: String,
        pub interactive: bool,
    }

    /// [`Authority`] for tests: says yes only to what was allowed, records
    /// every question, and can fail like an unreachable polkit.
    #[derive(Debug, Default)]
    pub struct FakeAuthority {
        allowed: Mutex<HashSet<(Option<u32>, String)>>,
        failing: Mutex<bool>,
        delay: Mutex<Option<Duration>>,
        calls: Mutex<Vec<AuthorityCall>>,
        interactive_gate: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    }

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(PoisonError::into_inner)
    }

    impl FakeAuthority {
        /// Says no to everything.
        pub fn new() -> Self {
            Self::default()
        }

        /// `action` is allowed for every uid.
        pub fn allow(&self, action: &str) {
            lock(&self.allowed).insert((None, action.to_owned()));
        }

        /// `action` is allowed for `uid`.
        pub fn allow_for(&self, uid: u32, action: &str) {
            lock(&self.allowed).insert((Some(uid), action.to_owned()));
        }

        /// `action` is no longer allowed, for anyone.
        pub fn deny(&self, action: &str) {
            lock(&self.allowed).retain(|(_, a)| a != action);
        }

        /// From now on every check fails, as with polkit gone; `false` ends it.
        pub fn fail(&self, failing: bool) {
            *lock(&self.failing) = failing;
        }

        /// Every check waits this long before it answers.
        pub fn delay(&self, delay: Option<Duration>) {
            *lock(&self.delay) = delay;
        }

        /// From now on an interactive question is recorded, then waits until
        /// [`FakeAuthority::release_interactive`]: a user who has not typed
        /// the password yet.
        pub fn hold_interactive(&self) {
            *lock(&self.interactive_gate) = Some(Arc::new(tokio::sync::Semaphore::new(0)));
        }

        /// Lets every held and later interactive question answer.
        pub fn release_interactive(&self) {
            if let Some(gate) = lock(&self.interactive_gate).take() {
                gate.add_permits(tokio::sync::Semaphore::MAX_PERMITS / 2);
            }
        }

        /// Every question so far, in order.
        pub fn calls(&self) -> Vec<AuthorityCall> {
            lock(&self.calls).clone()
        }
    }

    impl Authority for FakeAuthority {
        async fn allowed(
            &self,
            caller: &Caller,
            action: &str,
            interactive: bool,
        ) -> Result<bool, HelperError> {
            lock(&self.calls).push(AuthorityCall {
                uid: caller.uid,
                action: action.to_owned(),
                interactive,
            });
            let gate = lock(&self.interactive_gate).clone();
            if let (true, Some(gate)) = (interactive, gate) {
                let _permit = gate.acquire().await;
            }
            let delay = *lock(&self.delay);
            match delay {
                Some(delay) => tokio::time::sleep(delay).await,
                None => tokio::task::yield_now().await,
            }
            if *lock(&self.failing) {
                return Err(no("polkit cannot be reached"));
            }
            let allowed = lock(&self.allowed);
            Ok(allowed.contains(&(None, action.to_owned()))
                || allowed.contains(&(Some(caller.uid), action.to_owned())))
        }
    }
}
