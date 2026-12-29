//! What the service knows and keeps: the `State` property, and the
//! [`StateStore`] seam that keeps the owner and the policy across an idle
//! exit, a restart and a crash.

use std::collections::HashMap;
use std::io;

use velia_dbus::helper::{Policy, keys};
use zbus::OwnedVariant;

/// What is kept across restarts: the owner and the last policy written
/// (or tried) for them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    pub owner: u32,
    pub policy: Policy,
    /// The daemon's cgroup the API exception was written for.
    pub daemon_cgroup: Option<String>,
}

/// Where the owner and the policy are kept across restarts.
///
/// `load` runs once, in [`Helper::start`](super::Helper::start). `save`
/// and `clear` run on a blocking thread inside the call that wrote, before
/// its reply: after every successful write, and after every failed write
/// that changed what is in place. When they fail, the call replies
/// `Failed`; the kernel keeps what was written and `State` says it.
pub trait StateStore: Send + Sync {
    /// What was saved; `None` when nothing was.
    fn load(&self) -> io::Result<Option<Saved>>;
    /// The policy of `saved.owner` is in place.
    fn save(&self, saved: &Saved) -> io::Result<()>;
    /// Nothing of Velia is in place any more.
    fn clear(&self) -> io::Result<()>;
}

/// A [`StateStore`] that keeps nothing. With it,
/// a restart that finds Velia tables in the kernel finds no owner for them,
/// and the service is orphaned (only an administrator can disable).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStore;

impl StateStore for NoStore {
    fn load(&self) -> io::Result<Option<Saved>> {
        Ok(None)
    }

    fn save(&self, _saved: &Saved) -> io::Result<()> {
        Ok(())
    }

    fn clear(&self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use memory::MemoryStore;

#[cfg(any(test, feature = "test-support"))]
mod memory {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, PoisonError};

    use super::{Saved, StateStore};

    /// A [`StateStore`] in memory, for tests: survives a "restart" when the
    /// same store is given to the new service.
    #[derive(Debug, Default)]
    pub struct MemoryStore {
        saved: Mutex<Option<Saved>>,
        failing: AtomicBool,
    }

    impl MemoryStore {
        pub fn new() -> Self {
            Self::default()
        }

        /// What is saved now.
        pub fn saved(&self) -> Option<Saved> {
            self.saved
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// From now on every load, save and clear fails; `false` ends it.
        pub fn fail(&self, failing: bool) {
            self.failing.store(failing, Ordering::SeqCst);
        }

        fn check(&self) -> io::Result<()> {
            if self.failing.load(Ordering::SeqCst) {
                Err(io::Error::other("the store fails"))
            } else {
                Ok(())
            }
        }

        fn put(&self, saved: Option<Saved>) {
            *self.saved.lock().unwrap_or_else(PoisonError::into_inner) = saved;
        }
    }

    impl StateStore for MemoryStore {
        fn load(&self) -> io::Result<Option<Saved>> {
            self.check()?;
            Ok(self.saved())
        }

        fn save(&self, saved: &Saved) -> io::Result<()> {
            self.check()?;
            self.put(Some(saved.clone()));
            Ok(())
        }

        fn clear(&self) -> io::Result<()> {
            self.check()?;
            self.put(None);
            Ok(())
        }
    }
}

/// The `State` property: what is in the kernel, as written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub blocking: bool,
    pub ipv6_blocked: bool,
    /// Split tunneling marks may be in place.
    pub split: bool,
    pub api_exception: bool,
    /// The uid whose rules are in place; `None` while no rules are, and
    /// while the rules in place have no known owner (orphaned).
    pub owner: Option<u32>,
    /// At this boot `--boot` failed with an advanced kill switch saved, and
    /// the boot unit's static block held the network: true until the
    /// next boot, whatever is written since.
    pub boot_failed: bool,
    /// With `boot_failed`: the static block went in.
    pub boot_blocked: bool,
}

impl State {
    /// The keys of the `Apply` reply.
    pub fn applied(&self) -> HashMap<String, OwnedVariant> {
        [
            (keys::BLOCKING, self.blocking),
            (keys::IPV6_BLOCKED, self.ipv6_blocked),
            (keys::SPLIT, self.split),
            (keys::API_EXCEPTION, self.api_exception),
            (keys::BOOT_FAILED, self.boot_failed),
            (keys::BOOT_BLOCKED, self.boot_blocked),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), OwnedVariant::from(v)))
        .collect()
    }

    /// The `State` property: [`State::applied`] plus `Owner` when there is
    /// one.
    pub fn to_dict(&self) -> HashMap<String, OwnedVariant> {
        let mut dict = self.applied();
        if let Some(owner) = self.owner {
            dict.insert(keys::OWNER.to_owned(), OwnedVariant::from(owner));
        }
        dict
    }
}
