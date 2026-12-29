//! Who calls: the uid and the pidfd the bus gives for the sender
//! (`GetConnectionCredentials`), and the caller's cgroup, read from
//! `/proc/<pid>/cgroup` only once the pidfd is held, and trusted only if the
//! pidfd still names a live process after the read. A pid can be reused; a
//! pidfd cannot, so a caller that went away cannot lend the cgroup of the
//! process that took its pid. A caller without a pidfd is refused.
//!
//! "Alive" is a `poll` on the pidfd: it turns readable when the process ends.
//! That needs no permission over the process, unlike `pidfd_send_signal`
//! (EPERM for another uid), and no `unsafe` (`rustix` cannot send
//! signal 0).

use std::future::Future;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use velia_dbus::helper::HelperError;
use zbus::fdo::ConnectionCredentials;
use zbus::names::UniqueName;

/// The process behind one call.
#[derive(Clone, Debug)]
pub struct Caller {
    pub uid: u32,
    pub pid: i32,
    /// Names this incarnation of the process: polkit's subject.
    pub pidfd: Arc<OwnedFd>,
    /// The cgroup v2 path, relative to `/sys/fs/cgroup`, without a leading
    /// `/`.
    pub cgroup: String,
}

/// Finds the caller of a message from its sender.
pub trait Callers: Send + Sync {
    /// The caller behind `sender`, or `NotAuthorized` when it cannot be
    /// identified for sure.
    fn resolve(
        &self,
        sender: &UniqueName<'_>,
    ) -> impl Future<Output = Result<Caller, HelperError>> + Send;
}

impl<C: Callers> Callers for Arc<C> {
    fn resolve(
        &self,
        sender: &UniqueName<'_>,
    ) -> impl Future<Output = Result<Caller, HelperError>> + Send {
        (**self).resolve(sender)
    }
}

/// The cgroup of the user's `velia-daemon` unit, relative to
/// `/sys/fs/cgroup`: the only caller that gets the API exception.
pub fn daemon_cgroup_for(uid: u32) -> String {
    format!("user.slice/user-{uid}.slice/user@{uid}.service/app.slice/velia-daemon.service")
}

/// What [`identify`] reads about a process, apart from the bus.
pub trait Processes: Send + Sync {
    /// The pid `pidfd` names in this pid namespace.
    fn pid_of(&self, pidfd: BorrowedFd<'_>) -> io::Result<i32>;
    /// Whether the process of `pidfd` still runs.
    fn alive(&self, pidfd: BorrowedFd<'_>) -> io::Result<bool>;
    /// The text of `/proc/<pid>/cgroup`.
    fn cgroup_file(&self, pid: i32) -> io::Result<String>;
}

/// The real [`Processes`]: `/proc` and the pidfd itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcFs;

impl Processes for ProcFs {
    fn pid_of(&self, pidfd: BorrowedFd<'_>) -> io::Result<i32> {
        let text = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
        text.lines()
            .find_map(|line| line.strip_prefix("Pid:"))
            .and_then(|pid| pid.trim().parse().ok())
            .ok_or_else(|| io::Error::other("not a pidfd"))
    }

    fn alive(&self, pidfd: BorrowedFd<'_>) -> io::Result<bool> {
        let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
        let now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        poll(&mut fds, Some(&now)).map_err(io::Error::from)?;
        Ok(fds[0].revents().is_empty())
    }

    fn cgroup_file(&self, pid: i32) -> io::Result<String> {
        use std::io::Read;
        let file = std::fs::File::open(format!("/proc/{pid}/cgroup"))?;
        let mut text = String::new();
        let limit = u64::try_from(MAX_CGROUP_FILE).unwrap_or(u64::MAX) + 1;
        file.take(limit).read_to_string(&mut text)?;
        if text.len() > MAX_CGROUP_FILE {
            return Err(io::Error::other("the cgroup file is too long"));
        }
        Ok(text)
    }
}

/// The most of `/proc/<pid>/cgroup` that is read: a cgroup path is at most
/// `PATH_MAX`, and a v2 host has one line.
pub const MAX_CGROUP_FILE: usize = 8192;

/// The cgroup v2 path of a `/proc/<pid>/cgroup` text, without the leading
/// `/`. Every line must be `<hierarchy>:<controllers>:/<path>` with a
/// decimal hierarchy, and exactly one must be the v2 line `0::/<path>`;
/// anything else (no v2 line, two of them, a line of another shape, a NUL)
/// gives `None`.
pub fn parse_cgroup(text: &str) -> Option<String> {
    if text.len() > MAX_CGROUP_FILE || text.contains('\0') {
        return None;
    }
    let mut found = None;
    for line in text.lines() {
        let (hierarchy, rest) = line.split_once(':')?;
        let (controllers, path) = rest.split_once(':')?;
        if hierarchy.is_empty() || !hierarchy.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let path = path.strip_prefix('/')?;
        if hierarchy == "0" {
            if !controllers.is_empty() || found.is_some() {
                return None;
            }
            found = Some(path.to_owned());
        }
    }
    found
}

fn refuse(why: &str) -> HelperError {
    HelperError::NotAuthorized(why.to_owned())
}

/// The caller from the bus's credentials of the sender, in this order: the
/// uid; the pidfd (none: refused); the pid the pidfd names, which must be
/// the one the bus gives when it gives one; the cgroup file; then the pidfd
/// must still name a live process, so the file was the caller's.
pub fn identify<P: Processes>(
    credentials: ConnectionCredentials,
    processes: &P,
) -> Result<Caller, HelperError> {
    let uid = credentials
        .unix_user_id()
        .ok_or_else(|| refuse("no user id"))?;
    let bus_pid = credentials.process_id();
    let pidfd: OwnedFd = credentials
        .into_process_fd()
        .ok_or_else(|| refuse("no process fd"))?
        .into();
    let pid = processes
        .pid_of(pidfd.as_fd())
        .map_err(|_| refuse("no process behind the fd"))?;
    if pid <= 0 || bus_pid.is_some_and(|p| i64::from(p) != i64::from(pid)) {
        return Err(refuse("the process fd does not match"));
    }
    let text = processes
        .cgroup_file(pid)
        .map_err(|_| refuse("the caller's cgroup cannot be read"))?;
    if !processes.alive(pidfd.as_fd()).unwrap_or(false) {
        return Err(refuse("the caller is gone"));
    }
    let cgroup = parse_cgroup(&text).ok_or_else(|| refuse("the caller has no cgroup"))?;
    Ok(Caller {
        uid,
        pid,
        pidfd: Arc::new(pidfd),
        cgroup,
    })
}

/// [`Callers`] from the bus: `GetConnectionCredentials` of the sender, then
/// [`identify`] with [`ProcFs`].
#[derive(Clone, Debug)]
pub struct BusCallers {
    connection: zbus::Connection,
}

impl BusCallers {
    /// Asks the bus behind `connection`, the one the service is served on.
    pub fn new(connection: &zbus::Connection) -> Self {
        BusCallers {
            connection: connection.clone(),
        }
    }
}

impl Callers for BusCallers {
    async fn resolve(&self, sender: &UniqueName<'_>) -> Result<Caller, HelperError> {
        let bus = zbus::fdo::DBusProxy::new(&self.connection)
            .await
            .map_err(|_| refuse("the bus cannot be asked"))?;
        let credentials = bus
            .get_connection_credentials(sender.clone().into())
            .await
            .map_err(|_| refuse("no credentials for the caller"))?;
        identify(credentials, &ProcFs)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use fake::{FakeCallers, FakeProcess};

/// The fakes, for tests only (`test-support`).
#[cfg(any(test, feature = "test-support"))]
mod fake {
    use std::collections::HashMap;
    use std::io;
    use std::os::fd::{BorrowedFd, OwnedFd};
    use std::sync::{Mutex, PoisonError};

    use velia_dbus::helper::HelperError;
    use zbus::fdo::ConnectionCredentials;
    use zbus::names::UniqueName;

    use super::{Caller, Callers, Processes, identify, refuse};

    /// One process of [`FakeCallers`].
    #[derive(Clone, Debug)]
    pub struct FakeProcess {
        pub uid: u32,
        pub pid: i32,
        /// Relative to `/sys/fs/cgroup`.
        pub cgroup: String,
        /// Whether the bus gives a pidfd.
        pub pidfd: bool,
        /// The process ends while its cgroup file is read: its pid could now
        /// belong to another process.
        pub gone_after_read: bool,
    }

    impl FakeProcess {
        /// A live process of `uid` in `cgroup`, with a pidfd.
        pub fn new(uid: u32, cgroup: &str) -> Self {
            FakeProcess {
                uid,
                pid: 4242,
                cgroup: cgroup.to_owned(),
                pidfd: true,
                gone_after_read: false,
            }
        }
    }

    /// [`Callers`] for tests: the processes behind unique names are set by
    /// hand, and resolved through the same [`identify`] as the bus's.
    #[derive(Debug, Default)]
    pub struct FakeCallers {
        by_sender: Mutex<HashMap<String, FakeProcess>>,
    }

    impl FakeCallers {
        pub fn new() -> Self {
            Self::default()
        }

        /// The process behind the unique name `sender` from now on.
        pub fn insert(&self, sender: &str, process: FakeProcess) {
            self.by_sender
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(sender.to_owned(), process);
        }

        /// Nothing is known of `sender` any more, as when its process ended.
        pub fn remove(&self, sender: &str) {
            self.by_sender
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(sender);
        }
    }

    struct FakeProc<'a> {
        process: &'a FakeProcess,
        read: std::sync::atomic::AtomicBool,
    }

    impl Processes for FakeProc<'_> {
        fn pid_of(&self, _pidfd: BorrowedFd<'_>) -> io::Result<i32> {
            Ok(self.process.pid)
        }

        fn alive(&self, _pidfd: BorrowedFd<'_>) -> io::Result<bool> {
            let read = self.read.load(std::sync::atomic::Ordering::SeqCst);
            Ok(!(read && self.process.gone_after_read))
        }

        fn cgroup_file(&self, _pid: i32) -> io::Result<String> {
            self.read.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(format!("0::/{}\n", self.process.cgroup))
        }
    }

    impl Callers for FakeCallers {
        async fn resolve(&self, sender: &UniqueName<'_>) -> Result<Caller, HelperError> {
            let process = self
                .by_sender
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(sender.as_str())
                .cloned()
                .ok_or_else(|| refuse("unknown caller"))?;
            let mut credentials = ConnectionCredentials::default()
                .set_unix_user_id(process.uid)
                .set_process_id(u32::try_from(process.pid).unwrap_or(0));
            if process.pidfd {
                // Any descriptor will do: the fake reads nothing through it.
                let fd = OwnedFd::from(
                    std::fs::File::open("/dev/null").map_err(|_| refuse("no descriptor"))?,
                );
                credentials = credentials.set_process_fd(fd.into());
            }
            identify(
                credentials,
                &FakeProc {
                    process: &process,
                    read: Default::default(),
                },
            )
        }
    }
}
