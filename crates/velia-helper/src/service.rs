//! The `Helper1` object (`velia_dbus::helper`): one call at a time, every
//! call checked in the order of the security model (arguments, caller,
//! polkit, owner), then written through the locked functions of
//! [`kernel`](crate::kernel), with `State` taken from what was written.
//!
//! What a refused call changes: nothing. No kernel call, `State`, the owner
//! and the idle timer stay as they were.
//!
//! The caller's identification and polkit run before the queue:
//! a caller polkit refuses never holds the queue, so a flood from a
//! uid without rights cannot hold back the owner's calls. At most
//! [`MAX_CALLS_PER_UID`] calls of one uid are in progress at once, the
//! excess refused at once; an `Apply` body larger than [`MAX_APPLY_BODY`]
//! is refused before anything else. In the queue the caller is identified
//! again (the same process), and everything that depends on the state
//! (owner, orphaned rules, closing) is decided there, on the state of that
//! moment. The administrator's password question of a `DisableKillSwitch`
//! from another user is also asked before the queue, at most once at a
//! time per uid and [`MAX_PENDING_QUESTIONS`] at a time in all.
//!
//! The owner survives an idle exit, a restart and a crash through the
//! [`StateStore`] ([`Helper::start`] loads it, and puts the saved policy in
//! place again before the name is served). Velia rules in the kernel that
//! no saved owner explains leave the service orphaned: `Apply` is
//! `NotOwner` for everyone and `DisableKillSwitch` needs the administrator,
//! until one disables.
//!
//! The service exits after [`IDLE_EXIT`] without a served call: the
//! rules stay in the kernel, the owner in the store, the split guard pinned.
//! It stays up while split tunneling is on (the marker and the watcher live
//! in this process), while the store is stale, and while a call, a kernel
//! write or an administrator question is in flight.
//!
//! When a save or a clear fails, the store and memory may name different
//! owners: from then on every call that would write first saves what is in
//! place, and is refused (`Failed`, before the kernel and before any owner
//! change) while that fails, the administrator's disable included. The
//! way out is `velia-helper --recover`.

mod state;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use velia_dbus::helper::{ApplyArg, BUS_NAME, HelperError, OBJECT_PATH, Policy, action};
use zbus::fdo::{RequestNameFlags, RequestNameReply};
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{OwnedVariant, interface};

#[cfg(any(test, feature = "test-support"))]
pub use state::MemoryStore;
pub use state::{NoStore, Saved, State, StateStore};

use crate::authority::Authority;
use crate::caller::{Caller, Callers, daemon_cgroup_for};
use crate::kernel::{
    ApplyError, Kernel, KernelError, MarksUpdate, SplitInput, SplitTicket, WritesHeld,
    adopt_split_guards, apply_policy_with_split, apply_removal, apply_split_marks, hold_writes,
    remove_split, write_in_flight,
};
use crate::modes::BOOT_FAILED_FLAG;
use crate::nft::{IPV6_TABLE, RuleInput, TABLE, is_daemon_cgroup};
use crate::split::CgroupNode;
use crate::split::cgroups::{CGROUP_ROOT, CgroupWatcher, scan};

/// The service exits after this long without a served call, unless it must
/// stay: see [`Helper::exit_blockers`].
pub const IDLE_EXIT: Duration = Duration::from_secs(30);

/// At most this many administrator questions wait for a password at once,
/// all uids together (one per uid). Each is a polkit dialog and a task of
/// this service; a handful of users with a session can each have one, and
/// a flood from many uids (system users have no agent to answer) stays
/// small.
pub const MAX_PENDING_QUESTIONS: usize = 4;

/// At most this many calls of one uid are in progress at once, from their
/// identification to their reply; one more is refused at once. The
/// daemon makes one call at a time, `velia-cli` one more: four leave room,
/// and a uid that floods holds at most four messages and four polkit
/// checks. Each uid has its own count, so a flood never takes the owner's.
pub const MAX_CALLS_PER_UID: usize = 4;

/// The largest `Apply` body read, in bytes. A policy at every limit (100
/// apps and 100 networks of 255 bytes) is about 35 KiB. The bus allows
/// 128 MiB, and bytes after the dictionary are not read but stay with the
/// message while the call is in progress: they are refused first.
pub const MAX_APPLY_BODY: u32 = 64 * 1024;

/// How a [`Helper`] is built beyond its kernel, authority and callers.
pub struct Options {
    /// The state file (`store::FileStore` in the installed service);
    /// [`NoStore`] by default.
    pub store: Arc<dyn StateStore>,
    /// The cgroup v2 root; [`CGROUP_ROOT`] by default, a directory in tests.
    pub cgroup_root: PathBuf,
    /// The flag the boot unit's fallback leaves; [`BOOT_FAILED_FLAG`]
    /// by default.
    pub boot_flag: PathBuf,
    /// Where the interfaces are listed ([`NET_ROOT`] by default): a
    /// `TunnelIndex` must be the `ifindex` of `velia0` there.
    pub net_root: PathBuf,
    /// The first start of the service in this boot: a saved `TunnelIndex`
    /// named a device of an earlier boot. False by default.
    pub fresh_boot: bool,
}

/// The interfaces of the system, read to check `TunnelIndex`.
pub const NET_ROOT: &str = "/sys/class/net";

impl Default for Options {
    fn default() -> Self {
        Options {
            store: Arc::new(NoStore),
            cgroup_root: PathBuf::from(CGROUP_ROOT),
            boot_flag: PathBuf::from(BOOT_FAILED_FLAG),
            net_root: PathBuf::from(NET_ROOT),
            fresh_boot: false,
        }
    }
}

/// The owner's `CgroupWatcher` and the task that feeds its trees to the
/// kernel. Dropping it stops both.
struct Watch {
    uid: u32,
    _watcher: CgroupWatcher,
    task: JoinHandle<()>,
    alive: Arc<AtomicBool>,
    refresh: Arc<Notify>,
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Shared {
    /// `state.owner` is always `saved`'s owner.
    state: State,
    /// The owner and the policy in place, as the store keeps them.
    saved: Option<Saved>,
    /// Velia rules are in the kernel with no known owner.
    orphan: bool,
    /// The ticket of the last successful `Apply`; `None` after a failed
    /// one or a disable: watcher trees are then dropped.
    ticket: Option<SplitTicket>,
    watch: Option<Watch>,
    last_call: Instant,
    /// The last save or clear failed: the store may name another owner
    /// than `saved`. No write happens until it is saved again.
    store_stale: bool,
}

impl Shared {
    fn set(&mut self, state: State, saved: Option<Saved>) {
        self.state = State {
            owner: saved.as_ref().map(|s| s.owner),
            boot_failed: self.state.boot_failed,
            boot_blocked: self.state.boot_blocked,
            ..state
        };
        self.saved = saved;
    }
}

struct Inner<K, A, C> {
    kernel: K,
    authority: A,
    callers: C,
    store: Arc<dyn StateStore>,
    root: PathBuf,
    net_root: PathBuf,
    /// One call at a time from its decisions on the state (the caller
    /// identified again, owner, orphaned rules, closing) to its last write.
    /// Identification and polkit come before it.
    queue: Arc<tokio::sync::Mutex<()>>,
    /// The uids with an administrator question waiting for a password.
    questions: Mutex<HashSet<u32>>,
    /// The calls in progress of each uid ([`MAX_CALLS_PER_UID`]).
    calls: Mutex<HashMap<u32, usize>>,
    shared: Mutex<Shared>,
    /// Set once by the exit path: every later call is refused.
    closing: AtomicBool,
}

/// The `io.github.paol0b.Velia.Helper1` object. Cloning gives another handle to
/// the same service: one goes to the object server, one stays with `main`
/// for the exit path.
pub struct Helper<K, A, C> {
    inner: Arc<Inner<K, A, C>>,
}

impl<K, A, C> Clone for Helper<K, A, C> {
    fn clone(&self) -> Self {
        Helper {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// Holds the service still for its exit: once it exists every call is
/// refused before its checks (the service is closing for good), and no
/// kernel write starts while it lives. Keep it until the runtime is gone.
pub struct ExitGuard {
    _writes: WritesHeld,
}

/// One uid's administrator question; dropping it lets the uid ask again.
struct Question<'a> {
    pending: &'a Mutex<HashSet<u32>>,
    uid: u32,
}

impl Drop for Question<'_> {
    fn drop(&mut self) {
        lock(self.pending).remove(&self.uid);
    }
}

/// What every method checks first, before anything is read or identified:
/// no attached file descriptor (each stays open in the service
/// until the reply) and a body of at most `max_body` bytes (0 for a method
/// without arguments). zbus reads a body longer than its arguments all the
/// same, and the bus allows 128 MiB per message.
pub fn check_message(header: &Header<'_>, max_body: u32) -> Result<(), HelperError> {
    if header.unix_fds().is_some_and(|n| n > 0) {
        return Err(HelperError::InvalidArgs(
            "file descriptors are refused".to_owned(),
        ));
    }
    if header.primary().body_len() > max_body {
        return Err(HelperError::InvalidArgs(format!(
            "the arguments are larger than {max_body} bytes"
        )));
    }
    Ok(())
}

/// What the boot unit's flag says: whether `--boot` failed at this boot,
/// and whether the network stayed blocked: the static block went in
/// (`blocked`), or the running service's rules stayed (`kept`).
/// Opened without following a symlink and without blocking; at most a few
/// bytes are read.
fn boot_flag(path: &Path) -> (bool, bool) {
    use rustix::fs::{Mode, OFlags};
    use std::io::Read;
    let Ok(fd) = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return (std::fs::symlink_metadata(path).is_ok(), false);
    };
    let mut text = String::new();
    let read = std::fs::File::from(fd).take(16).read_to_string(&mut text);
    // "kept": the running service's own rules stayed in place.
    (
        true,
        read.is_ok() && matches!(text.trim(), "blocked" | "kept"),
    )
}

/// Whether `index` is the interface index of `velia0` now, as `net_root`
/// (`/sys/class/net`) lists it. Anything unreadable is a no.
fn names_tunnel(net_root: &Path, index: u32) -> bool {
    std::fs::read_to_string(net_root.join(crate::TUNNEL_INTERFACE).join("ifindex"))
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        == Some(index)
}

/// One call of a uid in progress; dropping it ends it.
struct CallSlot<'a> {
    calls: &'a Mutex<HashMap<u32, usize>>,
    uid: u32,
}

impl Drop for CallSlot<'_> {
    fn drop(&mut self) {
        let mut calls = lock(self.calls);
        if let Some(n) = calls.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                calls.remove(&self.uid);
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The name of a [`KernelError`]'s variant: what the log says of it. The
/// text can carry nft's or ip's standard error, with the user's networks or
/// the daemon's cgroup path, and is never logged.
fn kind(error: &KernelError) -> &'static str {
    error.kind()
}

/// The caller's text for a failed write: the step, never the stderr.
fn step(error: &KernelError) -> &'static str {
    match error {
        KernelError::Command(_) => "the firewall or routing rules could not be written",
        KernelError::Timeout => "a firewall or routing command did not finish in time",
        KernelError::Bpf(_) => "split tunneling could not be set up",
        KernelError::Cgroup(_) => "the cgroups could not be read or the API exception written",
        KernelError::Socket(_) => "the sockets of split tunneling could not be closed",
        KernelError::Invalid(_) => "the policy exceeds a limit of the kernel side",
        KernelError::Aborted(_) => "the kernel write ended early",
    }
}

const NOT_SAVED: &str = "the state could not be saved; the rules in place are as State says";

/// While the store cannot be written, nothing changes: a restart must never
/// trust an owner the kernel no longer matches.
const STORE_BROKEN: &str = "the saved state cannot be written, so nothing is changed until it \
     can; an administrator can remove everything with `velia-helper --recover`";

/// Nothing of the policy is in the kernel: the owner goes.
fn all_off(policy: &Policy) -> bool {
    !policy.wants_tables() && !policy.wants_ipv6_table() && !policy.wants_split()
}

fn has_table(tables: &[String], family: &str, name: &str) -> bool {
    tables.iter().any(|t| *t == format!("{family} {name}"))
}

#[interface(name = "io.github.paol0b.Velia.Helper1")]
impl<K, A, C> Helper<K, A, C>
where
    K: Kernel + Clone + 'static,
    A: Authority + 'static,
    C: Callers + 'static,
{
    /// Puts `policy` in place, after the checks: arguments, caller, polkit
    /// (`kill-switch`, plus `split-tunneling` when split is wanted), owner.
    /// Replies with the keys of [`State::applied`]; an all-off policy also
    /// clears the owner.
    ///
    /// For the daemon: any `Apply` with the API exception writes
    /// the exception in a second transaction after the rules, so the
    /// daemon's new connections to the API can be refused for a few
    /// milliseconds; and a split write can reset open connections of apps
    /// whose mark goes. Retry what fails in that window.
    #[zbus(out_args("applied"))]
    async fn apply(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
        policy: ApplyArg,
    ) -> Result<HashMap<String, OwnedVariant>, HelperError> {
        self.serve_apply(&header, &emitter, policy).await
    }

    /// Removes everything of Velia: split tunneling, then both tables. The
    /// owner, or anyone while nobody owns the rules, needs `kill-switch`;
    /// another user, or anyone while the rules are orphaned, needs
    /// `disable-kill-switch`, with a password.
    async fn disable_kill_switch(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(signal_emitter)] emitter: SignalEmitter<'_>,
    ) -> Result<(), HelperError> {
        self.serve_disable(&header, &emitter).await
    }

    #[zbus(property(emits_changed_signal = "const"))]
    async fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_owned()
    }

    #[zbus(property)]
    async fn state(&self) -> HashMap<String, OwnedVariant> {
        self.snapshot().to_dict()
    }
}

impl<K, A, C> Helper<K, A, C>
where
    K: Kernel + Clone + 'static,
    A: Authority + 'static,
    C: Callers + 'static,
{
    /// The service as it starts: loads the owner and the policy from the
    /// store, reads the Velia tables from the kernel, and is orphaned when
    /// the kernel holds Velia rules that no saved owner explains (an
    /// unreadable store counts as no owner). `main` builds it with this.
    pub async fn start(kernel: K, authority: A, callers: C, options: Options) -> Self {
        // The flag, in the service's own directory: whether `--boot` failed
        // at this boot, and whether the static block went in.
        let (boot_failed, boot_blocked) = boot_flag(&options.boot_flag);
        let fresh_boot = options.fresh_boot;
        let helper = Self::build(kernel, authority, callers, options);
        let store = Arc::clone(&helper.inner.store);
        let saved = match tokio::task::spawn_blocking(move || store.load()).await {
            Ok(Ok(saved)) => saved,
            _ => {
                tracing::error!("the saved state cannot be read: no owner is known");
                None
            }
        };
        // An interface index names a device only within one boot:
        // the first start of a boot forgets the saved one, also in the store,
        // so that no later start pins another device that got the number.
        let saved = match saved {
            Some(mut saved) if fresh_boot && saved.policy.tunnel_index.is_some() => {
                saved.policy.tunnel_index = None;
                let store = Arc::clone(&helper.inner.store);
                let copy = saved.clone();
                if !matches!(
                    tokio::task::spawn_blocking(move || store.save(&copy)).await,
                    Ok(Ok(()))
                ) {
                    tracing::error!("the saved state keeps the tunnel index of an earlier boot");
                }
                Some(saved)
            }
            saved => saved,
        };
        let kernel = &helper.inner.kernel;
        let (guards, guards_unknown) = match adopt_split_guards(kernel).await {
            Ok(guards) => (guards, false),
            Err(e) => {
                tracing::error!(kind = kind(&e), "the pinned split guards cannot be read");
                (Vec::new(), true)
            }
        };
        let attached = kernel.split_owner().is_some();
        let (state, present) = match kernel.list_velia_tables().await {
            Ok(tables) => (
                State {
                    blocking: has_table(&tables, "inet", TABLE),
                    ipv6_blocked: has_table(&tables, "ip6", IPV6_TABLE),
                    ..State::default()
                },
                !tables.is_empty() || attached,
            ),
            Err(e) => {
                tracing::error!(kind = kind(&e), "the tables cannot be read at start");
                let wanted = saved.as_ref().map(|s| &s.policy);
                (
                    State {
                        blocking: wanted.is_some_and(Policy::wants_tables),
                        ipv6_blocked: wanted.is_some_and(Policy::wants_ipv6_table),
                        ..State::default()
                    },
                    true,
                )
            }
        };
        let orphan = saved.is_none() && present;
        {
            let mut shared = lock(&helper.inner.shared);
            shared.set(state, saved.clone());
            shared.orphan = orphan;
            shared.state.boot_failed = boot_failed;
            shared.state.boot_blocked = boot_blocked;
        }
        match &saved {
            Some(saved) => helper.reconcile(saved).await,
            None => {
                helper
                    .clear_split_leftovers(guards.first().copied(), guards_unknown)
                    .await
            }
        }
        let snapshot = helper.snapshot();
        tracing::info!(
            owner = snapshot.owner.is_some(),
            orphan,
            blocking = snapshot.blocking,
            boot_failed,
            boot_blocked,
            "started"
        );
        helper
    }

    /// Puts the saved policy in place again, through the locked write, as
    /// an `Apply` of the owner would (the daemon's cgroup only when it
    /// still exists). On failure the owner stays and `State` says what the
    /// kernel holds. The watcher starts with [`Helper::resume`].
    async fn reconcile(&self, saved: &Saved) {
        const CALL: &str = "start";
        let uid = saved.owner;
        // A saved tunnel index that no longer names velia0 (the tunnel went
        // with the restart) pins nothing: the rules go in without it.
        let unpinned;
        let policy = match saved.policy.tunnel_index {
            Some(index) if !names_tunnel(&self.inner.net_root, index) => {
                unpinned = Policy {
                    tunnel_index: None,
                    ..saved.policy.clone()
                };
                &unpinned
            }
            _ => &saved.policy,
        };
        let daemon = saved
            .daemon_cgroup
            .as_ref()
            .filter(|p| {
                **p == daemon_cgroup_for(uid)
                    && is_daemon_cgroup(p)
                    && self.inner.root.join(p).is_dir()
            })
            .cloned();
        let tree = if policy.wants_split() {
            self.tree(uid).await
        } else {
            Vec::new()
        };
        let input = RuleInput {
            policy,
            daemon_cgroup: daemon.as_deref(),
            split_uid: Some(uid),
        };
        let split = SplitInput { uid, tree: &tree };
        let before = self.snapshot();
        match apply_policy_with_split(&self.inner.kernel, &input, &split).await {
            Ok(ticket) => {
                let state = State {
                    blocking: policy.wants_tables(),
                    ipv6_blocked: policy.wants_ipv6_table(),
                    split: ticket.wants_split(),
                    api_exception: daemon.is_some() && policy.wants_tables(),
                    owner: None,
                    boot_failed: false,
                    boot_blocked: false,
                };
                let mut shared = lock(&self.inner.shared);
                shared.set(state, Some(saved.clone()));
                shared.ticket = Some(ticket);
                tracing::info!(uid, call = CALL, "the saved policy is in place again");
            }
            Err(e) => {
                let error = match e {
                    ApplyError::Kernel(e) => e,
                    ApplyError::Policy(_) => KernelError::Invalid("policy".to_owned()),
                };
                tracing::error!(
                    uid,
                    call = CALL,
                    kind = kind(&error),
                    "the saved policy could not be put in place again"
                );
                let (tables, attached) = self.read_back(uid, CALL).await;
                let state = Self::state_after_failure(
                    before,
                    tables.as_deref(),
                    attached,
                    policy.wants_split(),
                );
                let mut shared = lock(&self.inner.shared);
                shared.set(state, Some(saved.clone()));
                shared.ticket = None;
            }
        }
    }

    /// Nothing saved wants split tunneling: Velia's `ip rule` entries left
    /// by an earlier process, and the marks of a pinned map, go. The
    /// pinned guards stay. Nothing there: nothing written.
    /// `guards_unknown`: the pinned guards could not be read, so a pinned
    /// map with marks may be there.
    async fn clear_split_leftovers(&self, guard_owner: Option<u32>, guards_unknown: bool) {
        let kernel = &self.inner.kernel;
        let rules = match kernel.count_ip_rules().await {
            Ok(n) => n,
            Err(e) => {
                tracing::error!(kind = kind(&e), "the ip rules cannot be read at start");
                1
            }
        };
        if rules == 0 && guard_owner.is_none() && !guards_unknown {
            return;
        }
        match remove_split(kernel, guard_owner).await {
            Ok(()) => tracing::info!("split tunneling left by an earlier process removed"),
            Err(e) => tracing::error!(
                kind = kind(&e),
                "split tunneling left by an earlier process could not be removed"
            ),
        }
    }

    /// Starts the watcher of the owner's tree when the policy in place
    /// wants split tunneling: after [`Helper::start`] put a saved split
    /// policy back, once the object is served on `connection`. [`serve`]
    /// calls it.
    pub async fn resume(&self, connection: &zbus::Connection) {
        let Some(ticket) = lock(&self.inner.shared)
            .ticket
            .clone()
            .filter(SplitTicket::wants_split)
        else {
            return;
        };
        let watched = SignalEmitter::new(connection, OBJECT_PATH)
            .map_err(|e| KernelError::Cgroup(format!("signal emitter: {e}")))
            .and_then(|emitter| self.watch(ticket.uid(), &emitter));
        if let Err(e) = watched {
            // Marks that cannot follow the tree go (fail closed).
            tracing::error!(
                uid = ticket.uid(),
                kind = kind(&e),
                "cannot watch the cgroups"
            );
            let cleared = apply_split_marks(&self.inner.kernel, &ticket, None).await;
            lock(&self.inner.shared).state.split = cleared.is_err();
        }
    }

    /// A service that assumes nothing is in place and loads nothing: for
    /// tests only. Every other entry uses [`Helper::start`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(kernel: K, authority: A, callers: C) -> Self {
        Self::with_options(kernel, authority, callers, Options::default())
    }

    /// As [`Helper::new`], with `options`; loads nothing. For tests only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_options(kernel: K, authority: A, callers: C, options: Options) -> Self {
        Self::build(kernel, authority, callers, options)
    }

    fn build(kernel: K, authority: A, callers: C, options: Options) -> Self {
        Helper {
            inner: Arc::new(Inner {
                kernel,
                authority,
                callers,
                store: options.store,
                root: options.cgroup_root,
                net_root: options.net_root,
                queue: Arc::new(tokio::sync::Mutex::new(())),
                questions: Mutex::new(HashSet::new()),
                calls: Mutex::new(HashMap::new()),
                closing: AtomicBool::new(false),
                shared: Mutex::new(Shared {
                    state: State::default(),
                    saved: None,
                    orphan: false,
                    ticket: None,
                    watch: None,
                    last_call: Instant::now(),
                    store_stale: false,
                }),
            }),
        }
    }

    /// The `State` property now.
    pub fn snapshot(&self) -> State {
        lock(&self.inner.shared).state
    }

    /// Whether the process must stay up whatever the idle time: split
    /// tunneling is on (the marker, the watcher and the ticket live in this
    /// process), or the store is stale (memory holds the truth until a save
    /// succeeds). An owner alone does not: the store keeps it, and
    /// [`Helper::start`] restores it. Nor does the guard: it is pinned.
    pub fn keeps_running(&self) -> bool {
        let shared = lock(&self.inner.shared);
        shared.store_stale || Self::split_on(&shared)
    }

    fn split_on(shared: &Shared) -> bool {
        shared.state.split
            || shared.ticket.as_ref().is_some_and(SplitTicket::wants_split)
            || shared.watch.is_some()
    }

    /// What keeps the service from exiting after `idle` now, by name:
    /// `call` (one is in the queue), `recent call` (one was served less
    /// than `idle` ago), `question` (an administrator question waits, or
    /// its answered call waits for its turn), `store` (stale), `split` (on),
    /// `kernel write` (one runs). Empty: it may exit. Changes nothing.
    pub fn exit_blockers(&self, idle: Duration) -> Vec<&'static str> {
        let queue_free = self.inner.queue.try_lock().is_ok();
        self.blockers(idle, queue_free)
    }

    fn blockers(&self, idle: Duration, queue_free: bool) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !queue_free {
            out.push("call");
        }
        {
            let shared = lock(&self.inner.shared);
            if shared.last_call.elapsed() < idle {
                out.push("recent call");
            }
            if !lock(&self.inner.questions).is_empty() {
                out.push("question");
            }
            if shared.store_stale {
                out.push("store");
            }
            if Self::split_on(&shared) {
                out.push("split");
            }
        }
        if write_in_flight() {
            out.push("kernel write");
        }
        out
    }

    /// Whether the service may exit now: [`exit_blockers`](Self::exit_blockers)
    /// is empty. Changes nothing.
    pub fn can_exit(&self, idle: Duration) -> bool {
        self.exit_blockers(idle).is_empty()
    }

    /// With the queue held by the caller.
    fn quiet_for(&self, idle: Duration) -> bool {
        self.blockers(idle, true).is_empty()
    }

    /// The exit guard when [`can_exit`](Self::can_exit); `None` otherwise.
    /// Once it is given, the service refuses every call for good.
    pub async fn idle_exit(&self, idle: Duration) -> Option<ExitGuard> {
        let turn = Arc::clone(&self.inner.queue).try_lock_owned().ok()?;
        if !self.quiet_for(idle) {
            return None;
        }
        self.inner.closing.store(true, Ordering::SeqCst);
        let writes = hold_writes().await;
        drop(turn);
        Some(ExitGuard { _writes: writes })
    }

    /// The exit guard, whatever the state: waits for the call in flight,
    /// then for the kernel write in flight. For a stop request.
    pub async fn shutdown(&self) -> ExitGuard {
        let turn = Arc::clone(&self.inner.queue).lock_owned().await;
        self.inner.closing.store(true, Ordering::SeqCst);
        let writes = hold_writes().await;
        drop(turn);
        ExitGuard { _writes: writes }
    }

    /// Refuses a call that got its turn after the exit path began.
    fn open(&self, call: &str) -> Result<(), HelperError> {
        if self.inner.closing.load(Ordering::SeqCst) {
            tracing::info!(call, outcome = "refused", reason = "exiting");
            return Err(HelperError::Failed(
                "the service is exiting: call again".to_owned(),
            ));
        }
        Ok(())
    }

    /// A call passed every check: it counts as activity for the idle exit.
    fn touch(&self) {
        lock(&self.inner.shared).last_call = Instant::now();
    }

    /// The caller of the message; refused when it cannot be identified.
    async fn caller(&self, header: &Header<'_>, call: &str) -> Result<Caller, HelperError> {
        let Some(sender) = header.sender() else {
            tracing::warn!(call, outcome = "refused", reason = "no sender");
            return Err(HelperError::NotAuthorized("no sender".to_owned()));
        };
        self.inner.callers.resolve(sender).await.map_err(|e| {
            let reason = match &e {
                HelperError::NotAuthorized(text) => text.clone(),
                _ => "caller unknown".to_owned(),
            };
            tracing::warn!(call, outcome = "refused", reason = %reason);
            HelperError::NotAuthorized(reason)
        })
    }

    /// polkit says yes, or the call is refused; an error is a no.
    async fn authorize(
        &self,
        caller: &Caller,
        action: &str,
        interactive: bool,
        call: &str,
    ) -> Result<(), HelperError> {
        match self
            .inner
            .authority
            .allowed(caller, action, interactive)
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => {
                tracing::info!(uid = caller.uid, call, action, outcome = "not authorized");
                Err(HelperError::NotAuthorized(format!(
                    "not authorized: {action}"
                )))
            }
            Err(_) => {
                tracing::warn!(
                    uid = caller.uid,
                    call,
                    action,
                    outcome = "not authorized",
                    reason = "polkit error"
                );
                Err(HelperError::NotAuthorized(format!(
                    "not authorized: polkit did not answer for {action}"
                )))
            }
        }
    }

    /// One of the [`MAX_CALLS_PER_UID`] calls of `uid`; refused at once
    /// when they are all in progress.
    fn slot(&self, uid: u32, call: &str) -> Result<CallSlot<'_>, HelperError> {
        let mut calls = lock(&self.inner.calls);
        let n = calls.entry(uid).or_insert(0);
        if *n >= MAX_CALLS_PER_UID {
            tracing::warn!(uid, call, outcome = "refused", reason = "too many calls");
            return Err(HelperError::Failed(format!(
                "too many calls of this user are in progress (at most {MAX_CALLS_PER_UID}): \
                 call again when one has answered"
            )));
        }
        *n += 1;
        Ok(CallSlot {
            calls: &self.inner.calls,
            uid,
        })
    }

    /// The right to wait for one administrator answer, refused when `uid`
    /// already waits for one or [`MAX_PENDING_QUESTIONS`] are waiting.
    fn question(&self, uid: u32) -> Result<Question<'_>, HelperError> {
        let mut pending = lock(&self.inner.questions);
        let refused = if pending.contains(&uid) {
            Some("not authorized: a question of this user is already waiting")
        } else if pending.len() >= MAX_PENDING_QUESTIONS {
            Some("not authorized: too many questions are waiting")
        } else {
            None
        };
        if let Some(text) = refused {
            tracing::info!(
                uid,
                call = "DisableKillSwitch",
                outcome = "not authorized",
                reason = text
            );
            return Err(HelperError::NotAuthorized(text.to_owned()));
        }
        pending.insert(uid);
        Ok(Question {
            pending: &self.inner.questions,
            uid,
        })
    }

    /// The daemon's cgroup for the API exception: only when the caller runs
    /// in exactly its user's `velia-daemon.service` and that cgroup exists
    /// now (nft refuses a path that does not).
    fn daemon_cgroup(&self, caller: &Caller) -> Option<String> {
        let path = daemon_cgroup_for(caller.uid);
        (caller.cgroup == path && is_daemon_cgroup(&path) && self.inner.root.join(&path).is_dir())
            .then_some(path)
    }

    /// The owner's tree now; an unreadable tree marks nothing.
    async fn tree(&self, uid: u32) -> Vec<CgroupNode> {
        match scan_now(self.inner.root.clone(), uid).await {
            Ok(tree) => tree,
            Err(e) => {
                tracing::warn!(
                    uid,
                    kind = kind(&e),
                    "the cgroup tree cannot be read: no marks"
                );
                Vec::new()
            }
        }
    }

    async fn emit_if_changed(&self, before: State, emitter: &SignalEmitter<'_>) {
        if self.snapshot() != before
            && let Err(e) = self.state_changed(emitter).await
        {
            tracing::warn!("cannot emit PropertiesChanged: {e}");
        }
    }

    /// Keeps `saved` in the store (`None`: clears it). `Err` when the store
    /// failed; the kernel and `State` are left as they are, and the store
    /// is stale until a later save succeeds.
    async fn persist(&self, saved: Option<Saved>) -> Result<(), ()> {
        let store = Arc::clone(&self.inner.store);
        let done = tokio::task::spawn_blocking(move || match saved {
            Some(saved) => store.save(&saved),
            None => store.clear(),
        })
        .await;
        let ok = matches!(done, Ok(Ok(())));
        lock(&self.inner.shared).store_stale = !ok;
        if ok {
            Ok(())
        } else {
            tracing::error!("the state could not be saved");
            Err(())
        }
    }

    /// Before a write: when the last save failed, saves what is in place
    /// now; when that fails again, the call is refused before the kernel
    /// and before any owner change.
    async fn store_in_step(&self, uid: u32, call: &str) -> Result<(), HelperError> {
        let saved = {
            let shared = lock(&self.inner.shared);
            if !shared.store_stale {
                return Ok(());
            }
            shared.saved.clone()
        };
        if self.persist(saved).await.is_err() {
            tracing::error!(uid, call, outcome = "failed", reason = "store not writable");
            return Err(HelperError::Failed(STORE_BROKEN.to_owned()));
        }
        Ok(())
    }

    async fn serve_apply(
        &self,
        header: &Header<'_>,
        emitter: &SignalEmitter<'_>,
        arg: ApplyArg,
    ) -> Result<HashMap<String, OwnedVariant>, HelperError> {
        const CALL: &str = "Apply";
        check_message(header, MAX_APPLY_BODY).inspect_err(|_| {
            tracing::info!(
                call = CALL,
                outcome = "invalid arguments",
                reason = "message"
            );
        })?;
        let policy = arg.into_policy().map_err(|e| {
            tracing::info!(call = CALL, outcome = "invalid arguments");
            HelperError::from(e)
        })?;
        // Identification and polkit before the queue.
        self.open(CALL)?;
        let first = self.caller(header, CALL).await?;
        let uid = first.uid;
        let _slot = self.slot(uid, CALL)?;
        self.authorize(&first, action::KILL_SWITCH, false, CALL)
            .await?;
        if policy.wants_split() {
            self.authorize(&first, action::SPLIT_TUNNELING, false, CALL)
                .await?;
        }

        let _turn = self.inner.queue.lock().await;
        self.open(CALL)?;
        // The same process, identified again: its cgroup is read now.
        let caller = self.caller(header, CALL).await?;
        if caller.uid != uid || caller.pid != first.pid {
            tracing::warn!(
                uid,
                call = CALL,
                outcome = "refused",
                reason = "the caller changed"
            );
            return Err(HelperError::NotAuthorized("the caller changed".to_owned()));
        }
        let (owner, orphan) = {
            let shared = lock(&self.inner.shared);
            (shared.state.owner, shared.orphan)
        };
        if orphan {
            tracing::info!(
                uid,
                call = CALL,
                outcome = "not owner",
                reason = "orphaned rules"
            );
            return Err(HelperError::NotOwner(
                "rules of an earlier session are in place: an administrator must disable them"
                    .to_owned(),
            ));
        }
        if let Some(owner) = owner
            && owner != uid
        {
            tracing::info!(uid, call = CALL, outcome = "not owner");
            return Err(HelperError::NotOwner(
                "another user owns the rules in place".to_owned(),
            ));
        }
        // The index the tunnel's rules are pinned to is velia0's now
        // (the tunnel may have gone, and another user's velia0 come).
        if let Some(index) = policy.tunnel_index
            && !names_tunnel(&self.inner.net_root, index)
        {
            tracing::info!(
                uid,
                call = CALL,
                outcome = "failed",
                reason = "tunnel index"
            );
            return Err(HelperError::Failed(
                "TunnelIndex does not name the interface velia0 now: nothing was changed"
                    .to_owned(),
            ));
        }
        self.store_in_step(uid, CALL).await?;
        self.touch();

        let before = self.snapshot();
        let daemon = self.daemon_cgroup(&caller);
        let tree = if policy.wants_split() {
            self.tree(uid).await
        } else {
            Vec::new()
        };
        let input = RuleInput {
            policy: &policy,
            daemon_cgroup: daemon.as_deref(),
            split_uid: Some(uid),
        };
        let split = SplitInput { uid, tree: &tree };
        let ticket = match apply_policy_with_split(&self.inner.kernel, &input, &split).await {
            Ok(ticket) => ticket,
            Err(e) => {
                let error = match e {
                    ApplyError::Kernel(e) => e,
                    ApplyError::Policy(_) => KernelError::Invalid("policy".to_owned()),
                };
                return Err(self
                    .failed_apply(uid, &policy, daemon, &error, before, emitter)
                    .await);
            }
        };

        let saved = (!all_off(&policy)).then(|| Saved {
            owner: uid,
            policy: policy.clone(),
            daemon_cgroup: policy.wants_tables().then(|| daemon.clone()).flatten(),
        });
        let state = State {
            blocking: policy.wants_tables(),
            ipv6_blocked: policy.wants_ipv6_table(),
            split: ticket.wants_split(),
            api_exception: daemon.is_some() && policy.wants_tables(),
            owner: None,
            boot_failed: false,
            boot_blocked: false,
        };
        let watching = ticket.wants_split();
        let stopped = {
            let mut shared = lock(&self.inner.shared);
            shared.set(state, saved.clone());
            shared.ticket = Some(ticket.clone());
            if watching { None } else { shared.watch.take() }
        };
        drop(stopped);
        let watched = if watching {
            self.watch(uid, emitter)
        } else {
            Ok(())
        };
        if let Err(e) = watched {
            // Marks that cannot follow the tree go (fail closed).
            tracing::error!(
                uid,
                call = CALL,
                kind = kind(&e),
                "cannot watch the cgroups"
            );
            let cleared = apply_split_marks(&self.inner.kernel, &ticket, None).await;
            lock(&self.inner.shared).state.split = cleared.is_err();
            let _ = self.persist(saved).await;
            self.emit_if_changed(before, emitter).await;
            let e = cleared.err().unwrap_or(e);
            return Err(HelperError::Failed(step(&e).to_owned()));
        }

        let kept = self.persist(saved).await;
        self.emit_if_changed(before, emitter).await;
        if kept.is_err() {
            tracing::error!(
                uid,
                call = CALL,
                outcome = "failed",
                reason = "state not saved"
            );
            return Err(HelperError::Failed(NOT_SAVED.to_owned()));
        }
        let state = self.snapshot();
        tracing::info!(
            uid,
            call = CALL,
            outcome = "applied",
            blocking = state.blocking,
            ipv6_blocked = state.ipv6_blocked,
            split = state.split,
            api_exception = state.api_exception,
            apps = policy.split_apps.len(),
            networks = policy.split_ips.len(),
        );
        Ok(state.applied())
    }

    /// Whether disabling now needs the administrator for `uid`.
    fn needs_admin(&self, uid: u32) -> bool {
        let shared = lock(&self.inner.shared);
        shared.orphan || shared.state.owner.is_some_and(|o| o != uid)
    }

    async fn serve_disable(
        &self,
        header: &Header<'_>,
        emitter: &SignalEmitter<'_>,
    ) -> Result<(), HelperError> {
        const CALL: &str = "DisableKillSwitch";
        check_message(header, 0).inspect_err(|_| {
            tracing::info!(
                call = CALL,
                outcome = "invalid arguments",
                reason = "message"
            );
        })?;
        // The password question, when one is needed, waits outside the
        // queue: the owner's calls go on meanwhile.
        self.open(CALL)?;
        let first = self.caller(header, CALL).await?;
        let uid = first.uid;
        let _slot = self.slot(uid, CALL)?;
        // The question counts as pending until the call has its turn: the
        // idle exit cannot slip in between the answer and the queue.
        let question = if self.needs_admin(uid) {
            let question = self.question(uid)?;
            self.authorize(&first, action::DISABLE_KILL_SWITCH, true, CALL)
                .await?;
            Some(question)
        } else {
            // As for `Apply`: a caller polkit refuses never takes the queue.
            self.authorize(&first, action::KILL_SWITCH, false, CALL)
                .await?;
            None
        };
        let admin = question.is_some();

        let _turn = self.inner.queue.lock().await;
        drop(question);
        self.open(CALL)?;
        // Everything is decided again on the state of now.
        let caller = self.caller(header, CALL).await?;
        if caller.uid != uid || caller.pid != first.pid {
            tracing::warn!(
                uid,
                call = CALL,
                outcome = "refused",
                reason = "the caller changed"
            );
            return Err(HelperError::NotAuthorized("the caller changed".to_owned()));
        }
        if self.needs_admin(uid) {
            if !admin {
                tracing::info!(
                    uid,
                    call = CALL,
                    outcome = "not authorized",
                    reason = "the owner changed"
                );
                return Err(HelperError::NotAuthorized(
                    "not authorized: the rules changed owner meanwhile, ask again".to_owned(),
                ));
            }
        } else if admin {
            // The administrator's answer was for another action.
            self.authorize(&caller, action::KILL_SWITCH, false, CALL)
                .await?;
        }
        // An administrator's disable too: removing protection changes the
        // owner, and the store must follow it (`--recover` is the way out).
        self.store_in_step(uid, CALL).await?;
        self.touch();

        let before = self.snapshot();
        let owner = before.owner;
        let kernel = &self.inner.kernel;
        // The sockets of the attached owner always; of the recorded owner
        // only when split was used here (a sock_diag failure must not block
        // a disable of the kill switch alone).
        let split_used = kernel.split_memory().used() || kernel.split_owner().is_some();
        let sockets_of = if split_used {
            owner.or(kernel.split_owner())
        } else {
            None
        };
        let removed = match remove_split(kernel, sockets_of).await {
            Ok(()) => apply_removal(kernel).await,
            Err(e) => Err(e),
        };
        if let Err(e) = removed {
            return Err(self.failed_disable(uid, &e, before, emitter).await);
        }
        let stopped = {
            let mut shared = lock(&self.inner.shared);
            shared.set(State::default(), None);
            shared.orphan = false;
            shared.ticket = None;
            shared.watch.take()
        };
        drop(stopped);
        let kept = self.persist(None).await;
        self.emit_if_changed(before, emitter).await;
        if kept.is_err() {
            tracing::error!(
                uid,
                call = CALL,
                outcome = "failed",
                reason = "state not saved"
            );
            return Err(HelperError::Failed(NOT_SAVED.to_owned()));
        }
        tracing::info!(uid, call = CALL, outcome = "removed", admin);
        Ok(())
    }

    /// What the kernel holds after a failed write: the Velia tables read
    /// again (`None` when they cannot be read), and whether the split
    /// programs are attached.
    async fn read_back(&self, uid: u32, call: &str) -> (Option<Vec<String>>, bool) {
        let tables = match self.inner.kernel.list_velia_tables().await {
            Ok(tables) => Some(tables),
            Err(e) => {
                tracing::error!(uid, call, kind = kind(&e), "the tables cannot be read");
                None
            }
        };
        (tables, self.inner.kernel.split_owner().is_some())
    }

    /// `State` after a failed write, from the kernel: the tables read again
    /// (when they cannot be read, the last known values stay); split on
    /// while programs are attached and marks of the old or the new policy
    /// may remain; the exception unknown, so off.
    fn state_after_failure(
        before: State,
        tables: Option<&[String]>,
        attached: bool,
        split_wanted: bool,
    ) -> State {
        let (blocking, ipv6_blocked) = match tables {
            Some(t) => (has_table(t, "inet", TABLE), has_table(t, "ip6", IPV6_TABLE)),
            None => (before.blocking, before.ipv6_blocked),
        };
        State {
            blocking,
            ipv6_blocked,
            split: attached && (split_wanted || before.split),
            api_exception: false,
            owner: None,
            boot_failed: false,
            boot_blocked: false,
        }
    }

    /// After a failed `Apply`: the log says the kind, `State` says what the
    /// kernel holds, no ticket is valid, and the caller gets a fixed text
    /// naming the step. The owner is kept; with no owner before, the caller
    /// becomes it only when something of Velia is in the kernel now (or
    /// that cannot be read). What changed is saved.
    async fn failed_apply(
        &self,
        uid: u32,
        policy: &Policy,
        daemon: Option<String>,
        error: &KernelError,
        before: State,
        emitter: &SignalEmitter<'_>,
    ) -> HelperError {
        const CALL: &str = "Apply";
        tracing::error!(uid, call = CALL, outcome = "failed", kind = kind(error));
        let (tables, attached) = self.read_back(uid, CALL).await;
        let present = tables.as_ref().is_none_or(|t| !t.is_empty()) || attached;
        let state =
            Self::state_after_failure(before, tables.as_deref(), attached, policy.wants_split());
        let saved = (before.owner.is_some() || present).then(|| Saved {
            owner: uid,
            policy: policy.clone(),
            daemon_cgroup: daemon,
        });
        let changed = {
            let mut shared = lock(&self.inner.shared);
            let changed = shared.saved != saved;
            shared.set(state, saved.clone());
            shared.ticket = None;
            changed
        };
        if changed {
            let _ = self.persist(saved).await;
        }
        self.emit_if_changed(before, emitter).await;
        HelperError::Failed(step(error).to_owned())
    }

    /// After a failed `DisableKillSwitch`: as [`Self::failed_apply`], the
    /// owner (or the orphan state) unchanged.
    async fn failed_disable(
        &self,
        uid: u32,
        error: &KernelError,
        before: State,
        emitter: &SignalEmitter<'_>,
    ) -> HelperError {
        const CALL: &str = "DisableKillSwitch";
        tracing::error!(uid, call = CALL, outcome = "failed", kind = kind(error));
        let (tables, attached) = self.read_back(uid, CALL).await;
        let state = Self::state_after_failure(before, tables.as_deref(), attached, false);
        {
            let mut shared = lock(&self.inner.shared);
            let saved = shared.saved.clone();
            shared.set(state, saved);
            shared.ticket = None;
        }
        self.emit_if_changed(before, emitter).await;
        HelperError::Failed(step(error).to_owned())
    }

    /// Makes sure a live watcher follows `uid`'s tree: kept when it already
    /// does (then asked for a fresh tree, for the new policy), started
    /// otherwise (its first tree comes at once). The inotify watcher starts
    /// with no lock held.
    fn watch(&self, uid: u32, emitter: &SignalEmitter<'_>) -> Result<(), KernelError> {
        {
            let shared = lock(&self.inner.shared);
            if let Some(watch) = &shared.watch
                && watch.uid == uid
                && watch.alive.load(Ordering::SeqCst)
            {
                watch.refresh.notify_one();
                return Ok(());
            }
        }
        let old = lock(&self.inner.shared).watch.take();
        drop(old);
        let (watcher, updates) = CgroupWatcher::start_at(self.inner.root.clone(), uid)?;
        let alive = Arc::new(AtomicBool::new(true));
        let refresh = Arc::new(Notify::new());
        let task = tokio::spawn(feed_marks(
            Arc::downgrade(&self.inner),
            uid,
            updates,
            Arc::clone(&refresh),
            Arc::clone(&alive),
            emitter.to_owned(),
        ));
        let watch = Watch {
            uid,
            _watcher: watcher,
            task,
            alive,
            refresh,
        };
        let replaced = lock(&self.inner.shared).watch.replace(watch);
        drop(replaced);
        Ok(())
    }

    /// One tree (`None`: unknown) for the policy in place: marks only, with
    /// the ticket of the last successful `Apply`. No ticket (after a failed
    /// `Apply`), or a ticket made stale by a newer write: dropped, nothing
    /// written. `State`'s `Split` follows: on once marks are in, off once
    /// they were cleared.
    async fn feed(&self, tree: Option<Vec<CgroupNode>>, emitter: &SignalEmitter<'_>) {
        let Some(ticket) = lock(&self.inner.shared).ticket.clone() else {
            tracing::debug!("cgroup update dropped: no policy in place");
            return;
        };
        if !ticket.wants_split() {
            return;
        }
        let uid = ticket.uid();
        let split = match apply_split_marks(&self.inner.kernel, &ticket, tree.as_deref()).await {
            Ok(MarksUpdate::Applied) => true,
            Ok(MarksUpdate::Cleared) => {
                tracing::warn!(uid, "the cgroup tree is unknown: marks cleared");
                false
            }
            Ok(MarksUpdate::Stale | MarksUpdate::Off) => return,
            Err(e) => {
                // Marks may remain: Split stays as it was.
                tracing::error!(uid, kind = kind(&e), "the marks could not be updated");
                return;
            }
        };
        let before = {
            let mut shared = lock(&self.inner.shared);
            let before = shared.state;
            if shared.ticket.as_ref() == Some(&ticket) {
                shared.state.split = split;
            }
            before
        };
        self.emit_if_changed(before, emitter).await;
    }
}

async fn scan_now(root: PathBuf, uid: u32) -> Result<Vec<CgroupNode>, KernelError> {
    tokio::task::spawn_blocking(move || scan(Path::new(&root), uid))
        .await
        .unwrap_or_else(|e| Err(KernelError::Cgroup(format!("the scan failed: {e}"))))
}

/// The watcher's side: every tree goes to the kernel through the ticket in
/// place; a refresh (after an `Apply` that kept the watcher) reads the tree
/// again now. An error from the watcher clears the marks; so does its end,
/// after which this task ends and the next `Apply` starts a new watcher.
async fn feed_marks<K, A, C>(
    inner: Weak<Inner<K, A, C>>,
    uid: u32,
    mut updates: tokio::sync::mpsc::Receiver<crate::split::cgroups::TreeUpdate>,
    refresh: Arc<Notify>,
    alive: Arc<AtomicBool>,
    emitter: SignalEmitter<'static>,
) where
    K: Kernel + Clone + 'static,
    A: Authority + 'static,
    C: Callers + 'static,
{
    loop {
        let (tree, closed) = tokio::select! {
            biased;
            update = updates.recv() => match update {
                Some(Ok(tree)) => (Some(tree), false),
                Some(Err(e)) => {
                    tracing::warn!(uid, kind = kind(&e), "the cgroup watcher failed to read the tree");
                    (None, false)
                }
                None => {
                    tracing::warn!(uid, "the cgroup watcher stopped");
                    (None, true)
                }
            },
            () = refresh.notified() => (scan_now(root_of(&inner), uid).await.ok(), false),
        };
        if closed {
            alive.store(false, Ordering::SeqCst);
        }
        let Some(inner) = inner.upgrade() else {
            return;
        };
        Helper { inner }.feed(tree, &emitter).await;
        if closed {
            return;
        }
    }
}

fn root_of<K, A, C>(inner: &Weak<Inner<K, A, C>>) -> PathBuf {
    inner
        .upgrade()
        .map_or_else(|| PathBuf::from(CGROUP_ROOT), |i| i.root.clone())
}

/// Why [`serve`] could not run.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// Another process owns `io.github.paol0b.Velia.Helper1`: one service only
    /// (the write lock is per process).
    #[error("{BUS_NAME} is owned by another process: velia-helper already runs")]
    NameTaken,
    #[error("D-Bus: {0}")]
    Bus(#[from] zbus::Error),
}

/// Serves `helper` on `connection` until it may exit: serves the object,
/// takes the name without queueing and without letting anyone replace it
/// (a taken name is [`ServeError::NameTaken`]), then checks for an idle
/// exit every few seconds, or stops when `stop` completes. Once it holds
/// the exit guard every call is refused before its checks, and the name
/// is given back. Keep the returned guard until the runtime has been
/// dropped, so that no kernel write starts before the process ends.
pub async fn serve<K, A, C>(
    connection: &zbus::Connection,
    helper: Helper<K, A, C>,
    idle: Duration,
    stop: impl Future<Output = ()> + Send,
) -> Result<ExitGuard, ServeError>
where
    K: Kernel + Clone + 'static,
    A: Authority + 'static,
    C: Callers + 'static,
{
    connection
        .object_server()
        .at(OBJECT_PATH, helper.clone())
        .await?;
    helper.resume(connection).await;
    let reply = match connection
        .request_name_with_flags(BUS_NAME, RequestNameFlags::DO_NOT_QUEUE)
        .await
    {
        Err(zbus::Error::NameTaken) => return Err(ServeError::NameTaken),
        other => other?,
    };
    if reply != RequestNameReply::PrimaryOwner {
        return Err(ServeError::NameTaken);
    }
    let tick = (idle / 4).clamp(Duration::from_millis(20), Duration::from_secs(5));
    tokio::pin!(stop);
    let guard = loop {
        tokio::select! {
            () = &mut stop => break helper.shutdown().await,
            () = tokio::time::sleep(tick) => {
                if let Some(guard) = helper.idle_exit(idle).await {
                    break guard;
                }
            }
        }
    };
    if let Err(e) = connection.release_name(BUS_NAME).await {
        tracing::warn!("cannot release the bus name: {e}");
    }
    Ok(guard)
}
