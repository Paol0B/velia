//! What the service asks of the kernel. [`LiveKernel`] runs `nft` and `ip`,
//! loads the eBPF programs and destroys sockets through `sock_diag`; tests
//! outside the VM use [`RecordingKernel`], which touches nothing.

mod bpf;
mod live;
#[cfg(any(test, feature = "test-support"))]
mod recording;
mod rules;
mod sockets;

use std::collections::BTreeSet;
use std::future::Future;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use serde_json::Value;

use crate::nft::{ApiException, RuleInput, api_exception, checked_document, removal_document};
use crate::policy::{AppId, Cidr, PolicyError, Split};
use crate::split::{CgroupNode, check_marked, marked_cgroups};

pub use bpf::PIN_DIR;
pub use live::LiveKernel;
#[cfg(any(test, feature = "test-support"))]
pub use recording::{KernelCall, RecordingKernel};

#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    /// `nft` or `ip` failed; the text is its standard error.
    #[error("command failed: {0}")]
    Command(String),
    #[error("the command did not finish within 10 s")]
    Timeout,
    #[error("eBPF: {0}")]
    Bpf(String),
    #[error("cgroup: {0}")]
    Cgroup(String),
    /// `sock_diag`: a dump or a `SOCK_DESTROY` failed.
    #[error("sockets: {0}")]
    Socket(String),
    /// Refused before anything ran: the input breaks a limit.
    #[error("refused: {0}")]
    Invalid(String),
    /// The task that ran a locked sequence ended early (a panic, or the
    /// runtime shutting down).
    #[error("the kernel task ended early: {0}")]
    Aborted(String),
}

impl KernelError {
    /// The variant's name: what logs and `--recover` say of an error. The
    /// text can carry nft's or ip's standard error, with the user's
    /// networks or the daemon's cgroup path, and is never logged.
    pub fn kind(&self) -> &'static str {
        match self {
            KernelError::Command(_) => "Command",
            KernelError::Timeout => "Timeout",
            KernelError::Bpf(_) => "Bpf",
            KernelError::Cgroup(_) => "Cgroup",
            KernelError::Socket(_) => "Socket",
            KernelError::Invalid(_) => "Invalid",
            KernelError::Aborted(_) => "Aborted",
        }
    }
}

/// Every write to the kernel, in this process, goes through this lock. A
/// policy is several writes (the document, the API exception, the split);
/// two writers must never interleave them.
static WRITE: LazyLock<Arc<tokio::sync::Mutex<()>>> =
    LazyLock::new(|| Arc::new(tokio::sync::Mutex::new(())));

/// Proof that the caller holds the write lock. Only this module makes one,
/// in [`apply_policy`], [`apply_removal`], [`apply_policy_with_split`],
/// [`apply_split_marks`] and [`remove_split`], so the write methods of
/// [`Kernel`] cannot be called from outside it.
pub struct WriteLock<'a> {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    _scope: PhantomData<&'a ()>,
}

/// The write lock held by the exit path of the service: no write starts
/// while it lives. See [`hold_writes`].
pub(crate) struct WritesHeld {
    _guard: tokio::sync::OwnedMutexGuard<()>,
}

/// Waits until the write in flight, if any, has run to its end (a locked
/// sequence keeps running after its caller went away), then keeps every
/// later write from starting while the returned guard lives. The service
/// takes it once before the process exits, so no sequence is cut.
pub(crate) async fn hold_writes() -> WritesHeld {
    WritesHeld {
        _guard: Arc::clone(&WRITE).lock_owned().await,
    }
}

/// Whether a locked sequence runs now.
pub(crate) fn write_in_flight() -> bool {
    WRITE.try_lock().is_err()
}

/// Runs one locked sequence to its end, whatever the caller does.
///
/// The lock is taken here, in the caller: a caller that goes away while it
/// waits for the lock has started nothing. Once taken, the lock moves into a
/// task of its own that runs the whole `work` and releases the lock when it
/// ends. The caller only waits for the result: dropping its future loses the
/// result, never the rest of the sequence, and the next writer starts after
/// it.
async fn locked<K, T, E, F, Fut>(kernel: &K, work: F) -> Result<T, E>
where
    K: Kernel + Clone + 'static,
    T: Send + 'static,
    E: From<KernelError> + Send + 'static,
    F: FnOnce(K, WriteLock<'static>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, E>> + Send + 'static,
{
    let lock = WriteLock {
        _guard: Arc::clone(&WRITE).lock_owned().await,
        _scope: PhantomData,
    };
    let kernel = kernel.clone();
    tokio::spawn(work(kernel, lock))
        .await
        .map_err(|e| E::from(KernelError::Aborted(e.to_string())))?
}

/// The split writes of a kernel, as the locked functions keep them: how
/// many there were (a [`SplitTicket`] of an older count is stale), and
/// whether split tunneling was ever attached in this process. Only this
/// module changes it; others can read it.
#[derive(Debug, Default)]
pub struct SplitMemory {
    generation: AtomicU64,
    used: AtomicBool,
}

impl SplitMemory {
    pub const fn new() -> Self {
        SplitMemory {
            generation: AtomicU64::new(0),
            used: AtomicBool::new(false),
        }
    }

    /// The count of split writes so far.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// Whether the split programs were ever attached in this process.
    pub fn used(&self) -> bool {
        self.used.load(Ordering::SeqCst)
    }

    fn bump(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn mark_used(&self) {
        self.used.store(true, Ordering::SeqCst);
    }

    /// A new process: no write yet, split never used. For `RecordingKernel`.
    #[cfg(any(test, feature = "test-support"))]
    fn reset(&self) {
        self.generation.store(0, Ordering::SeqCst);
        self.used.store(false, Ordering::SeqCst);
    }
}

/// The kernel side of the service. The methods return `Send` futures, so the
/// service can hold any `Kernel` across `.await` on a multi-threaded runtime;
/// an implementation writes them as `async fn`. Writes take a [`WriteLock`]:
/// callers write through the `apply_*` functions and [`remove_split`].
pub trait Kernel: Send + Sync {
    /// Runs one nftables document as one transaction: all of it or nothing.
    fn apply_rules(
        &self,
        lock: &WriteLock<'_>,
        doc: &Value,
    ) -> impl Future<Output = Result<(), KernelError>> + Send;

    /// Fills the chain of the API exception, in its own transaction, after
    /// the document that created the chain.
    fn apply_api_exception(
        &self,
        lock: &WriteLock<'_>,
        exception: &ApiException,
    ) -> impl Future<Output = Result<(), KernelError>> + Send;

    /// The Velia tables in the kernel, as `"inet velia_ks"` and
    /// `"ip6 velia_ks_ipv6"`, in that order.
    fn list_velia_tables(&self) -> impl Future<Output = Result<Vec<String>, KernelError>> + Send;

    /// The uid `velia_split`, the program that marks, is attached for in
    /// this process, if any. The pinned guards are not counted: they
    /// outlive the process ([`Kernel::find_guards`]). While split tunneling
    /// is on the service must not idle-exit, even when this is `None`: while
    /// the owner is logged out the attachment is gone (its slice is), and
    /// split is still on.
    fn split_owner(&self) -> Option<u32>;

    /// The count of split writes and whether split was ever used; only the
    /// locked functions of this module change it.
    fn split_memory(&self) -> &SplitMemory;

    /// Loads the split programs, with `velia_mark` set to the fwmark, and
    /// attaches them to `user.slice/user-<uid>.slice`, and only there.
    /// Already attached for `uid` on the live slice: nothing changes.
    /// Attached for another uid, or on a slice that is gone or was made
    /// again (the owner logged out and back in): that attachment goes first,
    /// and the map starts empty. A failure is an error, never silent.
    fn attach_split(
        &self,
        lock: &WriteLock<'_>,
        uid: u32,
    ) -> impl Future<Output = Result<(), KernelError>> + Send;

    /// Makes the map exactly `ids`, stale marks out before new ones in
    /// ([`map_changes`]). More than the map holds: an error, and nothing
    /// changes ([`check_marked`]). Not attached, or attached on a slice made
    /// again: an error.
    fn set_marked(
        &self,
        lock: &WriteLock<'_>,
        ids: &BTreeSet<u64>,
    ) -> impl Future<Output = Result<(), KernelError>> + Send;

    /// Removes every mark not in `keep` and adds none. Not attached: nothing
    /// to do; attached on a slice that is gone or was made again: the
    /// attachment goes.
    fn retain_marked(
        &self,
        lock: &WriteLock<'_>,
        keep: &BTreeSet<u64>,
    ) -> impl Future<Output = Result<(), KernelError>> + Send;

    /// Destroys the TCP and UDP sockets (IPv4 and IPv6) of `uid`'s tree
    /// that carry the fwmark while no ancestor of their cgroup (levels 3 to
    /// 5) is in `keep`. Never the daemon's cgroup (`daemon_cgroup`, and
    /// `app.slice/velia-daemon.service`), never a socket bound to a loopback
    /// address, never one outside the tree. Returns how many.
    fn drop_marked_sockets(
        &self,
        lock: &WriteLock<'_>,
        uid: u32,
        keep: &BTreeSet<u64>,
        daemon_cgroup: Option<&str>,
    ) -> impl Future<Output = Result<usize, KernelError>> + Send;

    /// Detaches and unloads `velia_split` and empties the map; the pinned
    /// guards stay and drop every marked packet from then on. Not attached:
    /// the pinned map is emptied, if there is one.
    fn detach_split(
        &self,
        lock: &WriteLock<'_>,
    ) -> impl Future<Output = Result<(), KernelError>> + Send;

    /// The owners of the pinned guards whose slice is still the one they
    /// were attached to; the pins of the others (logged out, or in again)
    /// go. A new process calls it through [`adopt_split_guards`].
    fn find_guards(
        &self,
        lock: &WriteLock<'_>,
    ) -> impl Future<Output = Result<Vec<u32>, KernelError>> + Send;

    /// Removes every pinned guard and the map's pin, and `velia_split` when
    /// attached. Returns how many guards went. For `--recover`.
    fn remove_guards(
        &self,
        lock: &WriteLock<'_>,
    ) -> impl Future<Output = Result<usize, KernelError>> + Send;

    /// How many `ip rule` entries of Velia (priority 30500, protocol 86)
    /// exist, both families together.
    fn count_ip_rules(&self) -> impl Future<Output = Result<usize, KernelError>> + Send;

    /// Makes Velia's `ip rule` entries (priority 30500, protocol 86) those
    /// of `mode` for `ips`; `Split::Off` removes them all. No other rule is
    /// touched.
    fn replace_ip_rules(
        &self,
        lock: &WriteLock<'_>,
        mode: Split,
        ips: &[Cidr],
    ) -> impl Future<Output = Result<(), KernelError>> + Send;
}

/// Refused before the kernel, or failed in it.
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Kernel(#[from] KernelError),
}

/// Writes the rules of `input`: [`checked_document`], then the API exception
/// when there is one. For callers without split tunneling; the service
/// writes policies with [`apply_policy_with_split`].
///
/// Both transactions run under one process-wide lock, so concurrent calls
/// never interleave them; a cancelled call still finishes its sequence (see
/// [`apply_policy_with_split`]).
///
/// When the exception fails (`KernelError::Cgroup`, for example because the
/// daemon restarted and its cgroup is gone), the rules of the document stay
/// in place without it.
pub async fn apply_policy<K: Kernel + Clone + 'static>(
    kernel: &K,
    input: &RuleInput<'_>,
) -> Result<(), ApplyError> {
    let doc = checked_document(input)?;
    let exception = api_exception(input);
    locked(kernel, move |kernel, lock| async move {
        kernel.apply_rules(&lock, &doc).await?;
        if let Some(exception) = exception {
            kernel.apply_api_exception(&lock, &exception).await?;
        }
        Ok::<(), ApplyError>(())
    })
    .await
}

/// Removes both Velia tables ([`removal_document`]), under the same lock; a
/// cancelled call still finishes.
pub async fn apply_removal<K: Kernel + Clone + 'static>(kernel: &K) -> Result<(), KernelError> {
    locked(kernel, |kernel, lock| async move {
        kernel.apply_rules(&lock, &removal_document()).await
    })
    .await
}

/// The split part of an `Apply`, beyond the policy.
#[derive(Clone, Copy, Debug)]
pub struct SplitInput<'a> {
    /// The owner: the programs go on `user.slice/user-<uid>.slice`, and
    /// only that user's cgroups are ever marked.
    pub uid: u32,
    /// The owner's tree, as the last `CgroupWatcher` update gave it. When
    /// the last update was an error, `&[]`: nothing is marked.
    pub tree: &'a [CgroupNode],
}

/// What [`apply_policy_with_split`] wrote, for the watcher's updates: the
/// owner, the split part of the policy and the write's generation. Only
/// [`apply_policy_with_split`] makes one, so [`apply_split_marks`] always
/// computes the marks of a policy that was really applied, and refuses to
/// write once a newer policy (or [`remove_split`]) came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitTicket {
    generation: u64,
    uid: u32,
    mode: Split,
    apps: Vec<AppId>,
    daemon_cgroup: Option<String>,
    wanted: bool,
}

impl SplitTicket {
    /// The owner the policy was applied for.
    pub fn uid(&self) -> u32 {
        self.uid
    }

    /// Whether split tunneling is on for that policy.
    pub fn wants_split(&self) -> bool {
        self.wanted
    }
}

/// The cgroups to mark for `input`, checked against the map's size; `None`
/// when split tunneling is off for this policy.
fn marks_of(
    input: &RuleInput<'_>,
    split: &SplitInput<'_>,
) -> Result<Option<BTreeSet<u64>>, KernelError> {
    let policy = input.policy;
    if !policy.wants_split() {
        return Ok(None);
    }
    let marks = marked_cgroups(
        split.tree,
        split.uid,
        policy.split_mode,
        &policy.split_apps,
        input.daemon_cgroup,
    );
    check_marked(&marks)?;
    Ok(Some(marks))
}

/// Takes the marks out of everything `keep` does not hold, before any other
/// write: from the attachment of another owner (which goes whole, sockets
/// included), or from this owner's map; then destroys this owner's sockets
/// that keep a withdrawn mark. When nothing is attached and split was never
/// used in this process (attached here, or a pinned guard adopted at
/// start), no socket can carry a mark Velia set and the socket step is
/// skipped: a `sock_diag` failure must not block an `Apply` that only turns
/// the kill switch on. Not attached but used: the pinned map may still hold
/// marks of an earlier process, so they are withdrawn too.
async fn withdraw<K: Kernel>(
    kernel: &K,
    lock: &WriteLock<'_>,
    uid: u32,
    keep: &BTreeSet<u64>,
    daemon_cgroup: Option<&str>,
) -> Result<(), KernelError> {
    match kernel.split_owner() {
        Some(other) if other != uid => {
            kernel.detach_split(lock).await?;
            kernel
                .drop_marked_sockets(lock, other, &BTreeSet::new(), None)
                .await?;
        }
        Some(_) => kernel.retain_marked(lock, keep).await?,
        None if !kernel.split_memory().used() => return Ok(()),
        None => kernel.retain_marked(lock, keep).await?,
    }
    kernel
        .drop_marked_sockets(lock, uid, keep, daemon_cgroup)
        .await?;
    Ok(())
}

/// Writes the whole policy, rules and split, under one lock: the service
/// writes policies with this function. It returns the [`SplitTicket`] that
/// [`apply_split_marks`] needs.
///
/// Everything is checked before the first write: the policy and the
/// daemon's cgroup ([`checked_document`]) and the number of cgroups to mark.
/// Then, in this order:
///
/// 1. Withdraw: every mark the new policy does not keep goes (removals
///    only; another owner's attachment goes whole), then the sockets that
///    keep a withdrawn mark are destroyed (skipped while split was never
///    used in this process). From here on no cgroup that the new policy
///    keeps in the tunnel is marked, and the guard program drops what a
///    surviving UDP socket still sends with the old mark.
/// 2. Split wanted ([`Policy::wants_split`](crate::policy::Policy::wants_split)):
///    the nftables rules (with the API exception), the programs on the
///    owner's slice, the `ip rule` entries, then the full set of marks: the
///    marks come last, after the inclusions that override them.
/// 3. Split not wanted: the `ip rule` entries go, then the nftables rules.
///    The programs stay attached with an empty map, as a guard: a UDP
///    socket survives `SOCK_DESTROY` and keeps its mark, and the guard
///    drops what it sends ([`remove_split`] detaches `velia_split`; the
///    guard is pinned and goes only with [`remove_split_guards`]).
///
/// A failing step stops the sequence and is the error; what was written
/// before it stays. Every step only takes marks away or adds rules for the
/// new policy before the step that opens anything, so a stop at any point
/// leaves no mark the new policy does not want. A failed call has made
/// every earlier [`SplitTicket`] stale and gives none: the caller must
/// retry the `Apply`.
///
/// Cancelling: a caller that drops the future while it waits for the write
/// lock has started nothing; once the lock is taken, the sequence runs to
/// its end in its own task and the next write starts after it. The caller
/// only loses the result, the ticket included, so it must apply again
/// before it feeds watcher updates.
pub async fn apply_policy_with_split<K: Kernel + Clone + 'static>(
    kernel: &K,
    input: &RuleInput<'_>,
    split: &SplitInput<'_>,
) -> Result<SplitTicket, ApplyError> {
    let doc = checked_document(input)?;
    let marks = marks_of(input, split)?;
    let exception = api_exception(input);
    let policy = input.policy;
    let (uid, mode, ips) = (split.uid, policy.split_mode, policy.split_ips.clone());
    let apps = policy.split_apps.clone();
    let daemon = input.daemon_cgroup.map(str::to_owned);
    locked(kernel, move |kernel, lock| async move {
        let generation = kernel.split_memory().bump();
        let keep = marks.clone().unwrap_or_default();
        withdraw(&kernel, &lock, uid, &keep, daemon.as_deref()).await?;
        match &marks {
            Some(marks) => {
                kernel.apply_rules(&lock, &doc).await?;
                if let Some(exception) = &exception {
                    kernel.apply_api_exception(&lock, exception).await?;
                }
                kernel.attach_split(&lock, uid).await?;
                kernel.split_memory().mark_used();
                kernel.replace_ip_rules(&lock, mode, &ips).await?;
                kernel.set_marked(&lock, marks).await?;
            }
            None => {
                kernel.replace_ip_rules(&lock, Split::Off, &[]).await?;
                kernel.apply_rules(&lock, &doc).await?;
                if let Some(exception) = &exception {
                    kernel.apply_api_exception(&lock, exception).await?;
                }
            }
        }
        Ok::<SplitTicket, ApplyError>(SplitTicket {
            generation,
            uid,
            mode,
            apps,
            daemon_cgroup: daemon,
            wanted: marks.is_some(),
        })
    })
    .await
}

/// What [`apply_split_marks`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarksUpdate {
    /// The map holds the marks of the new tree.
    Applied,
    /// A newer split write came after the ticket: nothing written. Use the
    /// ticket of the newer `Apply`. When that `Apply` failed there is no
    /// newer ticket: the caller must retry the `Apply`.
    Stale,
    /// Split tunneling is off for the ticket's policy: nothing to do.
    Off,
    /// The tree is unknown: every mark went and the sockets that kept one
    /// were destroyed (fail closed).
    Cleared,
}

/// A new tree from the `CgroupWatcher`, for the policy of `ticket`: only the
/// marks change, computed from that policy under the lock. `tree` is `None`
/// when the watcher sent an error or stopped: every mark goes.
///
/// When the owner's slice was made again (logout and login), the programs
/// are attached again first, with an empty map.
///
/// The ticket is stale ([`MarksUpdate::Stale`]) once any later split write
/// started, even one that failed: after a failed `Apply` no newer ticket
/// exists, and the caller must retry the `Apply` before marks can change
/// again (until then the map keeps what that failed `Apply` left, which
/// holds no mark its policy does not want).
///
/// Cancelling: as for [`apply_policy_with_split`], a started update runs to
/// its end; the caller only loses the result.
pub async fn apply_split_marks<K: Kernel + Clone + 'static>(
    kernel: &K,
    ticket: &SplitTicket,
    tree: Option<&[CgroupNode]>,
) -> Result<MarksUpdate, KernelError> {
    let ticket = ticket.clone();
    let tree = tree.map(<[CgroupNode]>::to_vec);
    locked(kernel, move |kernel, lock| async move {
        if kernel.split_memory().generation() != ticket.generation {
            return Ok(MarksUpdate::Stale);
        }
        if !ticket.wanted {
            return Ok(MarksUpdate::Off);
        }
        let daemon = ticket.daemon_cgroup.as_deref();
        let none = BTreeSet::new();
        let Some(tree) = tree else {
            kernel.retain_marked(&lock, &none).await?;
            kernel
                .drop_marked_sockets(&lock, ticket.uid, &none, daemon)
                .await?;
            return Ok(MarksUpdate::Cleared);
        };
        let marks = marked_cgroups(&tree, ticket.uid, ticket.mode, &ticket.apps, daemon);
        if let Err(e) = check_marked(&marks) {
            kernel.retain_marked(&lock, &none).await?;
            kernel
                .drop_marked_sockets(&lock, ticket.uid, &none, daemon)
                .await?;
            return Err(e);
        }
        kernel.attach_split(&lock, ticket.uid).await?;
        kernel.set_marked(&lock, &marks).await?;
        Ok(MarksUpdate::Applied)
    })
    .await
}

/// Removes split tunneling, under the lock: every mark (in this process's
/// map, or in the pinned map of an earlier one), then the sockets that keep
/// one (of the attached owner, and of `owner` when given, for a process
/// that never attached, as `--recover`), then `velia_split`, then Velia's
/// `ip rule` entries. The pinned guards stay, with an empty map: a UDP
/// socket that survived the destruction keeps its mark, and they drop what
/// it sends. With [`remove_split_guards`] and [`apply_removal`] nothing of
/// Velia's is left in the kernel. A cancelled call still finishes.
pub async fn remove_split<K: Kernel + Clone + 'static>(
    kernel: &K,
    owner: Option<u32>,
) -> Result<(), KernelError> {
    locked(kernel, move |kernel, lock| async move {
        kernel.split_memory().bump();
        let none = BTreeSet::new();
        let attached = kernel.split_owner();
        kernel.retain_marked(&lock, &none).await?;
        let mut uids: Vec<u32> = attached.into_iter().chain(owner).collect();
        uids.dedup();
        for uid in uids {
            kernel.drop_marked_sockets(&lock, uid, &none, None).await?;
        }
        kernel.detach_split(&lock).await?;
        kernel.replace_ip_rules(&lock, Split::Off, &[]).await
    })
    .await
}

/// Adopts the pinned guards of an earlier process, under the lock: the
/// stale ones go (their slice is gone), and when one is left split counts
/// as used in this process, so the first `Apply` withdraws the marks
/// of the pinned map and destroys the sockets that keep one; so does a
/// failure to look (fail closed). Returns the owners of the guards left. The service calls it once, at start.
pub async fn adopt_split_guards<K: Kernel + Clone + 'static>(
    kernel: &K,
) -> Result<Vec<u32>, KernelError> {
    locked(kernel, |kernel, lock| async move {
        match kernel.find_guards(&lock).await {
            Ok(owners) => {
                if !owners.is_empty() {
                    kernel.split_memory().mark_used();
                }
                Ok(owners)
            }
            Err(e) => {
                // Unknown: a pinned map with marks may be there. The first
                // write withdraws them and resets the sockets.
                kernel.split_memory().mark_used();
                Err(e)
            }
        }
    })
    .await
}

/// Removes the pinned guards and the map's pin, under the lock: after
/// [`remove_split`], the last trace of split tunneling. Returns how many
/// guards went. For `--recover`.
pub async fn remove_split_guards<K: Kernel + Clone + 'static>(
    kernel: &K,
) -> Result<usize, KernelError> {
    locked(kernel, |kernel, lock| async move {
        kernel.split_memory().bump();
        kernel.remove_guards(&lock).await
    })
    .await
}

/// A shared kernel is a kernel: the locked functions clone it into the task
/// that runs their sequence.
impl<K: Kernel> Kernel for Arc<K> {
    fn apply_rules(
        &self,
        lock: &WriteLock<'_>,
        doc: &Value,
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        (**self).apply_rules(lock, doc)
    }

    fn apply_api_exception(
        &self,
        lock: &WriteLock<'_>,
        exception: &ApiException,
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        (**self).apply_api_exception(lock, exception)
    }

    fn list_velia_tables(&self) -> impl Future<Output = Result<Vec<String>, KernelError>> + Send {
        (**self).list_velia_tables()
    }

    fn split_owner(&self) -> Option<u32> {
        (**self).split_owner()
    }

    fn split_memory(&self) -> &SplitMemory {
        (**self).split_memory()
    }

    fn attach_split(
        &self,
        lock: &WriteLock<'_>,
        uid: u32,
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        (**self).attach_split(lock, uid)
    }

    fn set_marked(
        &self,
        lock: &WriteLock<'_>,
        ids: &BTreeSet<u64>,
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        (**self).set_marked(lock, ids)
    }

    fn retain_marked(
        &self,
        lock: &WriteLock<'_>,
        keep: &BTreeSet<u64>,
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        (**self).retain_marked(lock, keep)
    }

    fn drop_marked_sockets(
        &self,
        lock: &WriteLock<'_>,
        uid: u32,
        keep: &BTreeSet<u64>,
        daemon_cgroup: Option<&str>,
    ) -> impl Future<Output = Result<usize, KernelError>> + Send {
        (**self).drop_marked_sockets(lock, uid, keep, daemon_cgroup)
    }

    fn detach_split(
        &self,
        lock: &WriteLock<'_>,
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        (**self).detach_split(lock)
    }

    fn replace_ip_rules(
        &self,
        lock: &WriteLock<'_>,
        mode: Split,
        ips: &[Cidr],
    ) -> impl Future<Output = Result<(), KernelError>> + Send {
        (**self).replace_ip_rules(lock, mode, ips)
    }

    fn find_guards(
        &self,
        lock: &WriteLock<'_>,
    ) -> impl Future<Output = Result<Vec<u32>, KernelError>> + Send {
        (**self).find_guards(lock)
    }

    fn remove_guards(
        &self,
        lock: &WriteLock<'_>,
    ) -> impl Future<Output = Result<usize, KernelError>> + Send {
        (**self).remove_guards(lock)
    }

    fn count_ip_rules(&self) -> impl Future<Output = Result<usize, KernelError>> + Send {
        (**self).count_ip_rules()
    }
}
