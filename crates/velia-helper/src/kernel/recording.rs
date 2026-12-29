//! [`RecordingKernel`]: a [`Kernel`] for tests that records every call and
//! touches nothing. Built only for tests (`test-support`).

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::Value;

use super::{Kernel, KernelError, SplitMemory, WriteLock};
use crate::nft::{ApiException, IPV6_TABLE, TABLE};
use crate::policy::{Cidr, Split};
use crate::split::{MapOp, check_marked, map_changes};

/// One call to a [`RecordingKernel`].
#[derive(Clone, Debug, PartialEq)]
pub enum KernelCall {
    ApplyRules(Value),
    ApplyApiException(ApiException),
    ListVeliaTables,
    AttachSplit(u32),
    SetMarked(BTreeSet<u64>),
    RetainMarked(BTreeSet<u64>),
    DropMarkedSockets {
        uid: u32,
        keep: BTreeSet<u64>,
        daemon_cgroup: Option<String>,
    },
    DetachSplit,
    ReplaceIpRules(Split, Vec<Cidr>),
    FindGuards,
    RemoveGuards,
    CountIpRules,
}

/// A [`Kernel`] that records every call, in order, and keeps the Velia
/// tables the applied documents would leave, the marker's attachment, the
/// pinned guards (by owner), the map and the number of `ip rule` entries.
#[derive(Debug, Default)]
pub struct RecordingKernel {
    calls: Mutex<Vec<KernelCall>>,
    tables: Mutex<Vec<String>>,
    fail_apply: Mutex<Option<String>>,
    fail_attach: Mutex<Option<String>>,
    fail_ip_rules: Mutex<Option<String>>,
    fail_set_marked: Mutex<Option<String>>,
    fail_sockets: Mutex<Option<String>>,
    fail_list: Mutex<Option<String>>,
    fail_guards: Mutex<Option<String>>,
    attached: Mutex<Option<u32>>,
    stale: Mutex<bool>,
    marked: Mutex<BTreeSet<u64>>,
    marks_at_rules: Mutex<Vec<BTreeSet<u64>>>,
    guards: Mutex<Vec<u32>>,
    ip_rules: Mutex<usize>,
    map_ops: Mutex<Vec<MapOp>>,
    rules_gate: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
    memory: SplitMemory,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn set(m: &Mutex<Option<String>>, message: Option<&str>) {
    *lock(m) = message.map(str::to_owned);
}

impl RecordingKernel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every call so far, in order.
    pub fn calls(&self) -> Vec<KernelCall> {
        lock(&self.calls).clone()
    }

    /// Every call from now on to `apply_rules` fails with
    /// `KernelError::Command(message)`, and to `apply_api_exception` with
    /// `KernelError::Cgroup(message)`, and changes nothing; `None` ends it.
    pub fn fail_apply(&self, message: Option<&str>) {
        set(&self.fail_apply, message);
    }

    /// The tables as `list_velia_tables` reports them, without recording a
    /// call.
    pub fn tables(&self) -> Vec<String> {
        lock(&self.tables).clone()
    }

    /// Every call from now on to `attach_split` fails with
    /// `KernelError::Bpf(message)` and changes nothing; `None` ends it.
    pub fn fail_attach(&self, message: Option<&str>) {
        set(&self.fail_attach, message);
    }

    /// The same for `replace_ip_rules` (`KernelError::Command`).
    pub fn fail_ip_rules(&self, message: Option<&str>) {
        set(&self.fail_ip_rules, message);
    }

    /// The same for `set_marked` (`KernelError::Bpf`).
    pub fn fail_set_marked(&self, message: Option<&str>) {
        set(&self.fail_set_marked, message);
    }

    /// The same for `drop_marked_sockets` (`KernelError::Socket`).
    pub fn fail_sockets(&self, message: Option<&str>) {
        set(&self.fail_sockets, message);
    }

    /// The same for `list_velia_tables` (`KernelError::Command`).
    pub fn fail_list(&self, message: Option<&str>) {
        set(&self.fail_list, message);
    }

    /// The same for `find_guards` (`KernelError::Bpf`).
    pub fn fail_find_guards(&self, message: Option<&str>) {
        set(&self.fail_guards, message);
    }

    /// From now on `apply_rules` records its call, then waits until
    /// [`RecordingKernel::release_rules`]: a kernel call that blocks.
    pub fn hold_rules(&self) {
        *lock(&self.rules_gate) = Some(Arc::new(tokio::sync::Semaphore::new(0)));
    }

    /// Lets every held and later `apply_rules` through.
    pub fn release_rules(&self) {
        if let Some(gate) = lock(&self.rules_gate).take() {
            gate.add_permits(tokio::sync::Semaphore::MAX_PERMITS / 2);
        }
    }

    /// The owner logs out and back in: the attachment holds a dead slice.
    pub fn recreate_slice(&self) {
        *lock(&self.stale) = true;
    }

    /// The uid `velia_split` is attached for.
    pub fn attached(&self) -> Option<u32> {
        *lock(&self.attached)
    }

    /// The owners of the pinned guards, in pin order.
    pub fn guards(&self) -> Vec<u32> {
        lock(&self.guards).clone()
    }

    /// How many `ip rule` entries of Velia there are.
    pub fn ip_rules(&self) -> usize {
        *lock(&self.ip_rules)
    }

    /// `n` entries of Velia are in place, as an earlier process left them.
    pub fn put_ip_rules(&self, n: usize) {
        *lock(&self.ip_rules) = n;
    }

    /// The process ends and a new one starts on the same kernel: the marker
    /// goes with the process, the tables, the `ip rule` entries, the pinned
    /// guards and the pinned map stay; the new process has written nothing
    /// and never used split. The record of calls starts again.
    pub fn restart(&self) {
        *lock(&self.attached) = None;
        *lock(&self.stale) = false;
        self.memory.reset();
        lock(&self.calls).clear();
    }

    /// The map's content.
    pub fn marked(&self) -> BTreeSet<u64> {
        lock(&self.marked).clone()
    }

    /// The map's content at each `apply_rules`, in order.
    pub fn marks_at_rules(&self) -> Vec<BTreeSet<u64>> {
        lock(&self.marks_at_rules).clone()
    }

    /// The map changes so far, in order, as the live kernel makes them.
    pub fn map_ops(&self) -> Vec<MapOp> {
        lock(&self.map_ops).clone()
    }

    pub fn clear_map_ops(&self) {
        lock(&self.map_ops).clear();
    }

    fn change_map(&self, ops: impl IntoIterator<Item = MapOp>) {
        let mut marked = lock(&self.marked);
        for op in ops {
            match op {
                MapOp::Remove(id) => marked.remove(&id),
                MapOp::Insert(id) => marked.insert(id),
            };
            lock(&self.map_ops).push(op);
        }
    }

    fn unattach(&self) {
        *lock(&self.attached) = None;
        *lock(&self.stale) = false;
        lock(&self.marked).clear();
    }

    fn pin_guard(&self, uid: u32) {
        let mut guards = lock(&self.guards);
        if !guards.contains(&uid) {
            guards.push(uid);
        }
    }
}

/// Gives way to other tasks once, as a real kernel call does at its await
/// points, so that tests see what concurrent calls would interleave.
fn yield_once() -> impl Future<Output = ()> {
    let mut yielded = false;
    std::future::poll_fn(move |cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
}

/// `"<family> <name>"` of a table command (`{"add": {"table": ...}}`).
fn table_of(command: &Value, verb: &str) -> Option<String> {
    let table = command.get(verb)?.get("table")?;
    Some(format!(
        "{} {}",
        table.get("family")?.as_str()?,
        table.get("name")?.as_str()?
    ))
}

impl Kernel for RecordingKernel {
    async fn apply_rules(&self, _lock: &WriteLock<'_>, doc: &Value) -> Result<(), KernelError> {
        yield_once().await;
        lock(&self.calls).push(KernelCall::ApplyRules(doc.clone()));
        lock(&self.marks_at_rules).push(self.marked());
        let gate = lock(&self.rules_gate).clone();
        if let Some(gate) = gate {
            let _permit = gate.acquire().await;
        }
        if let Some(message) = lock(&self.fail_apply).clone() {
            return Err(KernelError::Command(message));
        }
        let mut tables = lock(&self.tables);
        let empty = Vec::new();
        for command in doc["nftables"].as_array().unwrap_or(&empty) {
            if let Some(t) = table_of(command, "add") {
                if !tables.contains(&t) {
                    tables.push(t);
                }
            } else if let Some(t) = table_of(command, "delete") {
                tables.retain(|have| *have != t);
            }
        }
        let order = [format!("inet {TABLE}"), format!("ip6 {IPV6_TABLE}")];
        tables.retain(|t| order.contains(t));
        tables.sort_by_key(|t| order.iter().position(|o| o == t));
        Ok(())
    }

    async fn apply_api_exception(
        &self,
        _lock: &WriteLock<'_>,
        exception: &ApiException,
    ) -> Result<(), KernelError> {
        yield_once().await;
        lock(&self.calls).push(KernelCall::ApplyApiException(exception.clone()));
        if let Some(message) = lock(&self.fail_apply).clone() {
            return Err(KernelError::Cgroup(message));
        }
        Ok(())
    }

    async fn list_velia_tables(&self) -> Result<Vec<String>, KernelError> {
        lock(&self.calls).push(KernelCall::ListVeliaTables);
        if let Some(message) = lock(&self.fail_list).clone() {
            return Err(KernelError::Command(message));
        }
        Ok(self.tables())
    }

    fn split_owner(&self) -> Option<u32> {
        self.attached()
    }

    fn split_memory(&self) -> &SplitMemory {
        &self.memory
    }

    async fn attach_split(&self, _lock: &WriteLock<'_>, uid: u32) -> Result<(), KernelError> {
        yield_once().await;
        lock(&self.calls).push(KernelCall::AttachSplit(uid));
        if let Some(message) = lock(&self.fail_attach).clone() {
            return Err(KernelError::Bpf(message));
        }
        if self.attached() != Some(uid) || *lock(&self.stale) {
            self.unattach();
            self.pin_guard(uid);
            *lock(&self.attached) = Some(uid);
        }
        Ok(())
    }

    async fn set_marked(
        &self,
        _lock: &WriteLock<'_>,
        ids: &BTreeSet<u64>,
    ) -> Result<(), KernelError> {
        yield_once().await;
        lock(&self.calls).push(KernelCall::SetMarked(ids.clone()));
        check_marked(ids)?;
        if let Some(message) = lock(&self.fail_set_marked).clone() {
            return Err(KernelError::Bpf(message));
        }
        if self.attached().is_none() || *lock(&self.stale) {
            return Err(KernelError::Bpf("the program is not attached".to_owned()));
        }
        let ops = map_changes(&self.marked(), ids);
        self.change_map(ops);
        Ok(())
    }

    async fn retain_marked(
        &self,
        _lock: &WriteLock<'_>,
        keep: &BTreeSet<u64>,
    ) -> Result<(), KernelError> {
        yield_once().await;
        lock(&self.calls).push(KernelCall::RetainMarked(keep.clone()));
        if *lock(&self.stale) {
            self.unattach();
            return Ok(());
        }
        let ops: Vec<MapOp> = map_changes(&self.marked(), keep)
            .into_iter()
            .filter(|op| matches!(op, MapOp::Remove(_)))
            .collect();
        self.change_map(ops);
        Ok(())
    }

    async fn drop_marked_sockets(
        &self,
        _lock: &WriteLock<'_>,
        uid: u32,
        keep: &BTreeSet<u64>,
        daemon_cgroup: Option<&str>,
    ) -> Result<usize, KernelError> {
        yield_once().await;
        lock(&self.calls).push(KernelCall::DropMarkedSockets {
            uid,
            keep: keep.clone(),
            daemon_cgroup: daemon_cgroup.map(str::to_owned),
        });
        if let Some(message) = lock(&self.fail_sockets).clone() {
            return Err(KernelError::Socket(message));
        }
        Ok(0)
    }

    async fn detach_split(&self, _lock: &WriteLock<'_>) -> Result<(), KernelError> {
        yield_once().await;
        lock(&self.calls).push(KernelCall::DetachSplit);
        self.unattach();
        Ok(())
    }

    async fn replace_ip_rules(
        &self,
        _lock: &WriteLock<'_>,
        mode: Split,
        ips: &[Cidr],
    ) -> Result<(), KernelError> {
        yield_once().await;
        lock(&self.calls).push(KernelCall::ReplaceIpRules(mode, ips.to_vec()));
        if let Some(message) = lock(&self.fail_ip_rules).clone() {
            return Err(KernelError::Command(message));
        }
        *lock(&self.ip_rules) = if mode == Split::Off { 0 } else { ips.len() };
        Ok(())
    }

    async fn find_guards(&self, _lock: &WriteLock<'_>) -> Result<Vec<u32>, KernelError> {
        lock(&self.calls).push(KernelCall::FindGuards);
        if let Some(message) = lock(&self.fail_guards).clone() {
            return Err(KernelError::Bpf(message));
        }
        Ok(self.guards())
    }

    async fn remove_guards(&self, _lock: &WriteLock<'_>) -> Result<usize, KernelError> {
        yield_once().await;
        lock(&self.calls).push(KernelCall::RemoveGuards);
        self.unattach();
        let mut guards = lock(&self.guards);
        let n = guards.len();
        guards.clear();
        Ok(n)
    }

    async fn count_ip_rules(&self) -> Result<usize, KernelError> {
        lock(&self.calls).push(KernelCall::CountIpRules);
        if let Some(message) = lock(&self.fail_list).clone() {
            return Err(KernelError::Command(message));
        }
        Ok(self.ip_rules())
    }
}
