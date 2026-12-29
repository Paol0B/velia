//! The eBPF programs of split tunneling (`bpf/split.bpf.c`), loaded
//! with aya. aya 0.16 needs no `unsafe` here: the map's key and value and the
//! global are primitive types it already treats as plain data.
//!
//! Both programs go on `user.slice/user-<uid>.slice` of the owner:
//! `velia_split` (`cgroup/sock_create`) marks, `velia_guard`
//! (`cgroup_skb/egress`) drops the packets of a mark that was withdrawn.
//!
//! What outlives the process: the guard, which
//! can only drop marked packets, and the map are pinned in [`PIN_DIR`], a
//! bpffs instance of its own (`run-velia-bpf.mount`, owned by
//! `velia-helper`). `velia_split` is never pinned: when the process ends its
//! link goes, and new sockets go into the tunnel. A UDP socket made while
//! its app was marked keeps the mark; the pinned guard keeps
//! dropping what it sends once its cgroup is out of the map, across
//! `remove_split`, a crash and a restart. The guard goes only with
//! [`remove_guards`] (`--recover`) or with its slice (logout: the link is
//! dead, its pin is cleaned).
//!
//! Pins: `guard-<uid>-<slice inode>` for each guard's link and
//! `guardprog-<uid>-<slice inode>` for its program, `split-map` for the map
//! that every guard and the marker share. A guard whose slice is gone or was
//! made again is stale; its pin is removed, and the map's pin with the last
//! guard.
//!
//! Minimum kernel: 5.9. Below 5.7 aya attaches with `BPF_PROG_ATTACH`
//! instead of a bpf_link, which would replace a foreign program attached
//! alone on the slice; from 5.9 `sock_diag` reports a socket's cgroup id,
//! which the destruction of marked sockets needs. Older kernels are refused.
//!
//! The functions block (syscalls, the verifier): the kernel runs them with
//! `spawn_blocking`.

use std::borrow::{Borrow, BorrowMut};
use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use aya::maps::{HashMap, Map, MapData, MapType};
use aya::programs::cgroup_sock::CgroupSockLinkId;
use aya::programs::links::{FdLink, LinkType, PinnedLink};
use aya::programs::{CgroupAttachMode, CgroupSkb, CgroupSkbAttachType, CgroupSock, ProgramType};
use aya::util::KernelVersion;
use aya::{Ebpf, EbpfLoader, include_bytes_aligned};

use super::KernelError;
use super::live::cut;
use crate::nft::FWMARK;
use crate::split::cgroups::CGROUP_ROOT;
use crate::split::{MAX_MARKED, MapOp, check_marked, map_changes};

/// The bpffs instance of the pins (`run-velia-bpf.mount`). Not under
/// `/sys/fs/bpf`: that root is mode 0700 for root, and the service has no
/// capability to pass it.
pub const PIN_DIR: &str = "/run/velia/bpf";
const MAP_PIN: &str = "split-map";
const GUARD_PREFIX: &str = "guard-";
/// The guard's program, pinned beside its link so that a new process can
/// check it from a descriptor: looking programs up by id needs
/// `CAP_SYS_ADMIN`, which the service has not.
const GUARD_PROGRAM_PREFIX: &str = "guardprog-";

const SPLIT_PROGRAM: &str = "velia_split";
const GUARD_PROGRAM: &str = "velia_guard";
const MAP: &str = "SPLIT";
const MARK: &str = "velia_mark";
/// bpf_link for cgroup programs (5.7), cgroup ids in sock_diag (5.9).
const MIN_KERNEL: KernelVersion = KernelVersion::new(5, 9, 0);

/// `velia_split` attached by this process. Its object also holds the map.
struct Marker {
    uid: u32,
    /// The inode (cgroup id) of the slice the link holds: a new one after
    /// the owner logs out and back in.
    slice: u64,
    ebpf: Ebpf,
    link: CgroupSockLinkId,
}

static STATE: Mutex<Option<Marker>> = Mutex::new(None);

fn state() -> MutexGuard<'static, Option<Marker>> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `what`, the error and its sources: aya puts the errno in the source.
fn bpf_error(what: &str, e: impl std::error::Error) -> KernelError {
    let mut text = format!("{what}: {e}");
    let mut source = e.source();
    while let Some(s) = source {
        text.push_str(&format!(": {s}"));
        source = s.source();
    }
    KernelError::Bpf(cut(text))
}

fn slice_path(uid: u32) -> String {
    format!("{CGROUP_ROOT}/user.slice/user-{uid}.slice")
}

/// The slice's inode now; `None` when it is gone.
fn slice_inode(uid: u32) -> Option<u64> {
    std::fs::metadata(slice_path(uid)).ok().map(|m| m.ino())
}

/// Whether a slice is the one of inode `slice`: gone ("not found")
/// or made again (another inode) is dead; any other error of `stat` is
/// `None`, cannot tell.
fn liveness(stat: io::Result<u64>, slice: u64) -> Option<bool> {
    match stat {
        Ok(ino) => Some(ino == slice),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

impl Marker {
    /// The link holds a slice that is gone or was made again.
    fn is_stale(&self) -> bool {
        slice_inode(self.uid) != Some(self.slice)
    }
}

fn map_pin() -> PathBuf {
    Path::new(PIN_DIR).join(MAP_PIN)
}

fn guard_pin(uid: u32, slice: u64) -> PathBuf {
    Path::new(PIN_DIR).join(format!("{GUARD_PREFIX}{uid}-{slice}"))
}

fn guard_program_pin(uid: u32, slice: u64) -> PathBuf {
    Path::new(PIN_DIR).join(format!("{GUARD_PROGRAM_PREFIX}{uid}-{slice}"))
}

/// One pinned guard.
struct Guard {
    uid: u32,
    slice: u64,
    path: PathBuf,
}

impl Guard {
    /// See [`liveness`].
    fn liveness(&self) -> Option<bool> {
        liveness(
            std::fs::metadata(slice_path(self.uid)).map(|m| m.ino()),
            self.slice,
        )
    }
}

fn pin_error(what: &str, e: io::Error) -> KernelError {
    KernelError::Bpf(format!("{what}: {e}"))
}

/// The pinned guards, by their names. Names that are not ours are left
/// alone. No directory: none.
fn guards() -> Result<Vec<Guard>, KernelError> {
    let entries = match std::fs::read_dir(PIN_DIR) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(pin_error("the pins cannot be listed", e)),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| pin_error("the pins cannot be listed", e))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some((uid, slice)) = name
            .strip_prefix(GUARD_PREFIX)
            .and_then(|rest| rest.split_once('-'))
        else {
            continue;
        };
        let (Ok(uid), Ok(slice)) = (uid.parse::<u32>(), slice.parse::<u64>()) else {
            continue;
        };
        out.push(Guard {
            uid,
            slice,
            path: entry.path(),
        });
    }
    out.sort_by_key(|g| (g.uid, g.slice));
    Ok(out)
}

fn remove_pin(path: &Path) -> Result<bool, KernelError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(pin_error("a pin cannot be removed", e)),
    }
}

/// A pin as bpffs makes it: a regular file, never a symlink, which
/// `BPF_OBJ_GET` would follow (root's `--recover` reads these pins).
fn is_regular_pin(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

/// What a check of the map's pin found.
enum MapCheck {
    Absent,
    Ours(MapData),
    /// A pin that is not our map: a symlink, another type or definition.
    NotOurs,
    /// The check itself failed (`from_pin`, `info()`): nothing is known.
    Unknown(KernelError),
}

/// The pinned map against `split.bpf.c`: a regular pin of a hash map
/// named `SPLIT`, `u64` keys, `u8` values, [`MAX_MARKED`] entries.
fn check_map() -> MapCheck {
    let path = map_pin();
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return MapCheck::Absent,
        Err(e) => return MapCheck::Unknown(pin_error("the map's pin cannot be read", e)),
        Ok(m) if !m.file_type().is_file() => return MapCheck::NotOurs,
        Ok(_) => {}
    }
    let data = match MapData::from_pin(&path) {
        Ok(data) => data,
        Err(e) => return MapCheck::Unknown(bpf_error("pinned map", e)),
    };
    let info = match data.info() {
        Ok(info) => info,
        Err(e) => return MapCheck::Unknown(bpf_error("pinned map info", e)),
    };
    let ours = matches!(info.map_type(), Ok(MapType::Hash))
        && info.key_size() == 8
        && info.value_size() == 1
        && u64::from(info.max_entries()) == MAX_MARKED as u64
        && info.name_as_str() == Some(MAP);
    if ours {
        MapCheck::Ours(data)
    } else {
        MapCheck::NotOurs
    }
}

/// The pinned map when it is ours; `None` otherwise (a symlink or a foreign
/// map is never opened as ours).
fn verified_map() -> Option<MapData> {
    match check_map() {
        MapCheck::Ours(data) => Some(data),
        _ => None,
    }
}

/// The tag (the kernel's hash of the instructions, map references left
/// out) of the `velia_guard` this binary loads: a pinned guard with another
/// tag is a different program, from another version.
fn guard_tag() -> Result<u64, KernelError> {
    static TAG: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    if let Some(tag) = TAG.get() {
        return Ok(*tag);
    }
    let mut ebpf = EbpfLoader::new()
        .override_global(MARK, &FWMARK, true)
        .load(object())
        .map_err(|e| bpf_error("load", e))?;
    let prog: &mut CgroupSkb = ebpf
        .program_mut(GUARD_PROGRAM)
        .ok_or_else(|| KernelError::Bpf(format!("no program {GUARD_PROGRAM}")))?
        .try_into()
        .map_err(|e| bpf_error("program type", e))?;
    prog.load().map_err(|e| bpf_error("verifier (guard)", e))?;
    let tag = prog.info().map_err(|e| bpf_error("guard info", e))?.tag();
    Ok(*TAG.get_or_init(|| tag))
}

/// Whether `guard` is one of ours: `Ok(true)` ours, `Ok(false)`
/// positively not ours, `Err` when the check could not be made. Ours: a
/// regular pin of a cgroup link whose program is the one pinned beside it,
/// `velia_guard`, a `cgroup_skb` program with this binary's tag. A guard
/// from before the program was pinned has no program pin: not ours. aya
/// 0.16 without `CAP_SYS_ADMIN` or `unsafe` shows neither a cgroup link's
/// attach type and cgroup nor the maps of a program
/// (`ProgramInfo::map_ids()` reopens the program by id, which needs
/// `CAP_SYS_ADMIN`): the pin's name carries the slice, the map is checked
/// on its own, and only root and `velia-helper` can write the directory.
fn guard_is_ours(guard: &Guard, tag: u64) -> Result<bool, KernelError> {
    let program_path = guard_program_pin(guard.uid, guard.slice);
    if !is_regular_pin(&guard.path) || !is_regular_pin(&program_path) {
        return Ok(false);
    }
    let link = PinnedLink::from_pin(&guard.path).map_err(|e| bpf_error("guard link pin", e))?;
    // Dropping the descriptor leaves the pinned link as it is.
    let link = FdLink::from(link);
    let info = link.info().map_err(|e| bpf_error("guard link info", e))?;
    if !matches!(info.link_type(), Ok(LinkType::Cgroup)) {
        return Ok(false);
    }
    let program = CgroupSkb::from_pin(&program_path, CgroupSkbAttachType::Egress)
        .map_err(|e| bpf_error("guard program pin", e))?;
    let p = program
        .info()
        .map_err(|e| bpf_error("guard program info", e))?;
    Ok(p.id() == info.program_id()
        && p.program_type() == ProgramType::CgroupSkb.into()
        && p.name_as_str() == Some(GUARD_PROGRAM)
        && p.tag() == tag)
}

/// What [`prune`] does with one pinned guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuardAction {
    Keep,
    /// Its slice is gone: the link holds nothing.
    Remove,
    /// Live but not ours: a fresh guard first, then the old one goes.
    Replace,
}

/// The rule of [`prune`]: a dead slice's guard goes whatever it is;
/// a live one is kept when ours, replaced (make-before-break) when not;
/// `None` when it cannot be told, and then nothing is touched.
fn decide(live: Option<bool>, ours: Option<bool>) -> Option<GuardAction> {
    match (live, ours) {
        (None, _) => None,
        (Some(false), _) => Some(GuardAction::Remove),
        (Some(true), Some(true)) => Some(GuardAction::Keep),
        (Some(true), Some(false)) => Some(GuardAction::Replace),
        (Some(true), None) => None,
    }
}

/// Carries out [`prune`]'s plan: the guards kept and replaced remain. When
/// the map was not ours (or absent), the first replacement pinned a new
/// map; if a replacement then fails, that pin goes too, so that the
/// next start finds no map and replaces every guard again, instead of
/// adopting an old guard that still reads the old map.
fn apply_plan<G>(
    plan: Vec<(G, GuardAction)>,
    map_was_ours: bool,
    mut replace: impl FnMut(&G) -> Result<(), KernelError>,
    mut remove: impl FnMut(&G) -> Result<(), KernelError>,
    mut remove_map: impl FnMut() -> Result<(), KernelError>,
) -> Result<Vec<G>, KernelError> {
    let mut live = Vec::new();
    for (guard, action) in plan {
        match action {
            GuardAction::Keep => live.push(guard),
            GuardAction::Remove => remove(&guard)?,
            GuardAction::Replace => {
                if let Err(e) = replace(&guard) {
                    if !map_was_ours {
                        let _ = remove_map();
                    }
                    return Err(e);
                }
                live.push(guard);
            }
        }
    }
    Ok(live)
}

/// Removes a guard's two pins; whether its link's pin was there.
fn remove_guard(guard: &Guard) -> Result<bool, KernelError> {
    let program = remove_pin(&guard_program_pin(guard.uid, guard.slice));
    let link = remove_pin(&guard.path)?;
    program?;
    Ok(link)
}

/// Where a replacement is pinned before it takes the guard's names. Not a
/// dot: bpffs refuses names with one (`EPERM` on lookup, measured).
const NEW_SUFFIX: &str = "-new";

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Loads `velia_guard` from `ebpf`, attaches it to the slice `dir` and pins
/// its program and its link at the guard's names plus `suffix`. A failed
/// link pin drops the link: no guard is left half made.
fn pin_guard(
    ebpf: &mut Ebpf,
    dir: &File,
    uid: u32,
    slice: u64,
    suffix: &str,
) -> Result<(), KernelError> {
    let prog: &mut CgroupSkb = ebpf
        .program_mut(GUARD_PROGRAM)
        .ok_or_else(|| KernelError::Bpf(format!("no program {GUARD_PROGRAM}")))?
        .try_into()
        .map_err(|e| bpf_error("program type", e))?;
    prog.load().map_err(|e| bpf_error("verifier (guard)", e))?;
    let id = prog
        .attach(dir, CgroupSkbAttachType::Egress, CgroupAttachMode::Single)
        .map_err(|e| bpf_error("attach (guard)", e))?;
    let program_path = with_suffix(&guard_program_pin(uid, slice), suffix);
    prog.pin(&program_path)
        .map_err(|e| bpf_error("pin (guard program)", e))?;
    let link = prog.take_link(id).map_err(|e| bpf_error("guard link", e))?;
    let link = FdLink::try_from(link).map_err(|e| bpf_error("guard link", e))?;
    if let Err(e) = link.pin(with_suffix(&guard_pin(uid, slice), suffix)) {
        let _ = remove_pin(&program_path);
        return Err(bpf_error("pin (guard)", e));
    }
    Ok(())
}

/// Moves a replacement's pins to the guard's names.
fn rename_pins(uid: u32, slice: u64) -> Result<(), KernelError> {
    for path in [guard_program_pin(uid, slice), guard_pin(uid, slice)] {
        std::fs::rename(with_suffix(&path, NEW_SUFFIX), &path)
            .map_err(|e| pin_error("a pin cannot be renamed", e))?;
    }
    Ok(())
}

/// Replaces a live guard that is not ours, make-before-break: a fresh
/// `velia_guard` (with our map, made and pinned if there is none) is
/// attached and pinned first, then the old pins go and the new ones take
/// their names. At no moment is the slice without a guard.
fn replace_guard(guard: &Guard) -> Result<(), KernelError> {
    tracing::error!(
        uid = guard.uid,
        "a pinned split guard is not this version's: replacing it"
    );
    let mut ebpf = EbpfLoader::new()
        .override_global(MARK, &FWMARK, true)
        .map_pin_path(MAP, map_pin())
        .load(object())
        .map_err(|e| bpf_error("load", e))?;
    let path = slice_path(guard.uid);
    let dir = File::open(&path).map_err(|e| KernelError::Cgroup(format!("{path}: {e}")))?;
    pin_guard(&mut ebpf, &dir, guard.uid, guard.slice, NEW_SUFFIX)?;
    remove_guard(guard)?;
    rename_pins(guard.uid, guard.slice)
}

/// A replacement cut short (the process died between its steps): when the
/// old pins are still there the new ones go, otherwise the new ones take
/// the names. Either way one guard stays on the slice.
fn finish_replacements() -> Result<(), KernelError> {
    let Ok(entries) = std::fs::read_dir(PIN_DIR) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let new = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(final_name) = name.strip_suffix(NEW_SUFFIX) else {
            continue;
        };
        if !final_name.starts_with("guard") {
            continue;
        }
        let final_path = Path::new(PIN_DIR).join(final_name);
        if std::fs::symlink_metadata(&final_path).is_ok() {
            remove_pin(&new)?;
        } else {
            std::fs::rename(&new, &final_path)
                .map_err(|e| pin_error("a pin cannot be renamed", e))?;
        }
    }
    Ok(())
}

/// Removes the pinned guard programs whose link is not in `guards`.
fn remove_orphan_programs(guards: &[Guard]) -> Result<(), KernelError> {
    let Ok(entries) = std::fs::read_dir(PIN_DIR) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name
            .to_str()
            .and_then(|n| n.strip_prefix(GUARD_PROGRAM_PREFIX))
        else {
            continue;
        };
        if !guards
            .iter()
            .any(|g| format!("{}-{}", g.uid, g.slice) == rest)
        {
            remove_pin(&entry.path())?;
        }
    }
    Ok(())
}

/// Puts the pins in order and returns the guards that remain:
/// - a guard of a slice that is gone is removed;
/// - a live guard that is ours stays; one that is positively not ours (or
///   that relies on a map that is not ours) is replaced make-before-break;
/// - when a check cannot be made, nothing is touched and the error is
///   returned: the caller fails closed (adoption counts split as used, an
///   attach fails), never with a live slice left unguarded;
/// - the map's pin goes when it is not ours, or when no guard and no marker
///   is left.
fn prune(marker: Option<&Marker>) -> Result<Vec<Guard>, KernelError> {
    finish_replacements()?;
    let all = guards()?;
    let map_ours = match check_map() {
        MapCheck::Unknown(e) => return Err(e),
        MapCheck::Ours(_) => true,
        MapCheck::Absent => false,
        MapCheck::NotOurs => {
            // Its guards keep their map until they are replaced below.
            remove_pin(&map_pin())?;
            false
        }
    };
    let any_live = all.iter().any(|g| g.liveness() != Some(false));
    let tag = if any_live && map_ours {
        Some(guard_tag()?)
    } else {
        None
    };
    let mut plan = Vec::new();
    for guard in all {
        let live = guard.liveness();
        let ours = match (live, tag) {
            (None | Some(false), _) => None,
            (Some(true), None) => Some(false),
            (Some(true), Some(tag)) => Some(guard_is_ours(&guard, tag)?),
        };
        let action = decide(live, ours)
            .ok_or_else(|| KernelError::Bpf("a pinned split guard cannot be checked".to_owned()))?;
        plan.push((guard, action));
    }
    let live = apply_plan(
        plan,
        map_ours,
        replace_guard,
        |g| remove_guard(g).map(drop),
        || remove_pin(&map_pin()).map(drop),
    )?;
    remove_orphan_programs(&live)?;
    let map_pinned = std::fs::symlink_metadata(map_pin()).is_ok();
    if map_pinned && live.is_empty() && marker.is_none() {
        remove_pin(&map_pin())?;
    }
    Ok(live)
}

/// The object `build.rs` compiled.
fn object() -> &'static [u8] {
    include_bytes_aligned!(concat!(env!("OUT_DIR"), "/split.bpf.o"))
}

fn check_kernel() -> Result<(), KernelError> {
    let current = KernelVersion::current().map_err(|e| bpf_error("kernel version", e))?;
    if current < MIN_KERNEL {
        return Err(KernelError::Bpf(format!(
            "kernel {current:?} is older than 5.9, which split tunneling needs"
        )));
    }
    Ok(())
}

/// The uid `velia_split` is attached for, in this process.
pub(super) fn owner() -> Option<u32> {
    state().as_ref().map(|m| m.uid)
}

/// The uids of the live pinned guards, after the stale ones were removed:
/// what a new process adopts.
pub(super) fn find_guards() -> Result<Vec<u32>, KernelError> {
    let state = state();
    let mut uids: Vec<u32> = prune(state.as_ref())?.iter().map(|g| g.uid).collect();
    uids.dedup();
    Ok(uids)
}

/// Loads the programs with `velia_mark` set to the fwmark and the pinned
/// map, makes sure a guard is pinned on the owner's live slice, then
/// attaches `velia_split` there. Attached for `uid` on the live slice
/// already: nothing changes, the map is kept. `velia_split` attached for
/// another uid, or on a slice that is gone or was made again: it goes first
/// and the map is emptied (that owner's guard stays pinned and drops its
/// marked packets). The guard always comes before the marker, so no mark is
/// ever set without it.
pub(super) fn attach(uid: u32) -> Result<(), KernelError> {
    let mut state = state();
    if state
        .as_ref()
        .is_some_and(|m| m.uid == uid && !m.is_stale())
    {
        return Ok(());
    }
    if let Some(old) = state.take() {
        detach_marker(old)?;
    }
    let live = prune(None)?;
    check_kernel()?;
    let mut ebpf = EbpfLoader::new()
        .override_global(MARK, &FWMARK, true)
        .map_pin_path(MAP, map_pin())
        .load(object())
        .map_err(|e| bpf_error("load", e))?;
    let path = slice_path(uid);
    let dir = File::open(&path).map_err(|e| KernelError::Cgroup(format!("{path}: {e}")))?;
    let slice = dir
        .metadata()
        .map_err(|e| KernelError::Cgroup(format!("{path}: {e}")))?
        .ino();
    // From 5.7 aya attaches through a bpf_link, which takes no
    // BPF_F_ALLOW_MULTI flag and coexists with other programs anyway
    // (bpftool shows "multi"); older kernels are refused above.
    if !live.iter().any(|g| g.uid == uid && g.slice == slice) {
        pin_guard(&mut ebpf, &dir, uid, slice, "")?;
    }
    let link = {
        let prog: &mut CgroupSock = ebpf
            .program_mut(SPLIT_PROGRAM)
            .ok_or_else(|| KernelError::Bpf(format!("no program {SPLIT_PROGRAM}")))?
            .try_into()
            .map_err(|e| bpf_error("program type", e))?;
        prog.load().map_err(|e| bpf_error("verifier", e))?;
        prog.attach(&dir, CgroupAttachMode::Single)
            .map_err(|e| bpf_error("attach", e))?
    };
    *state = Some(Marker {
        uid,
        slice,
        ebpf,
        link,
    });
    Ok(())
}

fn marker_map(marker: &mut Marker) -> Result<HashMap<&mut MapData, u64, u8>, KernelError> {
    let map = marker
        .ebpf
        .map_mut(MAP)
        .ok_or_else(|| KernelError::Bpf(format!("no map {MAP}")))?;
    HashMap::try_from(map).map_err(|e| bpf_error("map", e))
}

/// The pinned map, when there is one and it is ours ([`verified_map`]): a
/// symlink or a foreign map is never opened as ours.
fn pinned_map() -> Result<Option<HashMap<MapData, u64, u8>>, KernelError> {
    let Some(data) = verified_map() else {
        return Ok(None);
    };
    HashMap::try_from(Map::HashMap(data))
        .map(Some)
        .map_err(|e| bpf_error("pinned map", e))
}

fn keys<T: Borrow<MapData>>(map: &HashMap<T, u64, u8>) -> Result<BTreeSet<u64>, KernelError> {
    map.keys()
        .collect::<Result<_, _>>()
        .map_err(|e| bpf_error("map keys", e))
}

fn apply<T: BorrowMut<MapData>>(
    map: &mut HashMap<T, u64, u8>,
    ops: &[MapOp],
) -> Result<(), KernelError> {
    for op in ops {
        match *op {
            MapOp::Remove(id) => map.remove(&id),
            MapOp::Insert(id) => map.insert(&id, &1, 0),
        }
        .map_err(|e| bpf_error("map update", e))?;
    }
    Ok(())
}

/// Every key not in `keep` goes; none comes.
fn retain_in<T: BorrowMut<MapData>>(
    map: &mut HashMap<T, u64, u8>,
    keep: &BTreeSet<u64>,
) -> Result<(), KernelError> {
    let current = keys(map)?;
    let removals: Vec<MapOp> = map_changes(&current, keep)
        .into_iter()
        .filter(|op| matches!(op, MapOp::Remove(_)))
        .collect();
    apply(map, &removals)
}

/// Makes the map exactly `ids`: stale marks go before new ones come
/// ([`map_changes`]). Refuses a set the map cannot hold, before any write,
/// and a marker whose slice is gone or was made again: attach first.
pub(super) fn set_marked(ids: &BTreeSet<u64>) -> Result<(), KernelError> {
    check_marked(ids)?;
    let mut state = state();
    let marker = state
        .as_mut()
        .ok_or_else(|| KernelError::Bpf("the program is not attached".to_owned()))?;
    if marker.is_stale() {
        return Err(KernelError::Bpf(
            "the owner's slice was made again: attach first".to_owned(),
        ));
    }
    let mut map = marker_map(marker)?;
    let current = keys(&map)?;
    apply(&mut map, &map_changes(&current, ids))
}

/// Removes every mark not in `keep`, adds none: in the marker's map, or in
/// the pinned map when no marker is attached here (a new process after a
/// crash, or `--recover`). No map: nothing to do. A marker on a slice that
/// is gone or was made again goes, since every process it marked went with
/// the slice; stale guards go too.
pub(super) fn retain(keep: &BTreeSet<u64>) -> Result<(), KernelError> {
    let mut state = state();
    if state.as_ref().is_some_and(Marker::is_stale)
        && let Some(old) = state.take()
    {
        detach_marker(old)?;
    }
    prune(state.as_ref())?;
    match state.as_mut() {
        Some(marker) => retain_in(&mut marker_map(marker)?, keep),
        None => match pinned_map()? {
            Some(mut map) => retain_in(&mut map, keep),
            None => Ok(()),
        },
    }
}

/// Empties the marker's map, then detaches `velia_split` and unloads it.
/// Whatever aya's explicit detach answers (the link may be gone already,
/// with its cgroup), dropping the object closes the link. The guard is
/// pinned and stays. An error only when the map could not be emptied.
fn detach_marker(mut marker: Marker) -> Result<(), KernelError> {
    let emptied = marker_map(&mut marker).and_then(|mut map| retain_in(&mut map, &BTreeSet::new()));
    if let Some(p) = marker.ebpf.program_mut(SPLIT_PROGRAM)
        && let Ok(p) = <&mut CgroupSock>::try_from(p)
    {
        let _ = p.detach(marker.link);
    }
    drop(marker.ebpf);
    emptied
}

/// Detaches `velia_split` and empties the map; the pinned guards stay and
/// drop every marked packet from then on. Not attached: the pinned map is
/// emptied, if there is one.
pub(super) fn detach() -> Result<(), KernelError> {
    match state().take() {
        Some(marker) => detach_marker(marker),
        None => match pinned_map()? {
            Some(mut map) => retain_in(&mut map, &BTreeSet::new()),
            None => Ok(()),
        },
    }
}

/// Removes everything of split tunneling: `velia_split`, every guard pin
/// (each link goes with its pin, nothing else holds it) and the map's pin.
/// Returns how many guards were removed. For `--recover`.
pub(super) fn remove_guards() -> Result<usize, KernelError> {
    let mut state = state();
    let detached = match state.take() {
        Some(marker) => detach_marker(marker),
        None => Ok(()),
    };
    // Only unlinked, never opened: an unlink acts on the name. Every guard
    // pin goes, replacements cut short included; links are counted.
    let mut removed = 0;
    let mut failed = None;
    match std::fs::read_dir(PIN_DIR) {
        Ok(entries) => {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if !name.starts_with("guard") {
                    continue;
                }
                match remove_pin(&entry.path()) {
                    Ok(true) if name.starts_with(GUARD_PREFIX) && !name.ends_with(NEW_SUFFIX) => {
                        removed += 1;
                    }
                    Ok(_) => {}
                    Err(e) => failed = Some(e),
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => failed = Some(pin_error("the pins cannot be listed", e)),
    }
    if let Err(e) = remove_pin(&map_pin()) {
        failed = Some(e);
    }
    match failed {
        Some(e) => Err(e),
        None => detached.map(|()| removed),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{GuardAction, KernelError, apply_plan, decide, liveness};

    #[test]
    fn an_unreadable_slice_is_unknown_not_dead() {
        // Only "not found" or another inode means the slice is gone.
        assert_eq!(liveness(Ok(5), 5), Some(true));
        assert_eq!(liveness(Ok(6), 5), Some(false));
        assert_eq!(
            liveness(Err(io::ErrorKind::NotFound.into()), 5),
            Some(false)
        );
        for kind in [io::ErrorKind::PermissionDenied, io::ErrorKind::OutOfMemory] {
            assert_eq!(liveness(Err(kind.into()), 5), None, "{kind:?}");
        }
        // And unknown liveness touches nothing.
        for ours in [None, Some(true), Some(false)] {
            assert_eq!(decide(None, ours), None);
        }
    }

    #[test]
    fn a_failed_replacement_takes_the_new_map_pin_with_it() {
        // Two guards to replace after the map was not ours; the
        // second replacement fails: the new map's pin goes, so the next
        // start sees no map and replaces every guard again.
        for (map_was_ours, removed) in [(false, 1), (true, 0)] {
            let mut replaced = 0;
            let mut map_removed = 0;
            let result = apply_plan(
                vec![(1, GuardAction::Replace), (2, GuardAction::Replace)],
                map_was_ours,
                |_| {
                    replaced += 1;
                    if replaced == 2 {
                        Err(KernelError::Bpf("attach".to_owned()))
                    } else {
                        Ok(())
                    }
                },
                |_| Ok(()),
                || {
                    map_removed += 1;
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert_eq!(map_removed, removed, "map was ours: {map_was_ours}");
        }
        // No failure: nothing is removed, the guards stay.
        let kept = apply_plan(
            vec![
                (1, GuardAction::Keep),
                (2, GuardAction::Replace),
                (3, GuardAction::Remove),
            ],
            false,
            |_| Ok(()),
            |_| Ok(()),
            || panic!("the map stays"),
        )
        .unwrap();
        assert_eq!(kept, vec![1, 2]);
    }

    #[test]
    fn a_guard_that_cannot_be_checked_is_never_dropped() {
        // A failed check touches nothing; only a dead slice's guard
        // goes, and a live one that is not ours is replaced, not removed.
        assert_eq!(decide(Some(true), None), None);
        assert_eq!(decide(Some(true), Some(true)), Some(GuardAction::Keep));
        assert_eq!(decide(Some(true), Some(false)), Some(GuardAction::Replace));
        assert_eq!(decide(Some(false), None), Some(GuardAction::Remove));
        assert_eq!(decide(Some(false), Some(true)), Some(GuardAction::Remove));
        for ours in [None, Some(true), Some(false)] {
            assert_ne!(decide(Some(true), ours), Some(GuardAction::Remove));
        }
    }
}
