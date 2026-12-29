//! The owner's cgroup tree, read from `/sys/fs/cgroup`, and an `inotify`
//! watcher that sends it again after every change.
//!
//! Only `user.slice/user-<uid>.slice` of the owner is ever read. [`scan`]
//! gives level 3 below it, level 4 below `user@<uid>.service`, level 5 below
//! its `app.slice`, `session.slice` and `background.slice`: the program looks
//! at the ancestors of levels 3 to 5 only. [`walk`] gives every depth, for
//! the sockets of a withdrawn mark. Both stop with an error past
//! [`MAX_TREE_NODES`] (or [`MAX_DEPTH`]): a user can make cgroups in its own
//! tree, and the service must not read or hold an unbounded one. The caller
//! treats that error as "marks unknown", which ends with no marks.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::StreamExt;
use inotify::{EventMask, EventStream, Inotify, WatchDescriptor, WatchMask, Watches};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{CgroupNode, MAX_MARKED, SLICES};
use crate::kernel::KernelError;

/// The cgroup v2 root.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// Changes closer together than this give one tree.
pub const COALESCE: Duration = Duration::from_millis(50);
/// At most this many batches come at once in a [`COALESCE`] window (new
/// directories, see [`batches`]); the rest wait for its end. The gate's
/// busiest window held 2 new cgroups, and one update costs about 0.3 ms:
/// 8 leaves room for a burst of app launches and keeps a storm near
/// 3 ms of work per 50 ms.
pub const IMMEDIATE: usize = 8;
/// At most this many cgroups are read, in [`scan`] and in [`walk`].
pub const MAX_TREE_NODES: usize = 2 * MAX_MARKED;
/// [`walk`] goes no deeper than this level (`user.slice` is 1).
pub const MAX_DEPTH: u8 = 32;

/// What the watcher sends: the tree, or why it is unknown.
pub type TreeUpdate = Result<Vec<CgroupNode>, KernelError>;

fn user_slice(uid: u32) -> String {
    format!("user-{uid}.slice")
}

/// The relative directories of the tree, with their level, in the order a
/// watcher adds them (parents first). `user.slice` itself comes first: the
/// watcher learns from it when the owner's slice goes and comes back.
fn watched_dirs(uid: u32) -> Vec<(u8, String)> {
    let user = format!("user.slice/{}", user_slice(uid));
    let manager = format!("{user}/user@{uid}.service");
    let mut dirs = vec![
        (1, "user.slice".to_owned()),
        (2, user),
        (3, manager.clone()),
    ];
    dirs.extend(SLICES.iter().map(|s| (4, format!("{manager}/{s}"))));
    dirs
}

fn too_many() -> KernelError {
    KernelError::Cgroup(format!(
        "more than {MAX_TREE_NODES} cgroups in the owner's tree"
    ))
}

fn unreadable(rel: &str, e: std::io::Error) -> KernelError {
    KernelError::Cgroup(format!("cannot read {rel}: {e}"))
}

/// The child directories of `root/rel`, as nodes of `level`, each taken from
/// `budget`. A directory that is gone (or vanishes while it is read) gives
/// nothing; a child that vanishes between the listing and its `stat` is left
/// out. Any other error is an error: the caller then treats the marks as
/// unknown, never a part of the tree as empty.
fn children(
    root: &Path,
    rel: &str,
    level: u8,
    budget: &mut usize,
) -> Result<Vec<CgroupNode>, KernelError> {
    let entries = match std::fs::read_dir(root.join(rel)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(unreadable(rel, e)),
    };
    let mut nodes = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            // The directory went while it was read.
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(unreadable(rel, e)),
        };
        let Ok(name) = entry.file_name().into_string() else {
            // Not UTF-8: never marked, so never needed.
            continue;
        };
        // `symlink_metadata`: a cgroup is a real directory.
        let meta = match std::fs::symlink_metadata(entry.path()) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(unreadable(&format!("{rel}/{name}"), e)),
        };
        if !meta.is_dir() {
            continue;
        }
        *budget = budget.checked_sub(1).ok_or_else(too_many)?;
        nodes.push(CgroupNode {
            level,
            path: format!("{rel}/{name}"),
            id: meta.ino(),
        });
    }
    Ok(nodes)
}

/// The owner's tree of levels 3 to 5 under `root` (normally
/// [`CGROUP_ROOT`]), sorted by path. Missing parts are absent; more than
/// [`MAX_TREE_NODES`] cgroups is an error.
pub fn scan(root: &Path, uid: u32) -> Result<Vec<CgroupNode>, KernelError> {
    let mut budget = MAX_TREE_NODES;
    let mut nodes = Vec::new();
    for (level, rel) in watched_dirs(uid).into_iter().skip(1) {
        nodes.extend(children(root, &rel, level + 1, &mut budget)?);
    }
    nodes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(nodes)
}

/// Every cgroup of the owner's tree from level 3 down, sorted by path; more
/// than [`MAX_TREE_NODES`] cgroups, or one deeper than [`MAX_DEPTH`], is an
/// error.
pub fn walk(root: &Path, uid: u32) -> Result<Vec<CgroupNode>, KernelError> {
    let mut budget = MAX_TREE_NODES;
    let mut nodes = Vec::new();
    let mut pending = vec![(2u8, format!("user.slice/{}", user_slice(uid)))];
    while let Some((level, rel)) = pending.pop() {
        let found = children(root, &rel, level + 1, &mut budget)?;
        for node in &found {
            if node.level < MAX_DEPTH {
                pending.push((node.level, node.path.clone()));
            } else if has_subdirectory(&root.join(&node.path)) {
                return Err(KernelError::Cgroup(format!(
                    "cgroups deeper than level {MAX_DEPTH} in the owner's tree"
                )));
            }
        }
        nodes.extend(found);
    }
    nodes.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(nodes)
}

fn has_subdirectory(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|e| std::fs::symlink_metadata(e.path()).is_ok_and(|m| m.is_dir()))
    })
}

/// Where an inotify event came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The watch on `user.slice`, which sees every user's slice.
    UserSlice,
    /// The watch on a directory of the owner's tree, of `level`.
    Dir { level: u8, rel: String },
    /// No watch of ours: the queue overflow, or a watch already gone.
    Unknown,
}

/// What one event changes in the tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Nothing to do.
    Ignore,
    /// A new directory: it alone is read, with its subtree when it is one of
    /// the watched directories (`watched`: the watches are added again
    /// first, so that what is made in it later is seen).
    Add {
        level: u8,
        rel: String,
        watched: bool,
    },
    /// A directory gone, with everything below it.
    Remove { rel: String },
    /// The whole tree is read again and the watches added again: events were
    /// lost, a watched directory went or moved, or the owner's slice came or
    /// went.
    Rescan,
}

/// What an event of the owner `uid`'s watcher changes. A new or removed
/// directory is one node: a new unit costs one `stat`, not a rescan. Only a
/// lost queue (`IN_Q_OVERFLOW`), a lost or moved watch, a rename, a name
/// that is not one directory, and the owner's slice itself (on
/// `user.slice`, by its exact name; other users' slices are ignored, never
/// read) ask for a full rescan.
pub fn classify(uid: u32, origin: &Origin, mask: EventMask, name: Option<&str>) -> Change {
    let lost = EventMask::Q_OVERFLOW
        | EventMask::IGNORED
        | EventMask::DELETE_SELF
        | EventMask::MOVE_SELF
        | EventMask::MOVED_FROM
        | EventMask::MOVED_TO;
    if mask.intersects(lost) {
        return Change::Rescan;
    }
    match origin {
        Origin::Unknown => Change::Ignore,
        Origin::UserSlice if name == Some(user_slice(uid).as_str()) => Change::Rescan,
        Origin::UserSlice => Change::Ignore,
        Origin::Dir { level, rel } => {
            if !mask.contains(EventMask::ISDIR) {
                return Change::Ignore;
            }
            let Some(name) =
                name.filter(|n| !n.is_empty() && *n != "." && *n != ".." && !n.contains('/'))
            else {
                return Change::Rescan;
            };
            let child = format!("{rel}/{name}");
            if mask.contains(EventMask::CREATE) {
                let watched = watched_dirs(uid).iter().any(|(_, d)| *d == child);
                Change::Add {
                    level: level + 1,
                    rel: child,
                    watched,
                }
            } else if mask.contains(EventMask::DELETE) {
                Change::Remove { rel: child }
            } else {
                Change::Ignore
            }
        }
    }
}

/// The node of the directory `rel`, when it is there.
fn node_at(root: &Path, rel: &str, level: u8) -> Result<Option<CgroupNode>, KernelError> {
    match std::fs::symlink_metadata(root.join(rel)) {
        Ok(meta) if meta.is_dir() => Ok(Some(CgroupNode {
            level,
            path: rel.to_owned(),
            id: meta.ino(),
        })),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unreadable(rel, e)),
    }
}

/// The tree the watcher keeps, kept up to date one change at a time, in the
/// order and shape [`scan`] gives.
#[derive(Debug, Default)]
pub(crate) struct Tree {
    nodes: std::collections::BTreeMap<String, CgroupNode>,
}

impl Tree {
    pub(crate) fn nodes(&self) -> Vec<CgroupNode> {
        self.nodes.values().cloned().collect()
    }

    pub(crate) fn rescan(&mut self, root: &Path, uid: u32) -> Result<(), KernelError> {
        self.nodes = scan(root, uid)?
            .into_iter()
            .map(|n| (n.path.clone(), n))
            .collect();
        Ok(())
    }

    fn insert(&mut self, node: CgroupNode) -> Result<(), KernelError> {
        if !self.nodes.contains_key(&node.path) && self.nodes.len() >= MAX_TREE_NODES {
            return Err(too_many());
        }
        self.nodes.insert(node.path.clone(), node);
        Ok(())
    }

    /// Applies one change, reading only what it names. A directory gone
    /// before it is read stays absent. Past [`MAX_TREE_NODES`], an error.
    pub(crate) fn apply(
        &mut self,
        root: &Path,
        uid: u32,
        change: &Change,
    ) -> Result<(), KernelError> {
        match change {
            Change::Ignore => Ok(()),
            Change::Rescan => self.rescan(root, uid),
            Change::Remove { rel } => {
                // The directory and its subtree: the keys from `rel/` on that
                // start with it, next to each other in the map's order.
                let below = format!("{rel}/");
                let gone: Vec<String> = self
                    .nodes
                    .range(below.clone()..)
                    .take_while(|(path, _)| path.starts_with(&below))
                    .map(|(path, _)| path.clone())
                    .collect();
                for path in gone {
                    self.nodes.remove(&path);
                }
                self.nodes.remove(rel);
                Ok(())
            }
            Change::Add {
                level,
                rel,
                watched,
            } => {
                let Some(node) = node_at(root, rel, *level)? else {
                    return Ok(());
                };
                self.insert(node)?;
                if !watched {
                    return Ok(());
                }
                // A watched directory: its children within the shape of the
                // tree (the manager's children and its three slices'
                // children; a slice's children).
                let mut budget = MAX_TREE_NODES.saturating_sub(self.nodes.len());
                let mut pending = vec![(*level, rel.clone())];
                while let Some((level, rel)) = pending.pop() {
                    if level > 4 {
                        continue;
                    }
                    for child in children(root, &rel, level + 1, &mut budget)? {
                        if watched_dirs(uid).iter().any(|(_, d)| *d == child.path) {
                            pending.push((child.level, child.path.clone()));
                        }
                        self.insert(child)?;
                    }
                }
                Ok(())
            }
        }
    }
}

/// Batches of events: the first event of a quiet period comes alone, at
/// once (the leading edge: a new unit is in the map before its program can
/// open a socket); the events that follow within [`COALESCE`] come together
/// at the end of that window, and so on until a window passes without one.
/// An `urgent` event (a new directory) is never held back by a window, the
/// first of a chain or one that follows: it comes at once, with what was
/// waiting, up to [`IMMEDIATE`] batches at once per window (the leading edge
/// counts); beyond that bound it waits for the end of the window, so a storm
/// of new directories costs a bounded number of updates. The last partial
/// batch comes before the end of the events.
fn batches<E, S, U>(events: S, urgent: U) -> impl futures_util::Stream<Item = Vec<E>>
where
    S: futures_util::Stream<Item = E> + Unpin,
    U: Fn(&E) -> bool,
{
    // The window: `None` while quiet, else its end and how many batches came
    // at once in it.
    futures_util::stream::unfold(
        (events, None::<(Instant, usize)>, false, urgent),
        |(mut events, mut window, ended, urgent)| async move {
            if ended {
                return None;
            }
            loop {
                let Some((deadline, immediate)) = window else {
                    let first = events.next().await?;
                    let window = Some((Instant::now() + COALESCE, 1));
                    return Some((vec![first], (events, window, false, urgent)));
                };
                let mut batch = Vec::new();
                loop {
                    match tokio::time::timeout_at(deadline, events.next()).await {
                        Err(_) => break,
                        Ok(Some(event)) => {
                            let flush = immediate < IMMEDIATE && urgent(&event);
                            batch.push(event);
                            if flush {
                                let window = Some((deadline, immediate + 1));
                                return Some((batch, (events, window, false, urgent)));
                            }
                        }
                        Ok(None) => {
                            return (!batch.is_empty())
                                .then_some((batch, (events, None, true, urgent)));
                        }
                    }
                }
                if batch.is_empty() {
                    window = None;
                    continue;
                }
                let window = Some((Instant::now() + COALESCE, 0));
                return Some((batch, (events, window, false, urgent)));
            }
        },
    )
}

/// An event with an inotify mask.
trait Masked {
    fn mask(&self) -> EventMask;
}

impl Masked for EventMask {
    fn mask(&self) -> EventMask {
        *self
    }
}

impl Masked for Owned {
    fn mask(&self) -> EventMask {
        self.1
    }
}

/// A new directory: a program may start in it at once.
fn is_urgent(mask: EventMask) -> bool {
    mask.contains(EventMask::CREATE | EventMask::ISDIR)
}

/// The watcher's batches: [`batches`] with a new directory as the urgent
/// event.
fn event_batches<E, S>(events: S) -> impl futures_util::Stream<Item = Vec<E>>
where
    E: Masked,
    S: futures_util::Stream<Item = E> + Unpin,
{
    batches(events, |e: &E| is_urgent(e.mask()))
}

const MASK: WatchMask = WatchMask::CREATE
    .union(WatchMask::DELETE)
    .union(WatchMask::MOVED_FROM)
    .union(WatchMask::MOVED_TO)
    .union(WatchMask::DELETE_SELF)
    .union(WatchMask::MOVE_SELF)
    .union(WatchMask::ONLYDIR)
    .union(WatchMask::DONT_FOLLOW);

/// Where each watch descriptor points.
type Dirs = HashMap<WatchDescriptor, Origin>;

/// Adds a watch on every directory of the tree that exists, parents first,
/// so that a child created after its parent's watch is seen either by the
/// watch or by the read that follows. A missing directory is skipped, except
/// `user.slice`: without it nothing would see the owner's slice come back.
fn add_watches(watches: &mut Watches, root: &Path, uid: u32) -> Result<Dirs, KernelError> {
    let mut dirs = Dirs::new();
    for (level, rel) in watched_dirs(uid) {
        match watches.add(root.join(&rel), MASK) {
            Ok(wd) if level == 1 => {
                dirs.insert(wd, Origin::UserSlice);
            }
            Ok(wd) => {
                dirs.insert(wd, Origin::Dir { level, rel });
            }
            Err(e)
                if level > 1
                    && matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(e) => return Err(KernelError::Cgroup(format!("inotify on {rel}: {e}"))),
        }
    }
    if !dirs.values().any(|o| *o == Origin::UserSlice) {
        return Err(KernelError::Cgroup("no watch on user.slice".to_owned()));
    }
    Ok(dirs)
}

/// Watches the owner's tree and sends it, whole, after every change: an
/// empty tree while the owner's slice is gone (logged out), the new tree
/// when it comes back, and `Err` when the tree cannot be read (too many
/// cgroups). Dropping the watcher stops it. When the watcher fails, the
/// receiver sees the channel closed. In both cases the service must treat
/// the marks as unknown (`apply_split_marks` with no tree).
pub struct CgroupWatcher {
    task: JoinHandle<()>,
}

impl Drop for CgroupWatcher {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CgroupWatcher {
    /// Starts watching `user.slice`, for the owner's slice only, and
    /// `user.slice/user-<uid>.slice` and the four directories below it
    /// ([`CGROUP_ROOT`]). The first tree comes at once; then the first change
    /// after a quiet period and every new directory at once (up to
    /// [`IMMEDIATE`] per window), and the rest of a burst coalesced over
    /// [`COALESCE`]. Needs a Tokio runtime.
    pub fn start(uid: u32) -> Result<(Self, mpsc::Receiver<TreeUpdate>), KernelError> {
        Self::start_at(PathBuf::from(CGROUP_ROOT), uid)
    }

    /// [`CgroupWatcher::start`] on another root, for tests.
    pub fn start_at(
        root: PathBuf,
        uid: u32,
    ) -> Result<(Self, mpsc::Receiver<TreeUpdate>), KernelError> {
        let inotify = Inotify::init().map_err(|e| KernelError::Cgroup(format!("inotify: {e}")))?;
        let dirs = add_watches(&mut inotify.watches(), &root, uid)?;
        // Room for many events per read; an overflow is handled anyway.
        let stream = inotify
            .into_event_stream(vec![0u8; 64 * 1024])
            .map_err(|e| KernelError::Cgroup(format!("inotify: {e}")))?;
        let (tx, rx) = mpsc::channel(1);
        let task = tokio::spawn(run(stream, dirs, root, uid, tx));
        Ok((CgroupWatcher { task }, rx))
    }
}

/// An event as the watcher keeps it: its watch, mask and name.
type Owned = (WatchDescriptor, EventMask, Option<String>);

/// The watcher's state between batches.
struct Watcher {
    root: PathBuf,
    uid: u32,
    watches: Watches,
    dirs: Dirs,
    /// `None` while a blocking read has it.
    tree: Option<Tree>,
    /// The last update failed: the next one reads the whole tree.
    dirty: bool,
    last: Option<Vec<CgroupNode>>,
    tx: mpsc::Sender<TreeUpdate>,
}

impl Watcher {
    /// Applies `changes` and sends the tree when it changed, or the error.
    /// `false` when the watcher must stop (the receiver is gone, or the
    /// watches cannot be added again).
    async fn update(&mut self, mut changes: Vec<Change>) -> bool {
        if self.dirty {
            changes = vec![Change::Rescan];
        }
        let rewatch = changes
            .iter()
            .any(|c| matches!(c, Change::Rescan | Change::Add { watched: true, .. }));
        if rewatch {
            match add_watches(&mut self.watches, &self.root, self.uid) {
                Ok(dirs) => self.dirs = dirs,
                Err(e) => {
                    let _ = self.tx.send(Err(e)).await;
                    return false;
                }
            }
        }
        // A rescan replaces whatever else the batch held.
        if changes.contains(&Change::Rescan) {
            changes = vec![Change::Rescan];
        }
        let mut tree = self.tree.take().unwrap_or_default();
        let (root, uid) = (self.root.clone(), self.uid);
        // `stat` calls (up to MAX_TREE_NODES on a rescan): off the runtime's threads.
        let (tree, result) = tokio::task::spawn_blocking(move || {
            let result = changes.iter().try_for_each(|c| tree.apply(&root, uid, c));
            (tree, result)
        })
        .await
        .unwrap_or_else(|e| {
            (
                Tree::default(),
                Err(KernelError::Cgroup(format!("the tree update failed: {e}"))),
            )
        });
        self.tree = Some(tree);
        match result {
            Ok(()) => {
                self.dirty = false;
                let nodes = self.tree.as_ref().map(Tree::nodes).unwrap_or_default();
                if self.last.as_ref() == Some(&nodes) {
                    return true;
                }
                self.last = Some(nodes.clone());
                self.tx.send(Ok(nodes)).await.is_ok()
            }
            Err(e) => {
                self.dirty = true;
                self.last = None;
                self.tx.send(Err(e)).await.is_ok()
            }
        }
    }

    fn origin(&self, wd: &WatchDescriptor) -> Origin {
        self.dirs.get(wd).cloned().unwrap_or(Origin::Unknown)
    }
}

async fn run(
    stream: EventStream<Vec<u8>>,
    dirs: Dirs,
    root: PathBuf,
    uid: u32,
    tx: mpsc::Sender<TreeUpdate>,
) {
    let mut watcher = Watcher {
        watches: stream.watches(),
        root,
        uid,
        dirs,
        tree: Some(Tree::default()),
        dirty: true,
        last: None,
        tx,
    };
    // The first tree: a full read.
    if !watcher.update(Vec::new()).await {
        return;
    }
    // A read error of inotify ends the events, and the watcher with them.
    let events = Box::pin(
        stream
            .take_while(|e| std::future::ready(e.is_ok()))
            .filter_map(|e| std::future::ready(e.ok()))
            .map(|e| -> Owned { (e.wd, e.mask, e.name.and_then(|n| n.into_string().ok())) }),
    );
    let mut batches = Box::pin(event_batches(events));
    while let Some(batch) = batches.next().await {
        let changes: Vec<Change> = batch
            .iter()
            .map(|(wd, mask, name)| classify(uid, &watcher.origin(wd), *mask, name.as_deref()))
            .filter(|c| *c != Change::Ignore)
            .collect();
        if changes.is_empty() {
            continue;
        }
        if !watcher.update(changes).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mkdirs(root: &Path, rels: &[&str]) {
        for rel in rels {
            std::fs::create_dir_all(root.join(rel)).unwrap();
        }
    }

    const M: &str = "user.slice/user-1000.slice/user@1000.service";

    #[test]
    fn scan_reads_only_the_owner_and_three_levels() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        mkdirs(
            root,
            &[
                "user.slice/user-1000.slice/session-2.scope",
                &format!("{M}/init.scope"),
                &format!("{M}/app.slice/app-firefox@1.service/child"),
                &format!("{M}/session.slice/plasma-plasmashell.service"),
                &format!("{M}/background.slice"),
                "user.slice/user-1001.slice/session-3.scope",
                "user.slice/user-1001.slice/user@1001.service/app.slice/app-x@1.service",
            ],
        );
        // A file is not a cgroup.
        std::fs::write(root.join(M).join("cgroup.procs"), "").unwrap();
        let tree = scan(root, 1000).unwrap();
        let paths: Vec<(u8, String)> = tree.iter().map(|n| (n.level, n.path.clone())).collect();
        let expected: Vec<(u8, String)> = [
            (3, "user.slice/user-1000.slice/session-2.scope".to_owned()),
            (3, M.to_owned()),
            (4, format!("{M}/app.slice")),
            (5, format!("{M}/app.slice/app-firefox@1.service")),
            (4, format!("{M}/background.slice")),
            (4, format!("{M}/init.scope")),
            (4, format!("{M}/session.slice")),
            (5, format!("{M}/session.slice/plasma-plasmashell.service")),
        ]
        .into();
        assert_eq!(paths, expected);
        for n in &tree {
            let meta = std::fs::metadata(root.join(&n.path)).unwrap();
            assert_eq!(n.id, meta.ino());
        }
        // walk goes to every depth, still only in the owner's tree.
        let all = walk(root, 1000).unwrap();
        assert_eq!(all.len(), expected.len() + 1);
        assert!(
            all.iter()
                .any(|n| n.level == 6 && n.path.ends_with("/child"))
        );
        assert!(
            all.iter()
                .all(|n| n.path.starts_with("user.slice/user-1000.slice/"))
        );
    }

    #[test]
    fn vanished_directories_are_absent() {
        let dir = tempfile::tempdir().unwrap();
        // Nothing at all: an empty tree, no error.
        assert!(scan(dir.path(), 1000).unwrap().is_empty());
        assert!(walk(dir.path(), 1000).unwrap().is_empty());
        assert!(
            children(dir.path(), "user.slice/gone", 3, &mut 10)
                .unwrap()
                .is_empty()
        );
        // The user slice without the manager.
        mkdirs(dir.path(), &["user.slice/user-1000.slice/session-2.scope"]);
        assert_eq!(scan(dir.path(), 1000).unwrap().len(), 1);
        // A directory that goes away between two scans.
        mkdirs(dir.path(), &[&format!("{M}/app.slice/app-a@1.service")]);
        assert_eq!(scan(dir.path(), 1000).unwrap().len(), 4);
        std::fs::remove_dir_all(dir.path().join(M)).unwrap();
        assert_eq!(scan(dir.path(), 1000).unwrap().len(), 1);
    }

    #[test]
    fn the_tree_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let app = format!("{M}/app.slice");
        mkdirs(root, &[&app]);
        // Exactly the cap: still read.
        for i in 0..MAX_TREE_NODES - 2 {
            std::fs::create_dir(root.join(&app).join(format!("app-x{i}@1.service"))).unwrap();
        }
        assert_eq!(scan(root, 1000).unwrap().len(), MAX_TREE_NODES);
        assert_eq!(walk(root, 1000).unwrap().len(), MAX_TREE_NODES);
        // One more: an error, from both.
        std::fs::create_dir(root.join(&app).join("app-one-more@1.service")).unwrap();
        assert!(matches!(scan(root, 1000), Err(KernelError::Cgroup(_))));
        assert!(matches!(walk(root, 1000), Err(KernelError::Cgroup(_))));
        // Too deep: an error from walk; scan never goes there.
        let dir = tempfile::tempdir().unwrap();
        let mut deep = format!("{M}/app.slice/app-d@1.service");
        for i in 6..=MAX_DEPTH + 1 {
            deep.push_str(&format!("/d{i}"));
        }
        mkdirs(dir.path(), &[&deep]);
        assert!(matches!(
            walk(dir.path(), 1000),
            Err(KernelError::Cgroup(_))
        ));
        assert_eq!(scan(dir.path(), 1000).unwrap().len(), 3);
    }

    const A: &str = "user.slice/user-1000.slice/user@1000.service/app.slice";

    fn dir(level: u8, rel: &str) -> Origin {
        Origin::Dir {
            level,
            rel: rel.to_owned(),
        }
    }

    const MKDIR: EventMask = EventMask::CREATE.union(EventMask::ISDIR);
    const RMDIR: EventMask = EventMask::DELETE.union(EventMask::ISDIR);

    #[test]
    fn a_new_unit_is_one_node_not_a_rescan() {
        assert_eq!(
            classify(1000, &dir(4, A), MKDIR, Some("app-x@1.service")),
            Change::Add {
                level: 5,
                rel: format!("{A}/app-x@1.service"),
                watched: false
            }
        );
        assert_eq!(
            classify(1000, &dir(4, A), RMDIR, Some("app-x@1.service")),
            Change::Remove {
                rel: format!("{A}/app-x@1.service")
            }
        );
        // A session scope of the owner, at level 3.
        assert_eq!(
            classify(
                1000,
                &dir(2, "user.slice/user-1000.slice"),
                MKDIR,
                Some("session-9.scope")
            ),
            Change::Add {
                level: 3,
                rel: "user.slice/user-1000.slice/session-9.scope".to_owned(),
                watched: false
            }
        );
        // A file, or a name that is not one directory: nothing.
        assert_eq!(
            classify(1000, &dir(4, A), EventMask::CREATE, Some("x")),
            Change::Ignore
        );
        for bad in [None, Some(""), Some("."), Some(".."), Some("a/b")] {
            assert_eq!(
                classify(1000, &dir(4, A), MKDIR, bad),
                Change::Rescan,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_watched_directory_brings_its_subtree() {
        // The manager and its slices are watched: their subtree is read, and
        // the watches are added again.
        assert_eq!(
            classify(
                1000,
                &dir(2, "user.slice/user-1000.slice"),
                MKDIR,
                Some("user@1000.service")
            ),
            Change::Add {
                level: 3,
                rel: M.to_owned(),
                watched: true
            }
        );
        assert_eq!(
            classify(1000, &dir(3, M), MKDIR, Some("app.slice")),
            Change::Add {
                level: 4,
                rel: A.to_owned(),
                watched: true
            }
        );
        assert_eq!(
            classify(1000, &dir(3, M), MKDIR, Some("init.scope")),
            Change::Add {
                level: 4,
                rel: format!("{M}/init.scope"),
                watched: false
            }
        );
    }

    #[test]
    fn lost_events_and_the_owners_slice_mean_a_full_rescan() {
        for lost in [
            EventMask::Q_OVERFLOW,
            EventMask::IGNORED,
            EventMask::DELETE_SELF,
            EventMask::MOVE_SELF,
            EventMask::MOVED_FROM | EventMask::ISDIR,
            EventMask::MOVED_TO | EventMask::ISDIR,
        ] {
            assert_eq!(
                classify(1000, &dir(4, A), lost, Some("x")),
                Change::Rescan,
                "{lost:?}"
            );
        }
        assert_eq!(
            classify(1000, &Origin::Unknown, EventMask::Q_OVERFLOW, None),
            Change::Rescan
        );
        // A stale watch's ordinary event: nothing to do.
        assert_eq!(
            classify(1000, &Origin::Unknown, MKDIR, Some("x")),
            Change::Ignore
        );
        // On user.slice only the owner's slice counts, never another user's.
        for event in [MKDIR, RMDIR] {
            assert_eq!(
                classify(1000, &Origin::UserSlice, event, Some("user-1000.slice")),
                Change::Rescan
            );
            for other in [
                "user-1001.slice",
                "user-10000.slice",
                "user-01000.slice",
                "user-1000.slice.x",
            ] {
                assert_eq!(
                    classify(1000, &Origin::UserSlice, event, Some(other)),
                    Change::Ignore,
                    "{other}"
                );
            }
        }
        assert_eq!(
            classify(1000, &Origin::UserSlice, EventMask::DELETE_SELF, None),
            Change::Rescan
        );
    }

    #[test]
    fn the_tree_follows_changes_as_a_rescan_would() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        mkdirs(
            root,
            &[
                &format!("{A}/app-a@1.service"),
                &format!("{M}/session.slice"),
            ],
        );
        let mut tree = Tree::default();
        tree.rescan(root, 1000).unwrap();
        assert_eq!(tree.nodes(), scan(root, 1000).unwrap());
        // New units, one of them gone again before it is seen: absent.
        mkdirs(
            root,
            &[
                &format!("{A}/app-b@1.service"),
                &format!("{M}/session.slice/s@1.service"),
            ],
        );
        tree.apply(
            root,
            1000,
            &Change::Add {
                level: 5,
                rel: format!("{A}/app-b@1.service"),
                watched: false,
            },
        )
        .unwrap();
        tree.apply(
            root,
            1000,
            &Change::Add {
                level: 5,
                rel: format!("{A}/app-gone@1.service"),
                watched: false,
            },
        )
        .unwrap();
        tree.apply(
            root,
            1000,
            &Change::Add {
                level: 5,
                rel: format!("{M}/session.slice/s@1.service"),
                watched: false,
            },
        )
        .unwrap();
        assert_eq!(tree.nodes(), scan(root, 1000).unwrap());
        // A unit goes.
        std::fs::remove_dir(root.join(A).join("app-a@1.service")).unwrap();
        tree.apply(
            root,
            1000,
            &Change::Remove {
                rel: format!("{A}/app-a@1.service"),
            },
        )
        .unwrap();
        assert_eq!(tree.nodes(), scan(root, 1000).unwrap());
        // A new slice of the manager brings its children; removing it takes
        // them away.
        mkdirs(root, &[&format!("{M}/background.slice/b@1.service")]);
        tree.apply(
            root,
            1000,
            &Change::Add {
                level: 4,
                rel: format!("{M}/background.slice"),
                watched: true,
            },
        )
        .unwrap();
        assert_eq!(tree.nodes(), scan(root, 1000).unwrap());
        std::fs::remove_dir_all(root.join(M).join("background.slice")).unwrap();
        tree.apply(
            root,
            1000,
            &Change::Remove {
                rel: format!("{M}/background.slice"),
            },
        )
        .unwrap();
        assert_eq!(tree.nodes(), scan(root, 1000).unwrap());
        // The whole manager comes at once (login): its subtree is read.
        let d2 = tempfile::tempdir().unwrap();
        let root2 = d2.path();
        mkdirs(root2, &["user.slice/user-1000.slice"]);
        let mut tree2 = Tree::default();
        tree2.rescan(root2, 1000).unwrap();
        mkdirs(
            root2,
            &[&format!("{A}/app-a@1.service"), &format!("{M}/init.scope")],
        );
        tree2
            .apply(
                root2,
                1000,
                &Change::Add {
                    level: 3,
                    rel: M.to_owned(),
                    watched: true,
                },
            )
            .unwrap();
        assert_eq!(tree2.nodes(), scan(root2, 1000).unwrap());
    }

    #[test]
    fn removing_a_directory_keeps_its_siblings() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        mkdirs(
            root,
            &[
                &format!("{A}/app-a@1.service"),
                &format!("{M}/app.slice-other"),
                &format!("{M}/app.slicf"),
                &format!("{M}/session.slice/s@1.service"),
            ],
        );
        let mut tree = Tree::default();
        tree.rescan(root, 1000).unwrap();
        std::fs::remove_dir_all(root.join(A)).unwrap();
        tree.apply(root, 1000, &Change::Remove { rel: A.to_owned() })
            .unwrap();
        assert_eq!(tree.nodes(), scan(root, 1000).unwrap());
        let paths: Vec<String> = tree.nodes().into_iter().map(|n| n.path).collect();
        assert!(paths.contains(&format!("{M}/app.slice-other")), "{paths:?}");
        assert!(paths.contains(&format!("{M}/app.slicf")), "{paths:?}");
        assert!(
            !paths.iter().any(|p| p.starts_with(&format!("{A}/"))),
            "{paths:?}"
        );
    }

    #[test]
    fn the_tree_stays_bounded() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        mkdirs(root, &[A]);
        let mut tree = Tree::default();
        tree.rescan(root, 1000).unwrap();
        for i in 0..MAX_TREE_NODES - 2 {
            let rel = format!("{A}/app-x{i}@1.service");
            std::fs::create_dir(root.join(&rel)).unwrap();
            tree.apply(
                root,
                1000,
                &Change::Add {
                    level: 5,
                    rel,
                    watched: false,
                },
            )
            .unwrap();
        }
        assert_eq!(tree.nodes().len(), MAX_TREE_NODES);
        let rel = format!("{A}/app-one-more@1.service");
        std::fs::create_dir(root.join(&rel)).unwrap();
        assert!(matches!(
            tree.apply(
                root,
                1000,
                &Change::Add {
                    level: 5,
                    rel,
                    watched: false
                }
            ),
            Err(KernelError::Cgroup(_))
        ));
    }

    /// The events of a test, fed by hand, as a stream.
    fn fed() -> (
        mpsc::UnboundedSender<u32>,
        impl futures_util::Stream<Item = u32> + Unpin,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let stream = Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|e| (e, rx))
        }));
        (tx, stream)
    }

    /// Leading edge: the first event of a quiet period comes alone, at
    /// once; what follows within the window comes together at its end.
    #[tokio::test(start_paused = true)]
    async fn the_first_event_comes_at_once_and_a_burst_together() {
        let (tx, events) = fed();
        let (seen_tx, mut seen) = mpsc::unbounded_channel();
        let start = Instant::now();
        let task = tokio::spawn(async move {
            let mut batches = Box::pin(batches(events, |e: &u32| *e >= 100));
            while let Some(batch) = batches.next().await {
                let _ = seen_tx.send((Instant::now(), batch));
            }
        });
        let at = |t: Instant| t - start;
        // One event alone: at once.
        tx.send(1).unwrap();
        let (t, batch) = seen.recv().await.unwrap();
        assert_eq!((at(t), batch), (Duration::ZERO, vec![1]));
        // A burst right after it: one batch, at the end of the window.
        tokio::time::sleep(Duration::from_millis(10)).await;
        for e in [2, 3, 4] {
            tx.send(e).unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (t, batch) = seen.recv().await.unwrap();
        assert_eq!((at(t), batch), (COALESCE, vec![2, 3, 4]));
        // A quiet window ends the burst: the next event comes at once again.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let quiet = Instant::now();
        tx.send(5).unwrap();
        let (t, batch) = seen.recv().await.unwrap();
        assert_eq!((t - quiet, batch), (Duration::ZERO, vec![5]));
        // A new unit (an urgent event, here 100 and up) in a window that a
        // removal opened is not held back: it comes at once with what was
        // waiting; so do the units right after it.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let quiet = Instant::now();
        tx.send(6).unwrap();
        let (t, batch) = seen.recv().await.unwrap();
        assert_eq!((t - quiet, batch), (Duration::ZERO, vec![6]));
        tokio::time::sleep(Duration::from_millis(5)).await;
        tx.send(7).unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
        tx.send(100).unwrap();
        let (t, batch) = seen.recv().await.unwrap();
        assert_eq!(
            (t - quiet, batch),
            (Duration::from_millis(10), vec![7, 100])
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        tx.send(101).unwrap();
        tx.send(102).unwrap();
        for e in [101, 102] {
            let (t, batch) = seen.recv().await.unwrap();
            assert_eq!((t - quiet, batch), (Duration::from_millis(15), vec![e]));
        }
        // The end of the events ends the batches.
        drop(tx);
        task.await.unwrap();
        assert!(seen.recv().await.is_none());
    }

    /// The batching the watcher really uses: a new directory (`CREATE` with
    /// `ISDIR`) is urgent; a removal, or a file made, is not.
    #[tokio::test(start_paused = true)]
    async fn the_watcher_flushes_a_new_directory_at_once() {
        let (tx, events) = fed_masks();
        let start = Instant::now();
        let mut batches = Box::pin(event_batches(events));
        let mkdir = EventMask::CREATE | EventMask::ISDIR;
        let rmdir = EventMask::DELETE | EventMask::ISDIR;
        // A unit went: at once, and it opens a window.
        tx.send(rmdir).unwrap();
        assert_eq!(batches.next().await, Some(vec![rmdir]));
        assert_eq!(start.elapsed(), Duration::ZERO);
        // A file made in the window waits; a new directory does not.
        let feeder = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            tx.send(EventMask::CREATE).unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            tx.send(mkdir).unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            tx.send(mkdir).unwrap();
            tx
        });
        assert_eq!(batches.next().await, Some(vec![EventMask::CREATE, mkdir]));
        assert_eq!(start.elapsed(), Duration::from_millis(20));
        // So does the new directory right after it.
        assert_eq!(batches.next().await, Some(vec![mkdir]));
        assert_eq!(start.elapsed(), Duration::from_millis(25));
        drop(feeder.await.unwrap());
        assert_eq!(batches.next().await, None);
    }

    /// The events seen before the gate's check 18 (`velia-cli run` scopes
    /// made and removed, then the app's unit): windows that follow each
    /// other do not hold back the new unit.
    #[tokio::test(start_paused = true)]
    async fn a_new_directory_comes_at_once_after_a_chain_of_windows() {
        let (tx, events) = fed_masks();
        let start = Instant::now();
        let mut batches = Box::pin(event_batches(events));
        let mkdir = EventMask::CREATE | EventMask::ISDIR;
        let rmdir = EventMask::DELETE | EventMask::ISDIR;
        let feeder = tokio::spawn(async move {
            for (at, mask) in [
                (0, rmdir),
                (5, mkdir),
                (18, mkdir),
                (26, rmdir),
                (64, rmdir),
            ] {
                tokio::time::sleep_until(start + Duration::from_millis(at)).await;
                tx.send(mask).unwrap();
            }
            tokio::time::sleep_until(start + Duration::from_millis(135)).await;
            tx.send(mkdir).unwrap();
            tx
        });
        let mut last = None;
        while let Some(batch) = batches.next().await {
            if start.elapsed() >= Duration::from_millis(135) {
                last = Some((start.elapsed(), batch));
                break;
            }
        }
        assert_eq!(last, Some((Duration::from_millis(135), vec![mkdir])));
        drop(feeder.await.unwrap());
    }

    /// A storm of new directories: [`IMMEDIATE`] batches at once in a
    /// window, the rest together at its end.
    #[tokio::test(start_paused = true)]
    async fn new_directories_come_at_once_up_to_the_bound() {
        let (tx, events) = fed_masks();
        let start = Instant::now();
        let mut batches = Box::pin(event_batches(events));
        let mkdir = EventMask::CREATE | EventMask::ISDIR;
        let extra = 3;
        let feeder = tokio::spawn(async move {
            for _ in 0..IMMEDIATE + extra {
                tx.send(mkdir).unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            tx
        });
        for i in 0..IMMEDIATE {
            assert_eq!(batches.next().await, Some(vec![mkdir]));
            assert_eq!(start.elapsed(), Duration::from_millis(i as u64));
        }
        assert_eq!(batches.next().await, Some(vec![mkdir; extra]));
        assert_eq!(start.elapsed(), COALESCE);
        drop(feeder.await.unwrap());
        assert_eq!(batches.next().await, None);
    }

    fn fed_masks() -> (
        mpsc::UnboundedSender<EventMask>,
        impl futures_util::Stream<Item = EventMask> + Unpin,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let stream = Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|e| (e, rx))
        }));
        (tx, stream)
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_partial_batch_comes_before_the_end() {
        let (tx, events) = fed();
        let mut batches = Box::pin(batches(events, |_: &u32| false));
        tx.send(1).unwrap();
        assert_eq!(batches.next().await, Some(vec![1]));
        tx.send(2).unwrap();
        tx.send(3).unwrap();
        drop(tx);
        assert_eq!(batches.next().await, Some(vec![2, 3]));
        assert_eq!(batches.next().await, None);
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    async fn next(rx: &mut mpsc::Receiver<TreeUpdate>) -> Vec<CgroupNode> {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("a tree within 5 s")
            .expect("the watcher is running")
            .expect("a readable tree")
    }

    fn has(tree: &[CgroupNode], suffix: &str) -> bool {
        tree.iter().any(|n| n.path.ends_with(suffix))
    }

    #[test]
    fn watcher_follows_a_tempdir_tree() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        rt().block_on(async {
            // The manager does not exist yet: it is picked up when it comes.
            mkdirs(&root, &["user.slice/user-1000.slice"]);
            let (_watcher, mut rx) = CgroupWatcher::start_at(root.clone(), 1000).unwrap();
            assert!(next(&mut rx).await.is_empty());
            mkdirs(&root, &[&format!("{M}/app.slice")]);
            let mut tree = next(&mut rx).await;
            // The manager may come in one tree and its slice in the next.
            while !has(&tree, "/app.slice") {
                tree = next(&mut rx).await;
            }
            mkdirs(&root, &[&format!("{M}/app.slice/app-a@1.service")]);
            let tree = next(&mut rx).await;
            assert!(has(&tree, "/app-a@1.service"), "{tree:?}");
            // Many changes at once give a bounded number of trees: at most
            // IMMEDIATE at once and one at the end, per window (the burst
            // may span two).
            for i in 0..20 {
                mkdirs(&root, &[&format!("{M}/app.slice/app-b{i}@1.service")]);
            }
            let mut trees = 1;
            let mut tree = next(&mut rx).await;
            while tree.len() < 23 {
                tree = next(&mut rx).await;
                trees += 1;
            }
            assert_eq!(tree.len(), 23);
            assert!(trees <= 2 * (IMMEDIATE + 1), "{trees} trees for 20 changes");
            std::fs::remove_dir(root.join(M).join("app.slice/app-a@1.service")).unwrap();
            let tree = next(&mut rx).await;
            assert!(!has(&tree, "/app-a@1.service"));
            // The whole manager goes, then comes back: watched again.
            std::fs::remove_dir_all(root.join(M)).unwrap();
            let mut tree = next(&mut rx).await;
            while !tree.is_empty() {
                tree = next(&mut rx).await;
            }
            mkdirs(&root, &[&format!("{M}/app.slice")]);
            let mut tree = next(&mut rx).await;
            while !has(&tree, "/app.slice") {
                tree = next(&mut rx).await;
            }
            mkdirs(&root, &[&format!("{M}/app.slice/app-c@1.service")]);
            let mut tree = next(&mut rx).await;
            while !has(&tree, "/app-c@1.service") {
                tree = next(&mut rx).await;
            }
        });
    }

    #[test]
    fn watcher_follows_the_slice_through_logout_and_login() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        rt().block_on(async {
            mkdirs(&root, &[&format!("{M}/app.slice/app-a@1.service")]);
            let (_watcher, mut rx) = CgroupWatcher::start_at(root.clone(), 1000).unwrap();
            let before = next(&mut rx).await;
            assert!(has(&before, "/app-a@1.service"));
            // Logout: the whole slice goes. The tree empties.
            std::fs::remove_dir_all(root.join("user.slice/user-1000.slice")).unwrap();
            let mut tree = next(&mut rx).await;
            while !tree.is_empty() {
                tree = next(&mut rx).await;
            }
            // Another user's slice is never read.
            mkdirs(&root, &["user.slice/user-1001.slice/session-9.scope"]);
            // Login: a new slice, new ids.
            mkdirs(&root, &[&format!("{M}/app.slice/app-a@1.service")]);
            let mut tree = next(&mut rx).await;
            while !has(&tree, "/app-a@1.service") {
                tree = next(&mut rx).await;
            }
            assert!(
                tree.iter()
                    .all(|n| n.path.starts_with("user.slice/user-1000.slice/"))
            );
            // And units of the new session are seen as they come.
            mkdirs(&root, &[&format!("{M}/app.slice/app-b@1.service")]);
            let mut tree = next(&mut rx).await;
            while !has(&tree, "/app-b@1.service") {
                tree = next(&mut rx).await;
            }
        });
    }

    #[test]
    fn watcher_sends_an_error_for_a_tree_too_big() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let app = format!("{M}/app.slice");
        mkdirs(&root, &[&app]);
        rt().block_on(async {
            let (_watcher, mut rx) = CgroupWatcher::start_at(root.clone(), 1000).unwrap();
            assert_eq!(next(&mut rx).await.len(), 2);
            for i in 0..MAX_TREE_NODES {
                std::fs::create_dir(root.join(&app).join(format!("app-x{i}@1.service"))).unwrap();
            }
            loop {
                let update = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                    .await
                    .unwrap()
                    .unwrap();
                if let Err(e) = update {
                    assert!(matches!(e, KernelError::Cgroup(_)));
                    break;
                }
            }
        });
    }

    #[test]
    fn dropping_the_receiver_ends_the_watcher() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        rt().block_on(async {
            mkdirs(&root, &["user.slice/user-1000.slice"]);
            let (watcher, rx) = CgroupWatcher::start_at(root.clone(), 1000).unwrap();
            drop(rx);
            mkdirs(&root, &["user.slice/user-1000.slice/session-1.scope"]);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(watcher.task.is_finished());
        });
    }

    #[test]
    fn user_slice_must_exist() {
        let dir = tempfile::tempdir().unwrap();
        let rt = rt();
        let _enter = rt.enter();
        assert!(CgroupWatcher::start_at(dir.path().to_path_buf(), 1000).is_err());
    }

    #[test]
    fn an_unreadable_directory_is_an_error_not_absent() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join(M).join("app.slice");
        mkdirs(dir.path(), &[&format!("{M}/app.slice/app-a@1.service")]);
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o000)).unwrap();
        let readable_anyway = std::fs::read_dir(&app).is_ok(); // root reads it
        let scanned = scan(dir.path(), 1000);
        let walked = walk(dir.path(), 1000);
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).unwrap();
        if !readable_anyway {
            assert!(
                matches!(scanned, Err(KernelError::Cgroup(_))),
                "{scanned:?}"
            );
            assert!(matches!(walked, Err(KernelError::Cgroup(_))), "{walked:?}");
        }
        assert_eq!(scan(dir.path(), 1000).unwrap().len(), 3);
    }
}
