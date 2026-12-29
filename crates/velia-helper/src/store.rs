//! The saved state: `/var/lib/velia/state.json`, mode 0600, owned
//! by `velia-helper` (the unit's `StateDirectory`). It holds the owner, the
//! policy written for them and the daemon's cgroup, so that the owner
//! survives an idle exit, a restart, a crash and a reboot.
//!
//! Writes are atomic: a temporary file (0600), `fsync`, `rename`, then an
//! `fsync` of the directory. A failed write leaves the old file whole.
//!
//! A file that cannot be read, does not parse, has another version or
//! holds a policy that [`Policy::validate`] refuses is corrupt: it is moved
//! to `state.json.bad` and counts as "advanced kill switch, LAN allowed" at
//! boot ([`boot_policy`]); the service then has no owner, so Velia rules in
//! the kernel are orphaned (only the administrator can disable them).
//!
//! This module is the [`StateStore`] of the service ([`FileStore`]); the
//! service's in-memory state is `service::state`.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::caller::daemon_cgroup_for;
use crate::policy::{KillSwitch, Policy};
use crate::service::{Saved, StateStore};

/// The unit's `StateDirectory=velia`.
pub const STATE_DIR: &str = "/var/lib/velia";
pub const STATE_FILE: &str = "state.json";
/// Where a corrupt file is kept, for the administrator.
pub const BAD_FILE: &str = "state.json.bad";
const TEMP_FILE: &str = "state.json.tmp";
/// Present exactly while the saved policy is the advanced kill switch:
/// `velia-helper-boot.service` reads it (systemd cannot read the state) to
/// put its static block in place when `--boot` fails.
pub const BOOT_MARKER: &str = "boot-advanced";
/// The only version written and read.
pub const VERSION: u32 = 1;
/// A larger file is not ours: 100 apps and 100 networks of 255 bytes stay
/// well below.
const MAX_SIZE: u64 = 256 * 1024;

/// The file's content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Persisted {
    /// [`VERSION`].
    pub version: u32,
    pub owner: u32,
    /// Validated when read (`Policy`'s `Deserialize`).
    pub policy: Policy,
    /// The owner's `velia-daemon.service` cgroup, or nothing.
    pub daemon_cgroup: Option<String>,
}

impl Persisted {
    fn check(&self) -> bool {
        self.version == VERSION
            && self.policy.validate().is_ok()
            && self
                .daemon_cgroup
                .as_ref()
                .is_none_or(|c| *c == daemon_cgroup_for(self.owner))
    }
}

impl From<&Saved> for Persisted {
    fn from(saved: &Saved) -> Self {
        Persisted {
            version: VERSION,
            owner: saved.owner,
            policy: saved.policy.clone(),
            daemon_cgroup: saved.daemon_cgroup.clone(),
        }
    }
}

impl From<Persisted> for Saved {
    fn from(p: Persisted) -> Self {
        Saved {
            owner: p.owner,
            policy: p.policy,
            daemon_cgroup: p.daemon_cgroup,
        }
    }
}

/// What [`load`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Loaded {
    /// No file: nothing was saved.
    Missing,
    Valid(Persisted),
    /// Unreadable or invalid: the file was moved to `state.json.bad`.
    Corrupt,
}

/// Root's `--recover` reads this file in a directory the service user owns:
/// it is opened without following a symlink and without blocking (a FIFO
/// cannot hang it), and must be a regular file.
fn read(path: &Path) -> io::Result<Vec<u8>> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SIZE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SIZE {
        return Err(io::Error::other("too large"));
    }
    Ok(bytes)
}

/// Reads the state in `dir`. A corrupt file is moved to `state.json.bad`
/// (replacing an older one); if even that fails it stays, and is corrupt
/// again next time.
pub fn load(dir: &Path) -> Loaded {
    let path = dir.join(STATE_FILE);
    let parsed = match read(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Loaded::Missing,
        Err(_) => None,
        Ok(bytes) => serde_json::from_slice::<Persisted>(&bytes)
            .ok()
            .filter(Persisted::check),
    };
    match parsed {
        Some(p) => Loaded::Valid(p),
        None => {
            if std::fs::rename(&path, dir.join(BAD_FILE)).is_ok() {
                let _ = sync_dir(dir);
            }
            Loaded::Corrupt
        }
    }
}

/// A directory that does not exist has nothing to sync (`--recover` before
/// the service ever ran: no `/var/lib/velia`).
fn sync_dir(dir: &Path) -> io::Result<()> {
    match File::open(dir) {
        Ok(d) => d.sync_all(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Writes `p` to `dir` atomically, mode 0600.
pub fn store(dir: &Path, p: &Persisted) -> io::Result<()> {
    let bytes = serde_json::to_vec(p).map_err(io::Error::other)?;
    let temp = dir.join(TEMP_FILE);
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(e);
    }
    // The order that fails safe: the marker before an advanced
    // state, and gone only after a state that is not. A marker with an
    // older state only blocks more, and only if `--boot` fails.
    let advanced = p.policy.kill_switch == KillSwitch::Advanced;
    if advanced {
        mark_advanced(dir)?;
    }
    std::fs::rename(&temp, dir.join(STATE_FILE))?;
    if !advanced {
        unmark_advanced(dir)?;
    }
    sync_dir(dir)
}

/// The boot marker, an empty file of mode 0600; kept when it is there.
fn mark_advanced(dir: &Path) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(dir.join(BOOT_MARKER))
        .map(drop)
}

/// No boot marker; none is fine. `unlink` acts on the name.
fn unmark_advanced(dir: &Path) -> io::Result<()> {
    match std::fs::remove_file(dir.join(BOOT_MARKER)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Removes the state from `dir`: nothing was saved. A missing file, or a
/// missing directory, is fine. `unlink` and `rename` act on the name and
/// never follow a symlink.
pub fn clear(dir: &Path) -> io::Result<()> {
    match std::fs::remove_file(dir.join(STATE_FILE)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let _ = std::fs::remove_file(dir.join(TEMP_FILE));
    unmark_advanced(dir)?;
    sync_dir(dir)
}

/// What `velia-helper --boot` puts in place before the network: the
/// advanced kill switch when it was saved (disengaged, no split, the saved
/// LAN choice); "advanced, LAN allowed" when the file was corrupt; nothing
/// otherwise. Only the advanced kill switch blocks without a connection.
pub fn boot_policy(loaded: &Loaded) -> Option<Policy> {
    match loaded {
        Loaded::Valid(p) if p.policy.kill_switch == KillSwitch::Advanced => Some(Policy {
            kill_switch: KillSwitch::Advanced,
            allow_lan: p.policy.allow_lan,
            ..Policy::off()
        }),
        Loaded::Valid(_) | Loaded::Missing => None,
        Loaded::Corrupt => Some(Policy {
            kill_switch: KillSwitch::Advanced,
            allow_lan: true,
            ..Policy::off()
        }),
    }
}

/// The service's [`StateStore`] on a directory ([`STATE_DIR`] in the
/// installed service). A corrupt file is a `load` error, after it was set
/// aside.
#[derive(Clone, Debug)]
pub struct FileStore {
    dir: PathBuf,
}

impl FileStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FileStore { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl StateStore for FileStore {
    fn load(&self) -> io::Result<Option<Saved>> {
        match load(&self.dir) {
            Loaded::Missing => Ok(None),
            Loaded::Valid(p) => {
                // An advanced state saved before the marker existed.
                if p.policy.kill_switch == KillSwitch::Advanced
                    && let Err(e) = mark_advanced(&self.dir)
                {
                    tracing::warn!("the boot marker cannot be written: {e}");
                }
                Ok(Some(p.into()))
            }
            Loaded::Corrupt => Err(io::Error::other(
                "the saved state is corrupt and was set aside",
            )),
        }
    }

    fn save(&self, saved: &Saved) -> io::Result<()> {
        store(&self.dir, &Persisted::from(saved))
    }

    fn clear(&self) -> io::Result<()> {
        clear(&self.dir)
    }
}
