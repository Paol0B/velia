//! The two modes besides the service: `velia-helper --boot` puts
//! the saved advanced kill switch in place before the network
//! (`velia-helper-boot.service`), `velia-helper --recover` removes
//! everything of Velia, by hand, as root, without D-Bus.
//!
//! The write lock of [`crate::kernel`] is per process, so the service,
//! `--boot` and `--recover` never write at the same time: each holds an
//! exclusive `flock` on [`LOCK_DIR`] itself while it runs (the service for
//! its whole life). The units also order `--boot` before the service.
//!
//! The lock is the directory, never a file in it: the directory belongs to
//! `velia-helper` (`RuntimeDirectory=velia-helper`, mode 0700), and root's
//! `--recover` must create or follow nothing the service user controls.
//! It is opened with `O_DIRECTORY|O_NOFOLLOW` and used only
//! when it is a directory of root or `velia-helper` that nobody else can
//! open (no other user can hold the lock).

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{FileType, FlockOperation, Mode as FileMode, OFlags};

use crate::kernel::{
    ApplyError, Kernel, KernelError, PIN_DIR, apply_policy, apply_removal, remove_split,
    remove_split_guards,
};
use crate::nft::RuleInput;
use crate::store::{BAD_FILE, Loaded, STATE_FILE, boot_policy, clear, load};

/// The units' `RuntimeDirectory=velia-helper`, mode 0700: the lock of the
/// service, `--boot` and `--recover`.
pub const LOCK_DIR: &str = "/run/velia-helper";
/// The flag `velia-helper-boot.service` leaves in [`LOCK_DIR`] when
/// `--boot` failed with an advanced kill switch saved and its static block
/// went in instead. `State` reports it as `BootFailed`;
/// [`recover`] removes it, and a reboot (`/run`) too.
pub const BOOT_FAILED_FLAG: &str = "/run/velia-helper/boot-failed";
/// Written by the service at its first start in a boot; `/run` is cleared
/// by a reboot. With it, `--boot` does nothing: the boot is past, and a
/// manual or package restart of the boot unit must never overwrite a live
/// or idle owner's table.
pub const SERVICE_STARTED: &str = "/run/velia-helper/service-started";

/// The service's side of [`SERVICE_STARTED`]: an empty file of mode 0600,
/// kept when it is there; never through a symlink.
pub fn mark_service_started(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map(drop)
}

/// Whether the service has run in this boot ([`SERVICE_STARTED`]).
pub fn service_ran_this_boot(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// How long each waits for the lock before it gives up.
pub const LOCK_WAIT: Duration = Duration::from_secs(10);
/// How long `--recover` lets the service stop before it kills it.
pub const STOP_WAIT: Duration = Duration::from_secs(5);
/// The service's system user.
pub const SERVICE_USER: &str = "velia-helper";
const SERVICE: &str = "velia-helper.service";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// What the binary was asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Serve,
    Boot,
    Recover,
}

/// Who may run each mode: the service and `--boot` as the system user
/// `velia-helper` (never root, which would widen what a fault can do);
/// `--recover` only as root.
pub fn check_user(mode: Mode, root: bool) -> Result<(), &'static str> {
    match (mode, root) {
        (Mode::Recover, false) => Err("velia-helper: --recover must run as root"),
        (Mode::Serve | Mode::Boot, true) => Err(
            "velia-helper: must not run as root (it runs as velia-helper; only --recover runs as root)",
        ),
        _ => Ok(()),
    }
}

/// The uid of `name` in a `/etc/passwd` text; `None` when it is not there.
/// Read as text: `--recover` needs no name service (the user may be gone).
pub fn uid_in_passwd(passwd: &str, name: &str) -> Option<u32> {
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == name)
            .then(|| fields.nth(1)?.parse().ok())
            .flatten()
    })
}

/// The uid of [`SERVICE_USER`] in the first of `files` that names it.
pub fn service_uid_in(files: &[&Path]) -> Option<u32> {
    files.iter().find_map(|file| {
        let passwd = std::fs::read_to_string(file).ok()?;
        uid_in_passwd(&passwd, SERVICE_USER)
    })
}

/// The uid of [`SERVICE_USER`]: `/etc/passwd`, then `/usr/lib/passwd`,
/// where image-based Fedora (`nss-altfiles`) keeps system users.
pub fn service_uid() -> Option<u32> {
    service_uid_in(&[Path::new("/etc/passwd"), Path::new("/usr/lib/passwd")])
}

/// The lock directory is not one `--recover` may use.
fn untrusted(dir: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} is not a private directory of velia-helper: {why}",
            dir.display()
        ),
    )
}

/// Opens `dir` without following a symlink, and checks it: a directory,
/// owned by one of `owners`, with no permission for group or others.
pub fn open_lock_dir(dir: &Path, owners: &[u32]) -> io::Result<OwnedFd> {
    let fd = rustix::fs::open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FileMode::empty(),
    )
    .map_err(|e| match e {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => {
            untrusted(dir, "a symlink or not a directory")
        }
        e => e.into(),
    })?;
    let st = rustix::fs::fstat(&fd)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(untrusted(dir, "not a directory"));
    }
    if !owners.contains(&st.st_uid) {
        return Err(untrusted(dir, "owned by another user"));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(untrusted(dir, "open to group or others"));
    }
    Ok(fd)
}

/// `--recover`: makes the lock directory, mode 0700 (root's), when it is
/// missing; never follows or replaces what is there.
pub fn make_lock_dir(dir: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new().mode(0o700).create(dir)
        }
        Err(e) => Err(e),
    }
}

/// Takes the exclusive lock on the directory `dir` ([`open_lock_dir`]),
/// waiting at most `wait`. Keep the returned descriptor: closing it
/// releases the lock.
pub fn take_lock(dir: &Path, owners: &[u32], wait: Duration) -> io::Result<OwnedFd> {
    let fd = open_lock_dir(dir, owners)?;
    let deadline = Instant::now() + wait;
    loop {
        match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(fd),
            Err(rustix::io::Errno::WOULDBLOCK) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "another velia-helper holds the lock",
                ));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn apply_kind(e: &ApplyError) -> &'static str {
    match e {
        ApplyError::Policy(_) => "Policy",
        ApplyError::Kernel(e) => e.kind(),
    }
}

/// What `--boot` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Booted {
    /// Nothing saved needs blocking before the network.
    Nothing,
    /// The saved advanced kill switch is in place, disengaged.
    Advanced,
    /// The saved state was corrupt (now `state.json.bad`): advanced kill
    /// switch with LAN allowed is in place, and the service will be
    /// orphaned.
    Corrupt,
    /// The service has run in this boot already: nothing was done.
    ServiceRan,
}

impl Booted {
    pub fn line(self) -> &'static str {
        match self {
            Booted::Nothing => "velia-helper: nothing to restore at boot",
            Booted::Advanced => "velia-helper: the advanced kill switch is in place",
            Booted::ServiceRan => {
                "velia-helper: the service has run in this boot already: --boot does nothing"
            }
            Booted::Corrupt => {
                "velia-helper: the saved state is corrupt (kept as state.json.bad): \
                 advanced kill switch with LAN allowed is in place"
            }
        }
    }
}

/// `--boot`: [`boot_policy`] of the state in `dir`, written with the locked
/// [`apply_policy`]. The saved owner is never changed: only a corrupt file
/// is moved aside, as every load does. The error is one line, with the kind
/// of the failure only.
/// With `started` ([`SERVICE_STARTED`]) present, nothing at all.
pub async fn boot<K: Kernel + Clone + 'static>(
    kernel: &K,
    dir: &Path,
    started: &Path,
) -> Result<Booted, String> {
    if service_ran_this_boot(started) {
        return Ok(Booted::ServiceRan);
    }
    let loaded = load(dir);
    let Some(policy) = boot_policy(&loaded) else {
        return Ok(Booted::Nothing);
    };
    let input = RuleInput {
        policy: &policy,
        daemon_cgroup: None,
        split_uid: None,
    };
    apply_policy(kernel, &input).await.map_err(|e| {
        format!(
            "velia-helper: --boot: the kill switch could not be written ({})",
            apply_kind(&e)
        )
    })?;
    Ok(if loaded == Loaded::Corrupt {
        Booted::Corrupt
    } else {
        Booted::Advanced
    })
}

/// What `--recover` did: one line per item, and whether something could
/// not be removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Recovery {
    pub lines: Vec<String>,
    pub failed: bool,
}

impl Recovery {
    fn fail(&mut self, line: String) {
        self.lines.push(line);
        self.failed = true;
    }

    fn kernel_fail(&mut self, what: &str, e: &KernelError) {
        self.fail(format!(
            "velia-helper: {what} could not be removed ({})",
            e.kind()
        ));
    }
}

/// `--recover`, once the service is stopped and the lock is held: split
/// tunneling (marks, the marked sockets of the saved owner, the marker, the
/// `ip rule` entries), the pinned guards, both tables, then the state file
/// in `dir`. It goes on after a failure, so that as much as possible goes.
/// The saved state may be missing, corrupt or unreadable: the kernel is
/// cleaned all the same. A `state.json.bad` stays, for the administrator,
/// and is named. The boot fallback's table is `inet velia_ks` and goes with
/// the tables; its flag `boot_flag` ([`BOOT_FAILED_FLAG`]) goes last.
pub async fn recover<K: Kernel + Clone + 'static>(
    kernel: &K,
    dir: &Path,
    boot_flag: &Path,
) -> Recovery {
    let mut out = Recovery::default();
    let owner = match load(dir) {
        Loaded::Valid(p) => Some(p.owner),
        Loaded::Missing | Loaded::Corrupt => None,
    };
    let tables = match kernel.list_velia_tables().await {
        Ok(tables) => tables,
        Err(e) => {
            out.fail(format!(
                "velia-helper: the nftables tables cannot be listed ({})",
                e.kind()
            ));
            Vec::new()
        }
    };
    let rules = kernel.count_ip_rules().await.unwrap_or(0);
    match remove_split(kernel, owner).await {
        Ok(()) if rules > 0 => out
            .lines
            .push(format!("removed: ip rule protocol 86 ({rules})")),
        Ok(()) => {}
        Err(e) => out.kernel_fail("split tunneling", &e),
    }
    match remove_split_guards(kernel).await {
        Ok(0) => {}
        Ok(n) => out.lines.push(format!(
            "removed: split tunneling guard pins in {PIN_DIR} ({n})"
        )),
        Err(e) => out.kernel_fail("the split tunneling guard", &e),
    }
    match apply_removal(kernel).await {
        Ok(()) => {
            for table in tables {
                out.lines.push(format!("removed: nftables table {table}"));
            }
        }
        Err(e) => out.kernel_fail("the nftables tables", &e),
    }
    let file = dir.join(STATE_FILE);
    // Neither looks through a symlink: the service user owns the directory.
    let existed = std::fs::symlink_metadata(&file).is_ok();
    match clear(dir) {
        Ok(()) if existed => out
            .lines
            .push(format!("removed: state file {}", file.display())),
        Ok(()) => {}
        Err(e) => out.fail(format!(
            "velia-helper: the state file {} could not be removed: {e}",
            file.display()
        )),
    }
    // An unlink acts on the name: nothing the service user made is followed.
    match std::fs::remove_file(boot_flag) {
        Ok(()) => out.lines.push(format!(
            "removed: boot fallback flag {}",
            boot_flag.display()
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => out.fail(format!(
            "velia-helper: the boot fallback flag {} could not be removed: {e}",
            boot_flag.display()
        )),
    }
    let bad: PathBuf = dir.join(BAD_FILE);
    if std::fs::symlink_metadata(&bad).is_ok() {
        out.lines.push(format!(
            "kept: {} (a corrupt state file, for the administrator)",
            bad.display()
        ));
    }
    out
}

/// What an administrator runs if `--recover` was stopped before it could
/// unmask the service.
pub const UNMASK_HINT: &str = "if velia-helper.service stays masked: \
     systemctl unmask --runtime velia-helper.service";

fn systemctl(args: &[&str]) -> bool {
    Command::new(SYSTEMCTL)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn systemctl_output(args: &[&str]) -> Option<String> {
    Command::new(SYSTEMCTL)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Whether systemd tracks a main process of the service now; `None` when
/// systemctl cannot say.
fn main_pid_state() -> Option<bool> {
    systemctl_output(&["show", "--property=MainPID", "--value", SERVICE])?
        .parse::<u32>()
        .ok()
        .map(|pid| pid > 0)
}

fn main_pid_set() -> bool {
    main_pid_state() == Some(true)
}

/// Whether systemd says the service has no main process (not "cannot say").
pub fn service_stopped() -> bool {
    main_pid_state() == Some(false)
}

/// The runtime mask of the service while `--recover` runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskState {
    /// `--recover` masked it, and unmasks it at the end.
    Added,
    /// An administrator had masked it already: left as it is.
    AlreadyMasked,
    /// The mask could not be set (systemd unreachable, or refused).
    Failed,
}

/// The service masked for the runtime while `--recover` runs, so that a
/// D-Bus activation cannot start it in the middle; unmasked when
/// dropped, only if this mask was added here.
pub struct Masked {
    state: MaskState,
    /// [`Masked::finish`] ran: `Drop` has nothing left to do.
    finished: bool,
}

impl Masked {
    pub fn new() -> Self {
        let state =
            if systemctl_output(&["is-enabled", SERVICE]).as_deref() == Some("masked-runtime") {
                MaskState::AlreadyMasked
            } else if systemctl(&["mask", "--runtime", SERVICE]) {
                MaskState::Added
            } else {
                MaskState::Failed
            };
        Masked {
            state,
            finished: false,
        }
    }

    /// Ends the mask explicitly, at the end of a recovery: unmasks
    /// it if this mask was added here. `false` when that unmask failed; the
    /// caller then prints the manual command. `Drop` stays the fallback for
    /// early returns.
    pub fn finish(&mut self) -> bool {
        self.finished = true;
        self.state != MaskState::Added || systemctl(&["unmask", "--runtime", SERVICE])
    }

    pub fn state(&self) -> MaskState {
        self.state
    }

    /// Whether the service is masked now, by `--recover` or before it.
    pub fn effective(&self) -> bool {
        self.state != MaskState::Failed
    }
}

impl Default for Masked {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Masked {
    fn drop(&mut self) {
        if self.state == MaskState::Added && !self.finished {
            let _ = systemctl(&["unmask", "--runtime", SERVICE]);
        }
    }
}

/// `--recover`'s first step, once the service is masked: asks systemd to
/// stop it (an error is ignored: systemd may be unreachable, the unit
/// missing); if its main process still runs after [`STOP_WAIT`], systemd
/// kills it with `systemctl kill --kill-whom=main -s KILL`. systemd sends
/// the signal to the process it tracks for the unit, so a pid that was
/// reused meanwhile is never hit. Its `velia_split` goes with it; the
/// pinned guard stays until [`recover`] removes it. Returns a line when the
/// process had to be killed.
pub fn stop_service() -> Option<String> {
    systemctl(&["stop", "--no-block", SERVICE]);
    let deadline = Instant::now() + STOP_WAIT;
    while main_pid_set() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    if !main_pid_set() {
        return None;
    }
    systemctl(&["kill", "--kill-whom=main", "--signal=SIGKILL", SERVICE]);
    let deadline = Instant::now() + STOP_WAIT;
    while main_pid_set() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    Some(format!("killed: {SERVICE} did not stop within 5 s"))
}
