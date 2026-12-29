//! `settings.toml`: the daemon owns it, in `Config::config_dir`.
//! It is read at start. Every change of the settings or of the profiles is
//! written to it before `Settings` and the daemon's watchers show it.
//!
//! A change holds the file's lock from its check to the update of the
//! property, so that changes are written one at a time, each one whole: to a
//! temporary file, mode 0600, in a 0700 folder, then renamed over the old
//! one. Before each write the file is read again: a version someone changed
//! by hand is the base of the change, so that the hand edit stays. A version
//! that cannot be taken in is kept aside, as a file that is not valid at
//! start: copies kept aside never replace each other. The file operations
//! run in `spawn_blocking`.
//!
//! The keys of the kill switch, "Allow LAN" and split tunneling
//! apply at once, also to a running tunnel: they are never pending,
//! and [`SettingsStore::subscribe_protection`] tells of each change of them.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{CWD, RenameFlags, renameat_with};
use rustix::io::Errno;
use tokio::sync::watch;
use velia_core::recents::{TargetValue, canonical};
use velia_core::select::Location;
use velia_core::settings::{
    AppId, DefaultConnection, KillSwitchMode, MAX_CUSTOM_DNS, MAX_EXCLUDED_LOCATIONS,
    MAX_SPLIT_ENTRIES, MAX_SSID_BYTES, MAX_TRUSTED_NETWORKS, Settings, SettingsFile,
    TrustedNetwork, parse_split_ip, parse_trusted_network,
};
use velia_dbus::{DaemonError, connection_state, keys, last_error};
use zbus::OwnedVariant;

use crate::Daemon;
use crate::cache::write_atomically;
use crate::variant::{flag, kill_switch, netshield, protocol, split_mode, string, strings, typed};

const FILE_NAME: &str = "settings.toml";
const BAD_FILE_NAME: &str = "settings.toml.bad";
const PROFILES_NOT_ACCEPTED: &str = "has a profiles value that is not accepted";
/// What an entry of `SplitExcludeIps` and `SplitIncludeIps` must be.
const NETWORK: &str = "a network such as 10.0.0.0/8, in canonical form, with a prefix of 1 or more";

/// The keys of `Settings` that the tunnel of a connection keeps until the
/// next connection.
const NEXT_CONNECTION_KEYS: [&str; 3] = [keys::PROTOCOL, keys::IPV6, keys::CUSTOM_DNS];

/// The file as the daemon holds it.
#[derive(Clone)]
struct Stored {
    file: SettingsFile,
    /// The bytes the daemon last read from the file or wrote to it; `None`
    /// while it has done neither.
    bytes: Option<Vec<u8>>,
}

pub(crate) struct SettingsStore {
    /// `<config_dir>/settings.toml`.
    path: PathBuf,
    /// Held by every change until the property shows it.
    stored: tokio::sync::Mutex<Stored>,
    current: watch::Sender<Arc<Settings>>,
    /// The settings as `current`, always the same value, but marked changed
    /// only when a key that applies at once changes: see
    /// [`protection_differs`].
    protection: watch::Sender<Arc<Settings>>,
    /// Counts the published changes of a key that applies at once: the
    /// protection says which one it followed last ([`followed`]).
    ///
    /// [`followed`]: crate::protection::followed
    protection_changes: std::sync::atomic::AtomicU64,
}

impl SettingsStore {
    pub(crate) fn new(config_dir: &Path) -> Self {
        Self {
            path: config_dir.join(FILE_NAME),
            stored: tokio::sync::Mutex::new(Stored {
                file: SettingsFile::new(Settings::default()),
                bytes: None,
            }),
            current: watch::Sender::new(Arc::new(Settings::default())),
            protection: watch::Sender::new(Arc::new(Settings::default())),
            protection_changes: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// How many changes of a key that applies at once were published.
    pub(crate) fn protection_changes(&self) -> u64 {
        self.protection_changes
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<Settings>> {
        self.current.subscribe()
    }

    /// The saved settings, marked changed only when one of the keys that
    /// apply at once changed, with the same timing as
    /// [`SettingsStore::subscribe`].
    pub(crate) fn subscribe_protection(&self) -> watch::Receiver<Arc<Settings>> {
        self.protection.subscribe()
    }

    pub(crate) fn current(&self) -> Arc<Settings> {
        Arc::clone(&self.current.borrow())
    }
}

/// What the start found.
enum Found {
    Missing,
    File(Box<Stored>),
    /// Not valid or not readable; the message for `LastError`.
    Bad(String),
}

/// Reads the file at start. Without a file the defaults apply and nothing is
/// written. A file that is not valid TOML, or that cannot be read, is kept
/// aside; the defaults apply and `LastError` is `settings`.
pub(crate) async fn load(daemon: &Daemon) {
    let store = &daemon.settings_store;
    let path = store.path.clone();
    let now = daemon.now();
    let found = tokio::task::spawn_blocking(move || read(&path, now))
        .await
        .unwrap_or_else(|e| Found::Bad(format!("cannot read settings.toml: {e}")));
    let mut stored = store.stored.lock().await;
    let failure = match found {
        Found::Missing => None,
        Found::File(read) => {
            log_warnings(&read.file);
            *stored = *read;
            None
        }
        Found::Bad(message) => {
            tracing::warn!("{message}");
            Some(message)
        }
    };
    publish(daemon, &stored.file.settings, failure).await;
}

fn read(path: &Path, now: i64) -> Found {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Found::Missing,
        Err(e) => {
            let what = format!("cannot be read ({e})");
            return Found::Bad(kept_aside_at_start(path, &what, now));
        }
    };
    match parse(&bytes) {
        Ok(file) => Found::File(Box::new(Stored {
            file,
            bytes: Some(bytes),
        })),
        Err(what) => Found::Bad(kept_aside_at_start(path, &what, now)),
    }
}

/// The settings in `bytes`, or what is wrong with them.
fn parse(bytes: &[u8]) -> Result<SettingsFile, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8 text".to_string())?;
    SettingsFile::parse(text).map_err(|e| {
        let first_line = e.0.lines().next().unwrap_or_default();
        format!("is not valid ({first_line})")
    })
}

/// Moves the file aside; the message for `LastError`.
fn kept_aside_at_start(path: &Path, what: &str, now: i64) -> String {
    match move_aside(path, now) {
        Ok(name) => {
            format!("settings.toml {what}: it was kept as {name}, and the defaults apply")
        }
        Err(e) => format!(
            "settings.toml {what}, and it could not be kept aside ({e}): the defaults apply"
        ),
    }
}

/// Where a copy may go: `settings.toml.bad`, then `settings.toml.bad.<now>`,
/// with `now` the Unix time, then the same with `.1`, `.2` and so on.
fn copy_names(path: &Path, now: i64) -> impl Iterator<Item = PathBuf> {
    let first = [BAD_FILE_NAME.to_string(), format!("{BAD_FILE_NAME}.{now}")];
    let path = path.to_path_buf();
    first
        .into_iter()
        .chain((1_u64..).map(move |n| format!("{BAD_FILE_NAME}.{now}.{n}")))
        .map(move |name| path.with_file_name(name))
}

/// The file name alone: messages and logs never carry the path.
fn name_of(path: &Path) -> String {
    path.file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

/// Moves the file to the first copy name that is free, never over an
/// earlier copy; the name.
fn move_aside(path: &Path, now: i64) -> io::Result<String> {
    move_aside_with(path, now, &|from, to| {
        renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE)
    })
}

/// [`move_aside`] with `rename`, a rename that never replaces its target.
/// A file system without it gets hard links instead.
fn move_aside_with(
    path: &Path,
    now: i64,
    rename: &dyn Fn(&Path, &Path) -> Result<(), Errno>,
) -> io::Result<String> {
    for copy in copy_names(path, now) {
        match rename(path, &copy) {
            Ok(()) => return Ok(name_of(&copy)),
            Err(e) if e == Errno::EXIST => {}
            Err(e) if [Errno::INVAL, Errno::NOSYS, Errno::OPNOTSUPP].contains(&e) => {
                return link_aside(path, now);
            }
            Err(e) => return Err(e.into()),
        }
    }
    unreachable!("the copy names never end")
}

/// A hard link under the first free copy name, then the file goes. Not
/// atomic: a version saved over the file in between would go too, so this
/// serves only file systems without `RENAME_NOREPLACE`.
fn link_aside(path: &Path, now: i64) -> io::Result<String> {
    for copy in copy_names(path, now) {
        // A link fails on an existing name, where a rename would replace it.
        match fs::hard_link(path, &copy) {
            Ok(()) => {
                if let Err(e) = fs::remove_file(path) {
                    let _ = fs::remove_file(&copy);
                    return Err(e);
                }
                return Ok(name_of(&copy));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    unreachable!("the copy names never end")
}

/// Writes `bytes` to the first copy name that is free, mode 0600, never over
/// an earlier copy; the name.
fn copy_aside(path: &Path, bytes: &[u8], now: i64) -> io::Result<String> {
    for copy in copy_names(path, now) {
        let created = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&copy);
        let mut file = match created {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        if let Err(e) = written {
            let _ = fs::remove_file(&copy);
            return Err(e);
        }
        return Ok(name_of(&copy));
    }
    unreachable!("the copy names never end")
}

/// Shows `settings`: the API client's alternative route, the watchers and
/// the `Settings` property, with `LastError` `settings` and `failure` if
/// given.
async fn publish(daemon: &Daemon, settings: &Settings, failure: Option<String>) {
    let settings = Arc::new(settings.clone());
    daemon
        .api
        .set_alternative_routing(settings.alternative_routing);
    daemon
        .settings_store
        .current
        .send_replace(Arc::clone(&settings));
    daemon.settings_store.protection.send_if_modified(|shown| {
        // Always the saved settings; a reader is woken only for the keys
        // that apply at once.
        let differs = protection_differs(shown, &settings);
        *shown = Arc::clone(&settings);
        if differs {
            daemon
                .settings_store
                .protection_changes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        differs
    });
    daemon
        .state
        .update(|state| {
            state.pending_settings =
                crate::connection::pending_settings(daemon, &state.settings, &settings);
            state.settings = settings;
            if let Some(message) = failure {
                state.last_error = (last_error::SETTINGS.to_string(), message);
            }
        })
        .await;
}

/// What an edit of the file gives back.
pub(crate) struct Edit<T> {
    pub value: T,
    /// The edit drops something read from the file: a copy of the file is
    /// kept aside first.
    pub keep_old: bool,
    /// The edit saves or deletes a profile: `ProfilesChanged` follows.
    pub profiles_changed: bool,
}

/// Runs `edit` on a copy of the file, writes the copy, then shows it. An
/// error of `edit` or of the write changes nothing in the file, but a hand
/// edit may be taken in or kept aside on the way: see [`write_change`]. Runs
/// in a task of its own, so that a dropped caller never leaves a change half
/// done.
///
/// `edit` may run twice: on the version changed by hand, then, if that
/// version cannot be taken in, on the daemon's.
pub(crate) async fn change<T, F>(daemon: Arc<Daemon>, edit: F) -> Result<T, DaemonError>
where
    T: Send + 'static,
    F: Fn(&mut SettingsFile) -> Result<Edit<T>, DaemonError> + Send + 'static,
{
    let work = async move {
        let store = &daemon.settings_store;
        let mut stored = store.stored.lock().await;
        let held = stored.clone();
        let path = store.path.clone();
        let now = daemon.now();
        let outcome = tokio::task::spawn_blocking(move || write_change(&path, &held, &edit, now))
            .await
            .unwrap_or_else(|e| {
                Outcome::refused(DaemonError::Internal(format!(
                    "the settings task failed: {e}"
                )))
            });
        let Outcome {
            result,
            stored: next,
            failure,
        } = outcome;
        match next {
            Some(next) => {
                let profiles_changed = result.as_ref().is_ok_and(|edit| edit.profiles_changed)
                    || next.file.settings.profiles != stored.file.settings.profiles;
                *stored = next;
                publish(&daemon, &stored.file.settings, failure).await;
                if profiles_changed {
                    daemon.state.profiles_changed().await;
                }
            }
            None => {
                if let Some(message) = failure {
                    daemon
                        .state
                        .update(|state| {
                            state.last_error = (last_error::SETTINGS.to_string(), message);
                        })
                        .await;
                }
            }
        }
        result.map(|edit| edit.value)
    };
    tokio::spawn(work).await.unwrap_or_else(|e| {
        Err(DaemonError::Internal(format!(
            "the settings task failed: {e}"
        )))
    })
}

/// What the blocking part of a change did.
struct Outcome<T> {
    /// The change written, or why it was not.
    result: Result<Edit<T>, DaemonError>,
    /// The file the daemon holds from now on, when that changed: the one
    /// written, or a hand edit taken in.
    stored: Option<Stored>,
    /// The `LastError` message: a hand edit kept aside, maybe followed by a
    /// write that failed.
    failure: Option<String>,
}

impl<T> Outcome<T> {
    /// Nothing changed.
    fn refused(error: DaemonError) -> Self {
        Outcome {
            result: Err(error),
            stored: None,
            failure: None,
        }
    }
}

/// The version a change starts from: the file before the change, the file
/// after it, the edit, and what is wrong with a hand edit that is kept
/// aside instead of taken in.
type Start<T> = (SettingsFile, SettingsFile, Edit<T>, Option<String>);

/// The blocking part of [`change`]. Reads the file again, and applies `edit`
/// to the version found there when someone changed it by hand, else to
/// `held`; then writes the result.
///
/// A hand edit that cannot be taken in is kept aside, and `edit` goes on top
/// of `held`: a file that is not valid, or one whose `profiles` value is not
/// accepted when `edit` would replace that value or fails on it but not on
/// `held`. A valid hand edit on which `edit` fails is taken in as it is, and
/// the error returned, so that the clients see the file as it is. `now`
/// names a copy kept aside.
fn write_change<T>(
    path: &Path,
    held: &Stored,
    edit: &dyn Fn(&mut SettingsFile) -> Result<Edit<T>, DaemonError>,
    now: i64,
) -> Outcome<T> {
    let on_held = |cannot_take_in: Option<String>| -> Result<Start<T>, DaemonError> {
        let mut next = held.file.clone();
        let applied = edit(&mut next)?;
        Ok((held.file.clone(), next, applied, cannot_take_in))
    };
    let on_disk = match fs::read(path) {
        Ok(bytes) => Some(Ok(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => Some(Err(format!("cannot be read ({e})"))),
    };
    let start = match on_disk {
        None => on_held(None),
        Some(Ok(bytes)) if held.bytes.as_deref() == Some(bytes.as_slice()) => on_held(None),
        Some(Err(what)) => on_held(Some(what)),
        Some(Ok(bytes)) => match parse(&bytes) {
            Err(what) => on_held(Some(what)),
            Ok(by_hand) => {
                let not_accepted = by_hand.profiles_not_accepted();
                let mut next = by_hand.clone();
                match edit(&mut next) {
                    Ok(applied) if !not_accepted || next.profiles_not_accepted() => {
                        log_warnings(&by_hand);
                        tracing::info!(
                            "settings.toml was changed by hand: the change goes on top of \
                             that version"
                        );
                        Ok((by_hand, next, applied, None))
                    }
                    // The change would replace the profiles written by hand.
                    Ok(_) => on_held(Some(PROFILES_NOT_ACCEPTED.to_string())),
                    // The error may come from the profiles written by hand.
                    Err(e) if not_accepted => {
                        on_held(Some(PROFILES_NOT_ACCEPTED.to_string())).map_err(|_| e)
                    }
                    Err(e) => {
                        log_warnings(&by_hand);
                        tracing::info!(
                            "settings.toml was changed by hand, and the change does not fit \
                             that version: the daemon takes it in as it is"
                        );
                        return Outcome {
                            result: Err(e),
                            stored: Some(Stored {
                                file: by_hand,
                                bytes: Some(bytes),
                            }),
                            failure: None,
                        };
                    }
                }
            }
        },
    };
    let (base, next, applied, cannot_take_in) = match start {
        Ok(start) => start,
        Err(e) => return Outcome::refused(e),
    };
    // Only once the change is known to be valid.
    let kept_aside = match cannot_take_in {
        None => None,
        Some(what) => match move_aside(path, now) {
            Ok(name) => Some((what, name)),
            Err(e) => return Outcome::refused(write_failure(&e)),
        },
    };
    let text = next.to_toml();
    let old = applied.keep_old.then(|| base.to_toml());
    let written = write(path, old, &text, now);
    let failure = kept_aside.map(|(what, name)| {
        let message = match &written {
            Ok(()) => format!(
                "settings.toml was changed by hand and {what}: it was kept as {name}, and the \
                 change went on top of the last valid settings"
            ),
            Err(e) => format!(
                "settings.toml was changed by hand and {what}: it was kept as {name}, but the \
                 change could not be written ({e}), so settings.toml may be missing until the \
                 next change that is written"
            ),
        };
        tracing::warn!("{message}");
        message
    });
    match written {
        Ok(()) => Outcome {
            result: Ok(applied),
            stored: Some(Stored {
                file: next,
                bytes: Some(text.into_bytes()),
            }),
            failure,
        },
        Err(e) => Outcome {
            result: Err(write_failure(&e)),
            stored: None,
            failure,
        },
    }
}

/// Logs what a hand edit taken in drops or replaces.
fn log_warnings(by_hand: &SettingsFile) {
    for warning in &by_hand.warnings {
        tracing::warn!("settings.toml: {warning}");
    }
}

fn write_failure(e: &io::Error) -> DaemonError {
    tracing::warn!("cannot write settings.toml: {e}");
    DaemonError::Internal(format!("cannot save the settings: {e}"))
}

/// Writes `text` as the file, in a 0700 folder. With `old`, first keeps a
/// copy of the file aside, or of `old`, the version the change started from,
/// when the file is gone.
fn write(path: &Path, old: Option<String>, text: &str, now: i64) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    if fs::metadata(dir)?.permissions().mode() & 0o777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    if let Some(old) = old {
        let kept = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => old.into_bytes(),
            Err(e) => return Err(e),
        };
        let name = copy_aside(path, &kept, now)?;
        tracing::warn!(
            "the change drops profile data read from settings.toml: a copy is in {name}"
        );
    }
    write_atomically(path, text.as_bytes())
}

/// `SetSettings`: the keys that apply only from the next connection, while
/// a connection is in progress or up.
pub(crate) async fn set_settings(
    daemon: Arc<Daemon>,
    changes: HashMap<String, OwnedVariant>,
) -> Result<Vec<String>, DaemonError> {
    if changes.is_empty() {
        return Ok(Vec::new());
    }
    edit_settings(daemon, move |settings| {
        apply(settings, &changes).map_err(DaemonError::InvalidArguments)
    })
    .await
}

/// `ResetSettings`: every key back to its default, as a
/// `SetSettings` with every key; the profiles stay.
pub(crate) async fn reset_settings(daemon: Arc<Daemon>) -> Result<Vec<String>, DaemonError> {
    edit_settings(daemon, |settings| Ok(reset(settings))).await
}

/// Every key of `settings` back to its default, the profiles kept: the keys
/// whose value changed, in the order of their names.
fn reset(settings: &mut Settings) -> Vec<&'static str> {
    let defaults = Settings {
        profiles: settings.profiles.take(),
        ..Settings::default()
    };
    let before = crate::state::settings_dict(settings);
    let after = crate::state::settings_dict(&defaults);
    let mut changed: Vec<&'static str> = after
        .iter()
        .filter(|(key, value)| before.get(*key) != Some(value))
        .map(|(key, _)| *key)
        .collect();
    changed.sort_unstable();
    *settings = defaults;
    changed
}

/// Runs `edit` on the settings as `SetSettings` does: written before the
/// reply, the protection in `velia-helper` before it too (at most 1 s), and
/// the keys of the next connection as `pending`. `edit` gives the keys
/// whose value changed, in the order of their names.
async fn edit_settings<F>(daemon: Arc<Daemon>, edit: F) -> Result<Vec<String>, DaemonError>
where
    F: Fn(&mut Settings) -> Result<Vec<&'static str>, DaemonError> + Send + 'static,
{
    // A refusal of `velia-helper` for this change comes after this count.
    let refusals = crate::protection::refusals(&daemon);
    let before = Arc::clone(&daemon.settings().borrow());
    let changed = change(Arc::clone(&daemon), move |file| {
        let changed = edit(&mut file.settings)?;
        Ok(Edit {
            value: changed,
            keep_old: false,
            profiles_changed: false,
        })
    })
    .await?;
    // A key that applies at once is in `velia-helper` before the answer: a
    // program started right after the call (an app just excluded) already
    // finds it.
    let after = Arc::clone(&daemon.settings().borrow());
    if protection_differs(&before, &after) {
        let change = daemon.settings_store.protection_changes();
        if !crate::protection::followed(&daemon, change).await {
            tracing::warn!(
                keys = ?changed,
                "velia-helper did not have the change within 1 s: the answer comes before it"
            );
        }
    }
    warn_blocked_api(&daemon, &changed, refusals).await;
    let tunnel = matches!(
        daemon.state.snapshot().connection_state,
        connection_state::CONNECTING | connection_state::CONNECTED | connection_state::RECONNECTING
    );
    if !tunnel {
        return Ok(Vec::new());
    }
    Ok(changed
        .into_iter()
        .filter(|key| NEXT_CONNECTION_KEYS.contains(key))
        .map(str::to_owned)
        .collect())
}

/// The warning `SetSettings` leaves in `LastError` when it leaves the kill
/// switch on with alternative routing off. The call itself worked.
pub(crate) const KILL_SWITCH_NEEDS_ALTERNATIVE_ROUTING: &str = "the kill switch is on and \
     AlternativeRouting is off: while the kill switch blocks, Velia reaches the API only \
     through alternative routing, so logins and new VPN certificates fail until \
     AlternativeRouting is turned on";

/// After a change of `KillSwitch` or `AlternativeRouting`: the warning, if
/// the kill switch is now on with alternative routing off. A refusal of
/// `velia-helper` for the same change wins, whichever comes first:
/// the warning never replaces one shown after `refusals` (the count when
/// the change began), and the protection writes over the warning. A
/// `helper` error of an earlier operation does not hide it.
async fn warn_blocked_api(daemon: &Daemon, changed: &[&str], refusals: u64) {
    let touched = changed
        .iter()
        .any(|key| *key == keys::KILL_SWITCH || *key == keys::ALTERNATIVE_ROUTING);
    let settings = Arc::clone(&daemon.settings().borrow());
    if touched && settings.kill_switch != KillSwitchMode::Off && !settings.alternative_routing {
        tracing::warn!("{KILL_SWITCH_NEEDS_ALTERNATIVE_ROUTING}");
        daemon
            .state
            .update(|state| {
                let code = state.last_error.0.as_str();
                let refused = (code == last_error::HELPER || code == last_error::NOT_AUTHORIZED)
                    && crate::protection::refusals(daemon) > refusals;
                if !refused {
                    state.last_error = (
                        last_error::SETTINGS.to_string(),
                        KILL_SWITCH_NEEDS_ALTERNATIVE_ROUTING.to_string(),
                    );
                }
            })
            .await;
    }
}

/// Whether a key that applies at once differs: `KillSwitch`,
/// `AllowLan`, `SplitTunneling` and the four split lists. The one
/// definition of these keys: `state::settings_differ` uses it too. Every
/// field is named, so that a new one needs a decision here.
pub(crate) fn protection_differs(before: &Settings, after: &Settings) -> bool {
    let Settings {
        // Apply from the next connection, or through the agent.
        protocol: _,
        netshield: _,
        vpn_accelerator: _,
        moderate_nat: _,
        port_forwarding: _,
        ipv6: _,
        custom_dns: _,
        alternative_routing: _,
        excluded_locations: _,
        profiles: _,
        // No policy of velia-helper depends on them.
        default_connection: _,
        auto_connect: _,
        open_window_at_login: _,
        notifications: _,
        port_notifications: _,
        open_wifi_warning: _,
        connect_on_untrusted_wifi: _,
        trusted_networks: _,
        // Apply at once.
        kill_switch,
        allow_lan,
        split_tunneling,
        split_exclude_apps,
        split_exclude_ips,
        split_include_apps,
        split_include_ips,
    } = after;
    before.kill_switch != *kill_switch
        || before.allow_lan != *allow_lan
        || before.split_tunneling != *split_tunneling
        || before.split_exclude_apps != *split_exclude_apps
        || before.split_exclude_ips != *split_exclude_ips
        || before.split_include_apps != *split_include_apps
        || before.split_include_ips != *split_include_ips
}

/// Applies `changes` to `settings`: the keys whose value changed, in the
/// order of their names. A key or a value the contract does not allow is an
/// error, and the caller drops `settings`.
fn apply(
    settings: &mut Settings,
    changes: &HashMap<String, OwnedVariant>,
) -> Result<Vec<&'static str>, String> {
    let mut entries: Vec<_> = changes.iter().collect();
    entries.sort_unstable_by_key(|(key, _)| key.as_str());
    let mut changed = Vec::new();
    for (key, value) in entries {
        let (key, differs) = match key.as_str() {
            keys::PROTOCOL => (
                keys::PROTOCOL,
                set(&mut settings.protocol, protocol(value)?),
            ),
            keys::NET_SHIELD => (
                keys::NET_SHIELD,
                set(&mut settings.netshield, netshield(value)?),
            ),
            keys::VPN_ACCELERATOR => (
                keys::VPN_ACCELERATOR,
                set(
                    &mut settings.vpn_accelerator,
                    flag(keys::VPN_ACCELERATOR, value)?,
                ),
            ),
            keys::MODERATE_NAT => (
                keys::MODERATE_NAT,
                set(&mut settings.moderate_nat, flag(keys::MODERATE_NAT, value)?),
            ),
            keys::PORT_FORWARDING => (
                keys::PORT_FORWARDING,
                set(
                    &mut settings.port_forwarding,
                    flag(keys::PORT_FORWARDING, value)?,
                ),
            ),
            keys::IPV6 => (
                keys::IPV6,
                set(&mut settings.ipv6, flag(keys::IPV6, value)?),
            ),
            keys::CUSTOM_DNS => (
                keys::CUSTOM_DNS,
                set(&mut settings.custom_dns, custom_dns(value)?),
            ),
            keys::ALTERNATIVE_ROUTING => (
                keys::ALTERNATIVE_ROUTING,
                set(
                    &mut settings.alternative_routing,
                    flag(keys::ALTERNATIVE_ROUTING, value)?,
                ),
            ),
            keys::EXCLUDED_LOCATIONS => (
                keys::EXCLUDED_LOCATIONS,
                set(&mut settings.excluded_locations, excluded_locations(value)?),
            ),
            keys::KILL_SWITCH => (
                keys::KILL_SWITCH,
                set(&mut settings.kill_switch, kill_switch(value)?),
            ),
            keys::ALLOW_LAN => (
                keys::ALLOW_LAN,
                set(&mut settings.allow_lan, flag(keys::ALLOW_LAN, value)?),
            ),
            keys::SPLIT_TUNNELING => (
                keys::SPLIT_TUNNELING,
                set(&mut settings.split_tunneling, split_mode(value)?),
            ),
            keys::SPLIT_EXCLUDE_APPS => (
                keys::SPLIT_EXCLUDE_APPS,
                set(
                    &mut settings.split_exclude_apps,
                    split_apps(keys::SPLIT_EXCLUDE_APPS, value)?,
                ),
            ),
            keys::SPLIT_EXCLUDE_IPS => (
                keys::SPLIT_EXCLUDE_IPS,
                set(
                    &mut settings.split_exclude_ips,
                    split_list(keys::SPLIT_EXCLUDE_IPS, value, NETWORK, parse_split_ip)?,
                ),
            ),
            keys::SPLIT_INCLUDE_APPS => (
                keys::SPLIT_INCLUDE_APPS,
                set(
                    &mut settings.split_include_apps,
                    split_apps(keys::SPLIT_INCLUDE_APPS, value)?,
                ),
            ),
            keys::SPLIT_INCLUDE_IPS => (
                keys::SPLIT_INCLUDE_IPS,
                set(
                    &mut settings.split_include_ips,
                    split_list(keys::SPLIT_INCLUDE_IPS, value, NETWORK, parse_split_ip)?,
                ),
            ),
            keys::DEFAULT_CONNECTION => (
                keys::DEFAULT_CONNECTION,
                set(&mut settings.default_connection, default_connection(value)?),
            ),
            keys::AUTO_CONNECT => (
                keys::AUTO_CONNECT,
                set(&mut settings.auto_connect, flag(keys::AUTO_CONNECT, value)?),
            ),
            keys::OPEN_WINDOW_AT_LOGIN => (
                keys::OPEN_WINDOW_AT_LOGIN,
                set(
                    &mut settings.open_window_at_login,
                    flag(keys::OPEN_WINDOW_AT_LOGIN, value)?,
                ),
            ),
            keys::NOTIFICATIONS => (
                keys::NOTIFICATIONS,
                set(
                    &mut settings.notifications,
                    flag(keys::NOTIFICATIONS, value)?,
                ),
            ),
            keys::PORT_NOTIFICATIONS => (
                keys::PORT_NOTIFICATIONS,
                set(
                    &mut settings.port_notifications,
                    flag(keys::PORT_NOTIFICATIONS, value)?,
                ),
            ),
            keys::OPEN_WIFI_WARNING => (
                keys::OPEN_WIFI_WARNING,
                set(
                    &mut settings.open_wifi_warning,
                    flag(keys::OPEN_WIFI_WARNING, value)?,
                ),
            ),
            keys::CONNECT_ON_UNTRUSTED_WIFI => (
                keys::CONNECT_ON_UNTRUSTED_WIFI,
                set(
                    &mut settings.connect_on_untrusted_wifi,
                    flag(keys::CONNECT_ON_UNTRUSTED_WIFI, value)?,
                ),
            ),
            keys::TRUSTED_NETWORKS => (
                keys::TRUSTED_NETWORKS,
                set(&mut settings.trusted_networks, trusted_networks(value)?),
            ),
            other => {
                return Err(format!(
                    "unknown key {other}: the keys are those of the Settings property"
                ));
            }
        };
        if differs {
            changed.push(key);
        }
    }
    Ok(changed)
}

/// Sets `field`; whether its value changed.
fn set<T: PartialEq>(field: &mut T, value: T) -> bool {
    let differs = *field != value;
    *field = value;
    differs
}

fn custom_dns(value: &OwnedVariant) -> Result<Vec<std::net::IpAddr>, String> {
    let items = strings(keys::CUSTOM_DNS, value)?;
    if items.len() > MAX_CUSTOM_DNS {
        return Err(format!(
            "CustomDns holds at most {MAX_CUSTOM_DNS} addresses"
        ));
    }
    items
        .iter()
        .map(|item| {
            item.parse()
                .map_err(|_| format!("CustomDns: {item:?} is not an IP address"))
        })
        .collect()
}

fn excluded_locations(
    value: &OwnedVariant,
) -> Result<Vec<velia_core::settings::ExcludedLocation>, String> {
    let items = strings(keys::EXCLUDED_LOCATIONS, value)?;
    if items.len() > MAX_EXCLUDED_LOCATIONS {
        return Err(format!(
            "ExcludedLocations holds at most {MAX_EXCLUDED_LOCATIONS} places"
        ));
    }
    items
        .iter()
        .map(|item| {
            item.parse().map_err(|_| {
                format!(
                    "ExcludedLocations: {item:?} is not a country (CH) or country/city (US/Miami)"
                )
            })
        })
        .collect()
}

/// A split tunneling list: at most [`MAX_SPLIT_ENTRIES`] entries, each one
/// read by `parse`, repeats dropped, in order. The error names the key and
/// the position, never the entry: the lists say which apps and sites the
/// user has.
fn split_list<T: PartialEq>(
    key: &str,
    value: &OwnedVariant,
    what: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<Vec<T>, String> {
    let items = strings(key, value)?;
    if items.len() > MAX_SPLIT_ENTRIES {
        return Err(format!("{key} holds at most {MAX_SPLIT_ENTRIES} entries"));
    }
    let mut list = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let entry = parse(item).ok_or_else(|| format!("{key}: entry {} is not {what}", i + 1))?;
        if !list.contains(&entry) {
            list.push(entry);
        }
    }
    Ok(list)
}

/// `DefaultConnection`: `{}`, `{Random: true}`, `{Last: true}`
/// or a target by the rules of `Connect`, without `Protocol`, `Switch` and
/// `Default`; `Profile` alone. Kept in the canonical form of the recents.
fn default_connection(value: &OwnedVariant) -> Result<DefaultConnection, String> {
    const KEY: &str = keys::DEFAULT_CONNECTION;
    let dict = HashMap::<String, OwnedVariant>::try_from(typed(KEY, value, "a{sv}")?.clone())
        .map_err(|e| format!("{KEY}: {e}"))?;
    if dict.is_empty() {
        return Ok(DefaultConnection::Fastest);
    }
    if let Some(last) = dict.get(keys::LAST) {
        if dict.len() != 1 || !flag(keys::LAST, last)? {
            return Err(format!("{KEY}: Last goes alone, and true"));
        }
        return Ok(DefaultConnection::Last);
    }
    for refused in [keys::PROTOCOL, keys::SWITCH, keys::DEFAULT] {
        if dict.contains_key(refused) {
            return Err(format!(
                "{KEY}: {refused} is not a key of the default connection"
            ));
        }
    }
    let target = |dict: &HashMap<String, OwnedVariant>| -> BTreeMap<String, TargetValue> {
        dict.iter()
            .filter_map(|(key, value)| {
                let value = match String::try_from(value.clone()) {
                    Ok(text) => TargetValue::Text(text),
                    Err(_) => TargetValue::Flag(bool::try_from(value.clone()).ok()?),
                };
                Some((key.clone(), value))
            })
            .collect()
    };
    if let Some(profile) = dict.get(keys::PROFILE) {
        if dict.len() != 1 {
            return Err(format!("{KEY}: Profile goes alone"));
        }
        string(keys::PROFILE, profile)?;
        return Ok(DefaultConnection::Target(target(&dict)));
    }
    let query = crate::profiles::server_query(&dict).map_err(|why| format!("{KEY}: {why}"))?;
    Ok(match query.location {
        Location::Fastest if query.feature.is_none() && query.state.is_none() => {
            DefaultConnection::Fastest
        }
        Location::Random if query.feature.is_none() => DefaultConnection::Random,
        _ => {
            let mut target = target(&dict);
            // `Random: false` says nothing.
            target.retain(|_, value| *value != TargetValue::Flag(false));
            DefaultConnection::Target(canonical(&target))
        }
    })
}

/// `TrustedNetworks`: at most [`MAX_TRUSTED_NETWORKS`] names of 1
/// to 32 bytes without control characters, repeats dropped, in order. The
/// error names the position, never the name.
fn trusted_networks(value: &OwnedVariant) -> Result<Vec<TrustedNetwork>, String> {
    const KEY: &str = keys::TRUSTED_NETWORKS;
    let items = strings(KEY, value)?;
    if items.len() > MAX_TRUSTED_NETWORKS {
        return Err(format!(
            "{KEY} holds at most {MAX_TRUSTED_NETWORKS} networks"
        ));
    }
    let mut list: Vec<TrustedNetwork> = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let network = parse_trusted_network(item).ok_or_else(|| {
            format!(
                "{KEY}: entry {} is not 1 to {MAX_SSID_BYTES} bytes without control characters",
                i + 1
            )
        })?;
        if !list.contains(&network) {
            list.push(network);
        }
    }
    Ok(list)
}

fn split_apps(key: &str, value: &OwnedVariant) -> Result<Vec<AppId>, String> {
    split_list(key, value, "a desktop id such as org.kde.konsole", |item| {
        item.parse().ok()
    })
}

#[cfg(test)]
mod tests {
    use zbus::Variant;

    use super::*;

    fn changes(pairs: Vec<(&str, Variant<'static>)>) -> HashMap<String, OwnedVariant> {
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), OwnedVariant::try_from(v).unwrap()))
            .collect()
    }

    /// Every file of `dir`, by name, with its text.
    fn files(dir: &Path) -> Vec<(String, String)> {
        let mut files: Vec<(String, String)> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let text = fs::read_to_string(entry.path()).unwrap();
                (entry.file_name().into_string().unwrap(), text)
            })
            .collect();
        files.sort();
        files
    }

    #[test]
    fn move_aside_never_replaces_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        fs::write(dir.path().join(BAD_FILE_NAME), "first").unwrap();
        fs::write(&path, "second").unwrap();

        let name = move_aside(&path, 1_800_000_000).unwrap();

        assert!(name.starts_with("settings.toml.bad."), "{name}");
        let files = files(dir.path());
        assert_eq!(files.len(), 2, "{files:?}");
        assert_eq!(files[0], (BAD_FILE_NAME.to_string(), "first".to_string()));
        assert_eq!(files[1], (name, "second".to_string()));
    }

    #[test]
    fn move_aside_falls_back_to_links_without_noreplace() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        fs::write(dir.path().join(BAD_FILE_NAME), "first").unwrap();
        fs::write(&path, "second").unwrap();
        let unsupported = |_: &Path, _: &Path| Err(Errno::INVAL);

        let name = move_aside_with(&path, 1_800_000_000, &unsupported).unwrap();

        let files = files(dir.path());
        assert_eq!(files.len(), 2, "{files:?}");
        assert_eq!(files[0], (BAD_FILE_NAME.to_string(), "first".to_string()));
        assert_eq!(files[1], (name, "second".to_string()));

        // Any other failure of the rename is an error, and moves nothing.
        fs::write(&path, "third").unwrap();
        let denied = |_: &Path, _: &Path| Err(Errno::ACCESS);
        assert!(move_aside_with(&path, 1_800_000_000, &denied).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "third");
    }

    #[test]
    fn apply_reports_the_changed_keys_in_order() {
        let mut settings = Settings::default();
        let changed = apply(
            &mut settings,
            &changes(vec![
                (keys::PROTOCOL, Variant::from("smart")),
                (keys::IPV6, Variant::from(false)),
                (
                    keys::CUSTOM_DNS,
                    Variant::from(vec!["9.9.9.9", "2620:fe::fe"]),
                ),
                (
                    keys::EXCLUDED_LOCATIONS,
                    Variant::from(vec!["ch", "US/Miami"]),
                ),
            ]),
        )
        .unwrap();
        assert_eq!(
            changed,
            [keys::CUSTOM_DNS, keys::EXCLUDED_LOCATIONS, keys::IPV6]
        );
        assert!(!settings.ipv6);
        assert_eq!(settings.custom_dns.len(), 2);
        assert_eq!(settings.excluded_locations[0].to_string(), "CH");
        assert_eq!(settings.excluded_locations[1].to_string(), "US/Miami");
    }

    #[test]
    fn apply_refuses_wrong_values() {
        for (key, value) in [
            (keys::NET_SHIELD, Variant::from(3_u32)),
            (keys::NET_SHIELD, Variant::from(u32::MAX)),
            (keys::NET_SHIELD, Variant::from(1_i32)),
            (keys::PROTOCOL, Variant::from("openvpn")),
            (keys::PROTOCOL, Variant::from(1_u32)),
            (keys::IPV6, Variant::from("true")),
            (keys::CUSTOM_DNS, Variant::from(Vec::<u32>::new())),
            (keys::CUSTOM_DNS, Variant::from(vec!["1.1.1.1", "x"])),
            (keys::EXCLUDED_LOCATIONS, Variant::from(vec!["/Miami"])),
            ("Bogus", Variant::from(true)),
        ] {
            let shown = format!("{key} {value:?}");
            let mut settings = Settings::default();
            assert!(
                apply(&mut settings, &changes(vec![(key, value)])).is_err(),
                "{shown}"
            );
        }
    }

    /// The text of the logs that `work` writes on this thread.
    fn logs_of(work: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, work);
        let text = buffer.0.lock().unwrap().clone();
        String::from_utf8(text).unwrap()
    }

    #[test]
    fn a_hand_edit_taken_in_after_a_refused_change_logs_its_warnings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let held_text = "netshield = 1\n";
        let held = Stored {
            file: parse(held_text.as_bytes()).unwrap(),
            bytes: Some(held_text.as_bytes().to_vec()),
        };
        // By hand: a valid file with a value that is not.
        fs::write(&path, "ipv6 = false\nnetshield = 7\n").unwrap();
        let by_hand = parse(&fs::read(&path).unwrap()).unwrap();
        assert!(!by_hand.warnings.is_empty());
        let refuse = |_: &mut SettingsFile| -> Result<Edit<()>, DaemonError> {
            Err(DaemonError::InvalidArguments("refused".into()))
        };

        let mut outcome = None;
        let logs = logs_of(|| outcome = Some(write_change(&path, &held, &refuse, 0)));

        let outcome = outcome.unwrap();
        assert!(outcome.result.is_err());
        assert!(outcome.stored.is_some(), "the hand edit is taken in");
        for warning in &by_hand.warnings {
            assert!(
                logs.contains(&format!("settings.toml: {warning}")),
                "{logs}"
            );
        }
    }
}
