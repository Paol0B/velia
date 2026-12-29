//! "Connect and go": what a profile opens once its
//! connection is `connected`. A website opens with `xdg-open <url>`, only
//! `http` and `https`. An application opens with `gio launch` and its
//! desktop file, found in the XDG data folders: `xdg-open` opens files and
//! addresses, not applications.
//!
//! The daemon never runs the opener itself: a child would keep the limits of
//! `velia-daemon.service` (`NoNewPrivileges`, `MemoryDenyWriteExecute`, the
//! system call filter, `UMask=0077`), which break JIT engines, setuid helpers
//! and 32-bit programs, and would live in the daemon's cgroup, so that a
//! restart of the daemon would stop it. The user service manager starts it
//! instead, as a transient service of its own (`StartTransientUnit` on the
//! session bus), named after the systemd convention for desktop applications,
//! `app-velia-<application>@<random>.service` in `app.slice`. The service gets
//! the manager's environment, where the graphical session puts `DISPLAY`,
//! `WAYLAND_DISPLAY` and `XDG_*`, never the daemon's. Its arguments go in an
//! `ExecStartEx` array with the `no-env-expand` flag, without a shell and
//! without systemd's `$` expansion, so that they reach the program byte for
//! byte, with stdin, stdout and stderr closed.
//! `ExitType=cgroup` keeps the application that the opener started alive
//! after the opener ends; `CollectMode=inactive-or-failed` removes the unit
//! once everything in it has ended.
//!
//! A website goes to the desktop portal first (`org.freedesktop.portal.OpenURI`
//! on the session bus), which opens it in the user's browser as the user's
//! own desktop does, and which sandboxes nothing of the daemon's. Without a
//! portal, or after an error or no answer within 5 s, `xdg-open` opens it as
//! above.
//!
//! A failure goes to the log; the tunnel stays.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use velia_core::profiles::{ConnectAndGo, valid_desktop_id, valid_url};
use zbus::fdo::PropertiesProxy;
use zbus::{OwnedObjectPath, Variant};

use crate::{BoxFuture, Daemon};

/// The data folders when `XDG_DATA_DIRS` names none (XDG Base Directory).
const DEFAULT_DATA_DIRS: [&str; 2] = ["/usr/local/share", "/usr/share"];

/// How long the opener may run before it counts as opened. `gio launch` and
/// `xdg-open` end within a second once the application started; an opener
/// that is the browser itself runs until the browser is closed.
const OPENER_WAIT: Duration = Duration::from_secs(15);

/// The longest wait for the portal to take a website.
const PORTAL_WAIT: Duration = Duration::from_secs(5);

/// The exit status of a service whose program could not be run (systemd's
/// `EXIT_EXEC`).
const EXIT_EXEC: i32 = 203;

/// `ExecMainCode` values: how the main process ended (`CLD_*`).
const CLD_EXITED: i32 = 1;

const SYSTEMD: &str = "org.freedesktop.systemd1";
const SERVICE_INTERFACE: &str = "org.freedesktop.systemd1.Service";
const UNIT_INTERFACE: &str = "org.freedesktop.systemd1.Unit";

/// The longest unit name systemd accepts.
const MAX_UNIT_NAME: usize = 255;

/// Opens what a profile asks for.
pub trait Launcher: Send + Sync {
    fn open<'a>(&'a self, target: &'a ConnectAndGo) -> BoxFuture<'a, Result<(), String>>;
}

/// Opens nothing: the daemon has no session bus to reach the user service
/// manager.
pub struct NoLauncher;

impl Launcher for NoLauncher {
    fn open<'a>(&'a self, _target: &'a ConnectAndGo) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("no user service manager to start it".into()) })
    }
}

#[zbus::proxy(
    interface = "org.freedesktop.systemd1.Manager",
    default_service = "org.freedesktop.systemd1",
    default_path = "/org/freedesktop/systemd1"
)]
trait SystemdManager {
    fn start_transient_unit(
        &self,
        name: &str,
        mode: &str,
        properties: &[(&str, Variant<'_>)],
        aux: &[(&str, &[(&str, Variant<'_>)])],
    ) -> zbus::Result<OwnedObjectPath>;

    fn subscribe(&self) -> zbus::Result<()>;

    fn unsubscribe(&self) -> zbus::Result<()>;

    #[zbus(property)]
    fn environment(&self) -> zbus::Result<Vec<String>>;
}

/// The desktop portal's `OpenURI`.
#[zbus::proxy(
    interface = "org.freedesktop.portal.OpenURI",
    default_service = "org.freedesktop.portal.Desktop",
    default_path = "/org/freedesktop/portal/desktop"
)]
trait OpenUri {
    #[zbus(name = "OpenURI")]
    fn open_uri(
        &self,
        parent_window: &str,
        uri: &str,
        options: HashMap<&str, Variant<'_>>,
    ) -> zbus::Result<OwnedObjectPath>;
}

/// Opens with the programs of the desktop, `xdg-open` and `gio`, each in a
/// transient service of the user service manager.
pub struct SystemLauncher {
    conn: zbus::Connection,
    /// How many openers are being watched: the manager sends unit signals
    /// only to subscribed clients, and a client subscribes once.
    watchers: tokio::sync::Mutex<usize>,
    /// [`OPENER_WAIT`], shorter in tests.
    wait: Duration,
    /// [`PORTAL_WAIT`], shorter in tests.
    portal_wait: Duration,
}

impl SystemLauncher {
    /// Reaches the user service manager on `conn`, the session bus.
    pub fn new(conn: zbus::Connection) -> Self {
        Self {
            conn,
            watchers: tokio::sync::Mutex::new(0),
            wait: OPENER_WAIT,
            portal_wait: PORTAL_WAIT,
        }
    }

    /// Hands `url`, already checked, to the portal, which answers once it
    /// has the address; whether the browser opened it, only the user sees.
    async fn through_the_portal(&self, url: &str) -> Result<(), String> {
        let call = async {
            let portal = OpenUriProxy::builder(&self.conn)
                .cache_properties(zbus::proxy::CacheProperties::No)
                .build()
                .await?;
            portal.open_uri("", url, HashMap::new()).await
        };
        match tokio::time::timeout(self.portal_wait, call).await {
            Ok(Ok(_request)) => Ok(()),
            Ok(Err(e)) => Err(format!("the portal did not open it: {e}")),
            Err(_) => Err("the portal did not answer".to_string()),
        }
    }

    async fn manager(&self) -> Result<SystemdManagerProxy<'_>, String> {
        SystemdManagerProxy::builder(&self.conn)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(|e| format!("cannot reach the user service manager: {e}"))
    }

    /// The opener's program, its arguments and the application it names.
    async fn opener(
        &self,
        target: &ConnectAndGo,
        environment: &HashMap<String, OsString>,
    ) -> Result<Opener, String> {
        match target {
            ConnectAndGo::Website(url) => Ok(Opener {
                program: "xdg-open".to_string(),
                args: vec![url.clone()],
                unit: unit_name(None, rand::random()),
                description: "Website opened by Velia".to_string(),
            }),
            ConnectAndGo::Application(id) => {
                let wanted = id.clone();
                let folders = data_folders(|name| {
                    environment
                        .get(name)
                        .cloned()
                        .or_else(|| std::env::var_os(name))
                });
                let found = tokio::task::spawn_blocking(move || desktop_file(&wanted, &folders))
                    .await
                    .map_err(|e| format!("cannot look for {id}: {e}"))?;
                let Some(path) = found else {
                    return Err(format!("no XDG data folder has applications/{id}"));
                };
                let path = path
                    .into_os_string()
                    .into_string()
                    .map_err(|_| format!("the path of {id} is not UTF-8"))?;
                let application = id.strip_suffix(".desktop");
                Ok(Opener {
                    program: "gio".to_string(),
                    args: vec!["launch".into(), path],
                    unit: unit_name(application, rand::random()),
                    description: match application {
                        Some(id) => format!("{id}, opened by Velia"),
                        None => "Website opened by Velia".to_string(),
                    },
                })
            }
        }
    }

    /// Starts `opener` in a transient service and waits, at most `wait`, for
    /// its end.
    async fn start(
        &self,
        manager: &SystemdManagerProxy<'_>,
        opener: Opener,
        wait: Duration,
    ) -> Result<(), String> {
        let unit = opener.unit;
        let changes = PropertiesProxy::builder(&self.conn)
            .destination(SYSTEMD)
            .path(unit_path(&unit))
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await
            .map_err(|e| format!("cannot watch {unit}: {e}"))?;
        // Before the start, so that no change of the unit is missed.
        let mut changes = changes
            .receive_properties_changed()
            .await
            .map_err(|e| format!("cannot watch {unit}: {e}"))?;
        self.watch(manager).await?;
        let program = opener.program.as_str();
        let mut argv = vec![program.to_string()];
        argv.extend(opener.args.iter().cloned());
        // A plain `ExecStart` would get systemd's `$NAME`, `${NAME}` and `$$`
        // expansion from the manager's environment.
        let exec_start = vec![(program.to_string(), argv, vec!["no-env-expand"])];
        let properties = [
            ("Description", Variant::from(opener.description.clone())),
            ("ExecStartEx", Variant::from(exec_start)),
            ("Type", Variant::from("exec")),
            ("ExitType", Variant::from("cgroup")),
            ("CollectMode", Variant::from("inactive-or-failed")),
            ("Slice", Variant::from("app.slice")),
            ("StandardInput", Variant::from("null")),
            ("StandardOutput", Variant::from("null")),
            ("StandardError", Variant::from("null")),
        ];
        let started = manager
            .start_transient_unit(&unit, "fail", &properties, &[])
            .await
            .map_err(|e| format!("the user service manager cannot start {program}: {e}"));
        let ended = match started {
            Ok(_job) => {
                tokio::time::timeout(wait, async {
                    while let Some(signal) = changes.next().await {
                        let Ok(args) = signal.args() else { continue };
                        if let Some(end) = opener_end(
                            args.interface_name.as_str(),
                            &args.changed_properties,
                            program,
                        ) {
                            return end;
                        }
                    }
                    Ok(())
                })
                .await
                // Still running: the opener is the application itself.
                .unwrap_or(Ok(()))
            }
            Err(e) => Err(e),
        };
        self.unwatch(manager).await;
        ended
    }

    async fn watch(&self, manager: &SystemdManagerProxy<'_>) -> Result<(), String> {
        let mut watchers = self.watchers.lock().await;
        if *watchers == 0 {
            manager
                .subscribe()
                .await
                .map_err(|e| format!("cannot follow the user service manager: {e}"))?;
        }
        *watchers += 1;
        Ok(())
    }

    async fn unwatch(&self, manager: &SystemdManagerProxy<'_>) {
        let mut watchers = self.watchers.lock().await;
        *watchers -= 1;
        if *watchers == 0
            && let Err(e) = manager.unsubscribe().await
        {
            tracing::debug!("cannot stop following the user service manager: {e}");
        }
    }
}

impl SystemLauncher {
    /// The manager, once its environment has a graphical session.
    async fn graphical_manager(
        &self,
    ) -> Result<(SystemdManagerProxy<'_>, HashMap<String, OsString>), String> {
        let manager = self.manager().await?;
        let environment = manager
            .environment()
            .await
            .map_err(|e| format!("cannot read the user service manager's environment: {e}"))?;
        let environment = environment_map(&environment);
        if !["WAYLAND_DISPLAY", "DISPLAY"]
            .iter()
            .any(|name| environment.get(*name).is_some_and(|v| !v.is_empty()))
        {
            return Err(
                "the user service manager has neither WAYLAND_DISPLAY nor DISPLAY: \
                        the graphical session did not share them"
                    .into(),
            );
        }
        Ok((manager, environment))
    }

    /// Starts `program` with `args` (`argv[0]` is `program`) in a transient
    /// service named `unit`, in the graphical session of the user service
    /// manager, and returns once the manager has started it, or after a
    /// failure of its start. Used for the app: it runs for as long as its
    /// window does.
    pub(crate) async fn start_program(
        &self,
        program: String,
        args: Vec<String>,
        unit: String,
        description: String,
    ) -> Result<(), String> {
        let (manager, _environment) = self.graphical_manager().await?;
        let opener = Opener {
            program,
            args,
            unit,
            description,
        };
        self.start(&manager, opener, Duration::ZERO).await
    }
}

impl Launcher for SystemLauncher {
    fn open<'a>(&'a self, target: &'a ConnectAndGo) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if let Some(why) = refusal(target) {
                return Err(why);
            }
            if let ConnectAndGo::Website(url) = target {
                match self.through_the_portal(url).await {
                    Ok(()) => return Ok(()),
                    Err(why) => tracing::debug!("{why}: xdg-open instead"),
                }
            }
            let (manager, environment) = self.graphical_manager().await?;
            let opener = self.opener(target, &environment).await?;
            self.start(&manager, opener, self.wait).await
        })
    }
}

/// What the transient service runs.
struct Opener {
    program: String,
    args: Vec<String>,
    /// The name of the transient service.
    unit: String,
    description: String,
}

/// Opens `target` in a task of its own, once the connection is `connected`.
pub(crate) fn open_in_background(daemon: &Daemon, target: ConnectAndGo) {
    let launcher = Arc::clone(&daemon.launcher);
    tokio::spawn(async move {
        let what = match &target {
            ConnectAndGo::Website(_) => "the website".to_string(),
            ConnectAndGo::Application(id) => format!("the application {id}"),
        };
        match launcher.open(&target).await {
            Ok(()) => tracing::info!("opened {what} of the profile"),
            Err(e) => tracing::warn!("cannot open {what} of the profile: {e}"),
        }
    });
}

/// The manager's `Environment`, `NAME=value` lines, as a map.
fn environment_map(lines: &[String]) -> HashMap<String, OsString> {
    lines
        .iter()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_string(), OsString::from(value)))
        .collect()
}

/// `app-velia-<application>@<random>.service`, the systemd convention for
/// applications started by a launcher; `app-velia-open@<random>.service` for
/// a website, whose browser is not known, or an application id too long for
/// a unit name.
fn unit_name(application: Option<&str>, random: u64) -> String {
    let named = application.map(|id| {
        format!(
            "app-velia-{}@{random:016x}.service",
            id.replace('-', "\\x2d")
        )
    });
    named
        .filter(|name| name.len() <= MAX_UNIT_NAME)
        .unwrap_or_else(|| format!("app-velia-open@{random:016x}.service"))
}

/// `app-io.github.paol0b.Velia@<random>.service`: the graphical app, as the
/// systemd convention for desktop applications names it.
pub(crate) fn app_unit_name(random: u64) -> String {
    format!("app-{}@{random:016x}.service", velia_core::APP_ID)
}

/// The object path of `unit` on the manager: every byte that is not a
/// letter or a digit becomes `_` and two hex digits (`sd_bus_path_encode`).
fn unit_path(unit: &str) -> String {
    let mut path = String::from("/org/freedesktop/systemd1/unit/");
    for byte in unit.bytes() {
        if byte.is_ascii_alphanumeric() {
            path.push(char::from(byte));
        } else {
            let _ = write!(path, "_{byte:02x}");
        }
    }
    path
}

/// How the opener ended, from a change of its unit; `None` while it runs.
fn opener_end(
    interface: &str,
    changed: &HashMap<&str, Variant<'_>>,
    program: &str,
) -> Option<Result<(), String>> {
    let int = |name: &str| match changed.get(name) {
        Some(Variant::I32(value)) => Some(*value),
        _ => None,
    };
    match interface {
        SERVICE_INTERFACE => match (int("ExecMainCode")?, int("ExecMainStatus")?) {
            (0, _) => None,
            (CLD_EXITED, 0) => Some(Ok(())),
            (CLD_EXITED, EXIT_EXEC) => Some(Err(format!(
                "cannot run {program}: not found or not executable"
            ))),
            (CLD_EXITED, status) => {
                Some(Err(format!("{program} ended with exit status: {status}")))
            }
            (_, signal) => Some(Err(format!("{program} ended with signal: {signal}"))),
        },
        UNIT_INTERFACE => match changed.get("ActiveState") {
            Some(Variant::Str(state)) if state.as_str() == "failed" => Some(Err(format!(
                "the user service manager could not start {program}"
            ))),
            _ => None,
        },
        _ => None,
    }
}

/// Why `target` is not opened, if it is not: it must follow the rules of a
/// saved profile, whatever gave it.
fn refusal(target: &ConnectAndGo) -> Option<String> {
    match target {
        ConnectAndGo::Website(url) if !valid_url(url) => {
            Some("only http and https addresses of at most 2048 characters are opened".into())
        }
        ConnectAndGo::Application(id) if !valid_desktop_id(id) => {
            Some(format!("{id:?} is not a desktop file id"))
        }
        ConnectAndGo::Website(_) | ConnectAndGo::Application(_) => None,
    }
}

/// `$XDG_DATA_HOME`, or `$HOME/.local/share`, then the folders of
/// `$XDG_DATA_DIRS`, or `/usr/local/share` and `/usr/share`. Relative paths
/// are ignored, as XDG Base Directory says.
fn data_folders(var: impl Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let absolute = |path: PathBuf| path.is_absolute().then_some(path);
    let home = var("XDG_DATA_HOME")
        .and_then(|value| absolute(PathBuf::from(value)))
        .or_else(|| {
            var("HOME")
                .and_then(|value| absolute(PathBuf::from(value)))
                .map(|home| home.join(".local/share"))
        });
    let named: Vec<PathBuf> = var("XDG_DATA_DIRS")
        .map(|value| std::env::split_paths(&value).filter_map(absolute).collect())
        .unwrap_or_default();
    let dirs = if named.is_empty() {
        DEFAULT_DATA_DIRS.iter().map(PathBuf::from).collect()
    } else {
        named
    };
    home.into_iter().chain(dirs).collect()
}

/// The first `applications/<id>` of `folders` that is a file. Reads the
/// file system: callers use `spawn_blocking`.
fn desktop_file(id: &str, folders: &[PathBuf]) -> Option<PathBuf> {
    folders
        .iter()
        .map(|folder| folder.join("applications").join(id))
        .find(|path| Path::is_file(path))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: HashMap<String, OsString> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn data_folders_follow_xdg() {
        assert_eq!(
            data_folders(vars(&[("HOME", "/home/alice")])),
            [
                PathBuf::from("/home/alice/.local/share"),
                PathBuf::from("/usr/local/share"),
                PathBuf::from("/usr/share"),
            ]
        );
        assert_eq!(
            data_folders(vars(&[
                ("HOME", "/home/alice"),
                ("XDG_DATA_HOME", "/data"),
                (
                    "XDG_DATA_DIRS",
                    "/opt/share:relative:/var/lib/flatpak/exports/share"
                ),
            ])),
            [
                PathBuf::from("/data"),
                PathBuf::from("/opt/share"),
                PathBuf::from("/var/lib/flatpak/exports/share"),
            ]
        );
        assert_eq!(
            data_folders(vars(&[("XDG_DATA_HOME", "relative")])),
            [
                PathBuf::from("/usr/local/share"),
                PathBuf::from("/usr/share")
            ]
        );
    }

    #[test]
    fn the_first_folder_with_the_file_wins() {
        let temporary = tempfile::tempdir().unwrap();
        let folder = |name: &str| {
            let path = temporary.path().join(name);
            std::fs::create_dir_all(path.join("applications")).unwrap();
            path
        };
        let (home, system, other) = (folder("home"), folder("system"), folder("other"));
        let id = "org.example.App.desktop";
        std::fs::write(system.join("applications").join(id), "[Desktop Entry]\n").unwrap();
        std::fs::write(other.join("applications").join(id), "[Desktop Entry]\n").unwrap();
        let folders = [home.clone(), system.clone(), other];
        assert_eq!(
            desktop_file(id, &folders),
            Some(system.join("applications").join(id))
        );
        std::fs::write(home.join("applications").join(id), "[Desktop Entry]\n").unwrap();
        assert_eq!(
            desktop_file(id, &folders),
            Some(home.join("applications").join(id))
        );
        assert_eq!(desktop_file("org.example.Missing.desktop", &folders), None);
    }

    #[test]
    fn only_valid_profile_targets_are_opened() {
        let website = |url: &str| ConnectAndGo::Website(url.to_string());
        let application = |id: &str| ConnectAndGo::Application(id.to_string());
        for opened in [
            website("https://example.org/"),
            website("HTTP://example.org/"),
            application("org.example.App.desktop"),
        ] {
            assert_eq!(refusal(&opened), None, "{opened:?}");
        }
        // The rules of a saved profile, not weaker ones.
        for refused in [
            website("file:///etc/passwd"),
            website("--help"),
            website("https://"),
            website("https://example.org/a b"),
            website(&format!("https://example.org/{}", "a".repeat(2048))),
            application("../../bin/sh.desktop"),
            application("-x.desktop"),
            application(".hidden.desktop"),
            application("org.example.App"),
            application("org.example.$App.desktop"),
        ] {
            assert!(refusal(&refused).is_some(), "{refused:?}");
        }
    }

    #[test]
    fn unit_names_follow_the_systemd_convention_for_applications() {
        assert_eq!(
            unit_name(Some("org.example.My-App"), 0xab),
            "app-velia-org.example.My\\x2dApp@00000000000000ab.service"
        );
        assert_eq!(
            unit_name(None, u64::MAX),
            "app-velia-open@ffffffffffffffff.service"
        );
        // Too long once escaped: the generic name.
        let long = "a-".repeat(60) + "a";
        assert_eq!(
            unit_name(Some(&long), 1),
            "app-velia-open@0000000000000001.service"
        );
    }

    #[test]
    fn unit_paths_are_escaped_as_systemd_does() {
        // As systemd 262 names it on the bus.
        assert_eq!(
            unit_path("app-test-x@1.service"),
            "/org/freedesktop/systemd1/unit/app_2dtest_2dx_401_2eservice"
        );
        assert_eq!(
            unit_path("app-velia-org.example.My\\x2dApp@00000000000000ab.service"),
            "/org/freedesktop/systemd1/unit/\
             app_2dvelia_2dorg_2eexample_2eMy_5cx2dApp_4000000000000000ab_2eservice"
        );
    }

    /// A transient unit as the fake manager received it.
    #[derive(Debug, Clone)]
    struct Started {
        name: String,
        mode: String,
        properties: HashMap<String, zbus::OwnedVariant>,
    }

    impl Started {
        fn string(&self, name: &str) -> String {
            String::try_from(self.properties[name].clone()).unwrap()
        }

        fn exec_start_ex(&self) -> Vec<(String, Vec<String>, Vec<String>)> {
            let property = self
                .properties
                .get("ExecStartEx")
                .unwrap_or_else(|| panic!("no ExecStartEx: {:?}", self.properties.keys()));
            <Vec<(String, Vec<String>, Vec<String>)>>::try_from(property.clone()).unwrap()
        }
    }

    #[derive(Default)]
    struct Record {
        started: Vec<Started>,
        subscribed: bool,
        subscribes: usize,
    }

    /// The parts of `org.freedesktop.systemd1.Manager` that the launcher
    /// uses. Each unit started reports `ExecMainCode` 0 (running), then
    /// `end` as `ExecMainCode` and `ExecMainStatus`, if any.
    struct FakeManager {
        environment: Vec<String>,
        end: Option<(i32, i32)>,
        refuse: bool,
        record: Arc<std::sync::Mutex<Record>>,
    }

    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl FakeManager {
        async fn start_transient_unit(
            &self,
            #[zbus(connection)] conn: &zbus::Connection,
            name: String,
            mode: String,
            properties: Vec<(String, zbus::OwnedVariant)>,
            _aux: Vec<(String, Vec<(String, zbus::OwnedVariant)>)>,
        ) -> zbus::fdo::Result<OwnedObjectPath> {
            if self.refuse {
                return Err(zbus::fdo::Error::Failed(format!(
                    "Unit {name} already exists."
                )));
            }
            let path = unit_path(&name);
            self.record.lock().unwrap().started.push(Started {
                name,
                mode,
                properties: properties.into_iter().collect(),
            });
            let (conn, end) = (conn.clone(), self.end);
            tokio::spawn(async move {
                let emit = |code: i32, status: i32| {
                    let (conn, path) = (conn.clone(), path.clone());
                    async move {
                        let changed = HashMap::from([
                            ("ExecMainCode", Variant::from(code)),
                            ("ExecMainStatus", Variant::from(status)),
                        ]);
                        conn.emit_signal(
                            None::<&str>,
                            path.as_str(),
                            "org.freedesktop.DBus.Properties",
                            "PropertiesChanged",
                            &(SERVICE_INTERFACE, changed, Vec::<&str>::new()),
                        )
                        .await
                        .unwrap();
                    }
                };
                emit(0, 0).await;
                if let Some((code, status)) = end {
                    emit(code, status).await;
                }
            });
            Ok(OwnedObjectPath::try_from("/org/freedesktop/systemd1/job/1").unwrap())
        }

        /// As systemd: a client subscribes once.
        async fn subscribe(&self) -> zbus::fdo::Result<()> {
            let mut record = self.record.lock().unwrap();
            if record.subscribed {
                return Err(zbus::fdo::Error::Failed(
                    "Client is already subscribed.".into(),
                ));
            }
            record.subscribed = true;
            record.subscribes += 1;
            Ok(())
        }

        async fn unsubscribe(&self) -> zbus::fdo::Result<()> {
            let mut record = self.record.lock().unwrap();
            if !record.subscribed {
                return Err(zbus::fdo::Error::Failed("Client is not subscribed.".into()));
            }
            record.subscribed = false;
            Ok(())
        }

        #[zbus(property)]
        async fn environment(&self) -> Vec<String> {
            self.environment.clone()
        }
    }

    /// A launcher on a private bus where a fake user service manager runs.
    struct Bench {
        launcher: SystemLauncher,
        record: Arc<std::sync::Mutex<Record>>,
        _service: zbus::Connection,
        _bus: velia_testkit::PrivateBus,
    }

    impl Bench {
        async fn start(environment: &[&str], end: Option<(i32, i32)>, refuse: bool) -> Self {
            let bus = velia_testkit::PrivateBus::start().expect("private bus");
            let service = bus.connect().await.unwrap();
            let record = Arc::new(std::sync::Mutex::new(Record::default()));
            let manager = FakeManager {
                environment: environment.iter().map(|s| s.to_string()).collect(),
                end,
                refuse,
                record: Arc::clone(&record),
            };
            service
                .object_server()
                .at("/org/freedesktop/systemd1", manager)
                .await
                .unwrap();
            service.request_name(SYSTEMD).await.unwrap();
            let mut launcher = SystemLauncher::new(bus.connect().await.unwrap());
            launcher.wait = Duration::from_millis(500);
            Self {
                launcher,
                record,
                _service: service,
                _bus: bus,
            }
        }

        fn started(&self) -> Vec<Started> {
            self.record.lock().unwrap().started.clone()
        }

        fn subscribed(&self) -> bool {
            self.record.lock().unwrap().subscribed
        }
    }

    fn website() -> ConnectAndGo {
        ConnectAndGo::Website("https://example.org/a?b=c".into())
    }

    const GRAPHICAL: [&str; 2] = ["WAYLAND_DISPLAY=wayland-0", "XDG_SESSION_TYPE=wayland"];

    fn assert_unit_name(name: &str, application: &str) {
        let random = name
            .strip_prefix(&format!("app-velia-{application}@"))
            .and_then(|rest| rest.strip_suffix(".service"))
            .unwrap_or_else(|| panic!("{name}"));
        assert!(
            random.len() == 16 && random.bytes().all(|b| b.is_ascii_hexdigit()),
            "{name}"
        );
    }

    /// The properties every opener's unit has, besides `ExecStartEx` and
    /// `Description`: nothing of the daemon's environment or limits.
    fn assert_clean_unit(unit: &Started) {
        assert_eq!(unit.mode, "fail");
        assert_eq!(unit.string("Type"), "exec");
        assert_eq!(unit.string("ExitType"), "cgroup");
        assert_eq!(unit.string("CollectMode"), "inactive-or-failed");
        assert_eq!(unit.string("Slice"), "app.slice");
        for stream in ["StandardInput", "StandardOutput", "StandardError"] {
            assert_eq!(unit.string(stream), "null", "{stream}");
        }
        let mut names: Vec<&str> = unit.properties.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "CollectMode",
                "Description",
                "ExecStartEx",
                "ExitType",
                "Slice",
                "StandardError",
                "StandardInput",
                "StandardOutput",
                "Type",
            ]
        );
    }

    #[tokio::test]
    async fn a_website_opens_in_a_transient_service_of_the_user_manager() {
        let bench = Bench::start(&GRAPHICAL, Some((CLD_EXITED, 0)), false).await;
        assert_eq!(bench.launcher.open(&website()).await, Ok(()));
        let started = bench.started();
        assert_eq!(started.len(), 1, "{started:?}");
        let unit = &started[0];
        assert_unit_name(&unit.name, "open");
        assert_clean_unit(unit);
        // The address is one argument, never read by a shell.
        assert_eq!(
            unit.exec_start_ex(),
            [(
                "xdg-open".to_string(),
                vec![
                    "xdg-open".to_string(),
                    "https://example.org/a?b=c".to_string()
                ],
                vec!["no-env-expand".to_string()]
            )]
        );
        assert_eq!(unit.string("Description"), "Website opened by Velia");
        assert!(!bench.subscribed(), "the launcher stays subscribed");
    }

    #[tokio::test]
    async fn a_portal_that_does_not_answer_is_left_after_its_wait() {
        let mut bench = Bench::start(&GRAPHICAL, Some((CLD_EXITED, 0)), false).await;
        let portal = velia_testkit::FakePortal::start_hanging(&bench._bus).await;
        bench.launcher.portal_wait = Duration::from_millis(300);
        let began = std::time::Instant::now();
        assert_eq!(bench.launcher.open(&website()).await, Ok(()));
        assert!(
            began.elapsed() < Duration::from_secs(3),
            "{:?}",
            began.elapsed()
        );
        // The portal was asked, then `xdg-open` opened it.
        assert_eq!(portal.opened().len(), 1);
        assert_eq!(bench.started().len(), 1);
    }

    #[tokio::test]
    async fn an_application_is_found_in_the_managers_data_folders() {
        let temporary = tempfile::tempdir().unwrap();
        let applications = temporary.path().join("data/applications");
        std::fs::create_dir_all(&applications).unwrap();
        let desktop = applications.join("org.example.My-App.desktop");
        std::fs::write(&desktop, "[Desktop Entry]\n").unwrap();
        let data_home = format!("XDG_DATA_HOME={}", temporary.path().join("data").display());
        let data_dirs = format!("XDG_DATA_DIRS={}", temporary.path().join("none").display());
        let environment = ["DISPLAY=:0", data_home.as_str(), data_dirs.as_str()];
        let bench = Bench::start(&environment, Some((CLD_EXITED, 0)), false).await;
        let target = ConnectAndGo::Application("org.example.My-App.desktop".into());
        assert_eq!(bench.launcher.open(&target).await, Ok(()));
        let started = bench.started();
        assert_eq!(started.len(), 1, "{started:?}");
        let unit = &started[0];
        assert_unit_name(&unit.name, "org.example.My\\x2dApp");
        assert_clean_unit(unit);
        assert_eq!(
            unit.exec_start_ex(),
            [(
                "gio".to_string(),
                vec![
                    "gio".to_string(),
                    "launch".to_string(),
                    desktop.display().to_string()
                ],
                vec!["no-env-expand".to_string()]
            )]
        );
        assert_eq!(
            unit.string("Description"),
            "org.example.My-App, opened by Velia"
        );

        // Not in the manager's folders: nothing starts.
        let target = ConnectAndGo::Application("org.example.Missing.desktop".into());
        let error = bench.launcher.open(&target).await.unwrap_err();
        assert!(
            error.contains("applications/org.example.Missing.desktop"),
            "{error}"
        );
        assert_eq!(bench.started().len(), 1);
    }

    #[tokio::test]
    async fn the_failures_of_the_opener_are_reported() {
        for (end, expected) in [
            ((CLD_EXITED, 4), "xdg-open ended with exit status: 4"),
            (
                (CLD_EXITED, EXIT_EXEC),
                "cannot run xdg-open: not found or not executable",
            ),
            ((2, 9), "xdg-open ended with signal: 9"),
        ] {
            let bench = Bench::start(&GRAPHICAL, Some(end), false).await;
            assert_eq!(
                bench.launcher.open(&website()).await,
                Err(expected.to_string())
            );
            assert!(!bench.subscribed());
        }
        let bench = Bench::start(&GRAPHICAL, None, true).await;
        let error = bench.launcher.open(&website()).await.unwrap_err();
        assert!(
            error.starts_with("the user service manager cannot start xdg-open: ")
                && error.contains("already exists"),
            "{error}"
        );
        assert!(!bench.subscribed());
    }

    #[tokio::test]
    async fn arguments_reach_the_opener_byte_for_byte() {
        let environment = ["WAYLAND_DISPLAY=wayland-0", "X=secret", "HOME=/home/user"];
        let bench = Bench::start(&environment, Some((CLD_EXITED, 0)), false).await;
        let url = "https://example.org/a$?x=${X}&h=$HOME&p=$$&q=a%20b&s=%h%%";
        let target = ConnectAndGo::Website(url.into());
        assert_eq!(bench.launcher.open(&target).await, Ok(()));
        let started = bench.started();
        assert_eq!(started.len(), 1, "{started:?}");
        // systemd expands `$` in a plain `ExecStart` from the manager's
        // environment; `no-env-expand` passes every argument as it is.
        assert_eq!(
            started[0].exec_start_ex(),
            [(
                "xdg-open".to_string(),
                vec!["xdg-open".to_string(), url.to_string()],
                vec!["no-env-expand".to_string()]
            )]
        );
    }

    #[tokio::test]
    async fn an_opener_still_running_counts_as_opened() {
        let bench = Bench::start(&GRAPHICAL, None, false).await;
        assert_eq!(bench.launcher.open(&website()).await, Ok(()));
        assert!(!bench.subscribed());
    }

    #[tokio::test]
    async fn openers_at_the_same_time_share_one_subscription() {
        let bench = Bench::start(&GRAPHICAL, None, false).await;
        let target = website();
        let (first, second) =
            tokio::join!(bench.launcher.open(&target), bench.launcher.open(&target));
        assert_eq!((first, second), (Ok(()), Ok(())));
        let started = bench.started();
        assert_eq!(started.len(), 2);
        assert_ne!(started[0].name, started[1].name);
        assert_eq!(bench.record.lock().unwrap().subscribes, 1);
        assert!(!bench.subscribed());
    }

    #[tokio::test]
    async fn without_a_graphical_session_nothing_starts() {
        let bench = Bench::start(&["HOME=/home/alice", "DISPLAY="], None, false).await;
        let error = bench.launcher.open(&website()).await.unwrap_err();
        assert!(
            error.contains("neither WAYLAND_DISPLAY nor DISPLAY"),
            "{error}"
        );
        assert!(bench.started().is_empty());
    }

    #[tokio::test]
    async fn other_targets_are_refused_before_any_program() {
        let bench = Bench::start(&GRAPHICAL, Some((CLD_EXITED, 0)), false).await;
        let refused = [
            ConnectAndGo::Website("file:///etc/passwd".into()),
            ConnectAndGo::Website("-x".into()),
            ConnectAndGo::Application("../evil.desktop".into()),
        ];
        for target in refused {
            assert!(bench.launcher.open(&target).await.is_err(), "{target:?}");
        }
        assert!(bench.started().is_empty());
    }

    #[tokio::test]
    async fn without_a_session_bus_nothing_opens() {
        assert!(NoLauncher.open(&website()).await.is_err());
    }
}
