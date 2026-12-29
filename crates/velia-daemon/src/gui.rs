//! Opening the graphical app from the tray.
//!
//! The app owns the name `io.github.paol0b.Velia` on the session bus and serves
//! `App1` (`velia_dbus::app`). When the name has an owner, the daemon calls
//! `Activate` on it. Otherwise it starts `velia` (with `--compact` for the
//! compact window) as a transient service of the user service manager,
//! `app-io.github.paol0b.Velia@<random>.service` in `app.slice`, as `launch.rs`
//! does for "connect and go", and never as its own child: inside
//! `velia-daemon.service`, `MemoryDenyWriteExecute` would break the JIT of
//! QML. The program is the `velia` that sits next to `velia-daemon`.

use std::path::PathBuf;
use std::time::Duration;

use velia_core::APP_BUS_NAME;
use velia_dbus::app::{App1Proxy, mode};
use zbus::fdo::DBusProxy;
use zbus::names::BusName;

use crate::BoxFuture;
use crate::launch::{SystemLauncher, app_unit_name};

/// The longest wait for `App1`: an app that does not answer is not waited
/// for.
const APP_CALL_WAIT: Duration = Duration::from_secs(3);

/// The window to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuiMode {
    Main,
    Compact,
}

impl GuiMode {
    /// The `mode` argument of `App1.Activate`.
    fn name(self) -> &'static str {
        match self {
            GuiMode::Main => mode::MAIN,
            GuiMode::Compact => mode::COMPACT,
        }
    }
}

/// Starts and reaches the graphical app.
pub trait GuiLauncher: Send + Sync {
    /// Shows the window of `mode`, starting the app if it does not run.
    fn open(&self, mode: GuiMode) -> BoxFuture<'_, Result<(), String>>;

    /// Asks the app to close every window, if it runs. The VPN does not
    /// change.
    fn quit(&self) -> BoxFuture<'_, ()>;

    /// Whether `io.github.paol0b.Velia` has an owner.
    fn is_running(&self) -> BoxFuture<'_, bool>;
}

/// No app: the daemon has no session bus to reach it, or `Config::gui` is
/// off.
pub struct NoGuiLauncher;

impl GuiLauncher for NoGuiLauncher {
    fn open(&self, _mode: GuiMode) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async { Err("the app is not started by this daemon".into()) })
    }

    fn quit(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn is_running(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }
}

/// `App1` when the app runs, else a transient unit.
pub struct SystemGuiLauncher {
    conn: zbus::Connection,
    launcher: SystemLauncher,
}

impl SystemGuiLauncher {
    /// Reaches the app and the user service manager on `conn`, the session
    /// bus.
    pub fn new(conn: zbus::Connection) -> Self {
        Self {
            launcher: SystemLauncher::new(conn.clone()),
            conn,
        }
    }

    async fn app(&self) -> Result<App1Proxy<'_>, String> {
        App1Proxy::new(&self.conn)
            .await
            .map_err(|e| format!("cannot reach the app: {e}"))
    }

    async fn start(&self, mode: GuiMode) -> Result<(), String> {
        let exe = tokio::task::spawn_blocking(std::env::current_exe)
            .await
            .map_err(|e| format!("cannot find the app: {e}"))?
            .map_err(|e| format!("cannot find the app: {e}"))?;
        let program: PathBuf = exe
            .parent()
            .ok_or("cannot find the folder of velia-daemon")?
            .join("velia");
        let program = program
            .into_os_string()
            .into_string()
            .map_err(|_| "the path of the app is not UTF-8".to_string())?;
        let args = match mode {
            GuiMode::Main => Vec::new(),
            GuiMode::Compact => vec!["--compact".to_string()],
        };
        self.launcher
            .start_program(
                program,
                args,
                app_unit_name(rand::random()),
                "Velia, started by the tray icon".to_string(),
            )
            .await
    }
}

impl GuiLauncher for SystemGuiLauncher {
    fn open(&self, mode: GuiMode) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            if self.is_running().await {
                let activated = match self.app().await {
                    Ok(app) => tokio::time::timeout(APP_CALL_WAIT, app.activate(mode.name()))
                        .await
                        .map_err(|_| "the app did not answer".to_string())
                        .and_then(|done| done.map_err(|e| e.to_string())),
                    Err(e) => Err(e),
                };
                match activated {
                    Ok(()) => return Ok(()),
                    // The app may have ended since the name was looked at.
                    Err(e) => tracing::debug!("App1.Activate failed, starting the app: {e}"),
                }
            }
            self.start(mode).await
        })
    }

    fn quit(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if !self.is_running().await {
                return;
            }
            match self.app().await {
                Ok(app) => match tokio::time::timeout(APP_CALL_WAIT, app.quit()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::debug!("App1.Quit failed: {e}"),
                    Err(_) => tracing::debug!("the app did not answer App1.Quit"),
                },
                Err(e) => tracing::debug!("{e}"),
            }
        })
    }

    fn is_running(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let Ok(dbus) = DBusProxy::new(&self.conn).await else {
                return false;
            };
            let Ok(name) = BusName::try_from(APP_BUS_NAME) else {
                return false;
            };
            dbus.name_has_owner(name).await.unwrap_or(false)
        })
    }
}
