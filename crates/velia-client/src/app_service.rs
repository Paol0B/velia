//! The app's own service: `io.github.paol0b.Velia` on the session bus, with the
//! `App1` interface of `velia_dbus::app`. The daemon calls it for
//! the tray icon; a second start of the app calls `Activate` on the first.

use std::sync::Arc;

use velia_core::{APP_BUS_NAME, APP_OBJECT_PATH};
use velia_dbus::app::mode;
use zbus::fdo::{RequestNameFlags, RequestNameReply};

type OnActivate = Arc<dyn Fn(&str) + Send + Sync>;
type OnQuit = Arc<dyn Fn() + Send + Sync>;

struct App1 {
    on_activate: OnActivate,
    on_quit: OnQuit,
}

#[zbus::interface(name = "io.github.paol0b.Velia.App1")]
impl App1 {
    /// Shows the window of `mode`; an unknown mode is refused.
    fn activate(&self, mode: &str) -> zbus::fdo::Result<()> {
        if mode != mode::MAIN && mode != mode::COMPACT {
            return Err(zbus::fdo::Error::InvalidArgs(format!(
                "unknown mode {mode:?}: main or compact"
            )));
        }
        (self.on_activate)(mode);
        Ok(())
    }

    /// Closes every window; the process exits. The VPN does not change.
    fn quit(&self) {
        (self.on_quit)();
    }
}

/// The served name. Dropping it releases nothing by itself: the name goes
/// with the connection, at the end of the process.
pub struct AppService {
    conn: zbus::Connection,
}

impl AppService {
    pub fn connection(&self) -> &zbus::Connection {
        &self.conn
    }
}

pub enum Claim {
    /// This process owns the name and serves `App1`.
    Owner(AppService),
    /// Another process owns the name.
    AlreadyRunning,
}

/// Serves `App1` on `conn`, then asks for the name without queueing. When
/// the name has an owner already the object is taken away again.
pub async fn claim(
    conn: &zbus::Connection,
    on_activate: Arc<dyn Fn(&str) + Send + Sync>,
    on_quit: Arc<dyn Fn() + Send + Sync>,
) -> zbus::Result<Claim> {
    let server = conn.object_server();
    server
        .at(
            APP_OBJECT_PATH,
            App1 {
                on_activate,
                on_quit,
            },
        )
        .await?;
    let reply = conn
        .request_name_with_flags(APP_BUS_NAME, RequestNameFlags::DO_NOT_QUEUE)
        .await;
    match reply {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => {
            Ok(Claim::Owner(AppService { conn: conn.clone() }))
        }
        Ok(_) | Err(zbus::Error::NameTaken) => {
            server.remove::<App1, _>(APP_OBJECT_PATH).await?;
            Ok(Claim::AlreadyRunning)
        }
        Err(e) => {
            server.remove::<App1, _>(APP_OBJECT_PATH).await?;
            Err(e)
        }
    }
}
