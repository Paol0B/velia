//! A fake desktop portal on a private bus with only `OpenURI`
//! ([`FakePortal`]): it records what it is asked to open and opens nothing.
//! Never the host's portal.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use zbus::{OwnedObjectPath, OwnedVariant};

use crate::PrivateBus;

const SERVICE: &str = "org.freedesktop.portal.Desktop";
const PATH: &str = "/org/freedesktop/portal/desktop";

/// One call of `OpenURI`.
#[derive(Debug, Clone)]
pub struct Opened {
    pub parent_window: String,
    pub uri: String,
    pub options: HashMap<String, OwnedVariant>,
}

/// What the fake does with a call.
#[derive(Clone, Copy)]
enum Mode {
    Open,
    Fail,
    Hang,
}

struct OpenUri {
    mode: Mode,
    opened: Arc<Mutex<Vec<Opened>>>,
}

#[zbus::interface(name = "org.freedesktop.portal.OpenURI")]
impl OpenUri {
    #[zbus(name = "OpenURI")]
    async fn open_uri(
        &self,
        parent_window: String,
        uri: String,
        options: HashMap<String, OwnedVariant>,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Opened {
                parent_window,
                uri,
                options,
            });
        match self.mode {
            Mode::Open => Ok(OwnedObjectPath::try_from(
                "/org/freedesktop/portal/desktop/request/1_1/velia",
            )
            .expect("a valid object path")),
            Mode::Fail => Err(zbus::fdo::Error::Failed("the portal refuses".into())),
            Mode::Hang => std::future::pending().await,
        }
    }
}

/// `org.freedesktop.portal.Desktop` with `org.freedesktop.portal.OpenURI`.
pub struct FakePortal {
    _conn: zbus::Connection,
    opened: Arc<Mutex<Vec<Opened>>>,
}

impl FakePortal {
    /// A portal that accepts every call.
    pub async fn start(bus: &PrivateBus) -> Self {
        Self::start_with(bus, Mode::Open).await
    }

    /// A portal that answers every call with an error.
    pub async fn start_failing(bus: &PrivateBus) -> Self {
        Self::start_with(bus, Mode::Fail).await
    }

    /// A portal that never answers.
    pub async fn start_hanging(bus: &PrivateBus) -> Self {
        Self::start_with(bus, Mode::Hang).await
    }

    async fn start_with(bus: &PrivateBus, mode: Mode) -> Self {
        let conn = bus.connect().await.expect("portal connection");
        let opened = Arc::new(Mutex::default());
        conn.object_server()
            .at(
                PATH,
                OpenUri {
                    mode,
                    opened: Arc::clone(&opened),
                },
            )
            .await
            .expect("serve OpenURI");
        conn.request_name(SERVICE)
            .await
            .expect("take the portal's name");
        Self {
            _conn: conn,
            opened,
        }
    }

    /// Every call so far, in order.
    pub fn opened(&self) -> Vec<Opened> {
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}
