//! The tray icon: a StatusNotifierItem and its menu,
//! written by hand on the daemon's own zbus connection, so that no second
//! version of zbus and no Qt are needed.
//!
//! The item is `org.kde.StatusNotifierItem-<pid>-1` at `/StatusNotifierItem`,
//! registered with the watcher of the desktop (`sni`), again each time the
//! watcher's owner changes. Without a watcher there is no icon and no error.
//! The look ([`look::tray_look`]) follows the same state changes that feed
//! `PropertiesChanged`: no timer, no periodic read.

mod look;
mod menu;
mod sni;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_util::StreamExt;
use tokio::sync::{broadcast, watch};
use zbus::fdo::{DBusProxy, RequestNameFlags};
use zbus::names::WellKnownName;
use zbus::object_server::SignalEmitter;

pub use look::TrayLook;
pub(crate) use look::tray_look;

use crate::{Daemon, DaemonState, GuiMode};
use menu::{Menu, MenuState};
use sni::{Item, StatusNotifierWatcherProxy, WATCHER};

const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";

/// What the item and the menu show, and what a click reaches.
pub(crate) struct Shared {
    daemon: Arc<Daemon>,
    look: Mutex<(TrayLook, String)>,
    /// What the menu shows besides its fixed texts.
    menu: Mutex<MenuState>,
    /// The `revision` of the menu layout, up with each change of it.
    revision: AtomicU32,
    /// Set by Quit: the icon goes away until the next start of the daemon.
    hidden: watch::Sender<bool>,
}

/// What an update of the tray changed.
struct Changed {
    look: bool,
    menu: bool,
}

impl Shared {
    fn new(daemon: Arc<Daemon>, state: &DaemonState, menu: MenuState) -> Arc<Self> {
        Arc::new(Self {
            daemon,
            look: Mutex::new(tray_look(state)),
            menu: Mutex::new(menu),
            revision: AtomicU32::new(1),
            hidden: watch::Sender::new(false),
        })
    }

    fn look(&self) -> (TrayLook, String) {
        lock(&self.look).clone()
    }

    fn menu(&self) -> MenuState {
        lock(&self.menu).clone()
    }

    fn menu_revision(&self) -> u32 {
        self.revision.load(Ordering::SeqCst)
    }

    /// Takes the look and the `menu` of `state`.
    fn apply(&self, state: &DaemonState, menu: MenuState) -> Changed {
        let look = tray_look(state);
        let look_changed = {
            let mut current = lock(&self.look);
            let changed = *current != look;
            *current = look;
            changed
        };
        let menu_changed = {
            let mut current = lock(&self.menu);
            let changed = *current != menu;
            *current = menu;
            changed
        };
        if menu_changed {
            self.revision.fetch_add(1, Ordering::SeqCst);
        }
        Changed {
            look: look_changed,
            menu: menu_changed,
        }
    }

    async fn open(&self, mode: GuiMode) {
        if let Err(e) = self.daemon.gui.open(mode).await {
            tracing::warn!("cannot open the app: {e}");
        }
    }

    fn open_in_background(self: &Arc<Self>, mode: GuiMode) {
        let shared = Arc::clone(self);
        tokio::spawn(async move { shared.open(mode).await });
    }

    /// Quit: the icon goes away.
    fn hide(&self) {
        self.hidden.send_replace(true);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The name of the item: `org.kde.StatusNotifierItem-<pid>-1`.
fn item_name() -> String {
    format!("org.kde.StatusNotifierItem-{}-1", std::process::id())
}

/// Serves the item and its menu on `conn`, takes the item's name, and follows
/// the state and the watcher in a task. A failure leaves the daemon without
/// an icon and says so in the log.
pub(crate) async fn start(conn: &zbus::Connection, daemon: &Arc<Daemon>) {
    if let Err(e) = try_start(conn, daemon).await {
        tracing::warn!("no tray icon: {e}");
    }
}

async fn try_start(conn: &zbus::Connection, daemon: &Arc<Daemon>) -> zbus::Result<()> {
    // Before the snapshot: a change in between is seen twice, not missed.
    let states = daemon.state.subscribe();
    let state = Arc::new(daemon.state.snapshot());
    let menu = menu_state(daemon, &state, None).await;
    let shared = Shared::new(Arc::clone(daemon), &state, menu);
    let server = conn.object_server();
    server
        .at(
            ITEM_PATH,
            Item {
                shared: Arc::clone(&shared),
            },
        )
        .await?;
    server
        .at(
            MENU_PATH,
            Menu {
                shared: Arc::clone(&shared),
            },
        )
        .await?;
    let name = item_name();
    conn.request_name_with_flags(
        WellKnownName::try_from(name.as_str())?,
        RequestNameFlags::DO_NOT_QUEUE,
    )
    .await?;
    let dbus = DBusProxy::new(conn).await?;
    // Before the first look, so that a watcher that appears now is seen.
    let owners = dbus
        .receive_name_owner_changed_with_args(&[(0, WATCHER)])
        .await?;
    let watcher_present = dbus
        .name_has_owner(zbus::names::BusName::try_from(WATCHER)?)
        .await
        .unwrap_or(false);
    if watcher_present {
        register(conn, &name);
    }
    tokio::spawn(follow(conn.clone(), shared, states, owners, name));
    Ok(())
}

/// Registers the item with the watcher, in a task of its own.
fn register(conn: &zbus::Connection, name: &str) {
    let (conn, name) = (conn.clone(), name.to_string());
    tokio::spawn(async move {
        let registered = async {
            StatusNotifierWatcherProxy::new(&conn)
                .await?
                .register_status_notifier_item(&name)
                .await
        };
        if let Err(e) = registered.await {
            tracing::debug!("cannot register the tray icon: {e}");
        }
    });
}

/// The menu for `state`. The names of the countries are read from files in
/// a thread of their own, and only when the recent connections are not those
/// of `previous`.
async fn menu_state(
    daemon: &Arc<Daemon>,
    state: &Arc<DaemonState>,
    previous: Option<MenuState>,
) -> MenuState {
    if !MenuState::reads(state, previous.as_ref()) {
        return MenuState::of(state, previous.as_ref(), None);
    }
    let (daemon, own, before) = (Arc::clone(daemon), Arc::clone(state), previous.clone());
    let worked = tokio::task::spawn_blocking(move || {
        MenuState::of(&own, before.as_ref(), daemon.config.iso_codes.as_ref())
    })
    .await;
    // A reader that failed leaves the labels as the codes.
    worked.unwrap_or_else(|_| MenuState::of(state, previous.as_ref(), None))
}

async fn follow(
    conn: zbus::Connection,
    shared: Arc<Shared>,
    mut states: broadcast::Receiver<Arc<DaemonState>>,
    mut owners: zbus::fdo::NameOwnerChangedStream,
    name: String,
) {
    let mut hidden = shared.hidden.subscribe();
    let (item, menu) = match (
        SignalEmitter::new(&conn, ITEM_PATH),
        SignalEmitter::new(&conn, MENU_PATH),
    ) {
        (Ok(item), Ok(menu)) => (item.into_owned(), menu.into_owned()),
        _ => return,
    };
    loop {
        tokio::select! {
            received = states.recv() => {
                let state = match received {
                    Ok(state) => state,
                    // Fell behind: the states kept arrive in order and end at
                    // the latest.
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                };
                let shown = menu_state(&shared.daemon, &state, Some(shared.menu())).await;
                let changed = shared.apply(&state, shown);
                if changed.look {
                    if let Err(e) = Item::new_icon(&item).await {
                        tracing::debug!("cannot emit NewIcon: {e}");
                    }
                    if let Err(e) = Item::new_tool_tip(&item).await {
                        tracing::debug!("cannot emit NewToolTip: {e}");
                    }
                }
                if changed.menu
                    && let Err(e) = Menu::layout_updated(&menu, shared.menu_revision(), 0).await
                {
                    tracing::debug!("cannot emit LayoutUpdated: {e}");
                }
            }
            owner = owners.next() => {
                let Some(owner) = owner else { return };
                // A new owner of the watcher's name: register again.
                if owner.args().is_ok_and(|args| args.new_owner().is_some()) {
                    register(&conn, &name);
                }
            }
            _ = hidden.changed() => {
                let server = conn.object_server();
                let _ = server.remove::<Item, _>(ITEM_PATH).await;
                let _ = server.remove::<Menu, _>(MENU_PATH).await;
                if let Err(e) = conn.release_name(name.as_str()).await {
                    tracing::warn!("cannot take the tray icon away: {e}");
                }
                return;
            }
        }
    }
}
