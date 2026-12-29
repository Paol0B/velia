//! System events that matter to a tunnel: sleep and resume (logind), and the
//! network going away or changing (NetworkManager).

use std::pin::Pin;

use futures_util::StreamExt;
use zbus::{Connection, OwnedObjectPath};

use crate::nm::{CALL_TIMEOUT, NmActiveConnectionProxy, map_error};
use crate::tunnel::{BoxFuture, NetError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemEvent {
    /// The system is about to sleep.
    Sleeping,
    /// The system woke up.
    Resumed,
    /// NetworkManager has a connection to a network again.
    NetworkUp,
    /// NetworkManager lost every connection to a network.
    NetworkDown,
    /// The primary connection is another network, not a tunnel.
    NetworkChanged,
}

pub type EventStream = Pin<Box<dyn futures_util::Stream<Item = SystemEvent> + Send>>;

pub trait SystemEvents: Send + Sync {
    /// The events from now on. The stream starts with `NetworkUp` or
    /// `NetworkDown`, the network at the time of the subscription, so that a
    /// change missed between two subscriptions is never lost.
    fn subscribe(&self) -> BoxFuture<'_, Result<EventStream, NetError>>;
}

/// `NMState` of `CONNECTED_SITE`: from here on there is a network.
const STATE_CONNECTED_SITE: u32 = 60;

#[zbus::proxy(
    interface = "org.freedesktop.login1.Manager",
    default_service = "org.freedesktop.login1",
    default_path = "/org/freedesktop/login1"
)]
trait Login1Manager {
    #[zbus(signal)]
    fn prepare_for_sleep(&self, start: bool) -> zbus::Result<()>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
trait NmEvents {
    #[zbus(signal, name = "StateChanged")]
    fn state_changed_signal(&self, state: u32) -> zbus::Result<()>;

    #[zbus(property)]
    fn state(&self) -> zbus::Result<u32>;

    #[zbus(property)]
    fn primary_connection(&self) -> zbus::Result<OwnedObjectPath>;
}

/// What logind's `PrepareForSleep(start)` means.
fn sleep_event(start: bool) -> SystemEvent {
    if start {
        SystemEvent::Sleeping
    } else {
        SystemEvent::Resumed
    }
}

/// What a change of NetworkManager's `State` means: the network is up from
/// `CONNECTED_SITE` on.
fn transition(previous: u32, next: u32) -> Option<SystemEvent> {
    match (
        previous >= STATE_CONNECTED_SITE,
        next >= STATE_CONNECTED_SITE,
    ) {
        (false, true) => Some(SystemEvent::NetworkUp),
        (true, false) => Some(SystemEvent::NetworkDown),
        _ => None,
    }
}

/// The network NetworkManager's `State` says there is.
fn network_now(state: u32) -> SystemEvent {
    if state >= STATE_CONNECTED_SITE {
        SystemEvent::NetworkUp
    } else {
        SystemEvent::NetworkDown
    }
}

/// What a new `PrimaryConnection` means, given its object path and its type:
/// another network, unless it is no connection or a tunnel.
fn primary_event(path: &str, kind: &str) -> Option<SystemEvent> {
    (path != "/" && kind != "wireguard" && kind != "vpn").then_some(SystemEvent::NetworkChanged)
}

pub struct SystemBusEvents {
    conn: Connection,
}

impl SystemBusEvents {
    pub async fn system() -> Result<Self, NetError> {
        let conn = zbus::connection::Builder::system()
            .method_timeout(CALL_TIMEOUT)
            .build()
            .await
            .map_err(map_error)?;
        Ok(Self { conn })
    }

    async fn do_subscribe(&self) -> Result<EventStream, NetError> {
        let logind = Login1ManagerProxy::new(&self.conn)
            .await
            .map_err(map_error)?;
        let nm = NmEventsProxy::new(&self.conn).await.map_err(map_error)?;

        // Signals first, then the state they are measured against.
        let sleep = logind
            .receive_prepare_for_sleep()
            .await
            .map_err(map_error)?
            .filter_map(|signal| {
                std::future::ready(signal.args().ok().map(|a| sleep_event(a.start)))
            });

        let state_signals = nm.receive_state_changed_signal().await.map_err(map_error)?;
        let mut previous = nm.state().await.map_err(map_error)?;
        let now = futures_util::stream::once(std::future::ready(network_now(previous)));
        let state = now.chain(state_signals.filter_map(move |signal| {
            let event = signal.args().ok().and_then(|a| {
                let event = transition(previous, a.state);
                previous = a.state;
                event
            });
            std::future::ready(event)
        }));

        let primary = nm.receive_primary_connection_changed().await;
        let conn = self.conn.clone();
        let changed = primary.then(move |change| {
            let conn = conn.clone();
            async move {
                let path = change.get().await.ok()?;
                // No primary connection: no further call.
                if path.as_str() == "/" {
                    return None;
                }
                let kind = NmActiveConnectionProxy::builder(&conn)
                    .path(path.clone())
                    .cache_properties(zbus::proxy::CacheProperties::No)
                    .build()
                    .await
                    .ok()?
                    .conn_type()
                    .await
                    .ok()?;
                primary_event(&path, &kind)
            }
        });
        let changed = changed.filter_map(std::future::ready);

        let merged =
            futures_util::stream::select(futures_util::stream::select(sleep, state), changed);
        Ok(Box::pin(merged))
    }
}

impl SystemEvents for SystemBusEvents {
    fn subscribe(&self) -> BoxFuture<'_, Result<EventStream, NetError>> {
        Box::pin(self.do_subscribe())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_signal_maps_to_sleeping_and_resumed() {
        assert_eq!(sleep_event(true), SystemEvent::Sleeping);
        assert_eq!(sleep_event(false), SystemEvent::Resumed);
    }

    #[test]
    fn network_state_crossing_60_gives_up_and_down() {
        assert_eq!(transition(20, 70), Some(SystemEvent::NetworkUp));
        assert_eq!(transition(50, 60), Some(SystemEvent::NetworkUp));
        assert_eq!(transition(70, 20), Some(SystemEvent::NetworkDown));
        assert_eq!(transition(60, 50), Some(SystemEvent::NetworkDown));
        assert_eq!(transition(60, 70), None);
        assert_eq!(transition(40, 50), None);
        assert_eq!(transition(0, 40), None);
    }

    #[test]
    fn the_network_at_subscription_is_up_from_60() {
        assert_eq!(network_now(70), SystemEvent::NetworkUp);
        assert_eq!(network_now(60), SystemEvent::NetworkUp);
        assert_eq!(network_now(50), SystemEvent::NetworkDown);
        assert_eq!(network_now(20), SystemEvent::NetworkDown);
    }

    #[test]
    fn only_a_real_network_is_a_change() {
        let path = "/org/freedesktop/NetworkManager/ActiveConnection/3";
        assert_eq!(
            primary_event(path, "802-11-wireless"),
            Some(SystemEvent::NetworkChanged)
        );
        assert_eq!(
            primary_event(path, "802-3-ethernet"),
            Some(SystemEvent::NetworkChanged)
        );
        assert_eq!(primary_event(path, "wireguard"), None);
        assert_eq!(primary_event(path, "vpn"), None);
        assert_eq!(primary_event("/", "802-3-ethernet"), None);
    }
}
