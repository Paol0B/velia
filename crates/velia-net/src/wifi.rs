//! The Wi-Fi network of NetworkManager's primary connection:
//! its name and whether its access point asks for a key. Read on demand and
//! after NetworkManager's signals, never on a timer. The name of a network
//! says where the user is: it never goes into a log or a `Debug` output.

use std::fmt;

use futures_util::stream::{self, BoxStream, Stream, StreamExt};
use zbus::OwnedVariant;
use zbus::message::Type as MessageType;
use zbus::{Connection, MatchRule, MessageStream, OwnedObjectPath};

use crate::nm::{
    NetworkManagerProxy, NmAccessPointProxy, NmActiveConnectionProxy, NmWirelessProxy,
};

const NM_SERVICE: &str = "org.freedesktop.NetworkManager";
const NM_INTERFACE: &str = "org.freedesktop.NetworkManager";
const WIRELESS_INTERFACE: &str = "org.freedesktop.NetworkManager.Device.Wireless";
/// `NMActiveConnection.Type` of a Wi-Fi connection.
const WIFI_TYPE: &str = "802-11-wireless";
/// The object path NetworkManager gives for "none".
const NONE: &str = "/";

/// The Wi-Fi network of the primary connection.
#[derive(Clone, PartialEq, Eq)]
pub struct WifiInfo {
    /// The SSID as the access point sends it: up to 32 bytes, maybe not
    /// UTF-8.
    pub ssid: Vec<u8>,
    /// The access point asks for a key: one of `Flags`, `WpaFlags` and
    /// `RsnFlags` is not 0.
    pub secure: bool,
}

/// Leaves the name out.
impl fmt::Debug for WifiInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WifiInfo")
            .field("ssid", &"<hidden>")
            .field("secure", &self.secure)
            .finish()
    }
}

fn is_none(path: &OwnedObjectPath) -> bool {
    path.as_str() == NONE
}

/// The Wi-Fi network of NetworkManager's primary connection on `system`:
/// `None` when there is no primary connection, when it is not Wi-Fi, or
/// while its device has no access point.
pub async fn primary_wifi(system: &Connection) -> zbus::Result<Option<WifiInfo>> {
    let nm = NetworkManagerProxy::new(system).await?;
    let primary = nm.primary_connection().await?;
    if is_none(&primary) {
        return Ok(None);
    }
    let active = NmActiveConnectionProxy::builder(system)
        .path(primary)
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await?;
    if active.conn_type().await? != WIFI_TYPE {
        return Ok(None);
    }
    for device in active.devices().await? {
        let wireless = NmWirelessProxy::builder(system)
            .path(device)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?;
        let access_point = match wireless.active_access_point().await {
            Ok(path) if !is_none(&path) => path,
            // Not a Wi-Fi device, or not associated.
            _ => continue,
        };
        let ap = NmAccessPointProxy::builder(system)
            .path(access_point)
            .cache_properties(zbus::proxy::CacheProperties::No)
            .build()
            .await?;
        let secure =
            ap.flags().await? != 0 || ap.wpa_flags().await? != 0 || ap.rsn_flags().await? != 0;
        return Ok(Some(WifiInfo {
            ssid: ap.ssid().await?,
            secure,
        }));
    }
    Ok(None)
}

/// A rule for `PropertiesChanged` of `interface` from NetworkManager.
fn properties_rule(interface: &'static str) -> zbus::Result<MatchRule<'static>> {
    MatchRule::builder()
        .msg_type(MessageType::Signal)
        .sender(NM_SERVICE)
        .interface("org.freedesktop.DBus.Properties")
        .member("PropertiesChanged")
        .add_arg(interface)
        .build()
}

/// The rule for NetworkManager's name changing owner: a restart.
fn owner_rule() -> zbus::Result<MatchRule<'static>> {
    MatchRule::builder()
        .msg_type(MessageType::Signal)
        .sender("org.freedesktop.DBus")
        .interface("org.freedesktop.DBus")
        .member("NameOwnerChanged")
        .add_arg(NM_SERVICE)
        .build()
}

/// Whether a `PropertiesChanged` message names `property` among the
/// changed or invalidated ones.
fn names(message: &zbus::Message, property: &str) -> bool {
    type Changed = (
        String,
        std::collections::HashMap<String, OwnedVariant>,
        Vec<String>,
    );
    message
        .body()
        .deserialize::<Changed>()
        .is_ok_and(|(_, changed, invalidated)| {
            changed.contains_key(property) || invalidated.iter().any(|name| name == property)
        })
}

async fn subscribe(system: Connection) -> zbus::Result<BoxStream<'static, ()>> {
    let primary = MessageStream::for_match_rule(properties_rule(NM_INTERFACE)?, &system, None)
        .await?
        .filter_map(|message| async move {
            message
                .ok()
                .filter(|m| names(m, "PrimaryConnection"))
                .map(drop)
        });
    let access_point =
        MessageStream::for_match_rule(properties_rule(WIRELESS_INTERFACE)?, &system, None)
            .await?
            .filter_map(|message| async move {
                message
                    .ok()
                    .filter(|m| names(m, "ActiveAccessPoint"))
                    .map(drop)
            });
    let owner = MessageStream::for_match_rule(owner_rule()?, &system, None)
        .await?
        .filter_map(|message| async move { message.ok().map(drop) });
    // The first item says that the subscription is in place.
    let changes = stream::select(stream::select(primary, access_point), owner);
    Ok(stream::once(std::future::ready(())).chain(changes).boxed())
}

/// One item once the subscription is in place, so that a read after it
/// misses no change, then one at every change that may change
/// [`primary_wifi`]: the primary connection, the access point of a Wi-Fi
/// device, and a restart of NetworkManager. Ends at once when the bus
/// refuses the subscription.
pub fn changes(system: &Connection) -> impl Stream<Item = ()> + Send + 'static {
    let system = system.clone();
    stream::once(subscribe(system))
        .filter_map(|subscribed| async move {
            match subscribed {
                Ok(changes) => Some(changes),
                Err(e) => {
                    tracing::warn!("cannot follow NetworkManager's Wi-Fi: {e}");
                    None
                }
            }
        })
        .flatten()
}

/// The SSID as text: UTF-8, invalid bytes replaced by U+FFFD.
pub fn ssid_text(ssid: &[u8]) -> String {
    String::from_utf8_lossy(ssid).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_the_name() {
        let info = WifiInfo {
            ssid: b"Home network".to_vec(),
            secure: true,
        };
        let text = format!("{info:?}");
        assert!(!text.contains("Home"), "{text}");
    }

    #[test]
    fn invalid_bytes_are_replaced() {
        assert_eq!(ssid_text(b"Caf\xe9"), "Caf\u{fffd}");
        assert_eq!(ssid_text("Café".as_bytes()), "Café");
    }
}
