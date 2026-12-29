//! Server list, loads, client configuration and the user's location.
//!
//! Paths, headers and defaults follow ProtonVPN/python-proton-vpn-api-core,
//! commit 147ef7a2dce81158b6ae660ee4cdd9820401c7a4:
//! `proton/vpn/session/servers/server_list_fetcher.py` (`MixinEndpointV1`,
//! `_build_additional_headers`, `truncate_ip_address`),
//! `proton/vpn/session/servers/logicals.py` (`UNIX_EPOCH`),
//! `proton/vpn/session/client_config.py` (`DEFAULT_CLIENT_CONFIG`) and
//! `proton/vpn/session/fetcher.py` (`fetch_location`).
//! Copyright (c) 2023 Proton AG, GPL-3.0-or-later.
//!
//! The list and the loads come back as raw bytes: `velia-core` reads them.

use std::net::Ipv4Addr;

use reqwest::Method;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::http::{ApiClient, Conditional};

/// `MixinEndpointV1.LOGICALS`.
pub const LOGICALS_PATH: &str = "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true";

/// `MixinEndpointV1.LOADS`.
const LOADS_PATH: &str = "/vpn/v1/loads";

const CLIENT_CONFIG_PATH: &str = "/vpn/v2/clientconfig";
const LOCATION_PATH: &str = "/vpn/v1/location";

/// `NETZONE_HEADER`.
const NETZONE_HEADER: &str = "x-pm-netzone";

/// `MODIFIED_SINCE_HEADER` in lower case, as `HeaderName` wants it.
const MODIFIED_SINCE_HEADER: &str = "if-modified-since";

/// `UNIX_EPOCH`: sent when there is no earlier list, as the Python client does.
const UNIX_EPOCH: &str = "Thu, 01 Jan 1970 00:00:00 GMT";

/// `DEFAULT_CLIENT_CONFIG["DefaultPorts"]["WireGuard"]["UDP"]`.
const DEFAULT_WIREGUARD_UDP_PORTS: [u16; 6] = [443, 88, 1224, 51820, 500, 4500];

/// Fetches the server list. `if_modified_since` is the `Last-Modified` of the
/// list the caller holds; without it the epoch is sent, which gives the full
/// list. `netzone` is [`Location::netzone`].
pub async fn get_logicals(
    client: &ApiClient,
    if_modified_since: Option<&str>,
    netzone: Option<&str>,
) -> Result<Conditional, Error> {
    let mut headers = netzone_header(netzone);
    headers.push((
        MODIFIED_SINCE_HEADER,
        if_modified_since.unwrap_or(UNIX_EPOCH).to_owned(),
    ));
    client.get_raw(LOGICALS_PATH, &headers).await
}

/// Fetches the loads of the servers: the raw body, for `parse_loads` in
/// `velia-core`.
pub async fn get_loads(client: &ApiClient, netzone: Option<&str>) -> Result<Vec<u8>, Error> {
    let headers = netzone_header(netzone);
    match client.get_raw(LOADS_PATH, &headers).await? {
        Conditional::Modified { body, .. } => Ok(body),
        Conditional::NotModified => Err(Error::Protocol(
            "304 reply to a request that was not conditional".into(),
        )),
    }
}

/// The translated names of the cities and states, as win-app asks
/// for them: `ApiClient.GetCityNamesAsync` of ProtonVPN/win-app, commit
/// bd8380fe92c2b07f07ee6e48858307f12780fcb9 (`src/Api/ProtonVPN.Api/
/// ApiClient.cs`), with the language in `x-pm-locale`
/// (`BaseApiClient.cs`, `Settings.Language`, such as `it-IT`).
/// Copyright (c) 2025 Proton AG, GPL-3.0-or-later.
const CITY_NAMES_PATH: &str = "/vpn/v1/cities/names";
const LOCALE_HEADER: &str = "x-pm-locale";

/// Fetches the names of the cities in `locale` (`it-IT`): the raw body,
/// for `CityNames::from_api_json` in `velia-core`.
pub async fn get_city_names(client: &ApiClient, locale: &str) -> Result<Vec<u8>, Error> {
    let headers = [(LOCALE_HEADER, locale.to_owned())];
    match client.get_raw(CITY_NAMES_PATH, &headers).await? {
        Conditional::Modified { body, .. } => Ok(body),
        Conditional::NotModified => Err(Error::Protocol(
            "304 reply to a request that was not conditional".into(),
        )),
    }
}

fn netzone_header(netzone: Option<&str>) -> Vec<(&'static str, String)> {
    netzone
        .map(|zone| vec![(NETZONE_HEADER, zone.to_owned())])
        .unwrap_or_default()
}

/// The part of `GET /vpn/v2/clientconfig` that Velia reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    pub wireguard_udp_ports: Vec<u16>,
    pub wireguard_tcp_ports: Vec<u16>,
    pub wireguard_tls_ports: Vec<u16>,
    pub change_server: ChangeServerConfig,
}

/// `ChangeServerAttemptLimit`, `ChangeServerShortDelayInSeconds` and
/// `ChangeServerLongDelayInSeconds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeServerConfig {
    pub attempt_limit: u32,
    pub short_delay_secs: u32,
    pub long_delay_secs: u32,
}

impl Default for ChangeServerConfig {
    fn default() -> Self {
        Self {
            attempt_limit: 4,
            short_delay_secs: 90,
            long_delay_secs: 1200,
        }
    }
}

impl Default for ClientConfig {
    /// The ports of Python's `DEFAULT_CLIENT_CONFIG`, and for TLS those of
    /// win-app's `DefaultSettings.cs`.
    fn default() -> Self {
        Self {
            wireguard_udp_ports: DEFAULT_WIREGUARD_UDP_PORTS.to_vec(),
            wireguard_tcp_ports: vec![443],
            wireguard_tls_ports: vec![443],
            change_server: ChangeServerConfig::default(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ClientConfigReply {
    default_ports: Option<Value>,
    change_server_attempt_limit: Option<Value>,
    change_server_short_delay_in_seconds: Option<Value>,
    change_server_long_delay_in_seconds: Option<Value>,
}

/// The valid ports (1-65535) of a JSON array; `default` when none is left.
/// Every container is read with `.get()`, so a malformed one gives the default.
fn lenient_ports(value: Option<&Value>, default: &[u16]) -> Vec<u16> {
    let ports: Vec<u16> = value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_u64)
                .filter_map(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0)
                .collect()
        })
        .unwrap_or_default();
    if ports.is_empty() {
        default.to_vec()
    } else {
        ports
    }
}

/// A positive integer that fits `u32`; `default` otherwise.
fn positive_or(value: Option<Value>, default: u32) -> u32 {
    value
        .as_ref()
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 0)
        .unwrap_or(default)
}

/// Fetches the client configuration. Every field is read leniently: invalid
/// ports are dropped, and a missing, empty, zero or negative value gives the
/// default.
pub async fn get_client_config(client: &ApiClient) -> Result<ClientConfig, Error> {
    let reply: ClientConfigReply = client
        .request(Method::GET, CLIENT_CONFIG_PATH, None)
        .await?;
    let defaults = ClientConfig::default();
    let wire_guard = reply
        .default_ports
        .as_ref()
        .and_then(|p| p.get("WireGuard"));
    let port_list = |name: &str| wire_guard.and_then(|w| w.get(name));
    Ok(ClientConfig {
        wireguard_udp_ports: lenient_ports(port_list("UDP"), &defaults.wireguard_udp_ports),
        wireguard_tcp_ports: lenient_ports(port_list("TCP"), &defaults.wireguard_tcp_ports),
        wireguard_tls_ports: lenient_ports(port_list("TLS"), &defaults.wireguard_tls_ports),
        change_server: ChangeServerConfig {
            attempt_limit: positive_or(
                reply.change_server_attempt_limit,
                defaults.change_server.attempt_limit,
            ),
            short_delay_secs: positive_or(
                reply.change_server_short_delay_in_seconds,
                defaults.change_server.short_delay_secs,
            ),
            long_delay_secs: positive_or(
                reply.change_server_long_delay_in_seconds,
                defaults.change_server.long_delay_secs,
            ),
        },
    })
}

/// The user's physical location as Proton sees it. `Debug` leaves the IP
/// address and the coordinates out: they are the user's.
#[derive(Clone, PartialEq, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Location {
    #[serde(rename = "IP")]
    pub ip: String,
    pub country: String,
    #[serde(rename = "ISP")]
    pub isp: Option<String>,
    /// Latitude in degrees, when the API knows it.
    #[serde(default)]
    pub lat: Option<f64>,
    /// Longitude in degrees, when the API knows it.
    #[serde(default)]
    pub long: Option<f64>,
}

impl std::fmt::Debug for Location {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Location")
            .field("ip", &"<hidden>")
            .field("country", &self.country)
            .field("isp", &self.isp)
            .field("coordinates", &"<hidden>")
            .finish()
    }
}

impl Location {
    /// The `X-PM-netzone` value: the IPv4 address with the last octet set to
    /// 0, as `truncate_ip_address` does. Python raises on anything else; here
    /// an IPv6 or invalid address gives `None` and the header is left out.
    pub fn netzone(&self) -> Option<String> {
        let ip: Ipv4Addr = self.ip.parse().ok()?;
        let [a, b, c, _] = ip.octets();
        Some(Ipv4Addr::new(a, b, c, 0).to_string())
    }
}

/// Fetches the user's location.
pub async fn get_location(client: &ApiClient) -> Result<Location, Error> {
    client.request(Method::GET, LOCATION_PATH, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn location(ip: &str) -> Location {
        Location {
            ip: ip.into(),
            country: "IT".into(),
            isp: None,
            lat: Some(45.4642),
            long: Some(9.19),
        }
    }

    // The user's address
    // never reaches a log through `{:?}`.
    #[test]
    fn debug_hides_the_ip() {
        let text = format!("{:?}", location("203.0.113.77"));
        assert!(!text.contains("203.0.113"), "{text}");
        assert!(!text.contains("45.46"), "{text}");
        assert!(text.contains("IT"), "{text}");
    }

    #[test]
    fn netzone_zeroes_the_last_octet() {
        assert_eq!(
            location("203.0.113.57").netzone().as_deref(),
            Some("203.0.113.0")
        );
        assert_eq!(location("2001:db8::1").netzone(), None);
        assert_eq!(location("not an address").netzone(), None);
        assert_eq!(location("").netzone(), None);
    }
}
