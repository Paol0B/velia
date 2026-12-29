//! HTTP transport: headers, Proton reply decoding, the retry policy, the
//! route of each request, and the session with the renewal of its tokens.

use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use reqwest::{Method, Url};
use rustls::pki_types::CertificateDer;
use secrecy::SecretString;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{Mutex, watch};

use crate::error::Error;
use crate::identity::ClientIdentity;
use crate::pins;
use crate::route::{Route, Router};

mod refresh;
mod response;
mod transport;

use refresh::RefreshLog;
use response::{check_response, interpret_response};
use transport::{Outgoing, Retry, check_path};
pub(crate) use transport::{client_builder, identity_headers, transport_error};

/// The tokens of an authenticated session. `Debug` prints none of them.
#[derive(Clone)]
pub struct SessionTokens {
    pub uid: String,
    pub access_token: SecretString,
    pub refresh_token: SecretString,
}

impl fmt::Debug for SessionTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTokens")
            .field("uid", &"[REDACTED]")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .finish()
    }
}

/// The session and the count of its changes, which move together under one lock.
#[derive(Default)]
struct SessionState {
    tokens: Option<SessionTokens>,
    generation: u64,
}

struct HumanVerification {
    token: SecretString,
    token_type: String,
}

/// The reply to a conditional `GET`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conditional {
    /// 304: what the caller has is current.
    NotModified,
    /// The body as the server sent it, and its `Last-Modified` header.
    Modified {
        body: Vec<u8>,
        last_modified: Option<String>,
    },
}

/// Client for the Proton VPN API over TLS with pinned server keys.
///
/// It holds the session, renews its tokens on a 401, finds the alternative
/// route when the API does not answer (see [`crate::route`]) and can be shared
/// between tasks: every method takes `&self`.
///
/// Never cancel a request once it may have been sent: a `POST /auth/refresh`
/// dropped after it reached the server loses the rotated refresh token. A
/// shutdown waits for a refresh in flight with [`Self::wait_refresh_idle`].
pub struct ApiClient {
    identity: ClientIdentity,
    router: Router,
    /// Never held across an `.await`.
    session: RwLock<SessionState>,
    /// Never held across an `.await`.
    human_verification: RwLock<Option<HumanVerification>>,
    /// The session generation, for [`Self::session_changes`].
    session_changes: watch::Sender<u64>,
    /// Held while a refresh runs, so that concurrent 401s refresh once.
    refreshing: Mutex<RefreshLog>,
    /// Refreshes finished so far, to tell the requests that waited for one.
    refreshes_finished: AtomicU64,
}

impl fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiClient")
            .field("base_url", &self.router.direct_base())
            .field("route", &self.router.route())
            .field("identity", &self.identity)
            .field("has_session", &read(&self.session).tokens.is_some())
            .field(
                "has_human_verification",
                &read(&self.human_verification).is_some(),
            )
            .finish_non_exhaustive()
    }
}

/// A poisoned lock still holds a whole value: every change under these locks
/// is a single assignment.
pub(crate) fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

fn parse_base_url(base_url: &str, allow_http: bool) -> Result<String, Error> {
    let url = Url::parse(base_url)
        .map_err(|e| Error::Protocol(format!("invalid base URL {base_url}: {e}")))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        scheme => {
            return Err(Error::Tls(format!(
                "refusing base URL with scheme {scheme}: only https is allowed"
            )));
        }
    }
    if url.host_str().is_none() {
        return Err(Error::Protocol(format!(
            "base URL without host: {base_url}"
        )));
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

impl ApiClient {
    /// Client for `base_url` with the Proton API pins. Only `https://` URLs.
    pub fn new(base_url: &str, identity: ClientIdentity) -> Result<Self, Error> {
        Self::with_tls(base_url, identity, pins::proton_pins(), Vec::new())
    }

    /// Client for `base_url` that trusts the Mozilla roots plus `extra_roots`
    /// and accepts only server keys whose SHA-256 SPKI digest is in `pins`.
    /// Only `https://` URLs; an empty `pins` is refused.
    pub fn with_tls(
        base_url: &str,
        identity: ClientIdentity,
        pins: Vec<[u8; 32]>,
        extra_roots: Vec<CertificateDer<'static>>,
    ) -> Result<Self, Error> {
        let base_url = parse_base_url(base_url, false)?;
        let tls = pins::pinned_client_config(pins, extra_roots)?;
        Self::from_parts(tls, base_url, identity, false)
    }

    /// Client that also accepts `http://`, for fake servers in tests. It has
    /// no DNS-over-HTTPS endpoint until [`Self::set_doh_endpoints_for_tests`],
    /// so that no test asks the real providers. Its address policy is
    /// `AddressPolicy::TestRanges`: loopback and the documentation and
    /// benchmarking ranges are accepted as API addresses, for the fake
    /// servers of the tests and of the VM.
    #[cfg(feature = "insecure-test-transport")]
    pub fn new_insecure_for_tests(base_url: &str, identity: ClientIdentity) -> Self {
        let base_url = parse_base_url(base_url, true).expect("valid test base URL");
        let tls = pins::pinned_client_config(pins::proton_pins(), Vec::new())
            .expect("TLS configuration with the built-in pins");
        Self::from_parts(tls, base_url, identity, true).expect("HTTP client for tests")
    }

    fn from_parts(
        tls: rustls::ClientConfig,
        base_url: String,
        identity: ClientIdentity,
        allow_http: bool,
    ) -> Result<Self, Error> {
        Ok(Self {
            router: Router::new(tls, base_url, identity.clone(), allow_http)?,
            identity,
            session: RwLock::new(SessionState::default()),
            human_verification: RwLock::new(None),
            session_changes: watch::Sender::new(0),
            refreshing: Mutex::new(RefreshLog::default()),
            refreshes_finished: AtomicU64::new(0),
        })
    }

    /// The identity sent with every request.
    pub fn identity(&self) -> &ClientIdentity {
        &self.identity
    }

    /// Turns the alternative route on or off; it is on by default. Off, the
    /// client goes back to the direct route and never asks a DNS-over-HTTPS
    /// provider.
    pub fn set_alternative_routing(&self, enabled: bool) {
        self.router.set_enabled(enabled);
    }

    /// The route the requests take now.
    pub fn route(&self) -> Route {
        self.router.route()
    }

    /// Tells the client whether the kill switch blocks the network and the
    /// system DNS; it is not blocked by default.
    /// Blocked, every name of the API, direct or alternative, resolves with
    /// DNS-over-HTTPS (A and AAAA, the providers of the alternative route),
    /// never with the system resolver, and only with the alternative route
    /// on: off, every request fails with [`Error::KillSwitchBlocked`] and
    /// nothing is asked. A change of the value forgets the resolutions.
    pub fn set_network_blocked(&self, blocked: bool) {
        self.router.set_blocked(blocked);
    }

    /// Whether the client treats the network as blocked.
    pub fn network_blocked(&self) -> bool {
        self.router.blocked()
    }

    /// Waits until no token refresh runs; whether that happened within `limit`.
    pub async fn wait_refresh_idle(&self, limit: Duration) -> bool {
        tokio::time::timeout(limit, self.refreshing.lock())
            .await
            .is_ok()
    }

    /// Replaces the DNS-over-HTTPS endpoints, full URLs such as
    /// `http://127.0.0.1:8053/dns-query`. With an `http://` endpoint a test
    /// client reaches the alternative host over `http://`.
    #[cfg(feature = "insecure-test-transport")]
    pub fn set_doh_endpoints_for_tests(&self, urls: Vec<String>) {
        self.router.set_doh_endpoints(urls);
    }

    /// Replaces the keys accepted on the alternative route.
    #[cfg(feature = "insecure-test-transport")]
    pub fn set_alternative_pins_for_tests(&self, pins: Vec<[u8; 32]>) {
        self.router.set_alternative_pins(pins);
    }

    /// Replaces the address policy of the DNS-over-HTTPS answers and the
    /// IP-literal hosts: `TestRanges` for a client built with
    /// [`Self::new`] or [`Self::with_tls`] that talks to fake servers, or
    /// `Public` to check the production policy on a test client.
    #[cfg(feature = "insecure-test-transport")]
    pub fn set_address_policy_for_tests(&self, policy: crate::doh::AddressPolicy) {
        self.router.set_address_policy(policy);
    }

    /// Uses `resolver` where the client would ask the system resolver, so
    /// that a test can see whether it is asked.
    #[cfg(feature = "insecure-test-transport")]
    pub fn set_system_resolver_for_tests(
        &self,
        resolver: std::sync::Arc<dyn reqwest::dns::Resolve>,
    ) {
        self.router.set_system_resolver(resolver);
    }

    /// Sends `x-pm-uid` and `Authorization: Bearer` on the following requests
    /// and renews the tokens when they expire.
    pub fn set_session(&self, tokens: SessionTokens) {
        self.change_session(|session| *session = Some(tokens));
    }

    pub fn clear_session(&self) {
        self.change_session(|session| *session = None);
    }

    /// The current tokens, which change when a refresh renews them.
    pub fn session_tokens(&self) -> Option<SessionTokens> {
        read(&self.session).tokens.clone()
    }

    /// A counter that grows on every [`Self::set_session`],
    /// [`Self::clear_session`] and refresh, to store the latest tokens.
    pub fn session_changes(&self) -> watch::Receiver<u64> {
        self.session_changes.subscribe()
    }

    /// Sends the human verification token and its type on the following requests.
    pub fn set_human_verification(&self, token: String, token_type: String) {
        *write(&self.human_verification) = Some(HumanVerification {
            token: SecretString::from(token),
            token_type,
        });
    }

    /// Stops sending the human verification headers. Call it once the login
    /// that needed them succeeds: win-app and python-proton-core send them only
    /// on the repeated request.
    pub fn clear_human_verification(&self) {
        *write(&self.human_verification) = None;
    }

    /// Sends a request to `path` (starting with `/`) with an optional JSON body
    /// and decodes the reply. 408 and 502 are retried at once, 429 and 503 after
    /// `Retry-After` or 3 to 8 seconds, for at most 3 attempts in total. A
    /// `Retry-After` over 60 seconds is not waited: the request ends with
    /// [`Error::RetryAfterTooLong`].
    ///
    /// A request that never left, because the connection or the TLS handshake
    /// failed, is repeated once on the route a search finds (see
    /// [`crate::route`]); a request that may have reached the server never is.
    ///
    /// While the network is blocked (see [`Self::set_network_blocked`]), a
    /// request that never left is first repeated once on the same route,
    /// with the name resolved again over DNS-over-HTTPS and, after a refused
    /// connection, 200 ms later; and a `GET`, `HEAD`, `PUT`, `DELETE`,
    /// `OPTIONS` or `TRACE` whose connection is reset is repeated 200 ms
    /// later, within the same 3 attempts: re-applying the kill switch rules
    /// may reset or refuse connections for a moment.
    ///
    /// A 401 to a request sent with a session renews the tokens with
    /// `POST /auth/refresh` and repeats the request once; never for the
    /// refresh itself, `POST /auth/info`, `POST /auth` and `DELETE /auth`. When
    /// the server refuses the renewal the session is cleared and the request
    /// ends with [`Error::SessionExpired`]; any other failure of the renewal
    /// keeps the session and ends the request with that error, as it ends the
    /// requests that waited for that renewal.
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, Error> {
        let body = body
            .map(serde_json::to_vec)
            .transpose()
            .map_err(|e| Error::Protocol(format!("cannot encode the request body: {e}")))?;
        self.execute(&method, path, body.as_deref(), &[], |status, _, bytes| {
            interpret_response(status, bytes)
        })
        .await
    }

    /// Sends a request with `tokens` instead of the client's session, and
    /// decodes the reply. A 401 renews nothing, and the client's session is
    /// left as it is.
    pub(crate) async fn request_with_tokens<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        tokens: &SessionTokens,
    ) -> Result<T, Error> {
        check_path(path)?;
        let outgoing = Outgoing {
            method: &method,
            path,
            headers: self.headers_for(Some(tokens), false)?,
            body: None,
            retry: Retry::Request,
        };
        self.send_routed(outgoing, &|status, _, bytes| {
            interpret_response(status, bytes)
        })
        .await
    }

    /// `GET` with extra headers, for replies that are kept as bytes. Retry and
    /// refresh behave as in [`Self::request`]. 304 gives
    /// [`Conditional::NotModified`]; a 2xx reply must carry `Code` 1000 or
    /// 1001, and its body is returned as it came, with the `Last-Modified`
    /// header.
    pub(crate) async fn get_raw(
        &self,
        path: &str,
        headers: &[(&'static str, String)],
    ) -> Result<Conditional, Error> {
        self.execute(
            &Method::GET,
            path,
            None,
            headers,
            |status, reply_headers, bytes| {
                if status == 304 {
                    return Ok(Conditional::NotModified);
                }
                check_response(status, bytes)?;
                let last_modified = reply_headers
                    .get(reqwest::header::LAST_MODIFIED)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                Ok(Conditional::Modified {
                    body: std::mem::take(bytes),
                    last_modified,
                })
            },
        )
        .await
    }

    /// Changes the session and tells the watchers.
    fn change_session(&self, change: impl FnOnce(&mut Option<SessionTokens>)) {
        let generation = {
            let mut state = write(&self.session);
            change(&mut state.tokens);
            state.generation += 1;
            state.generation
        };
        self.publish(generation);
    }

    /// Publishes `generation` after the session lock is released, so that a
    /// watcher holding a borrow can never block the session. Two changes may
    /// publish out of order: an older generation never replaces a newer one.
    fn publish(&self, generation: u64) {
        self.session_changes.send_if_modified(|published| {
            let newer = generation > *published;
            if newer {
                *published = generation;
            }
            newer
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PROTON_VPN_API;
    use serde_json::Value;

    fn identity() -> ClientIdentity {
        ClientIdentity::new("0.1.0", "fedora", "45")
    }

    #[test]
    fn plain_http_is_refused() {
        let err = ApiClient::new("http://vpn-api.proton.me", identity()).unwrap_err();
        assert!(matches!(err, Error::Tls(_)), "{err}");
        let err = ApiClient::with_tls("http://localhost:8080", identity(), vec![[1u8; 32]], vec![])
            .unwrap_err();
        assert!(matches!(err, Error::Tls(_)), "{err}");
    }

    #[test]
    fn empty_pin_set_is_refused() {
        let err = ApiClient::with_tls(PROTON_VPN_API, identity(), vec![], vec![]).unwrap_err();
        assert!(matches!(err, Error::Tls(_)), "{err}");
    }

    #[test]
    fn https_base_url_is_accepted() {
        ApiClient::new(PROTON_VPN_API, identity()).unwrap();
    }

    fn secret_tokens() -> SessionTokens {
        SessionTokens {
            uid: "uid-secret".into(),
            access_token: SecretString::from("access-secret"),
            refresh_token: SecretString::from("refresh-secret"),
        }
    }

    #[test]
    fn debug_hides_session_secrets() {
        let client = ApiClient::new(PROTON_VPN_API, identity()).unwrap();
        client.set_session(secret_tokens());
        client.set_human_verification("hv-secret".into(), "captcha".into());
        let debug = format!("{client:?}");
        for secret in ["uid-secret", "access-secret", "refresh-secret", "hv-secret"] {
            assert!(!debug.contains(secret), "{debug}");
        }
    }

    #[test]
    fn session_tokens_debug_is_redacted() {
        let debug = format!("{:?}", secret_tokens());
        for secret in ["uid-secret", "access-secret", "refresh-secret"] {
            assert!(!debug.contains(secret), "{debug}");
        }
        assert!(debug.contains("[REDACTED]"), "{debug}");
    }

    #[test]
    fn client_and_request_can_move_between_threads() {
        fn assert_send<T: Send>(_: &T) {}
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ApiClient>();
        let client = ApiClient::new(PROTON_VPN_API, identity()).unwrap();
        // No lock guard lives across an `.await` of the request or the refresh.
        assert_send(&client.request::<Value>(Method::GET, "/vpn/v2", None));
    }

    #[test]
    fn session_changes_count_every_change() {
        let client = ApiClient::new(PROTON_VPN_API, identity()).unwrap();
        let changes = client.session_changes();
        assert_eq!(*changes.borrow(), 0);
        client.set_session(secret_tokens());
        assert_eq!(*changes.borrow(), 1);
        assert!(client.session_tokens().is_some());
        client.clear_session();
        assert_eq!(*changes.borrow(), 2);
        assert!(client.session_tokens().is_none());
    }
}
