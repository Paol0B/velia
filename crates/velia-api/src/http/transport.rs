use std::time::{Duration, Instant};

use reqwest::header::{
    AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, USER_AGENT,
};
use reqwest::{Method, Url};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use super::refresh::refreshes_on_401;
use super::{ApiClient, SessionTokens, read};
use crate::doh::ResolveFailed;
use crate::error::Error;
use crate::identity::ClientIdentity;
use crate::pins;
use crate::route::Target;

const MAX_ATTEMPTS: u32 = 3;

/// The most a reply's `Content-Length` makes the client reserve before a byte arrives.
const MAX_PRESIZE: usize = 64 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// An idle connection is closed after this time instead of being reused:
/// Proton closes idle connections after about 10 s.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest `Retry-After` the client waits; a longer one ends the request.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(60);

/// While the network is blocked, the wait before a request is repeated after
/// a reset or a refused connection: re-applying the kill switch rules resets
/// and refuses connections for a few milliseconds.
const RESET_PAUSE: Duration = Duration::from_millis(200);

const X_PM_APPVERSION: HeaderName = HeaderName::from_static("x-pm-appversion");

const X_PM_UID: HeaderName = HeaderName::from_static("x-pm-uid");

const X_PM_HV_TOKEN: HeaderName = HeaderName::from_static("x-pm-human-verification-token");

const X_PM_HV_TOKEN_TYPE: HeaderName =
    HeaderName::from_static("x-pm-human-verification-token-type");

/// `Bearer <token>`, built in a buffer that is zeroed on drop.
fn bearer(access_token: &SecretString) -> Result<HeaderValue, Error> {
    let access_token = access_token.expose_secret();
    let mut value = Zeroizing::new(String::with_capacity("Bearer ".len() + access_token.len()));
    value.push_str("Bearer ");
    value.push_str(access_token);
    header_value(&AUTHORIZATION, &value, true)
}

pub(crate) fn client_builder(tls: rustls::ClientConfig) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        // Proxy variables are ignored, as python-proton-core does.
        .no_proxy()
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(1)
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
}

/// The value is never part of the error: it may be a token.
fn header_value(name: &HeaderName, value: &str, sensitive: bool) -> Result<HeaderValue, Error> {
    let mut value = HeaderValue::from_str(value)
        .map_err(|_| Error::Protocol(format!("invalid value for header {name}")))?;
    value.set_sensitive(sensitive);
    Ok(value)
}

/// `x-pm-appversion` and `User-Agent`.
pub(crate) fn identity_headers(identity: &ClientIdentity) -> Result<HeaderMap, Error> {
    let mut headers = HeaderMap::new();
    headers.insert(
        X_PM_APPVERSION,
        header_value(&X_PM_APPVERSION, &identity.app_version, false)?,
    );
    headers.insert(
        USER_AGENT,
        header_value(&USER_AGENT, &identity.user_agent, false)?,
    );
    Ok(headers)
}

/// Which replies [`ApiClient::send`] repeats.
#[derive(Clone, Copy)]
pub(super) enum Retry {
    /// 408 and 502 at once, 429 and 503 after a wait.
    Request,
    /// As [`Retry::Request`], and 409 at once: a conflict on Proton's side,
    /// for `POST /auth/refresh` as python-proton-core `async_refresh` (commit
    /// 9bd4662ddde2d439e4e8c900f0431e23958bd512, `proton/session/api.py`).
    Refresh,
}

/// How long to wait before retrying a reply with `status`, or `None` when the
/// status is not retried.
fn retry_wait(retry: Retry, status: u16, retry_after: Option<&str>) -> Option<Duration> {
    match status {
        409 if matches!(retry, Retry::Refresh) => Some(Duration::ZERO),
        408 | 502 => Some(Duration::ZERO),
        429 | 503 => Some(
            retry_after
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs)
                .unwrap_or_else(|| Duration::from_millis(rand::random_range(3000..=8000))),
        ),
        _ => None,
    }
}

/// The wait in seconds when it is over [`MAX_RETRY_WAIT`].
fn over_cap(wait: Duration) -> Option<u64> {
    (wait > MAX_RETRY_WAIT).then_some(wait.as_secs())
}

pub(crate) fn transport_error(err: reqwest::Error) -> Error {
    match find_rustls_error(&err) {
        Some(tls) => Error::Tls(pins::pin_mismatch_message(tls).unwrap_or_else(|| tls.to_string())),
        None => Error::Network(error_chain(&err)),
    }
}

/// rustls errors reach reqwest wrapped in `io::Error`, whose `source()` skips
/// the wrapped error, so the walk also looks inside each `io::Error`.
fn find_rustls_error<'a>(err: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    let mut current = Some(err);
    while let Some(e) = current {
        if let Some(tls) = e.downcast_ref::<rustls::Error>() {
            return Some(tls);
        }
        if let Some(inner) = e
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .and_then(|inner| find_rustls_error(inner))
        {
            return Some(inner);
        }
        current = e.source();
    }
    None
}

/// The first `T` in the chain of `err`, also inside each `io::Error`.
fn find_in_chain<'a, T: std::error::Error + 'static>(
    err: &'a (dyn std::error::Error + 'static),
) -> Option<&'a T> {
    let mut current = Some(err);
    while let Some(e) = current {
        if let Some(found) = e.downcast_ref::<T>() {
            return Some(found);
        }
        if let Some(inner) = e
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .and_then(|inner| find_in_chain::<T>(inner))
        {
            return Some(inner);
        }
        current = e.source();
    }
    None
}

/// The kind of the first `io::Error` in the chain of `err`.
fn io_error_kind(err: &(dyn std::error::Error + 'static)) -> Option<std::io::ErrorKind> {
    find_in_chain::<std::io::Error>(err).map(std::io::Error::kind)
}

/// The connection was reset or broken after it was open.
fn was_reset(err: &reqwest::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
    matches!(
        io_error_kind(err),
        Some(ConnectionReset | ConnectionAborted | BrokenPipe)
    )
}

fn error_chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(e) = source {
        text.push_str(": ");
        text.push_str(&e.to_string());
        source = e.source();
    }
    text
}

/// A request as [`ApiClient::send_routed`] sends it.
pub(super) struct Outgoing<'a> {
    pub(super) method: &'a Method,
    pub(super) path: &'a str,
    pub(super) headers: HeaderMap,
    pub(super) body: Option<&'a [u8]>,
    pub(super) retry: Retry,
}

/// What became of a request.
enum Exchange<T> {
    /// A reply came, or the request failed after it may have reached the
    /// server.
    Done(Result<T, Error>),
    /// The attempt begun at `started` never left: the name resolution, the
    /// connection or the TLS handshake failed.
    NotSent {
        error: Error,
        started: Instant,
        why: Unsent,
    },
}

/// Why a request never left.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unsent {
    /// The name could not be resolved with DNS-over-HTTPS.
    Resolution,
    /// The connection was refused.
    Refused,
    /// Anything else: a timeout, an unreachable network, a TLS failure.
    Other,
}

/// The resolver refused because the kill switch blocks and the alternative
/// route is off.
fn resolver_refused(err: &reqwest::Error) -> bool {
    find_in_chain::<ResolveFailed>(err).is_some_and(|failed| failed.0 == Error::KillSwitchBlocked)
}

fn unsent_cause(err: &reqwest::Error) -> Unsent {
    if find_in_chain::<ResolveFailed>(err).is_some() {
        Unsent::Resolution
    } else if io_error_kind(err) == Some(std::io::ErrorKind::ConnectionRefused) {
        Unsent::Refused
    } else {
        Unsent::Other
    }
}

pub(super) fn check_path(path: &str) -> Result<(), Error> {
    if path.starts_with('/') {
        Ok(())
    } else {
        Err(Error::Protocol(format!(
            "API path must start with '/': {path}"
        )))
    }
}

fn url_for(base_url: &str, path: &str) -> Result<Url, Error> {
    check_path(path)?;
    Url::parse(&format!("{base_url}{path}"))
        .map_err(|e| Error::Protocol(format!("invalid API path {path}: {e}")))
}

/// Sends `outgoing` to `target` with its retry policy. `attempt` counts the
/// attempts across routes: one that never left is not counted, so at most
/// [`MAX_ATTEMPTS`] are sent in all.
async fn send<T>(
    target: &Target,
    outgoing: &Outgoing<'_>,
    decode: &impl Fn(u16, &HeaderMap, &mut Vec<u8>) -> Result<T, Error>,
    attempt: &mut u32,
) -> Exchange<T> {
    let url = match url_for(&target.base_url, outgoing.path) {
        Ok(url) => url,
        Err(err) => return Exchange::Done(Err(err)),
    };
    loop {
        let mut request = target
            .http
            .request(outgoing.method.clone(), url.clone())
            .headers(outgoing.headers.clone());
        if let Some(body) = outgoing.body {
            request = request.body(body.to_vec());
        }
        let started = Instant::now();
        let response = match request.send().await {
            Ok(response) => response,
            Err(err)
                if target.blocked
                    && !err.is_connect()
                    && outgoing.method.is_idempotent()
                    && was_reset(&err)
                    && *attempt < MAX_ATTEMPTS =>
            {
                tracing::debug!(
                    error = %transport_error(err.without_url()),
                    "connection reset, repeating the request"
                );
                tokio::time::sleep(RESET_PAUSE).await;
                *attempt += 1;
                continue;
            }
            // The alternative route went off while the name resolved.
            Err(err) if resolver_refused(&err) => {
                return Exchange::Done(Err(Error::KillSwitchBlocked));
            }
            Err(err) if err.is_connect() => {
                return Exchange::NotSent {
                    why: unsent_cause(&err),
                    error: transport_error(err),
                    started,
                };
            }
            Err(err) => return Exchange::Done(Err(transport_error(err))),
        };
        let status = response.status().as_u16();
        let reply_headers = response.headers().clone();
        let retry_after = reply_headers
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        // Read into a Vec that `decode` may take, so that a large body is never copied.
        let mut response = response;
        let mut bytes = Vec::with_capacity(
            response
                .content_length()
                .and_then(|length| usize::try_from(length).ok())
                .map_or(0, |length| length.min(MAX_PRESIZE)),
        );
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(err) => return Exchange::Done(Err(transport_error(err))),
            }
        }

        match decode(status, &reply_headers, &mut bytes) {
            Err(Error::Api(api)) if *attempt < MAX_ATTEMPTS => {
                let Some(wait) =
                    retry_wait(outgoing.retry, api.http_status, retry_after.as_deref())
                else {
                    return Exchange::Done(Err(Error::Api(api)));
                };
                if let Some(retry_after_secs) = over_cap(wait) {
                    return Exchange::Done(Err(Error::RetryAfterTooLong {
                        api,
                        retry_after_secs,
                    }));
                }
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
                *attempt += 1;
            }
            result => return Exchange::Done(result),
        }
    }
}

impl ApiClient {
    /// The common path of [`Self::request`] and [`Self::get_raw`]: sends the
    /// request, renews the session on a 401 and repeats it once. `decode`
    /// turns the status, headers and body of a reply into the result.
    pub(super) async fn execute<T>(
        &self,
        method: &Method,
        path: &str,
        body: Option<&[u8]>,
        extra_headers: &[(&'static str, String)],
        decode: impl Fn(u16, &HeaderMap, &mut Vec<u8>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        url_for(self.router.direct_base(), path)?;
        let build = || -> Result<(HeaderMap, Option<u64>), Error> {
            let (mut headers, generation) = self.headers(body.is_some())?;
            for (name, value) in extra_headers {
                let name = HeaderName::from_static(name);
                let value = header_value(&name, value, false)?;
                headers.insert(name, value);
            }
            Ok((headers, generation))
        };

        let outgoing = |headers| Outgoing {
            method,
            path,
            headers,
            body,
            retry: Retry::Request,
        };
        let (headers, generation) = build()?;
        let result = self.send_routed(outgoing(headers), &decode).await;
        let access_token_refused =
            matches!(&result, Err(Error::Api(api)) if api.http_status == 401);
        match generation {
            Some(generation) if access_token_refused && refreshes_on_401(method, path) => {
                self.refresh_session(generation).await?;
                let (headers, _) = build()?;
                self.send_routed(outgoing(headers), &decode).await
            }
            _ => result,
        }
    }

    /// Sends the request on the current route, without any refresh. A
    /// request that never left is repeated once, on the route that
    /// [`crate::route`] finds, within the same [`MAX_ATTEMPTS`].
    ///
    /// When a change of the kill switch's blocked state ended the route
    /// search, the request never left: it goes once more, from the start,
    /// with the new state, so that the caller never sees
    /// that change as an API that cannot be reached.
    pub(super) async fn send_routed<T>(
        &self,
        outgoing: Outgoing<'_>,
        decode: &impl Fn(u16, &HeaderMap, &mut Vec<u8>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        match self.send_routed_once(&outgoing, decode).await {
            Err(e) if crate::route::is_blocked_state_change(&e) => {
                tracing::info!("the kill switch state changed during the route search: once more");
                self.send_routed_once(&outgoing, decode).await
            }
            other => other,
        }
    }

    async fn send_routed_once<T>(
        &self,
        outgoing: &Outgoing<'_>,
        decode: &impl Fn(u16, &HeaderMap, &mut Vec<u8>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut attempt = 1;
        let target = self.router.target().await?;
        let (error, started) = match self
            .send_once_more(&target, outgoing, decode, &mut attempt)
            .await
        {
            Exchange::Done(result) => return result,
            Exchange::NotSent { error, started, .. } => (error, started),
        };
        let target = self.router.recover(&target, error, started).await?;
        match send(&target, outgoing, decode, &mut attempt).await {
            Exchange::Done(result) => result,
            Exchange::NotSent { error, .. } => Err(error),
        }
    }

    /// [`send`], and while blocked, once more on the same target when the
    /// request never left though its name resolved:
    ///
    /// - refused: the kill switch rules are being applied again; the
    ///   resolution is forgotten, and the request repeated after
    ///   [`RESET_PAUSE`] with a new one;
    /// - anything else (a timeout, a TLS failure): DoH is asked again, and
    ///   the request repeated only when the answer gives other addresses,
    ///   so that the route search keeps its time.
    ///
    /// DoH only, never the system. The time of the first attempt counts in
    /// the search that may follow.
    async fn send_once_more<T>(
        &self,
        target: &Target,
        outgoing: &Outgoing<'_>,
        decode: &impl Fn(u16, &HeaderMap, &mut Vec<u8>) -> Result<T, Error>,
        attempt: &mut u32,
    ) -> Exchange<T> {
        let (error, started, why) = match send(target, outgoing, decode, attempt).await {
            Exchange::NotSent {
                error,
                started,
                why,
            } if target.blocked && why != Unsent::Resolution => (error, started, why),
            exchange => return exchange,
        };
        let repeat = if why == Unsent::Refused {
            tracing::debug!("connection refused while blocked, resolving again");
            self.router.forget_resolution(&target.base_url);
            tokio::time::sleep(RESET_PAUSE).await;
            true
        } else {
            let other = self.router.resolve_again(&target.base_url).await;
            tracing::debug!(
                other_addresses = other,
                "connection failed while blocked, resolved again"
            );
            other
        };
        if !repeat {
            return Exchange::NotSent {
                error,
                started,
                why,
            };
        }
        match send(target, outgoing, decode, attempt).await {
            Exchange::NotSent { error, why, .. } => Exchange::NotSent {
                error,
                started,
                why,
            },
            done => done,
        }
    }

    /// The headers of a request with the current session, and the session
    /// generation they carry, `None` without a session.
    fn headers(&self, json_body: bool) -> Result<(HeaderMap, Option<u64>), Error> {
        let state = read(&self.session);
        let headers = self.headers_for(state.tokens.as_ref(), json_body)?;
        Ok((headers, state.tokens.as_ref().map(|_| state.generation)))
    }

    pub(super) fn headers_for(
        &self,
        session: Option<&SessionTokens>,
        json_body: bool,
    ) -> Result<HeaderMap, Error> {
        let mut headers = identity_headers(&self.identity)?;
        if let Some(session) = session {
            headers.insert(X_PM_UID, header_value(&X_PM_UID, &session.uid, true)?);
            headers.insert(AUTHORIZATION, bearer(&session.access_token)?);
        }
        if let Some(hv) = read(&self.human_verification).as_ref() {
            headers.insert(
                X_PM_HV_TOKEN,
                header_value(&X_PM_HV_TOKEN, hv.token.expose_secret(), true)?,
            );
            headers.insert(
                X_PM_HV_TOKEN_TYPE,
                header_value(&X_PM_HV_TOKEN_TYPE, &hv.token_type, false)?,
            );
        }
        if json_body {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        Ok(headers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_policy_follows_the_spec() {
        for retry in [Retry::Request, Retry::Refresh] {
            assert_eq!(retry_wait(retry, 408, None), Some(Duration::ZERO));
            assert_eq!(retry_wait(retry, 502, None), Some(Duration::ZERO));
            assert_eq!(
                retry_wait(retry, 429, Some("1")),
                Some(Duration::from_secs(1))
            );
            assert_eq!(retry_wait(retry, 503, Some(" 0 ")), Some(Duration::ZERO));
            for status in [200, 400, 401, 403, 404, 422, 500, 504] {
                assert_eq!(
                    retry_wait(retry, status, Some("1")),
                    None,
                    "status {status}"
                );
            }
        }
        assert_eq!(retry_wait(Retry::Request, 409, Some("1")), None);
        assert_eq!(retry_wait(Retry::Refresh, 409, None), Some(Duration::ZERO));
    }

    #[test]
    fn waits_over_60_seconds_are_refused() {
        assert_eq!(over_cap(Duration::from_secs(60)), None);
        assert_eq!(over_cap(Duration::from_secs(61)), Some(61));
        assert_eq!(over_cap(Duration::from_secs(3600)), Some(3600));
        assert_eq!(over_cap(Duration::from_millis(8000)), None);
    }

    #[tokio::test]
    async fn logged_errors_carry_no_url() {
        // The debug lines log `err.without_url()`: a URL may carry a query.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let tls = pins::pinned_client_config(pins::proton_pins(), Vec::new()).unwrap();
        let err = client_builder(tls)
            .build()
            .unwrap()
            .get(format!("http://{closed}/vpn/v1/logicals?SecretFilter=all"))
            .send()
            .await
            .unwrap_err();
        assert!(
            transport_error(err.without_url())
                .to_string()
                .find("SecretFilter")
                .is_none()
        );
    }

    #[test]
    fn missing_retry_after_waits_3_to_8_seconds() {
        let not_seconds = Some("Wed, 21 Oct 2015 07:28:00 GMT");
        for retry_after in [None, not_seconds, Some("-1"), Some("")] {
            for _ in 0..100 {
                let wait = retry_wait(Retry::Request, 429, retry_after).unwrap();
                assert!(wait >= Duration::from_secs(3), "{wait:?}");
                assert!(wait <= Duration::from_secs(8), "{wait:?}");
            }
        }
    }
}
