use std::sync::atomic::Ordering;

use reqwest::Method;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::response::interpret_response;
use super::transport::{Outgoing, Retry};
use super::{ApiClient, SessionTokens, read, write};
use crate::error::Error;

const REFRESH_PATH: &str = "/auth/refresh";

/// Body of `POST /auth/refresh`.
///
/// Source: ProtonMail/python-proton-core, commit
/// 9bd4662ddde2d439e4e8c900f0431e23958bd512, `proton/session/api.py`
/// (`async_refresh`). Copyright (c) 2023 Proton AG, GPL-3.0-or-later.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct RefreshRequest<'a> {
    response_type: &'static str,
    grant_type: &'static str,
    refresh_token: &'a str,
    #[serde(rename = "RedirectURI")]
    redirect_uri: &'static str,
}

/// Reply of `POST /auth/refresh`. No `Debug`: it carries the tokens.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RefreshReply {
    access_token: SecretString,
    refresh_token: SecretString,
}

/// The outcome of the last refresh, kept under [`ApiClient::refreshing`]: the
/// requests that waited for a refresh that failed without ending the session
/// end with its error instead of refreshing in turn.
#[derive(Default)]
pub(super) struct RefreshLog {
    failure: Option<Error>,
}

/// Whether a 401 to `method path` means an expired access token. It does not
/// for the refresh itself and the login steps. It does for the logout: a 401
/// with an expired access token does not prove the session ended, so it is
/// renewed and the logout sent again.
pub(super) fn refreshes_on_401(method: &Method, path: &str) -> bool {
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    match path {
        REFRESH_PATH | "/auth/info" => false,
        "/auth" => *method != Method::POST,
        _ => true,
    }
}

/// Replies to `POST /auth/refresh` that end the session: 400, 401 and 422,
/// including a human verification request (422 with code 9001, or 12087).
fn refresh_refused(err: &Error) -> bool {
    match err {
        Error::Api(api) => matches!(api.http_status, 400 | 401 | 422),
        Error::HumanVerificationRequired(_) => true,
        _ => false,
    }
}

/// The JSON body of `POST /auth/refresh`, in a buffer that is zeroed on drop.
fn refresh_body(refresh_token: &SecretString) -> Result<Zeroizing<Vec<u8>>, Error> {
    let refresh_token = refresh_token.expose_secret();
    // Room for the fixed fields and the token with every byte escaped, so the
    // buffer never grows and leaves an unzeroed copy behind.
    let mut body = Zeroizing::new(Vec::with_capacity(128 + 6 * refresh_token.len()));
    serde_json::to_writer(
        &mut *body,
        &RefreshRequest {
            response_type: "token",
            grant_type: "refresh_token",
            refresh_token,
            redirect_uri: "http://protonmail.ch",
        },
    )
    .map_err(|e| Error::Protocol(format!("cannot encode the refresh request: {e}")))?;
    Ok(body)
}

impl ApiClient {
    /// Renews `tokens`, a session other than the client's own, with
    /// `POST /auth/refresh`: the client's session is left as it is. `None`
    /// when the server refuses, as it does for a session it no longer knows.
    pub(crate) async fn refreshed_tokens(
        &self,
        tokens: &SessionTokens,
    ) -> Result<Option<SessionTokens>, Error> {
        let body = refresh_body(&tokens.refresh_token)?;
        let outgoing = Outgoing {
            method: &Method::POST,
            path: REFRESH_PATH,
            headers: self.headers_for(Some(tokens), true)?,
            body: Some(&body),
            retry: Retry::Refresh,
        };
        let reply = self
            .send_routed(outgoing, &|status, _, bytes| {
                interpret_response::<RefreshReply>(status, bytes)
            })
            .await;
        match reply {
            Ok(reply) => Ok(Some(SessionTokens {
                uid: tokens.uid.clone(),
                access_token: reply.access_token,
                refresh_token: reply.refresh_token,
            })),
            Err(e) if refresh_refused(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Renews the tokens after a 401 to a request sent with session
    /// `generation`. One refresh runs at a time. A request that waited for
    /// another one, or whose session changed meanwhile, is repeated with the
    /// current tokens without a new refresh; when the refresh it waited for
    /// failed and kept the session, it ends with that error.
    ///
    /// As python-proton-core `async_refresh` (commit
    /// 9bd4662ddde2d439e4e8c900f0431e23958bd512, `proton/session/api.py`),
    /// 409 is sent again and 400 and 422 end the session; Velia adds 401.
    pub(super) async fn refresh_session(&self, generation: u64) -> Result<(), Error> {
        let seen = self.refreshes_finished.load(Ordering::SeqCst);
        let mut log = self.refreshing.lock().await;
        let (headers, body) = {
            let state = read(&self.session);
            let Some(tokens) = state.tokens.as_ref() else {
                return Err(Error::SessionExpired);
            };
            if state.generation != generation {
                return Ok(());
            }
            if self.refreshes_finished.load(Ordering::SeqCst) != seen
                && let Some(failure) = &log.failure
            {
                return Err(failure.clone());
            }
            (
                self.headers_for(Some(tokens), true)?,
                refresh_body(&tokens.refresh_token)?,
            )
        };
        let outgoing = Outgoing {
            method: &Method::POST,
            path: REFRESH_PATH,
            headers,
            body: Some(&body),
            retry: Retry::Refresh,
        };
        let reply = self
            .send_routed(outgoing, &|status, _, bytes| {
                interpret_response::<RefreshReply>(status, bytes)
            })
            .await;

        let outcome = self.store_refresh(generation, reply);
        log.failure = outcome.clone().err();
        self.refreshes_finished.fetch_add(1, Ordering::SeqCst);
        outcome
    }

    /// Applies the reply of a refresh of session `generation` and tells the
    /// watchers.
    fn store_refresh(
        &self,
        generation: u64,
        reply: Result<RefreshReply, Error>,
    ) -> Result<(), Error> {
        let (outcome, new_generation) = {
            let mut state = write(&self.session);
            if state.generation != generation {
                // Logged out, or logged in again, while the refresh ran: that
                // session stays as it is.
                return match state.tokens {
                    Some(_) => Ok(()),
                    None => Err(Error::SessionExpired),
                };
            }
            let outcome = match reply {
                Ok(reply) => {
                    if let Some(tokens) = state.tokens.as_mut() {
                        tokens.access_token = reply.access_token;
                        tokens.refresh_token = reply.refresh_token;
                    }
                    Ok(())
                }
                Err(err) if refresh_refused(&err) => {
                    state.tokens = None;
                    Err(Error::SessionExpired)
                }
                Err(err) => return Err(err),
            };
            state.generation += 1;
            (outcome, state.generation)
        };
        self.publish(new_generation);
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_never_refreshes() {
        for (method, path) in [
            (Method::POST, "/auth/refresh"),
            (Method::POST, "/auth/info"),
            (Method::POST, "/auth"),
        ] {
            assert!(!refreshes_on_401(&method, path), "{method} {path}");
        }
        for (method, path) in [
            (Method::DELETE, "/auth"),
            (Method::GET, "/vpn/v2"),
            (Method::POST, "/vpn/v1/certificate"),
            (
                Method::GET,
                "/vpn/v1/logicals?SecureCoreFilter=all&WithState=true",
            ),
        ] {
            assert!(refreshes_on_401(&method, path), "{method} {path}");
        }
    }
}
