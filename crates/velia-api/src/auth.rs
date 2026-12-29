//! Login with SRP, the TOTP second factor and logout.
//!
//! Field names follow ProtonMail/python-proton-core, commit
//! 9bd4662ddde2d439e4e8c900f0431e23958bd512, `proton/session/api.py`
//! (`async_authenticate`, `_async_validate_2fa`, `async_logout`). The renewal
//! of the tokens is in the HTTP client.
//!
//! [`login`] does every step. A caller on an async runtime splits it:
//! [`login_info`], then [`prove`], which only computes and takes about 0.1 s,
//! off the runtime threads, then [`login_with_proofs`].

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use proton_srp::{SRPAuth, SRPError, SRPProof, SrpHashVersion};
use reqwest::Method;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::json;
use zeroize::Zeroize;

use crate::error::{ApiError, Error};
use crate::http::{ApiClient, SessionTokens};
use crate::modulus::ModulusVerifier;

/// Scope of a session that still waits for the second factor.
const TWO_FACTOR_SCOPE: &str = "twofactor";

/// An authenticated API session.
pub struct Session {
    pub uid: String,
    pub access_token: SecretString,
    pub refresh_token: SecretString,
    pub scopes: Vec<String>,
    /// Second factors enabled on the account, a bit mask of values: 1 TOTP,
    /// 2 FIDO2 (security key); 3 is both.
    pub two_factor_enabled: u32,
}

/// The UID and the tokens are never printed.
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("uid", &"[REDACTED]")
            .field("access_token", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("scopes", &self.scopes)
            .field("two_factor_enabled", &self.two_factor_enabled)
            .finish()
    }
}

/// The reply of `POST /auth/info`, what [`prove`] needs. `Debug` shows only
/// the SRP version.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LoginInfo {
    version: u32,
    modulus: String,
    server_ephemeral: String,
    salt: String,
    #[serde(rename = "SRPSession")]
    srp_session: String,
}

impl fmt::Debug for LoginInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginInfo")
            .field("version", &self.version)
            .field("modulus", &"[REDACTED]")
            .field("server_ephemeral", &"[REDACTED]")
            .field("salt", &"[REDACTED]")
            .field("srp_session", &"[REDACTED]")
            .finish()
    }
}

/// The SRP proofs of one login, from [`prove`] for [`login_with_proofs`].
/// `Debug` prints none of them, and they are zeroed on drop.
pub struct LoginProofs {
    proof: SRPProof,
    srp_session: String,
}

impl fmt::Debug for LoginProofs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginProofs([REDACTED])")
    }
}

impl Drop for LoginProofs {
    fn drop(&mut self) {
        self.proof.client_ephemeral.zeroize();
        self.proof.client_proof.zeroize();
        self.proof.expected_server_proof.zeroize();
    }
}

/// Reply of `POST /auth`. No `Debug`: it carries the tokens.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct AuthReply {
    #[serde(rename = "UID")]
    uid: String,
    access_token: SecretString,
    refresh_token: SecretString,
    scopes: Vec<String>,
    server_proof: String,
    #[serde(rename = "2FA", default)]
    two_factor: Option<TwoFactor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TwoFactor {
    enabled: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ScopesReply {
    scopes: Vec<String>,
}

/// Logs in with SRP and, on success, sets the session on `client`. Any
/// previous session is cleared first.
///
/// `POST /auth/info`, check of the modulus signature, SRP proofs, `POST /auth`,
/// check of the server proof. Only SRP versions 3 and 4 are accepted. The
/// password goes to proton-srp unchanged, as UTF-8 bytes. The proofs are
/// computed on the calling thread: see [`prove`].
pub async fn login(
    client: &ApiClient,
    username: &str,
    password: &SecretString,
) -> Result<Session, Error> {
    let info = login_info(client, username).await?;
    let proofs = prove(&info, username, password)?;
    login_with_proofs(client, username, proofs).await
}

/// `POST /auth/info`, the first step of [`login`]. Any previous session is
/// cleared first, so the request goes without it.
pub async fn login_info(client: &ApiClient, username: &str) -> Result<LoginInfo, Error> {
    client.clear_session();
    client
        .request(
            Method::POST,
            "/auth/info",
            Some(&json!({ "Username": username })),
        )
        .await
}

/// The SRP proofs for `password`, the second step of [`login`]: the check of
/// the modulus signature, then the proofs. Only SRP versions 3 and 4 are
/// accepted. It only computes, for about 0.1 s: run it off the async runtime
/// threads, for example with `spawn_blocking`.
pub fn prove(
    info: &LoginInfo,
    username: &str,
    password: &SecretString,
) -> Result<LoginProofs, Error> {
    let version = match info.version {
        3 => SrpHashVersion::V3,
        4 => SrpHashVersion::V4,
        other => {
            return Err(Error::Srp(format!(
                "unsupported auth version {other}: only 3 and 4 are accepted"
            )));
        }
    };
    // The username only enters the hash of versions 0 to 2.
    let srp = SRPAuth::new(
        &ModulusVerifier,
        Some(username),
        password.expose_secret(),
        version,
        &info.salt,
        &info.modulus,
        &info.server_ephemeral,
    )
    .map_err(srp_error)?;
    let proof = srp.generate_proofs().map_err(srp_error)?;
    Ok(LoginProofs {
        proof,
        srp_session: info.srp_session.clone(),
    })
}

/// `POST /auth` with `proofs`, then the check of the server proof, the last
/// step of [`login`]. On success the session is set on `client`.
pub async fn login_with_proofs(
    client: &ApiClient,
    username: &str,
    proofs: LoginProofs,
) -> Result<Session, Error> {
    let body = json!({
        "Username": username,
        "ClientEphemeral": BASE64.encode(proofs.proof.client_ephemeral),
        "ClientProof": BASE64.encode(proofs.proof.client_proof),
        "SRPSession": proofs.srp_session,
    });
    let reply: AuthReply = client.request(Method::POST, "/auth", Some(&body)).await?;

    let server_proof = BASE64
        .decode(&reply.server_proof)
        .map_err(|_| Error::Srp("the server proof is not base64".into()))?;
    if !proofs.proof.compare_server_proof(&server_proof) {
        return Err(Error::Srp("the server proof does not match".into()));
    }

    let session = Session {
        uid: reply.uid,
        access_token: reply.access_token,
        refresh_token: reply.refresh_token,
        scopes: reply.scopes,
        two_factor_enabled: reply.two_factor.map_or(0, |two_factor| two_factor.enabled),
    };
    client.set_session(SessionTokens {
        uid: session.uid.clone(),
        access_token: session.access_token.clone(),
        refresh_token: session.refresh_token.clone(),
    });
    Ok(session)
}

/// Whether the session still waits for the second factor.
pub fn needs_two_factor(session: &Session) -> bool {
    session.scopes.iter().any(|scope| scope == TWO_FACTOR_SCOPE)
}

/// Sends a TOTP code with `POST /auth/2fa` and returns the new scopes.
pub async fn submit_totp(client: &ApiClient, code: &str) -> Result<Vec<String>, Error> {
    let reply: ScopesReply = client
        .request(
            Method::POST,
            "/auth/2fa",
            Some(&json!({ "TwoFactorCode": code })),
        )
        .await?;
    Ok(reply.scopes)
}

/// Ends the session with `DELETE /auth` and clears it from `client`.
///
/// A 401 renews the tokens and sends the logout again, as any request with a
/// session does: an expired access token does not prove the session ended.
/// The session counts as ended when the server confirms it, when the renewal
/// is refused ([`Error::SessionExpired`]), or on a 401 with renewed tokens. On
/// any other error the session stays set, as in python-proton-core, and the
/// caller may retry.
pub async fn logout(client: &ApiClient) -> Result<(), Error> {
    match client
        .request::<IgnoredAny>(Method::DELETE, "/auth", None)
        .await
    {
        Ok(_)
        | Err(Error::SessionExpired)
        | Err(Error::Api(ApiError {
            http_status: 401, ..
        })) => {
            client.clear_session();
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Ends the session of `tokens` with `DELETE /auth`, with those tokens only:
/// the client's own session is left as it is. A 401 renews `tokens` once and
/// sends the logout again; the session counts as ended when the server
/// confirms it, refuses the renewal, or answers 401 to the renewed tokens.
pub async fn end_session(client: &ApiClient, tokens: &SessionTokens) -> Result<(), Error> {
    let first = delete_session(client, tokens).await;
    if !expired(&first) {
        return first.map(|_| ());
    }
    match client.refreshed_tokens(tokens).await? {
        None => Ok(()),
        Some(renewed) => {
            let again = delete_session(client, &renewed).await;
            if expired(&again) {
                Ok(())
            } else {
                again.map(|_| ())
            }
        }
    }
}

async fn delete_session(client: &ApiClient, tokens: &SessionTokens) -> Result<IgnoredAny, Error> {
    client
        .request_with_tokens::<IgnoredAny>(Method::DELETE, "/auth", tokens)
        .await
}

/// A 401: the access token, or the session, is no longer valid.
fn expired<T>(result: &Result<T, Error>) -> bool {
    matches!(
        result,
        Err(Error::Api(ApiError {
            http_status: 401,
            ..
        }))
    )
}

fn srp_error(err: SRPError) -> Error {
    Error::Srp(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(scopes: &[&str]) -> Session {
        Session {
            uid: "uid-secret".into(),
            access_token: SecretString::from("access-secret"),
            refresh_token: SecretString::from("refresh-secret"),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            two_factor_enabled: 1,
        }
    }

    #[test]
    fn debug_hides_session_secrets() {
        let debug = format!("{:?}", session(&["twofactor"]));
        for secret in ["uid-secret", "access-secret", "refresh-secret"] {
            assert!(!debug.contains(secret), "{debug}");
        }
        assert!(debug.contains("twofactor"), "{debug}");
    }

    #[test]
    fn two_factor_scope_is_detected() {
        assert!(needs_two_factor(&session(&["twofactor"])));
        assert!(!needs_two_factor(&session(&["self", "vpn"])));
        assert!(!needs_two_factor(&session(&[])));
    }
}
