//! Renewal of an expired access token with `POST /auth/refresh`, against a
//! plain-HTTP fake server.
//!
//! The request body and the replies that end the session follow
//! ProtonMail/python-proton-core, commit 9bd4662ddde2d439e4e8c900f0431e23958bd512,
//! `proton/session/api.py` (`async_refresh`, `async_api_request`, `async_logout`).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use velia_api::{ApiClient, ApiError, ClientIdentity, Error, SessionTokens, auth};
use velia_api::{servers, vpn};
use wiremock::matchers::{body_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const UID: &str = "uid-0123456789";
const OLD_ACCESS: &str = "access-token-old";
const OLD_REFRESH: &str = "refresh-token-old";
const NEW_ACCESS: &str = "access-token-new";
const NEW_REFRESH: &str = "refresh-token-new";

fn client(base_url: &str) -> ApiClient {
    ApiClient::new_insecure_for_tests(base_url, ClientIdentity::new("0.1.0", "fedora", "45"))
}

/// A client with the old tokens set.
fn logged_in(base_url: &str) -> ApiClient {
    let client = client(base_url);
    client.set_session(SessionTokens {
        uid: UID.into(),
        access_token: SecretString::from(OLD_ACCESS),
        refresh_token: SecretString::from(OLD_REFRESH),
    });
    client
}

fn expired_token() -> ResponseTemplate {
    ResponseTemplate::new(401).set_body_json(json!({"Code": 401, "Error": "Invalid access token"}))
}

fn vpn_info() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "Code": 1000,
        "VPN": {"MaxTier": 2, "PlanName": "vpnplus"}
    }))
}

fn refreshed() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "Code": 1000,
        "UID": UID,
        "AccessToken": NEW_ACCESS,
        "RefreshToken": NEW_REFRESH,
        "TokenType": "Bearer",
        "Scopes": ["self", "user", "loggedin", "vpn"],
        "ExpiresIn": 86400
    }))
}

/// `GET /vpn/v2` with `Bearer <access_token>`.
async fn mount_vpn_info(
    server: &MockServer,
    access_token: &str,
    reply: ResponseTemplate,
    calls: u64,
) {
    Mock::given(method("GET"))
        .and(path("/vpn/v2"))
        .and(header(
            "authorization",
            format!("Bearer {access_token}").as_str(),
        ))
        .respond_with(reply)
        .expect(calls)
        .mount(server)
        .await;
}

/// `POST /auth/refresh` with the UID header and the old refresh token.
async fn mount_refresh(server: &MockServer, reply: ResponseTemplate, calls: u64) {
    Mock::given(method("POST"))
        .and(path("/auth/refresh"))
        .and(header("x-pm-uid", UID))
        .and(body_json(json!({
            "ResponseType": "token",
            "GrantType": "refresh_token",
            "RefreshToken": OLD_REFRESH,
            "RedirectURI": "http://protonmail.ch"
        })))
        .respond_with(reply)
        .expect(calls)
        .mount(server)
        .await;
}

/// Any `POST /auth/refresh`, which must never come.
async fn forbid_refresh(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/auth/refresh"))
        .respond_with(refreshed())
        .expect(0)
        .mount(server)
        .await;
}

#[tokio::test]
async fn expired_access_token_is_refreshed_once() {
    let server = MockServer::start().await;
    mount_vpn_info(&server, OLD_ACCESS, expired_token(), 1).await;
    mount_refresh(&server, refreshed(), 1).await;
    mount_vpn_info(&server, NEW_ACCESS, vpn_info(), 1).await;

    let client = logged_in(&server.uri());
    let changes = client.session_changes();
    let before = *changes.borrow();
    let info = vpn::get_vpn_info(&client).await.unwrap();

    assert_eq!(info.max_tier, 2);
    assert!(*changes.borrow() > before);
    let tokens = client.session_tokens().expect("the session is kept");
    assert_eq!(tokens.uid, UID);
    assert_eq!(tokens.access_token.expose_secret(), NEW_ACCESS);
    assert_eq!(tokens.refresh_token.expose_secret(), NEW_REFRESH);
    server.verify().await;
}

#[tokio::test]
async fn get_raw_refreshes_on_401() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v1/logicals"))
        .and(header(
            "authorization",
            format!("Bearer {OLD_ACCESS}").as_str(),
        ))
        .respond_with(expired_token())
        .expect(1)
        .mount(&server)
        .await;
    mount_refresh(&server, refreshed(), 1).await;
    Mock::given(method("GET"))
        .and(path("/vpn/v1/logicals"))
        .and(header(
            "authorization",
            format!("Bearer {NEW_ACCESS}").as_str(),
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"Code": 1000, "LogicalServers": []})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = logged_in(&server.uri());
    let reply = servers::get_logicals(&client, None, None).await.unwrap();

    match reply {
        velia_api::Conditional::Modified { body, .. } => {
            assert!(String::from_utf8_lossy(&body).contains("LogicalServers"));
        }
        velia_api::Conditional::NotModified => panic!("expected a body"),
    }
    server.verify().await;
}

#[tokio::test]
async fn concurrent_401s_refresh_once() {
    let server = MockServer::start().await;
    mount_vpn_info(&server, OLD_ACCESS, expired_token(), 2).await;
    // The delay keeps the first refresh running while the second 401 arrives.
    mount_refresh(
        &server,
        refreshed().set_delay(Duration::from_millis(300)),
        1,
    )
    .await;
    mount_vpn_info(&server, NEW_ACCESS, vpn_info(), 2).await;

    let client = logged_in(&server.uri());
    let (first, second) = tokio::join!(vpn::get_vpn_info(&client), vpn::get_vpn_info(&client));

    first.unwrap();
    second.unwrap();
    server.verify().await;
}

#[tokio::test]
async fn refused_refresh_clears_session() {
    for status in [422, 400, 401] {
        let server = MockServer::start().await;
        mount_vpn_info(&server, OLD_ACCESS, expired_token(), 1).await;
        let refused = ResponseTemplate::new(status)
            .set_body_json(json!({"Code": 10013, "Error": "Invalid refresh token"}));
        mount_refresh(&server, refused, 1).await;

        let client = logged_in(&server.uri());
        let changes = client.session_changes();
        let before = *changes.borrow();
        let err = vpn::get_vpn_info(&client).await.unwrap_err();

        assert_eq!(err, Error::SessionExpired, "status {status}");
        assert!(client.session_tokens().is_none(), "status {status}");
        assert!(*changes.borrow() > before, "status {status}");
        server.verify().await;
    }
}

/// A plain-HTTP server that answers every request with 401 and closes the
/// connection without a reply on `POST /auth/refresh`. Returns its URL and the
/// number of refresh requests it dropped.
async fn start_server_dropping_refresh() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&refreshes);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                if head.starts_with(b"POST /auth/refresh ") {
                    counter.fetch_add(1, Ordering::SeqCst);
                    return;
                }
                let body = r#"{"Code":401,"Error":"Invalid access token"}"#;
                let response = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("http://{address}"), refreshes)
}

#[tokio::test]
async fn network_error_on_refresh_keeps_session() {
    let (url, refreshes) = start_server_dropping_refresh().await;

    let client = logged_in(&url);
    let err = vpn::get_vpn_info(&client).await.unwrap_err();

    assert!(matches!(err, Error::Network(_)), "{err}");
    assert!(refreshes.load(Ordering::SeqCst) >= 1);
    let tokens = client.session_tokens().expect("the session is kept");
    assert_eq!(tokens.uid, UID);
    assert_eq!(tokens.access_token.expose_secret(), OLD_ACCESS);
    assert_eq!(tokens.refresh_token.expose_secret(), OLD_REFRESH);
}

#[tokio::test]
async fn no_refresh_without_session() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v2"))
        .respond_with(expired_token())
        .expect(1)
        .mount(&server)
        .await;
    forbid_refresh(&server).await;

    let err = vpn::get_vpn_info(&client(&server.uri())).await.unwrap_err();

    assert!(
        matches!(
            err,
            Error::Api(ApiError {
                http_status: 401,
                ..
            })
        ),
        "{err}"
    );
    server.verify().await;
}

// A 401 to the logout with an expired access token does not prove the
// session ended: the tokens are renewed and the logout sent again.
#[tokio::test]
async fn logout_401_refreshes_and_sends_it_again() {
    let server = MockServer::start().await;
    for (access, reply) in [
        (OLD_ACCESS, expired_token()),
        (
            NEW_ACCESS,
            ResponseTemplate::new(200).set_body_json(json!({"Code": 1000})),
        ),
    ] {
        Mock::given(method("DELETE"))
            .and(path("/auth"))
            .and(header("x-pm-uid", UID))
            .and(header("authorization", format!("Bearer {access}").as_str()))
            .respond_with(reply)
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/auth/refresh"))
        .respond_with(refreshed())
        .expect(1)
        .mount(&server)
        .await;

    let client = logged_in(&server.uri());
    auth::logout(&client).await.unwrap();

    assert!(client.session_tokens().is_none());
    server.verify().await;
}

// The same for a session other than the client's own: its tokens are renewed
// and the logout sent again with them, and the client gets no session.
#[tokio::test]
async fn end_session_401_renews_those_tokens_and_sends_it_again() {
    let server = MockServer::start().await;
    for (access, reply) in [
        (OLD_ACCESS, expired_token()),
        (
            NEW_ACCESS,
            ResponseTemplate::new(200).set_body_json(json!({"Code": 1000})),
        ),
    ] {
        Mock::given(method("DELETE"))
            .and(path("/auth"))
            .and(header("x-pm-uid", UID))
            .and(header("authorization", format!("Bearer {access}").as_str()))
            .respond_with(reply)
            .expect(1)
            .mount(&server)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/auth/refresh"))
        .and(header("x-pm-uid", UID))
        .respond_with(refreshed())
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server.uri());
    let tokens = SessionTokens {
        uid: UID.into(),
        access_token: SecretString::from(OLD_ACCESS),
        refresh_token: SecretString::from(OLD_REFRESH),
    };
    auth::end_session(&client, &tokens).await.unwrap();

    assert!(client.session_tokens().is_none());
    server.verify().await;
}

#[tokio::test]
async fn refresh_409_is_retried() {
    let server = MockServer::start().await;
    mount_vpn_info(&server, OLD_ACCESS, expired_token(), 1).await;
    // python-proton-core `async_refresh`: 409 is a race on Proton's side and
    // the refresh is sent again.
    Mock::given(method("POST"))
        .and(path("/auth/refresh"))
        .respond_with(
            ResponseTemplate::new(409).set_body_json(json!({"Code": 409, "Error": "Conflict"})),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    mount_refresh(&server, refreshed(), 1).await;
    mount_vpn_info(&server, NEW_ACCESS, vpn_info(), 1).await;

    let client = logged_in(&server.uri());
    vpn::get_vpn_info(&client).await.unwrap();

    let tokens = client.session_tokens().expect("the session is kept");
    assert_eq!(tokens.refresh_token.expose_secret(), NEW_REFRESH);
    server.verify().await;
}

/// A plain-HTTP server that answers every `GET` with 401 and closes the
/// connection of `POST /auth/refresh` without a reply, once `waiters` 401s
/// went out. Returns its URL and the number of refresh requests it got.
async fn start_server_failing_refresh_after(waiters: usize) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let unauthorized = Arc::new(AtomicUsize::new(0));
    let refresh_counter = Arc::clone(&refreshes);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let refreshes = Arc::clone(&refresh_counter);
            let unauthorized = Arc::clone(&unauthorized);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                if head.starts_with(b"POST /auth/refresh ") {
                    refreshes.fetch_add(1, Ordering::SeqCst);
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    while unauthorized.load(Ordering::SeqCst) < waiters
                        && tokio::time::Instant::now() < deadline
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    // Time for the last 401 to reach its request and queue it.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    return;
                }
                let body = r#"{"Code":401,"Error":"Invalid access token"}"#;
                let response = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
                unauthorized.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (format!("http://{address}"), refreshes)
}

#[tokio::test]
async fn queued_requests_share_a_failed_refresh() {
    let (url, refreshes) = start_server_failing_refresh_after(3).await;

    let client = logged_in(&url);
    let (first, second, third) = tokio::join!(
        vpn::get_vpn_info(&client),
        vpn::get_vpn_info(&client),
        vpn::get_vpn_info(&client)
    );

    for result in [first, second, third] {
        let err = result.unwrap_err();
        assert!(matches!(err, Error::Network(_)), "{err}");
    }
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    let tokens = client.session_tokens().expect("the session is kept");
    assert_eq!(tokens.refresh_token.expose_secret(), OLD_REFRESH);
}

#[tokio::test]
async fn logout_during_refresh() {
    let server = MockServer::start().await;
    mount_vpn_info(&server, OLD_ACCESS, expired_token(), 1).await;
    mount_refresh(
        &server,
        refreshed().set_delay(Duration::from_millis(500)),
        1,
    )
    .await;
    Mock::given(method("DELETE"))
        .and(path("/auth"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"Code": 1000})))
        .expect(1)
        .mount(&server)
        .await;
    mount_vpn_info(&server, NEW_ACCESS, vpn_info(), 0).await;

    let client = logged_in(&server.uri());
    let (result, logout) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        auth::logout(&client).await
    });

    logout.unwrap();
    assert_eq!(result.unwrap_err(), Error::SessionExpired);
    assert!(client.session_tokens().is_none());
    server.verify().await;
}

#[tokio::test]
async fn login_during_refresh() {
    const LOGIN_UID: &str = "uid-of-the-new-login";
    const LOGIN_ACCESS: &str = "access-token-of-the-new-login";
    const LOGIN_REFRESH: &str = "refresh-token-of-the-new-login";
    let server = MockServer::start().await;
    mount_vpn_info(&server, OLD_ACCESS, expired_token(), 1).await;
    mount_refresh(
        &server,
        refreshed().set_delay(Duration::from_millis(500)),
        1,
    )
    .await;
    mount_vpn_info(&server, LOGIN_ACCESS, vpn_info(), 1).await;

    let client = logged_in(&server.uri());
    let (result, ()) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        client.set_session(SessionTokens {
            uid: LOGIN_UID.into(),
            access_token: SecretString::from(LOGIN_ACCESS),
            refresh_token: SecretString::from(LOGIN_REFRESH),
        });
    });

    result.unwrap();
    let tokens = client.session_tokens().expect("the new login is kept");
    assert_eq!(tokens.uid, LOGIN_UID);
    assert_eq!(tokens.access_token.expose_secret(), LOGIN_ACCESS);
    assert_eq!(tokens.refresh_token.expose_secret(), LOGIN_REFRESH);
    server.verify().await;
}

#[tokio::test]
async fn human_verification_on_refresh_is_refused() {
    let with_token = json!({
        "Code": 9001,
        "Error": "Human verification required",
        "Details": {
            "HumanVerificationToken": "hv-token",
            "HumanVerificationMethods": ["captcha"]
        }
    });
    let without_token = json!({"Code": 9001, "Error": "Human verification required"});
    for body in [with_token, without_token] {
        let server = MockServer::start().await;
        mount_vpn_info(&server, OLD_ACCESS, expired_token(), 1).await;
        mount_refresh(&server, ResponseTemplate::new(422).set_body_json(&body), 1).await;

        let client = logged_in(&server.uri());
        let err = vpn::get_vpn_info(&client).await.unwrap_err();

        assert_eq!(err, Error::SessionExpired, "{body}");
        assert!(client.session_tokens().is_none(), "{body}");
        server.verify().await;
    }
}

#[tokio::test]
async fn wait_refresh_idle_waits_for_the_refresh() {
    let server = MockServer::start().await;
    mount_vpn_info(&server, OLD_ACCESS, expired_token(), 1).await;
    mount_refresh(&server, refreshed().set_delay(Duration::from_secs(2)), 1).await;
    mount_vpn_info(&server, NEW_ACCESS, vpn_info(), 1).await;

    let client = logged_in(&server.uri());
    let (result, (idle, waited, tokens)) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = Instant::now();
        let idle = client.wait_refresh_idle(Duration::from_secs(5)).await;
        (idle, started.elapsed(), client.session_tokens())
    });

    assert!(idle);
    assert!(waited >= Duration::from_millis(1500), "{waited:?}");
    let tokens = tokens.expect("the session is kept");
    assert_eq!(tokens.refresh_token.expose_secret(), NEW_REFRESH);
    result.unwrap();
    server.verify().await;
}

#[tokio::test]
async fn wait_refresh_idle_gives_up() {
    let server = MockServer::start().await;
    mount_vpn_info(&server, OLD_ACCESS, expired_token(), 1).await;
    mount_refresh(&server, refreshed().set_delay(Duration::from_secs(3)), 1).await;
    mount_vpn_info(&server, NEW_ACCESS, vpn_info(), 1).await;

    let client = logged_in(&server.uri());
    let (result, (idle, waited)) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = Instant::now();
        let idle = client.wait_refresh_idle(Duration::from_secs(1)).await;
        (idle, started.elapsed())
    });

    assert!(!idle);
    assert!(waited >= Duration::from_secs(1), "{waited:?}");
    assert!(waited < Duration::from_secs(2), "{waited:?}");
    result.unwrap();
    assert!(client.wait_refresh_idle(Duration::ZERO).await);
    server.verify().await;
}
