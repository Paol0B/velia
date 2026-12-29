//! Retry policy and request headers, against a plain-HTTP fake server.

use std::time::{Duration, Instant};

use secrecy::SecretString;
use serde_json::{Value, json};
use velia_api::{ApiClient, ApiError, ClientIdentity, Error, Method, SessionTokens};
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

fn client(server: &MockServer) -> ApiClient {
    ApiClient::new_insecure_for_tests(&server.uri(), ClientIdentity::new("0.1.0", "fedora", "45"))
}

fn ok() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({"Code": 1000}))
}

fn header<'r>(request: &'r Request, name: &str) -> Option<&'r str> {
    request.headers.get(name).map(|v| v.to_str().unwrap())
}

async fn ping(client: &ApiClient) -> Result<Value, Error> {
    client.request(Method::GET, "/tests/ping", None).await
}

#[tokio::test]
async fn retry_after_429() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "1")
                .set_body_json(json!({"Code": 2028, "Error": "Too many requests"})),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok())
        .expect(1)
        .mount(&server)
        .await;

    let start = Instant::now();
    let reply = ping(&client(&server)).await.unwrap();
    let elapsed = start.elapsed();

    assert_eq!(reply["Code"], 1000);
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    server.verify().await;
}

#[tokio::test]
async fn gives_up_after_three_attempts() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "0"))
        .expect(3)
        .mount(&server)
        .await;

    let err = ping(&client(&server)).await.unwrap_err();

    assert!(
        matches!(
            err,
            Error::Api(ApiError {
                http_status: 503,
                ..
            })
        ),
        "{err}"
    );
    server.verify().await;
}

#[tokio::test]
async fn immediate_retry_on_502() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ResponseTemplate::new(502))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok())
        .expect(1)
        .mount(&server)
        .await;

    let start = Instant::now();
    let reply = ping(&client(&server)).await.unwrap();
    let elapsed = start.elapsed();

    assert_eq!(reply["Code"], 1000);
    assert!(elapsed < Duration::from_millis(500), "{elapsed:?}");
    server.verify().await;
}

#[tokio::test]
async fn no_retry_on_422() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/info"))
        .respond_with(
            ResponseTemplate::new(422)
                .set_body_json(json!({"Code": 2001, "Error": "Invalid input"})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let body = json!({"Username": "someone"});
    let err = client(&server)
        .request::<Value>(Method::POST, "/auth/info", Some(&body))
        .await
        .unwrap_err();

    assert!(
        matches!(
            err,
            Error::Api(ApiError {
                http_status: 422,
                code: Some(2001),
                ..
            })
        ),
        "{err}"
    );
    server.verify().await;
}

#[tokio::test]
async fn headers_are_sent() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok())
        .expect(3)
        .mount(&server)
        .await;

    let client = client(&server);
    ping(&client).await.unwrap();
    client.set_session(SessionTokens {
        uid: "uid-123".into(),
        access_token: SecretString::from("access-xyz"),
        refresh_token: SecretString::from("refresh-xyz"),
    });
    ping(&client).await.unwrap();
    client.clear_session();
    ping(&client).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_eq!(
            header(request, "x-pm-appversion"),
            Some("external-vpn-velia@0.1.0-stable")
        );
        assert_eq!(
            header(request, "user-agent"),
            Some("Velia/0.1.0 (Linux; fedora/45)")
        );
    }
    assert_eq!(header(&requests[0], "x-pm-uid"), None);
    assert_eq!(header(&requests[0], "authorization"), None);
    assert_eq!(header(&requests[1], "x-pm-uid"), Some("uid-123"));
    assert_eq!(
        header(&requests[1], "authorization"),
        Some("Bearer access-xyz")
    );
    assert_eq!(header(&requests[2], "x-pm-uid"), None);
    assert_eq!(header(&requests[2], "authorization"), None);
}

#[tokio::test]
async fn human_verification_headers_are_sent() {
    let server = MockServer::start().await;
    let body = json!({"Username": "someone"});
    Mock::given(method("POST"))
        .and(path("/auth/info"))
        .and(body_json(&body))
        .respond_with(ok())
        .expect(2)
        .mount(&server)
        .await;

    let client = client(&server);
    client.set_human_verification("hv-token".into(), "captcha".into());
    for _ in 0..2 {
        client
            .request::<Value>(Method::POST, "/auth/info", Some(&body))
            .await
            .unwrap();
    }

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        assert_eq!(
            header(request, "x-pm-human-verification-token"),
            Some("hv-token")
        );
        assert_eq!(
            header(request, "x-pm-human-verification-token-type"),
            Some("captcha")
        );
        assert_eq!(header(request, "content-type"), Some("application/json"));
    }
}

#[tokio::test]
async fn retry_after_over_the_cap_is_not_waited() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("Retry-After", "61")
                .set_body_json(json!({"Code": 2028, "Error": "Too many requests"})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let err = tokio::time::timeout(Duration::from_secs(10), ping(&client))
        .await
        .expect("a Retry-After over 60 s must not be waited")
        .unwrap_err();

    let Error::RetryAfterTooLong {
        api,
        retry_after_secs,
    } = &err
    else {
        panic!("expected RetryAfterTooLong, got {err}");
    };
    assert_eq!(*retry_after_secs, 61);
    assert_eq!(api.http_status, 429);
    assert_eq!(api.code, Some(2028));
    assert!(err.to_string().contains("61 s"), "{err}");
    server.verify().await;
}

#[tokio::test]
async fn human_verification_headers_can_be_cleared() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok())
        .expect(2)
        .mount(&server)
        .await;

    let client = client(&server);
    client.set_human_verification("hv-token".into(), "captcha".into());
    ping(&client).await.unwrap();
    client.clear_human_verification();
    ping(&client).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        header(&requests[0], "x-pm-human-verification-token"),
        Some("hv-token")
    );
    for name in [
        "x-pm-human-verification-token",
        "x-pm-human-verification-token-type",
    ] {
        assert_eq!(header(&requests[1], name), None, "{name}");
    }
}
