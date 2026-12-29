//! The alternative route against local fakes only: the
//! direct API, the DNS-over-HTTPS provider (`velia_testkit::FakeDoh`) and the
//! alternative API all listen on 127.0.0.1.

#[path = "common/tls_server.rs"]
mod tls_server;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use velia_api::route::{self, Route, SEARCH_LIMIT};
use velia_api::{ApiClient, ClientIdentity, Error, Method, vpn};
use velia_testkit::FakeDoh;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn identity() -> ClientIdentity {
    ClientIdentity::new("0.1.0", "fedora", "45")
}

/// An address of 127.0.0.1 where nothing listens.
fn closed_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

/// A fake DoH provider whose TXT answer is `answer`.
async fn fake_doh(answer: String) -> FakeDoh {
    FakeDoh::start("127.0.0.1:0".parse().unwrap(), answer).await
}

/// A test client for `base_url` that asks `doh` for the alternative route.
fn test_client(base_url: &str, doh: &FakeDoh) -> ApiClient {
    let client = ApiClient::new_insecure_for_tests(base_url, identity());
    client.set_doh_endpoints_for_tests(vec![doh.url()]);
    client
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

/// An API that answers `/tests/ping` and `GET /vpn/v2`, on `listener` or on
/// a free port.
async fn fake_api(listener: Option<std::net::TcpListener>) -> MockServer {
    let server = match listener {
        Some(listener) => MockServer::builder().listener(listener).start().await,
        None => MockServer::start().await,
    };
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok(json!({"Code": 1000})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vpn/v2"))
        .respond_with(ok(json!({
            "Code": 1000,
            "VPN": {"MaxTier": 2, "PlanName": "vpnplus"}
        })))
        .mount(&server)
        .await;
    server
}

/// How many requests to `request_path` `server` received.
async fn received(server: &MockServer, request_path: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == request_path)
        .count()
}

#[tokio::test]
async fn direct_route_is_kept_when_ping_answers() {
    // The first connection fails its TLS handshake, so the request never
    // leaves; the search then finds the direct API answering its ping.
    let server = tls_server::start_server_breaking_handshakes(1).await;
    let doh = fake_doh("127.0.0.1:9".into()).await;
    let client = ApiClient::with_tls(
        &server.url,
        identity(),
        vec![server.leaf_pin],
        vec![server.ca.clone()],
    )
    .unwrap();
    client.set_doh_endpoints_for_tests(vec![doh.url()]);

    let reply: Value = client
        .request(Method::GET, "/tests/ping", None)
        .await
        .unwrap();

    assert_eq!(reply["Code"], 1000);
    assert_eq!(client.route(), Route::Direct);
    // The ping of the search, then the request repeated once.
    assert_eq!(server.requests.load(Ordering::SeqCst), 2);
    assert!(doh.requests().is_empty(), "{:?}", doh.requests());
}

#[tokio::test]
async fn unreachable_api_switches_to_alternative_route() {
    let alternative = fake_api(None).await;
    let host = alternative.address().to_string();
    let doh = fake_doh(host.clone()).await;
    let client = test_client(&format!("http://{}", closed_port()), &doh);

    let info = vpn::get_vpn_info(&client).await.unwrap();

    assert_eq!(info.max_tier, 2);
    assert_eq!(client.route(), Route::Alternative { host });
    assert_eq!(doh.requests(), [route::alternative_domain("127.0.0.1")]);
    assert_eq!(received(&alternative, "/tests/ping").await, 1);
    assert_eq!(received(&alternative, "/vpn/v2").await, 1);
}

#[tokio::test]
async fn alternative_routing_off_gives_network_error() {
    let alternative = fake_api(None).await;
    let doh = fake_doh(alternative.address().to_string()).await;
    let client = test_client(&format!("http://{}", closed_port()), &doh);
    client.set_alternative_routing(false);

    let err = vpn::get_vpn_info(&client).await.unwrap_err();

    assert!(matches!(err, Error::Network(_)), "{err}");
    assert!(doh.requests().is_empty(), "{:?}", doh.requests());
    assert_eq!(client.route(), Route::Direct);
    assert!(alternative.received_requests().await.unwrap().is_empty());
}

/// A DoH provider that accepts connections and never answers: its URL and the
/// number of connections it accepted.
async fn silent_doh() -> (String, Arc<AtomicUsize>) {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = silent.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            open.push(stream);
        }
    });
    (format!("http://{address}/dns-query"), accepted)
}

fn not_reachable() -> Error {
    Error::Network("the API is not reachable, directly or by the alternative route".into())
}

#[tokio::test]
async fn route_search_is_bounded() {
    // Two IPv4 providers: the second query starts 2 s after the first, so its
    // own 15 s timeout ends 17 s after the call; only SEARCH_LIMIT ends the
    // search at 15 s.
    let (first, first_accepted) = silent_doh().await;
    let (second, second_accepted) = silent_doh().await;
    let client =
        ApiClient::new_insecure_for_tests(&format!("http://{}", closed_port()), identity());
    client.set_doh_endpoints_for_tests(vec![first, second]);

    let started = Instant::now();
    let err = vpn::get_vpn_info(&client).await.unwrap_err();
    let elapsed = started.elapsed();

    assert_eq!(err, not_reachable());
    assert!(elapsed >= SEARCH_LIMIT, "{elapsed:?}");
    assert!(elapsed <= Duration::from_secs(16), "{elapsed:?}");
    assert_eq!(first_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(second_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(client.route(), Route::Direct);
}

/// The address of a listener on 127.0.0.1 whose accept queue is full and
/// never drained: the kernel drops new connection requests, so a connection
/// hangs until its timeout, as towards a blackholed API. Keep the returned
/// listener and connections alive.
async fn blackholed() -> (
    SocketAddr,
    tokio::net::TcpListener,
    Vec<tokio::net::TcpStream>,
) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let address = listener.local_addr().unwrap();
    let mut queued = Vec::new();
    for _ in 0..16 {
        match tokio::time::timeout(
            Duration::from_millis(500),
            tokio::net::TcpStream::connect(address),
        )
        .await
        {
            Ok(Ok(stream)) => queued.push(stream),
            _ => return (address, listener, queued),
        }
    }
    panic!("the accept queue of {address} never filled");
}

#[tokio::test]
async fn blackholed_api_fails_within_the_search_limit() {
    // The request spends its 5 s connection timeout, which counts as the
    // direct check: the whole recovery ends 15 s after the call.
    let (direct, _listener, _queued) = blackholed().await;
    let (doh, doh_accepted) = silent_doh().await;
    let client = ApiClient::new_insecure_for_tests(&format!("http://{direct}"), identity());
    client.set_doh_endpoints_for_tests(vec![doh]);

    let started = Instant::now();
    let err = vpn::get_vpn_info(&client).await.unwrap_err();
    let elapsed = started.elapsed();

    assert_eq!(err, not_reachable());
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert!(elapsed <= Duration::from_secs(16), "{elapsed:?}");
    assert_eq!(doh_accepted.load(Ordering::SeqCst), 1);
}

/// A plain-HTTP API that answers its first request with 502, then stops
/// listening, so the next attempt cannot connect.
async fn start_api_failing_once() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        drop(listener);
        let mut head = Vec::new();
        let mut chunk = [0u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => head.extend_from_slice(&chunk[..n]),
            }
        }
        let reply = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
    });
    format!("http://{address}")
}

#[tokio::test]
async fn attempts_are_counted_across_the_route_change() {
    // 502 on the direct route, then a connection that fails, then 502 on the
    // alternative route: three attempts sent in all.
    let alternative = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok(json!({"Code": 1000})))
        .mount(&alternative)
        .await;
    Mock::given(method("GET"))
        .and(path("/vpn/v2"))
        .respond_with(ResponseTemplate::new(502))
        .mount(&alternative)
        .await;
    let doh = fake_doh(alternative.address().to_string()).await;
    let client = test_client(&start_api_failing_once().await, &doh);

    let err = vpn::get_vpn_info(&client).await.unwrap_err();

    assert!(
        matches!(&err, Error::Api(api) if api.http_status == 502),
        "{err}"
    );
    assert!(matches!(client.route(), Route::Alternative { .. }));
    assert_eq!(received(&alternative, "/vpn/v2").await, 2);
}

#[tokio::test]
async fn turning_alternative_routing_off_during_a_search_keeps_direct() {
    // The alternative host answers its ping after the setting went off.
    let alternative = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok(json!({"Code": 1000})).set_delay(Duration::from_millis(600)))
        .mount(&alternative)
        .await;
    let doh = fake_doh(alternative.address().to_string()).await;
    let client = test_client(&format!("http://{}", closed_port()), &doh);

    let (result, ()) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        client.set_alternative_routing(false);
    });

    assert_eq!(result.unwrap_err(), not_reachable());
    assert_eq!(client.route(), Route::Direct);
    assert_eq!(received(&alternative, "/tests/ping").await, 1);
    assert_eq!(received(&alternative, "/vpn/v2").await, 0);
}

/// A DoH provider that answers every query with HTTP 500 after `delay`.
async fn failing_doh(delay: Duration) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/dns-query"))
        .respond_with(ResponseTemplate::new(500).set_delay(delay))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn expired_route_is_kept_when_doh_fails() {
    // python-proton-core keeps its old routes when no new one resolves.
    let alternative = fake_api(None).await;
    let host = alternative.address().to_string();
    let doh = fake_doh(host.clone()).await;
    doh.set_ttl(Duration::from_secs(1));
    let client = test_client(&format!("http://{}", closed_port()), &doh);
    vpn::get_vpn_info(&client).await.unwrap();

    let failing = failing_doh(Duration::ZERO).await;
    client.set_doh_endpoints_for_tests(vec![format!("{}/dns-query", failing.uri())]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    vpn::get_vpn_info(&client).await.unwrap();

    assert_eq!(client.route(), Route::Alternative { host: host.clone() });
    assert_eq!(received(&alternative, "/vpn/v2").await, 2);
    assert_eq!(received(&alternative, "/tests/ping").await, 2);
    assert_eq!(received(&failing, "/dns-query").await, 1);
    assert_eq!(doh.requests().len(), 1);

    // The kept route has a grace period: the next call neither searches nor
    // asks a DoH provider.
    vpn::get_vpn_info(&client).await.unwrap();

    assert_eq!(client.route(), Route::Alternative { host });
    assert_eq!(received(&alternative, "/vpn/v2").await, 3);
    assert_eq!(received(&alternative, "/tests/ping").await, 2);
    assert_eq!(received(&failing, "/dns-query").await, 1);
}

#[tokio::test]
async fn turning_alternative_routing_off_stops_further_doh_queries() {
    // Two IPv4 providers in a random order, the second asked 2 s after the
    // first, each failing after 1.5 s. The setting goes off at 0.5 s: the
    // second is never asked.
    let providers = [
        failing_doh(Duration::from_millis(1500)).await,
        failing_doh(Duration::from_millis(1500)).await,
    ];
    let client =
        ApiClient::new_insecure_for_tests(&format!("http://{}", closed_port()), identity());
    client.set_doh_endpoints_for_tests(
        providers
            .iter()
            .map(|provider| format!("{}/dns-query", provider.uri()))
            .collect(),
    );

    let started = Instant::now();
    let (result, ()) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        client.set_alternative_routing(false);
    });
    let elapsed = started.elapsed();

    assert_eq!(result.unwrap_err(), not_reachable());
    let asked =
        received(&providers[0], "/dns-query").await + received(&providers[1], "/dns-query").await;
    assert_eq!(asked, 1);
    assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    assert_eq!(client.route(), Route::Direct);
}

#[tokio::test]
async fn turning_alternative_routing_off_skips_the_last_resort() {
    let alternative = fake_api(None).await;
    let doh = fake_doh(alternative.address().to_string()).await;
    doh.set_ttl(Duration::from_secs(1));
    let client = test_client(&format!("http://{}", closed_port()), &doh);
    vpn::get_vpn_info(&client).await.unwrap();

    // The next DoH answer fails after 1 s; the setting goes off before.
    let failing = failing_doh(Duration::from_secs(1)).await;
    client.set_doh_endpoints_for_tests(vec![format!("{}/dns-query", failing.uri())]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (result, ()) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        client.set_alternative_routing(false);
    });

    assert_eq!(result.unwrap_err(), not_reachable());
    assert_eq!(client.route(), Route::Direct);
    assert_eq!(received(&failing, "/dns-query").await, 1);
    // Only the ping of the first search: no last-resort ping.
    assert_eq!(received(&alternative, "/tests/ping").await, 1);
    assert_eq!(received(&alternative, "/vpn/v2").await, 1);
}

#[tokio::test]
async fn alternative_route_expires_after_ttl() {
    let alternative = fake_api(None).await;
    let doh = fake_doh(alternative.address().to_string()).await;
    doh.set_ttl(Duration::from_secs(1));
    let direct_address = closed_port();
    let client = test_client(&format!("http://{direct_address}"), &doh);

    vpn::get_vpn_info(&client).await.unwrap();
    assert!(matches!(client.route(), Route::Alternative { .. }));
    // The direct API comes back on its port.
    let direct = fake_api(Some(std::net::TcpListener::bind(direct_address).unwrap())).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    vpn::get_vpn_info(&client).await.unwrap();

    assert_eq!(client.route(), Route::Direct);
    assert_eq!(received(&direct, "/tests/ping").await, 1);
    assert_eq!(received(&direct, "/vpn/v2").await, 1);
    assert_eq!(received(&alternative, "/vpn/v2").await, 1);
    assert_eq!(doh.requests().len(), 1, "{:?}", doh.requests());
}

/// A plain-HTTP server that reads each request and closes the connection
/// without a reply. Returns its URL and the number of requests it read.
async fn start_server_dropping_replies() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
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
                counter.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (format!("http://{address}"), requests)
}

#[tokio::test]
async fn only_unsent_requests_are_retried() {
    let body = json!({"ClientPublicKey": "key"});

    // Sent, then the connection closes without a reply: not repeated, and no
    // search.
    let (url, requests) = start_server_dropping_replies().await;
    let doh = fake_doh("127.0.0.1:9".into()).await;
    let client = test_client(&url, &doh);
    let err = client
        .request::<Value>(Method::POST, "/vpn/v1/certificate", Some(&body))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Network(_)), "{err}");
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert!(doh.requests().is_empty(), "{:?}", doh.requests());
    assert_eq!(client.route(), Route::Direct);

    // Never sent: repeated once on the route the search finds.
    let alternative = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok(json!({"Code": 1000})))
        .mount(&alternative)
        .await;
    Mock::given(method("POST"))
        .and(path("/vpn/v1/certificate"))
        .respond_with(ok(json!({"Code": 1000})))
        .expect(1)
        .mount(&alternative)
        .await;
    let doh = fake_doh(alternative.address().to_string()).await;
    let client = test_client(&format!("http://{}", closed_port()), &doh);
    let reply: Value = client
        .request(Method::POST, "/vpn/v1/certificate", Some(&body))
        .await
        .unwrap();
    assert_eq!(reply["Code"], 1000);
    alternative.verify().await;
}

/// A production-style client whose direct API is a closed `https` port and
/// whose DoH provider names `alternative`.
async fn client_towards(alternative: &tls_server::TestServer) -> (ApiClient, FakeDoh, String) {
    let host = alternative
        .url
        .strip_prefix("https://")
        .unwrap()
        .to_string();
    let doh = fake_doh(host.clone()).await;
    let client = ApiClient::with_tls(
        &format!("https://localhost:{}", closed_port().port()),
        identity(),
        vec![[0x11; 32]],
        vec![],
    )
    .unwrap();
    client.set_doh_endpoints_for_tests(vec![doh.url()]);
    (client, doh, host)
}

#[tokio::test]
async fn ar_pin_mismatch_is_refused() {
    let alternative = tls_server::start_server().await;
    let (client, doh, _) = client_towards(&alternative).await;
    // The CA and the name are fine: only the alternative pins decide.
    client.set_alternative_pins_for_tests(vec![[0x5a; 32], alternative.ca_pin]);

    let err = client
        .request::<Value>(Method::GET, "/tests/ping", None)
        .await
        .unwrap_err();

    let Error::Tls(message) = err else {
        panic!("expected a TLS error, got {err}");
    };
    assert!(message.contains("pin mismatch"), "{message}");
    assert_eq!(client.route(), Route::Direct);
    assert_eq!(doh.requests().len(), 1);
    assert_eq!(alternative.requests.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ar_pinned_key_needs_no_chain_or_name() {
    // A certificate from an unknown CA, for another name: the pinned key alone
    // is enough on the alternative route.
    let alternative = tls_server::start_server_for("not-localhost.invalid").await;
    let (client, _doh, host) = client_towards(&alternative).await;
    client.set_alternative_pins_for_tests(vec![alternative.leaf_pin]);

    let reply: Value = client
        .request(Method::GET, "/tests/ping", None)
        .await
        .unwrap();

    assert_eq!(reply["Code"], 1000);
    assert_eq!(client.route(), Route::Alternative { host });
}

/// A plain-HTTP API on `listener` that answers one ping after `delay`, then
/// stops listening, so the next attempt cannot connect.
fn answer_one_ping_late(listener: TcpListener, delay: Duration) {
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        drop(listener);
        let mut head = Vec::new();
        let mut chunk = [0u8; 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => head.extend_from_slice(&chunk[..n]),
            }
        }
        tokio::time::sleep(delay).await;
        let body = r#"{"Code":1000}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
    });
}

#[tokio::test]
async fn one_call_searches_within_one_search_limit() {
    // The alternative route is found, then expires.
    let alternative = fake_api(None).await;
    let doh = fake_doh(alternative.address().to_string()).await;
    doh.set_ttl(Duration::from_secs(1));
    let direct_address = closed_port();
    let client = test_client(&format!("http://{direct_address}"), &doh);
    vpn::get_vpn_info(&client).await.unwrap();
    assert!(matches!(client.route(), Route::Alternative { .. }));
    tokio::time::sleep(Duration::from_secs(2)).await;

    // The search of the expired route takes 4 s and finds the direct API,
    // which then refuses the request; the providers no longer answer. The
    // search that follows shares the first one's limit.
    let direct = TcpListener::bind(direct_address).await.unwrap();
    answer_one_ping_late(direct, Duration::from_secs(4));
    let (silent, _accepted) = silent_doh().await;
    client.set_doh_endpoints_for_tests(vec![silent]);

    let started = Instant::now();
    let err = vpn::get_vpn_info(&client).await.unwrap_err();
    let elapsed = started.elapsed();

    assert_eq!(err, not_reachable());
    assert!(elapsed >= Duration::from_secs(4), "{elapsed:?}");
    assert!(
        elapsed <= SEARCH_LIMIT + Duration::from_secs(1),
        "{elapsed:?}"
    );
}
