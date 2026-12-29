//! The API while the kill switch blocks the network and the system DNS:
//! names resolve with DNS-over-HTTPS only. Every server here,
//! the fake DoH provider and the fake APIs, listens on 127.0.0.1, and every
//! client gets a recording "system" resolver that answers nothing while
//! blocked, so that no test ever asks the real system resolver either.

#[path = "common/tls_server.rs"]
mod tls_server;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use velia_api::doh::AddressPolicy;
use velia_api::test_support::{Addrs, Name, Resolve, Resolving};
use velia_api::{ApiClient, ClientIdentity, Error, Method, vpn};
use velia_testkit::{FakeDoh, TYPE_A, TYPE_AAAA};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const HOST: &str = "api.gate.invalid";

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn identity() -> ClientIdentity {
    ClientIdentity::new("0.1.0", "fedora", "45")
}

/// An address of 127.0.0.1 where nothing listens.
fn closed_port() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

/// A stand-in for the system resolver: it counts its calls and answers
/// 127.0.0.1 when `answers`, an error otherwise.
struct SystemResolver {
    calls: AtomicUsize,
    answers: bool,
}

impl Resolve for SystemResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let answers = self.answers;
        Box::pin(async move {
            if answers {
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(LOOPBACK, 0)));
                Ok(addrs)
            } else {
                Err("the system resolver must not be asked".into())
            }
        })
    }
}

fn system_resolver(answers: bool) -> Arc<SystemResolver> {
    Arc::new(SystemResolver {
        calls: AtomicUsize::new(0),
        answers,
    })
}

/// A fake DoH provider whose TXT answer, for the alternative route, is a
/// port of 127.0.0.1 where nothing listens.
async fn fake_doh() -> FakeDoh {
    FakeDoh::start("127.0.0.1:0".parse().unwrap(), closed_port().to_string()).await
}

/// A test client for `http://<HOST>:<port>` that asks `doh`, accepts
/// the test ranges and has `resolver` as its system resolver.
fn client_for(port: u16, doh: &FakeDoh, resolver: &Arc<SystemResolver>) -> ApiClient {
    let client = ApiClient::new_insecure_for_tests(&format!("http://{HOST}:{port}"), identity());
    client.set_doh_endpoints_for_tests(vec![doh.url()]);
    client.set_address_policy_for_tests(AddressPolicy::TestRanges);
    client.set_system_resolver_for_tests(resolver.clone());
    client
}

/// A reply that closes its connection: every request connects, and so
/// resolves, again.
fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("Connection", "close")
        .set_body_json(body)
}

/// An API on 127.0.0.1 that answers `/tests/ping` and `GET /vpn/v2`.
async fn fake_api() -> MockServer {
    let server = MockServer::start().await;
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

/// How many questions of `qtype` for `name` `doh` received.
fn asked(doh: &FakeDoh, name: &str, qtype: u16) -> usize {
    doh.questions()
        .iter()
        .filter(|(asked, asked_type)| asked == name && *asked_type == qtype)
        .count()
}

fn not_reachable() -> Error {
    Error::Network("the API is not reachable, directly or by the alternative route".into())
}

#[tokio::test]
async fn blocked_network_resolves_with_doh() {
    let api = fake_api().await;
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    let resolver = system_resolver(false);
    let client = client_for(api.address().port(), &doh, &resolver);
    assert!(!client.network_blocked());
    client.set_network_blocked(true);
    assert!(client.network_blocked());

    let info = vpn::get_vpn_info(&client).await.unwrap();

    assert_eq!(info.max_tier, 2);
    assert_eq!(asked(&doh, HOST, TYPE_A), 1, "{:?}", doh.questions());
    assert_eq!(asked(&doh, HOST, TYPE_AAAA), 1, "{:?}", doh.questions());
    assert_eq!(doh.questions().len(), 2, "{:?}", doh.questions());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn blocked_without_alternative_routing_fails_clearly() {
    let api = fake_api().await;
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    let resolver = system_resolver(false);
    let client = client_for(api.address().port(), &doh, &resolver);
    client.set_alternative_routing(false);
    client.set_network_blocked(true);

    let err = vpn::get_vpn_info(&client).await.unwrap_err();

    assert_eq!(err, Error::KillSwitchBlocked);
    assert!(
        err.to_string().contains("blocked by the kill switch"),
        "{err}"
    );
    // Neither a Network nor a TLS error: the daemon reports it as `api`.
    assert!(!matches!(err, Error::Network(_) | Error::Tls(_)));
    assert!(doh.questions().is_empty(), "{:?}", doh.questions());
    assert!(api.received_requests().await.unwrap().is_empty());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unblocked_never_asks_doh() {
    let api = fake_api().await;
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    let resolver = system_resolver(true);
    let client = client_for(api.address().port(), &doh, &resolver);

    vpn::get_vpn_info(&client).await.unwrap();
    // Blocked, then unblocked again: back to the system resolver.
    client.set_network_blocked(true);
    vpn::get_vpn_info(&client).await.unwrap();
    let questions_while_blocked = doh.questions().len();
    client.set_network_blocked(false);
    vpn::get_vpn_info(&client).await.unwrap();

    assert_eq!(questions_while_blocked, 2, "{:?}", doh.questions());
    assert_eq!(doh.questions().len(), 2, "{:?}", doh.questions());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
}

/// The outcome of one blocked request whose name `doh` answers as `set_up`
/// says, with the production checks of the answers unless `allow_loopback`.
async fn blocked_request_with(
    allow_loopback: bool,
    set_up: impl FnOnce(&FakeDoh),
) -> (Result<Value, Error>, usize) {
    let api = fake_api().await;
    let doh = fake_doh().await;
    set_up(&doh);
    let resolver = system_resolver(false);
    let client = ApiClient::new_insecure_for_tests(
        &format!("http://{HOST}:{}", api.address().port()),
        identity(),
    );
    client.set_doh_endpoints_for_tests(vec![doh.url()]);
    client.set_address_policy_for_tests(if allow_loopback {
        AddressPolicy::TestRanges
    } else {
        AddressPolicy::Public
    });
    client.set_system_resolver_for_tests(resolver.clone());
    client.set_network_blocked(true);
    let result = client.request::<Value>(Method::GET, "/vpn/v2", None).await;
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    (result, api.received_requests().await.unwrap().len())
}

/// What the fake DoH answers in one case.
type SetUp = Box<dyn FnOnce(&FakeDoh)>;

#[tokio::test]
async fn doh_answers_are_validated() {
    // Multicast, link-local, private and IPv4-mapped answers are refused by
    // the unit tests of `doh`: here a regression could send a packet off
    // this machine, so only loopback and unspecified addresses are used.
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    let cases: Vec<(&str, bool, SetUp)> = vec![
        (
            "an answer for another name",
            true,
            Box::new(|doh| {
                doh.answer_address_for_other_name(HOST, "other.invalid", &[LOOPBACK], 300)
            }),
        ),
        (
            "only a CNAME",
            true,
            Box::new(|doh| doh.answer_cname(HOST, "other.invalid")),
        ),
        ("no address", true, Box::new(|_| {})),
        (
            "0.0.0.0",
            true,
            Box::new(move |doh| doh.answer_address(HOST, &[v4(0, 0, 0, 0)], 300)),
        ),
        (
            "127.0.0.1 with the production checks",
            false,
            Box::new(|doh| doh.answer_address(HOST, &[LOOPBACK], 300)),
        ),
        (
            "127.0.0.2 with the production checks",
            false,
            Box::new(move |doh| doh.answer_address(HOST, &[v4(127, 0, 0, 2)], 300)),
        ),
        (
            "::1 with the production checks",
            false,
            Box::new(|doh| doh.answer_address(HOST, &[IpAddr::V6(Ipv6Addr::LOCALHOST)], 300)),
        ),
        (
            "a good address next to 0.0.0.0",
            true,
            Box::new(move |doh| doh.answer_address(HOST, &[LOOPBACK, v4(0, 0, 0, 0)], 300)),
        ),
    ];
    for (case, allow_loopback, set_up) in cases {
        let (result, received) = blocked_request_with(allow_loopback, set_up).await;
        let err = result.expect_err(case);
        assert_eq!(err, not_reachable(), "{case}");
        assert_eq!(received, 0, "{case}");
    }
    // The control: the same server, a valid answer.
    let (result, received) =
        blocked_request_with(true, |doh| doh.answer_address(HOST, &[LOOPBACK], 300)).await;
    result.unwrap();
    assert_eq!(received, 1);
}

#[tokio::test]
async fn resolution_is_cached_until_ttl() {
    let api = fake_api().await;
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 60);
    let resolver = system_resolver(false);
    let client = client_for(api.address().port(), &doh, &resolver);
    client.set_network_blocked(true);

    vpn::get_vpn_info(&client).await.unwrap();
    vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(asked(&doh, HOST, TYPE_A), 1, "{:?}", doh.questions());

    // The test clock: 59 s later the answer is still kept, after 60 s not.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    tokio::time::resume();
    vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(asked(&doh, HOST, TYPE_A), 1, "{:?}", doh.questions());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::time::resume();
    vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(asked(&doh, HOST, TYPE_A), 2, "{:?}", doh.questions());
    assert_eq!(asked(&doh, HOST, TYPE_AAAA), 2, "{:?}", doh.questions());

    // A change of the blocked state empties the cache.
    client.set_network_blocked(false);
    client.set_network_blocked(true);
    vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(asked(&doh, HOST, TYPE_A), 3, "{:?}", doh.questions());
    // Setting the same value again keeps it.
    client.set_network_blocked(true);
    vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(asked(&doh, HOST, TYPE_A), 3, "{:?}", doh.questions());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn short_ttl_is_kept_60_seconds() {
    let api = fake_api().await;
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 1);
    let resolver = system_resolver(false);
    let client = client_for(api.address().port(), &doh, &resolver);
    client.set_network_blocked(true);

    vpn::get_vpn_info(&client).await.unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::time::resume();
    vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(asked(&doh, HOST, TYPE_A), 1, "{:?}", doh.questions());
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(asked(&doh, HOST, TYPE_A), 2, "{:?}", doh.questions());
}

#[tokio::test]
async fn blocked_alternative_names_resolve_with_doh() {
    // The direct API does not answer; the TXT record names an alternative
    // host that only DoH resolves.
    let alternative = fake_api().await;
    let alternative_name = "alt.gate.invalid";
    let doh = FakeDoh::start(
        "127.0.0.1:0".parse().unwrap(),
        format!("{alternative_name}:{}", alternative.address().port()),
    )
    .await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    doh.answer_address(alternative_name, &[LOOPBACK], 300);
    let resolver = system_resolver(false);
    let client = client_for(closed_port().port(), &doh, &resolver);
    client.set_network_blocked(true);

    vpn::get_vpn_info(&client).await.unwrap();

    assert_eq!(
        client.route(),
        velia_api::route::Route::Alternative {
            host: format!("{alternative_name}:{}", alternative.address().port())
        }
    );
    assert_eq!(
        asked(&doh, alternative_name, TYPE_A),
        1,
        "{:?}",
        doh.questions()
    );
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn failed_address_is_resolved_again_once() {
    // DoH points the name at a closed port: the client asks DoH once more,
    // never the system, then searches and fails.
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    let resolver = system_resolver(false);
    let client = client_for(closed_port().port(), &doh, &resolver);
    client.set_network_blocked(true);

    let err = vpn::get_vpn_info(&client).await.unwrap_err();

    assert_eq!(err, not_reachable());
    assert_eq!(asked(&doh, HOST, TYPE_A), 2, "{:?}", doh.questions());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn blocked_never_uses_the_system_resolver() {
    let api = fake_api().await;
    let resolver = system_resolver(true);
    let client = ApiClient::new_insecure_for_tests(
        &format!("http://{HOST}:{}", api.address().port()),
        identity(),
    );
    client.set_system_resolver_for_tests(resolver.clone());
    client.set_address_policy_for_tests(AddressPolicy::TestRanges);
    // The DoH provider is down.
    client.set_doh_endpoints_for_tests(vec![format!("http://{}/dns-query", closed_port())]);

    // The control: unblocked, the system resolver answers.
    vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

    client.set_network_blocked(true);
    let err = vpn::get_vpn_info(&client).await.unwrap_err();

    assert_eq!(err, not_reachable());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    assert_eq!(received(&api, "/vpn/v2").await, 1);
}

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
async fn tls_name_and_pin_stay_those_of_the_name() {
    // The certificate names only HOST: the handshake checks the name, not
    // the address DoH gave.
    let server = tls_server::start_server_for(HOST).await;
    let port = server.url.rsplit(':').next().unwrap().to_string();
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    let resolver = system_resolver(false);
    let client = ApiClient::with_tls(
        &format!("https://{HOST}:{port}"),
        identity(),
        vec![server.leaf_pin],
        vec![server.ca.clone()],
    )
    .unwrap();
    client.set_doh_endpoints_for_tests(vec![doh.url()]);
    client.set_address_policy_for_tests(AddressPolicy::TestRanges);
    client.set_system_resolver_for_tests(resolver.clone());
    client.set_network_blocked(true);
    let reply: Value = client
        .request(Method::GET, "/tests/ping", None)
        .await
        .unwrap();
    assert_eq!(reply["Code"], 1000);

    // DoH points the name at another server: a valid certificate for the
    // name from a trusted CA, but another key. The pin check refuses it.
    let other = tls_server::start_server_for(HOST).await;
    let other_port = other.url.rsplit(':').next().unwrap().to_string();
    let client = ApiClient::with_tls(
        &format!("https://{HOST}:{other_port}"),
        identity(),
        vec![server.leaf_pin],
        vec![server.ca.clone(), other.ca.clone()],
    )
    .unwrap();
    client.set_doh_endpoints_for_tests(vec![doh.url()]);
    client.set_address_policy_for_tests(AddressPolicy::TestRanges);
    client.set_system_resolver_for_tests(resolver.clone());
    client.set_network_blocked(true);
    let err = client
        .request::<Value>(Method::GET, "/tests/ping", None)
        .await
        .unwrap_err();

    let Error::Tls(message) = err else {
        panic!("expected a TLS error, got {err}");
    };
    assert!(message.contains("pin mismatch"), "{message}");
    assert_eq!(other.requests.load(Ordering::SeqCst), 0);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

/// A plain-HTTP API that resets its first `resets` connections once it has
/// read their request, then answers `{"Code":1000}` to every request.
/// Returns its port and the number of requests it read.
async fn api_resetting(resets: usize) -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    tokio::spawn(async move {
        let mut accepted = 0;
        while let Ok((mut stream, _)) = listener.accept().await {
            accepted += 1;
            let reset = accepted <= resets;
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
                if reset {
                    // SO_LINGER 0: the close sends a reset.
                    stream.set_zero_linger().unwrap();
                    drop(stream);
                    return;
                }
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
    });
    (port, requests)
}

#[tokio::test]
async fn reset_requests_are_retried_only_when_idempotent() {
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    let resolver = system_resolver(false);

    // GET: the connection is reset after the request left; it is sent again.
    let (port, requests) = api_resetting(1).await;
    let client = client_for(port, &doh, &resolver);
    client.set_network_blocked(true);
    let reply: Value = client.request(Method::GET, "/vpn/v2", None).await.unwrap();
    assert_eq!(reply["Code"], 1000);
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    // At most 3 attempts in all.
    let (port, requests) = api_resetting(usize::MAX).await;
    let client = client_for(port, &doh, &resolver);
    client.set_network_blocked(true);
    let err = client
        .request::<Value>(Method::GET, "/vpn/v2", None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Network(_)), "{err}");
    assert_eq!(requests.load(Ordering::SeqCst), 3);

    // POST may have reached the server: never sent twice.
    let (port, requests) = api_resetting(1).await;
    let client = client_for(port, &doh, &resolver);
    client.set_network_blocked(true);
    let err = client
        .request::<Value>(Method::POST, "/vpn/v1/certificate", Some(&json!({})))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Network(_)), "{err}");
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn refused_connection_is_retried_when_blocked() {
    // The rules are being applied again: the API port refuses connections
    // for a moment, then accepts.
    let address = closed_port();
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    let resolver = system_resolver(false);
    let client = client_for(address.port(), &doh, &resolver);
    client.set_network_blocked(true);

    let opened = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let listener = std::net::TcpListener::bind(address).unwrap();
        listener.set_nonblocking(true).unwrap();
        let api = MockServer::builder().listener(listener).start().await;
        Mock::given(method("POST"))
            .and(path("/vpn/v1/certificate"))
            .respond_with(ok(json!({"Code": 1000})))
            .expect(1)
            .mount(&api)
            .await;
        api
    });
    let reply: Value = client
        .request(Method::POST, "/vpn/v1/certificate", Some(&json!({})))
        .await
        .unwrap();
    assert_eq!(reply["Code"], 1000);
    opened.await.unwrap().verify().await;
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

/// The address of a listener on 127.0.0.1 whose accept queue is full and
/// never drained: a connection hangs until its timeout, as towards a
/// black-holed API. Keep the returned listener and connections alive.
async fn blackholed() -> (SocketAddr, TcpListener, Vec<tokio::net::TcpStream>) {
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
async fn blackholed_api_keeps_the_search_time() {
    // The direct API never answers: the request spends its 5 s connection
    // timeout; DoH gives the same address again, so the request is not
    // repeated and the search starts at once. It starts the alternative
    // route at 5 s (DIRECT_WAIT after the first attempt),
    // and finds it; repeating the attempt would have started it at 10 s.
    let (direct, _listener, _queued) = blackholed().await;
    let alternative = fake_api().await;
    let doh = FakeDoh::start(
        "127.0.0.1:0".parse().unwrap(),
        alternative.address().to_string(),
    )
    .await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    let resolver = system_resolver(false);
    let client = client_for(direct.port(), &doh, &resolver);
    client.set_network_blocked(true);

    let started = std::time::Instant::now();
    vpn::get_vpn_info(&client).await.unwrap();
    let elapsed = started.elapsed();

    assert!(matches!(
        client.route(),
        velia_api::route::Route::Alternative { .. }
    ));
    assert!(elapsed >= Duration::from_secs(5), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
    // The first resolution and the fresh one after the timeout.
    assert_eq!(asked(&doh, HOST, TYPE_A), 2, "{:?}", doh.questions());
    assert_eq!(received(&alternative, "/vpn/v2").await, 1);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn literal_alternative_hosts_are_validated() {
    // Blocked, with the production checks: a TXT answer naming 127.0.0.1
    // is refused like a DoH answer naming it.
    let alternative = fake_api().await;
    let doh = FakeDoh::start(
        "127.0.0.1:0".parse().unwrap(),
        alternative.address().to_string(),
    )
    .await;
    let resolver = system_resolver(false);
    let client = client_for(closed_port().port(), &doh, &resolver);
    client.set_address_policy_for_tests(AddressPolicy::Public);
    client.set_network_blocked(true);
    let err = vpn::get_vpn_info(&client).await.unwrap_err();
    assert_eq!(err, not_reachable());
    assert!(alternative.received_requests().await.unwrap().is_empty());

    // Unblocked, with the production checks: a loopback literal can never
    // be a route of the API either.
    let client =
        ApiClient::new_insecure_for_tests(&format!("http://{}", closed_port()), identity());
    client.set_doh_endpoints_for_tests(vec![doh.url()]);
    client.set_address_policy_for_tests(AddressPolicy::Public);
    let err = vpn::get_vpn_info(&client).await.unwrap_err();
    assert_eq!(err, not_reachable());
    assert!(alternative.received_requests().await.unwrap().is_empty());

    // The test policy of the test clients takes it, as these tests need.
    let client =
        ApiClient::new_insecure_for_tests(&format!("http://{}", closed_port()), identity());
    client.set_doh_endpoints_for_tests(vec![doh.url()]);
    vpn::get_vpn_info(&client).await.unwrap();
    assert_eq!(received(&alternative, "/vpn/v2").await, 1);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn second_address_is_tried_when_the_first_fails() {
    // 127.0.0.2 is loopback too, with nothing on the port: the connection
    // is refused at once and the next address of the same answer is used,
    // without asking DoH again.
    let api = fake_api().await;
    let doh = fake_doh().await;
    doh.answer_address(
        HOST,
        &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), LOOPBACK],
        300,
    );
    let resolver = system_resolver(false);
    let client = client_for(api.address().port(), &doh, &resolver);
    client.set_network_blocked(true);

    vpn::get_vpn_info(&client).await.unwrap();

    assert_eq!(asked(&doh, HOST, TYPE_A), 1, "{:?}", doh.questions());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

/// A DoH provider that accepts connections and never answers: its URL.
async fn silent_doh() -> String {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            open.push(stream);
        }
    });
    format!("http://{address}/dns-query")
}

#[tokio::test]
async fn silent_doh_never_falls_back_to_the_system_resolver() {
    let api = fake_api().await;
    let resolver = system_resolver(true);
    let client = ApiClient::new_insecure_for_tests(
        &format!("http://{HOST}:{}", api.address().port()),
        identity(),
    );
    client.set_system_resolver_for_tests(resolver.clone());
    client.set_doh_endpoints_for_tests(vec![silent_doh().await]);
    client.set_network_blocked(true);

    let err = vpn::get_vpn_info(&client).await.unwrap_err();

    assert_eq!(err, not_reachable());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    assert!(api.received_requests().await.unwrap().is_empty());
}

/// A system resolver that names 127.0.0.2, where nothing listens.
struct Elsewhere;

impl Resolve for Elsewhere {
    fn resolve(&self, _name: Name) -> Resolving {
        Box::pin(async {
            let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                0,
            )));
            Ok(addrs)
        })
    }
}

#[tokio::test]
async fn blocked_state_change_ends_a_search_and_the_request_goes_again() {
    // Unblocked, the system resolver names 127.0.0.2, where nothing
    // listens, and the DoH provider holds every answer for 1 s: the route
    // search waits on its TXT question. At 300 ms the kill switch blocks:
    // the search ends, and the request goes once more, resolved now
    // by DoH to the working API. Without that second try the caller would
    // get the "try again" error, or "not reachable" once the TXT answer
    // names a closed port.
    let api = fake_api().await;
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    doh.set_delay(Duration::from_secs(1));
    let client = ApiClient::new_insecure_for_tests(
        &format!("http://{HOST}:{}", api.address().port()),
        identity(),
    );
    client.set_doh_endpoints_for_tests(vec![doh.url()]);
    client.set_address_policy_for_tests(AddressPolicy::TestRanges);
    client.set_system_resolver_for_tests(Arc::new(Elsewhere));

    let (result, ()) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        client.set_network_blocked(true);
    });

    let info = result.unwrap();
    assert_eq!(info.max_tier, 2);
    let served = api.received_requests().await.unwrap();
    assert_eq!(
        served.iter().filter(|r| r.url.path() == "/vpn/v2").count(),
        1
    );
    assert!(asked(&doh, HOST, TYPE_A) >= 1, "{:?}", doh.questions());
}

#[tokio::test]
async fn alternative_routing_off_during_a_valid_answer_is_kill_switch_blocked() {
    // The DoH provider sends a valid A answer for a working API after
    // 400 ms; the setting goes off at 100 ms. The answer must not be used.
    let api = fake_api().await;
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[LOOPBACK], 300);
    doh.set_delay(Duration::from_millis(400));
    let resolver = system_resolver(false);
    let client = client_for(api.address().port(), &doh, &resolver);
    client.set_network_blocked(true);

    let (result, ()) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        client.set_alternative_routing(false);
    });

    assert_eq!(result.unwrap_err(), Error::KillSwitchBlocked);
    assert!(api.received_requests().await.unwrap().is_empty());
    assert_eq!(asked(&doh, HOST, TYPE_A), 1, "{:?}", doh.questions());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_new_address_after_a_timeout_is_tried_once() {
    // DoH first names 127.0.0.2, where the port is black-holed: the
    // connection times out. DoH then names 127.0.0.1, where the API
    // answers: the request is repeated once, there.
    let api = fake_api().await;
    let port = api.address().port();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket
        .bind(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            port,
        ))
        .unwrap();
    let hole = socket.listen(1).unwrap();
    let mut queued = Vec::new();
    for _ in 0..16 {
        match tokio::time::timeout(
            Duration::from_millis(500),
            tokio::net::TcpStream::connect(hole.local_addr().unwrap()),
        )
        .await
        {
            Ok(Ok(stream)) => queued.push(stream),
            _ => break,
        }
    }
    let doh = fake_doh().await;
    doh.answer_address(HOST, &[IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))], 300);
    let resolver = system_resolver(false);
    let client = client_for(port, &doh, &resolver);
    client.set_network_blocked(true);

    let started = std::time::Instant::now();
    let (result, ()) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        doh.answer_address(HOST, &[LOOPBACK], 300);
    });
    let elapsed = started.elapsed();

    result.unwrap();
    assert_eq!(received(&api, "/vpn/v2").await, 1);
    // Repeated at once, without a route search and its ping.
    assert_eq!(received(&api, "/tests/ping").await, 0);
    // The first resolution and the one after the timeout.
    assert_eq!(asked(&doh, HOST, TYPE_A), 2, "{:?}", doh.questions());
    assert!(
        doh.questions().iter().all(|(name, _)| name == HOST),
        "{:?}",
        doh.questions()
    );
    assert!(elapsed < Duration::from_secs(7), "{elapsed:?}");
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    drop((hole, queued));
}

#[tokio::test]
async fn alternative_routing_off_during_a_resolution_is_kill_switch_blocked() {
    // The DoH provider answers after 400 ms; the setting goes off at 100 ms.
    let doh = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/dns-query"))
        .respond_with(ResponseTemplate::new(500).set_delay(Duration::from_millis(400)))
        .mount(&doh)
        .await;
    let resolver = system_resolver(false);
    let client = ApiClient::new_insecure_for_tests(
        &format!("http://{HOST}:{}", closed_port().port()),
        identity(),
    );
    client.set_doh_endpoints_for_tests(vec![format!("{}/dns-query", doh.uri())]);
    client.set_system_resolver_for_tests(resolver.clone());
    client.set_network_blocked(true);

    let (result, ()) = tokio::join!(vpn::get_vpn_info(&client), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        client.set_alternative_routing(false);
    });

    assert_eq!(result.unwrap_err(), Error::KillSwitchBlocked);
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

/// A listener on 127.0.0.1 that counts the connections it accepts.
async fn counting_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            open.push(stream);
        }
    });
    (port, accepted)
}

#[tokio::test]
async fn non_canonical_ipv4_literals_are_refused() {
    // Forms of 127.0.0.1 that the URL parser turns into an IPv4 host. Only
    // loopback forms here: a private one such as `10.1` would leave this
    // machine if the check failed; the unit tests of `route` cover those.
    for form in [
        "127.1",
        "2130706433",
        "0x7f.1",
        "0x7f000001",
        "017700000001",
        "127.0.1",
    ] {
        let (port, accepted) = counting_listener().await;
        let doh = FakeDoh::start("127.0.0.1:0".parse().unwrap(), format!("{form}:{port}")).await;
        for blocked in [true, false] {
            // The direct API has no address: DoH and the system resolver
            // know nothing of it.
            let client = ApiClient::new_insecure_for_tests(
                &format!("http://{HOST}:{}", closed_port().port()),
                identity(),
            );
            client.set_doh_endpoints_for_tests(vec![doh.url()]);
            client.set_address_policy_for_tests(AddressPolicy::Public);
            client.set_system_resolver_for_tests(system_resolver(false));
            client.set_network_blocked(blocked);
            let err = vpn::get_vpn_info(&client).await.unwrap_err();
            assert_eq!(err, not_reachable(), "{form}, blocked {blocked}");
            assert_eq!(client.route(), velia_api::route::Route::Direct, "{form}");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "{form}");
    }
}
