//! The pinned TLS transport against a local HTTPS server with a test CA.

#[path = "common/tls_server.rs"]
mod tls_server;

use serde_json::Value;
use tls_server::{start_server, start_server_for};
use velia_api::{ApiClient, ClientIdentity, Error, Method};

fn identity() -> ClientIdentity {
    ClientIdentity::new("0.1.0", "fedora", "45")
}

/// The ping with the alternative route off: its search would ask the real
/// DNS-over-HTTPS providers, and these tests are about the direct pins.
async fn ping(client: &ApiClient) -> Result<Value, Error> {
    client.set_alternative_routing(false);
    client.request(Method::GET, "/tests/ping", None).await
}

/// The text of the TLS error that ends the ping.
async fn tls_error(client: &ApiClient) -> String {
    let err = ping(client).await.unwrap_err();
    let Error::Tls(message) = err else {
        panic!("expected a TLS error, got {err}");
    };
    message
}

#[tokio::test]
async fn pinned_key_is_accepted() {
    let server = start_server().await;
    let client = ApiClient::with_tls(
        &server.url,
        identity(),
        vec![server.leaf_pin],
        vec![server.ca],
    )
    .unwrap();
    let reply = ping(&client).await.unwrap();
    assert_eq!(reply["Code"], 1000);
}

#[tokio::test]
async fn unpinned_key_is_rejected() {
    let server = start_server().await;
    let other_pin = [0x5a; 32];
    let client =
        ApiClient::with_tls(&server.url, identity(), vec![other_pin], vec![server.ca]).unwrap();
    let message = tls_error(&client).await;
    assert!(message.contains("pin mismatch"), "{message}");
}

#[tokio::test]
async fn untrusted_ca_is_rejected() {
    let server = start_server().await;
    let client =
        ApiClient::with_tls(&server.url, identity(), vec![server.leaf_pin], vec![]).unwrap();
    let message = tls_error(&client).await;
    assert!(message.contains("UnknownIssuer"), "{message}");
    assert!(!message.contains("pin mismatch"), "{message}");
}

#[tokio::test]
async fn hostname_mismatch_is_rejected() {
    // Pinned key and trusted CA, but the certificate names another host.
    let server = start_server_for("not-localhost.invalid").await;
    let client = ApiClient::with_tls(
        &server.url,
        identity(),
        vec![server.leaf_pin],
        vec![server.ca],
    )
    .unwrap();
    let message = tls_error(&client).await;
    assert!(message.contains("not valid for name"), "{message}");
    assert!(!message.contains("pin mismatch"), "{message}");
}

#[tokio::test]
async fn ca_pin_alone_is_rejected() {
    // The server sends the CA certificate in its chain: a pin on the CA key
    // must not accept a server key that is not pinned itself.
    let server = start_server().await;
    let client = ApiClient::with_tls(
        &server.url,
        identity(),
        vec![server.ca_pin],
        vec![server.ca],
    )
    .unwrap();
    let message = tls_error(&client).await;
    assert!(message.contains("pin mismatch"), "{message}");
}
