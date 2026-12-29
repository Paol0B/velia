//! Connection reuse after a pause, against a plain-HTTP/1.1 server. Proton
//! closes an idle connection after about 10 s: the client must never
//! send a request on a connection that sat idle that long.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use velia_api::{ApiClient, ClientIdentity, Error, Method};

/// Starts a keep-alive HTTP/1.1 server that answers `{"Code":1000}` to every
/// request and counts the connections it accepts. Without `close_after` it
/// never closes a connection; with it, it closes each connection that long
/// after its first reply.
async fn start_server(close_after: Option<Duration>) -> (ApiClient, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve(stream, close_after));
        }
    });
    let client = ApiClient::new_insecure_for_tests(
        &format!("http://{address}"),
        ClientIdentity::new("0.1.0", "fedora", "45"),
    );
    (client, accepted)
}

async fn serve(mut stream: TcpStream, close_after: Option<Duration>) {
    let body = r#"{"Code":1000}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    while read_request_head(&mut stream).await {
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
        if let Some(delay) = close_after {
            tokio::time::sleep(delay).await;
            return;
        }
    }
}

/// Reads one request head; `false` when the client closed the connection.
async fn read_request_head(stream: &mut TcpStream) -> bool {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte).await {
            Ok(1) => head.push(byte[0]),
            _ => return false,
        }
    }
    true
}

async fn ping(client: &ApiClient) -> Result<Value, Error> {
    client.request(Method::GET, "/tests/ping", None).await
}

#[tokio::test]
async fn idle_connection_is_dropped_after_5_seconds() {
    let (client, accepted) = start_server(None).await;

    ping(&client).await.unwrap();
    tokio::time::sleep(Duration::from_secs(6)).await;
    ping(&client).await.unwrap();

    // The server keeps the first connection open: only a client that drops
    // idle connections opens a second one.
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn server_closed_idle_connection_is_not_reused() {
    let (client, _) = start_server(Some(Duration::from_secs(1))).await;

    ping(&client).await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    ping(&client).await.unwrap();
}
