//! A local HTTPS server whose certificate is signed by a fresh test CA, shared
//! by `tls_pinning.rs`, `no_proxy.rs` and `alternative_route.rs`.

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PublicKeyData};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub struct TestServer {
    /// `https://localhost:<port>`.
    pub url: String,
    pub ca: CertificateDer<'static>,
    /// SHA-256 of the CA's SubjectPublicKeyInfo.
    pub ca_pin: [u8; 32],
    /// SHA-256 of the server's SubjectPublicKeyInfo.
    pub leaf_pin: [u8; 32],
    /// Requests received so far, counted before the reply goes out.
    pub requests: Arc<AtomicUsize>,
}

/// Starts an HTTPS server on `localhost` with a certificate for `localhost`.
pub async fn start_server() -> TestServer {
    start_server_for("localhost").await
}

/// Starts an HTTPS server on `localhost` with a certificate that names only
/// `name`. It sends the CA after its own certificate and answers
/// `{"Code":1000}` to `GET /tests/ping`.
pub async fn start_server_for(name: &str) -> TestServer {
    start(name, 0).await
}

/// Starts the server of [`start_server`], but its first `broken` connections
/// get a plain-text reply instead of a TLS handshake, so the client fails the
/// handshake before its request leaves.
pub async fn start_server_breaking_handshakes(broken: usize) -> TestServer {
    start("localhost", broken).await
}

async fn start(name: &str, broken: usize) -> TestServer {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pin: [u8; 32] = Sha256::digest(ca_key.subject_public_key_info()).into();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec![name.to_string()]).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let leaf_pin: [u8; 32] = Sha256::digest(leaf_key.subject_public_key_info()).into();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&requests);
    tokio::spawn(async move {
        let mut accepted = 0;
        while let Ok((mut tcp, _)) = listener.accept().await {
            accepted += 1;
            if accepted <= broken {
                // After the ClientHello, so the client reads this reply
                // rather than a reset.
                let mut hello = [0u8; 1024];
                let _ = tcp.read(&mut hello).await;
                let _ = tcp
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await;
                continue;
            }
            let acceptor = acceptor.clone();
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    serve_one(&mut tls, &counter).await;
                }
            });
        }
    });

    TestServer {
        url: format!("https://localhost:{port}"),
        ca: ca_cert.der().clone(),
        ca_pin,
        leaf_pin,
        requests,
    }
}

/// Answers one request, counted in `requests`.
async fn serve_one<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    requests: &AtomicUsize,
) {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => request.extend_from_slice(&chunk[..n]),
        }
    }
    requests.fetch_add(1, Ordering::SeqCst);
    let (status, body) = if request.starts_with(b"GET /tests/ping ") {
        ("200 OK", r#"{"Code":1000}"#)
    } else {
        ("404 Not Found", r#"{"Code":2501}"#)
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}
