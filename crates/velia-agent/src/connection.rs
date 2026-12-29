//! The TLS connection to the local agent: the server must chain to
//! [`AgentRoots`] and carry the server's name; the client shows the session's
//! certificate and proves its Ed25519 key.
//!
//! Follows ProtonVPN/python-proton-vpn-api-core, commit
//! 147ef7a2dce81158b6ae660ee4cdd9820401c7a4, `src/local_agent/agent_connector.rs`
//! (`AgentConnector::connect`, `ensure_certificates_are_current`, keepalive
//! 60/30/3). Copyright (c) 2024 Proton AG. License: GPL-3.0-or-later.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::{CertifiedKey, SigningKey, SingleCertAndKey};
use rustls::{ClientConfig, InconsistentKeys};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_cert::Certificate;
use x509_cert::der::Decode;
use zeroize::Zeroizing;

use ed25519_dalek::pkcs8::EncodePrivateKey;

use crate::error::AgentError;
use crate::message::{FrameReader, Request, Response, decode_response, encode_request};
use crate::roots::AgentRoots;

/// The local agent, inside the tunnel: always the same address.
pub const AGENT_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 2, 0, 1), 65432));

/// TCP keepalive, as Proton: first probe after 60 s idle, then every 30 s,
/// and the connection fails after 3 unanswered probes.
const KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const KEEPALIVE_RETRIES: u32 = 3;

/// What the client shows the agent: the session's VPN certificate and the
/// seed of its Ed25519 key. `Debug` prints neither.
pub struct AgentCredentials {
    /// The certificate of `/vpn/v1/certificate`, PEM.
    pub certificate_pem: String,
    pub ed25519_seed: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for AgentCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentCredentials").finish_non_exhaustive()
    }
}

/// An open TLS session with the agent, to [`split`](Self::split) into a
/// reader and a writer.
pub struct AgentConnection {
    stream: TlsStream<TcpStream>,
}

impl AgentConnection {
    /// Checks the certificate dates first, as Proton: an expired one is never sent.
    ///
    /// Then opens TCP to `addr` and runs the TLS handshake for `domain`, the
    /// server's name, both within `timeout`: the only time limit of the
    /// connection, since nothing has been asked of the agent yet. Dropping
    /// the future is safe at any point.
    ///
    /// With an `interface`, the connection leaves through it only
    /// (`SO_BINDTODEVICE`): another route to `addr`, such as another tunnel
    /// or a LAN on the same addresses, never carries it.
    pub async fn connect(
        addr: SocketAddr,
        interface: Option<&str>,
        domain: &str,
        credentials: &AgentCredentials,
        roots: &AgentRoots,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        let chain = read_certificates(&credentials.certificate_pem)?;
        check_dates(&chain, unix_now())?;
        let config = client_config(chain, &credentials.ed25519_seed, roots)?;
        let server_name = ServerName::try_from(domain.to_owned())
            .map_err(|_| AgentError::Tls("the server name is not a valid DNS name".into()))?;
        let stream = tokio::time::timeout(timeout, open(addr, interface, server_name, config))
            .await
            .map_err(|_| AgentError::Timeout)??;
        Ok(Self { stream })
    }

    pub fn split(self) -> (AgentReader, AgentWriter) {
        let (read, write) = tokio::io::split(self.stream);
        (
            AgentReader {
                read,
                frames: FrameReader::default(),
            },
            AgentWriter { write },
        )
    }
}

impl fmt::Debug for AgentConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentConnection").finish_non_exhaustive()
    }
}

/// The receiving half of an [`AgentConnection`].
pub struct AgentReader {
    read: ReadHalf<TlsStream<TcpStream>>,
    frames: FrameReader,
}

impl AgentReader {
    /// The next message. Waits as long as the agent says nothing: the TCP
    /// keepalive ends a dead connection. Cancel-safe: a read dropped
    /// half-way loses nothing. After an I/O, TLS or framing error, such as a
    /// length over [`crate::MAX_MESSAGE_LEN`], the connection is done, and
    /// every read returns that error again. A whole message that is not a
    /// valid response is an [`AgentError::Protocol`] returned once: the next
    /// read goes on with the next message.
    pub async fn read(&mut self) -> Result<Response, AgentError> {
        let body = self.frames.read(&mut self.read).await?;
        decode_response(&body)
    }
}

impl fmt::Debug for AgentReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentReader").finish_non_exhaustive()
    }
}

/// The sending half of an [`AgentConnection`].
pub struct AgentWriter {
    write: WriteHalf<TlsStream<TcpStream>>,
}

impl AgentWriter {
    /// Sends `request`, with no time limit. Not cancel-safe: once started,
    /// let it finish, or drop the whole connection.
    pub async fn send(&mut self, request: &Request) -> Result<(), AgentError> {
        let frame = encode_request(request)?;
        self.write
            .write_all(&frame)
            .await
            .map_err(AgentError::from_io)?;
        self.write.flush().await.map_err(AgentError::from_io)
    }

    /// Ends the session: TLS `close_notify`, then the TCP write side. Errors
    /// are ignored, the connection is done either way.
    pub async fn close(mut self) {
        let _ = self.write.shutdown().await;
    }
}

impl fmt::Debug for AgentWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentWriter").finish_non_exhaustive()
    }
}

async fn open(
    addr: SocketAddr,
    interface: Option<&str>,
    server_name: ServerName<'static>,
    config: ClientConfig,
) -> Result<TlsStream<TcpStream>, AgentError> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(AgentError::from_io)?;
    if let Some(interface) = interface {
        socket
            .bind_device(Some(interface.as_bytes()))
            .map_err(|e| AgentError::bind_device(interface, &e))?;
    }
    let tcp = socket.connect(addr).await.map_err(AgentError::from_io)?;
    let keepalive = TcpKeepalive::new()
        .with_time(KEEPALIVE_TIME)
        .with_interval(KEEPALIVE_INTERVAL)
        .with_retries(KEEPALIVE_RETRIES);
    SockRef::from(&tcp)
        .set_tcp_keepalive(&keepalive)
        .map_err(AgentError::from_io)?;
    TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(AgentError::from_io)
}

/// The certificates of `pem`, at least one: the client's first.
fn read_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>, AgentError> {
    let chain = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| AgentError::Tls("the client certificate is not valid PEM".into()))?;
    if chain.is_empty() {
        return Err(AgentError::Tls("no client certificate".into()));
    }
    Ok(chain)
}

/// Fails unless `now`, since the Unix epoch, is within the dates of every
/// certificate of `chain`.
fn check_dates(chain: &[CertificateDer<'_>], now: Duration) -> Result<(), AgentError> {
    for der in chain {
        let certificate = Certificate::from_der(der)
            .map_err(|_| AgentError::Tls("cannot read the client certificate".into()))?;
        let validity = &certificate.tbs_certificate.validity;
        if now < validity.not_before.to_unix_duration() {
            return Err(AgentError::CertificateNotYetValid);
        }
        if now > validity.not_after.to_unix_duration() {
            return Err(AgentError::CertificateExpired);
        }
    }
    Ok(())
}

fn unix_now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// TLS 1.2 and 1.3 with aws-lc, the server checked against `roots`, the client
/// authenticated with `chain` and the key of `seed`.
fn client_config(
    chain: Vec<CertificateDer<'static>>,
    seed: &[u8; 32],
    roots: &AgentRoots,
) -> Result<ClientConfig, AgentError> {
    let certified = CertifiedKey::new(chain, signing_key(seed)?);
    match certified.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(InconsistentKeys::Unknown)) => {}
        Err(_) => {
            return Err(AgentError::Tls(
                "the client certificate is not for the session's key".into(),
            ));
        }
    }
    let resolver: Arc<dyn ResolvesClientCert> = Arc::new(SingleCertAndKey::from(certified));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| AgentError::Tls(format!("cannot configure TLS: {e}")))?
        .with_root_certificates(roots.store())
        .with_client_cert_resolver(resolver))
}

/// The rustls signing key of an Ed25519 seed. Its PKCS#8 form only lives in
/// buffers zeroed on drop: rustls borrows it and keeps aws-lc's key pair.
fn signing_key(seed: &[u8; 32]) -> Result<Arc<dyn SigningKey>, AgentError> {
    let pkcs8 = Zeroizing::new(
        ed25519_dalek::SigningKey::from_bytes(seed)
            .to_pkcs8_der()
            .map_err(|_| AgentError::Tls("cannot encode the client key".into()))?
            .as_bytes()
            .to_vec(),
    );
    rustls::crypto::aws_lc_rs::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8.as_slice()))
        .map_err(|e| AgentError::Tls(format!("cannot load the client key: {e}")))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustls::pki_types::pem::PemObject;
    use velia_api::keys::VpnKeys;
    use velia_api::test_support::signed_certificate;

    use super::*;
    use crate::roots::PROTON_VPN_ROOT_FOLLOWED_BY_INTERMEDIATE_LEGACY_CA;

    #[test]
    fn credentials_debug_is_redacted() {
        let credentials = AgentCredentials {
            certificate_pem:
                "-----BEGIN CERTIFICATE-----\nMIIBsecretbody\n-----END CERTIFICATE-----\n".into(),
            ed25519_seed: Zeroizing::new([0x5a; 32]),
        };
        let debug = format!("{credentials:?}");
        assert_eq!(debug, "AgentCredentials { .. }");
    }

    /// As Proton's tests in `agent_connector.rs`, on its two certificates:
    /// the root runs from 2019-10-17 to 2039-10-12.
    #[test]
    fn certificate_dates_are_checked() {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(
            PROTON_VPN_ROOT_FOLLOWED_BY_INTERMEDIATE_LEGACY_CA.as_bytes(),
        )
        .collect::<Result<_, _>>()
        .unwrap();
        // 2040-01-15 and 2019-01-01, 00:00 UTC.
        assert_eq!(
            check_dates(&chain, Duration::from_secs(2_210_198_400)),
            Err(AgentError::CertificateExpired)
        );
        assert_eq!(
            check_dates(&chain, Duration::from_secs(1_546_300_800)),
            Err(AgentError::CertificateNotYetValid)
        );
        assert_eq!(check_dates(&chain, unix_now()), Ok(()));
    }

    #[test]
    fn unreadable_certificate_is_refused() {
        for pem in [
            "",
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ] {
            let result = read_certificates(pem).and_then(|chain| check_dates(&chain, unix_now()));
            assert!(
                matches!(result, Err(AgentError::Tls(_))),
                "{pem:?}: {result:?}"
            );
        }
    }

    #[test]
    fn certificate_of_another_key_is_refused() {
        let keys = VpnKeys::generate();
        let other = ed25519_dalek::SigningKey::from_bytes(&VpnKeys::generate().seed())
            .verifying_key()
            .to_bytes();
        let certificate =
            signed_certificate(&other, Duration::from_secs(3600), Duration::from_secs(1800));
        let chain = read_certificates(&certificate.pem).unwrap();
        let result = client_config(chain, &keys.seed(), &AgentRoots::proton());
        assert!(
            matches!(result, Err(AgentError::Tls(_))),
            "{:?}",
            result.err()
        );

        let own = ed25519_dalek::SigningKey::from_bytes(&keys.seed())
            .verifying_key()
            .to_bytes();
        let certificate =
            signed_certificate(&own, Duration::from_secs(3600), Duration::from_secs(1800));
        let chain = read_certificates(&certificate.pem).unwrap();
        assert!(client_config(chain, &keys.seed(), &AgentRoots::proton()).is_ok());
    }
}
