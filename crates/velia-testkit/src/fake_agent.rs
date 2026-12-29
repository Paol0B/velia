//! A fake of Proton's local agent and of its NAT-PMP gateway on local ports,
//! to see what Velia sends.
//!
//! The messages are `serde_json::Value`s with Proton's literal names, never
//! `velia-agent`'s types, so a name wrong on one side only fails the tests.
//! The TLS server asks for a client certificate, accepts any, and checks only
//! the handshake signature with its key: it is not Proton's CA.

use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, ServerConfig, SignatureScheme};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use x509_cert::Certificate;
use x509_cert::der::pem::{self, LineEnding};
use x509_cert::der::{Decode, DecodePem};
use zeroize::Zeroizing;

const CA_NAME: &str = "Velia Fake Agent CA";
/// Proton's limit, also kept by the fake when it reads.
const MAX_MESSAGE_LEN: u32 = 64 * 1024;
const DEVICE_IP: &str = "203.0.113.57";
const DEVICE_COUNTRY: &str = "CH";
const SERVER_IPV4: &str = "198.18.77.2";

/// How the fake agent starts.
#[derive(Clone, Debug)]
pub struct FakeAgentConfig {
    /// The name in the server certificate. Default `*.example.net`, which
    /// covers the fake API's `node-ch-1.example.net`.
    pub domain: String,
    /// The port of NAT-PMP replies. Default 51234.
    pub forwarded_port: u16,
    /// NetShield's (malware, ads, trackers). Default (3, 7, 5).
    pub stats: (u32, u32, u32),
    /// Jails the sessions it applies to from the start.
    pub jail: Option<Jail>,
    /// The CA of the server certificate. `None`: a new CA at each start.
    pub ca: Option<FakeCa>,
}

impl Default for FakeAgentConfig {
    fn default() -> Self {
        Self {
            domain: "*.example.net".into(),
            forwarded_port: 51234,
            stats: (3, 7, 5),
            jail: None,
            ca: None,
        }
    }
}

/// The fake agent's CA, to start another fake the same clients trust.
/// `Debug` hides the key.
#[derive(Clone)]
pub struct FakeCa {
    pub certificate_pem: String,
    /// PKCS#8, PEM.
    pub key_pem: Zeroizing<String>,
}

impl fmt::Debug for FakeCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeCa")
            .field("certificate_pem", &self.certificate_pem)
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

/// A `hard-jailed` status in place of `connected`, with this reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Jail {
    pub code: i64,
    pub is_final: bool,
    /// `None`: every session. `Some(T)`: the sessions whose client
    /// certificate has `not_before < T`, in whole Unix seconds.
    pub certificates_before: Option<u64>,
}

/// A TLS session the fake agent accepted.
#[derive(Clone, Debug, PartialEq)]
pub struct AgentSession {
    /// The Ed25519 key of the client certificate (SubjectPublicKeyInfo).
    pub client_key: [u8; 32],
    /// The client certificate's `notBefore`, Unix seconds.
    pub not_before: u64,
    /// What the client sent, in order.
    pub requests: Vec<Value>,
    /// Whether the session got the `hard-jailed` status.
    pub jailed: bool,
}

/// A running fake agent, stopped on drop.
pub struct FakeAgent {
    agent_addr: SocketAddr,
    nat_pmp_addr: SocketAddr,
    ca: FakeCa,
    shared: Arc<Shared>,
    commands: broadcast::Sender<Command>,
    tasks: Vec<JoinHandle<()>>,
}

impl FakeAgent {
    /// Starts the agent on `listen` and the NAT-PMP gateway on `nat_pmp`;
    /// port 0 takes any free port.
    ///
    /// # Panics
    ///
    /// If an address cannot be bound, or `config.ca` is not a CA of a
    /// previous fake agent.
    pub async fn start(listen: SocketAddr, nat_pmp: SocketAddr, config: FakeAgentConfig) -> Self {
        let ca = config.ca.clone().unwrap_or_else(FakeCa::generate);
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&ca, &config.domain)));
        let listener = TcpListener::bind(listen)
            .await
            .expect("bind the fake agent address");
        let gateway = UdpSocket::bind(nat_pmp)
            .await
            .expect("bind the fake NAT-PMP address");
        let agent_addr = listener.local_addr().expect("fake agent address");
        let nat_pmp_addr = gateway.local_addr().expect("fake NAT-PMP address");

        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                jail: config.jail,
                forwarded_port: config.forwarded_port,
                sessions: Vec::new(),
                nat_pmp_requests: Vec::new(),
                drop_requests: 0,
                hold_replies: false,
            }),
            stats: config.stats,
            started: Instant::now(),
        });
        let (commands, _) = broadcast::channel(64);
        let tasks = vec![
            tokio::spawn(accept(
                listener,
                acceptor,
                Arc::clone(&shared),
                commands.clone(),
            )),
            tokio::spawn(serve_nat_pmp(gateway, Arc::clone(&shared))),
        ];
        Self {
            agent_addr,
            nat_pmp_addr,
            ca,
            shared,
            commands,
            tasks,
        }
    }

    pub fn agent_addr(&self) -> SocketAddr {
        self.agent_addr
    }

    pub fn nat_pmp_addr(&self) -> SocketAddr {
        self.nat_pmp_addr
    }

    /// The CA certificate, PEM: the root a client needs.
    pub fn ca_pem(&self) -> String {
        self.ca.certificate_pem.clone()
    }

    /// The CA with its key, for [`FakeAgentConfig::ca`]: a restart keeps the
    /// same CA.
    pub fn ca(&self) -> FakeCa {
        self.ca.clone()
    }

    /// The sessions so far, in the order they started.
    pub fn sessions(&self) -> Vec<AgentSession> {
        self.shared.state().sessions.clone()
    }

    /// Every 12-byte NAT-PMP request received, the dropped ones included.
    pub fn nat_pmp_requests(&self) -> Vec<[u8; 12]> {
        self.shared.state().nat_pmp_requests.clone()
    }

    /// The jail of the sessions that start from now on.
    pub fn set_jail(&self, jail: Option<Jail>) {
        self.shared.state().jail = jail;
    }

    /// The port of the next NAT-PMP replies.
    pub fn set_forwarded_port(&self, port: u16) {
        self.shared.state().forwarded_port = port;
    }

    /// While `true`, the requests of every session are recorded but not
    /// answered.
    pub fn hold_replies(&self, hold: bool) {
        self.shared.state().hold_replies = hold;
    }

    /// NAT-PMP: ignore the next `count` requests.
    pub fn drop_requests(&self, count: usize) {
        self.shared.state().drop_requests = count;
    }

    /// Closes every TLS session, with a TLS `close_notify`.
    pub fn drop_sessions(&self) {
        let _ = self.commands.send(Command::Close);
    }

    /// Writes `bytes` as they are to every session, after what was sent
    /// before.
    pub fn send_raw(&self, bytes: Vec<u8>) {
        let _ = self.commands.send(Command::Raw(Arc::new(bytes)));
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.drop_sessions();
        for task in &self.tasks {
            task.abort();
        }
    }
}

#[derive(Clone)]
enum Command {
    Raw(Arc<Vec<u8>>),
    Close,
}

struct Shared {
    state: Mutex<State>,
    stats: (u32, u32, u32),
    started: Instant,
}

struct State {
    jail: Option<Jail>,
    forwarded_port: u16,
    sessions: Vec<AgentSession>,
    nat_pmp_requests: Vec<[u8; 12]>,
    drop_requests: usize,
    hold_replies: bool,
}

impl Shared {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Records a new session and returns its index and its jail.
    fn open_session(&self, client_key: [u8; 32], not_before: u64) -> (usize, Option<Jail>) {
        let mut state = self.state();
        let jail = state.jail.filter(|jail| {
            jail.certificates_before
                .is_none_or(|before| not_before < before)
        });
        state.sessions.push(AgentSession {
            client_key,
            not_before,
            requests: Vec::new(),
            jailed: jail.is_some(),
        });
        (state.sessions.len() - 1, jail)
    }

    fn record(&self, session: usize, request: Value) {
        self.state().sessions[session].requests.push(request);
    }

    /// The reply to a NAT-PMP request, or `None` when it is dropped or not a
    /// mapping request.
    fn nat_pmp_reply(&self, request: [u8; 12]) -> Option<[u8; 16]> {
        let mut state = self.state();
        state.nat_pmp_requests.push(request);
        if state.drop_requests > 0 {
            state.drop_requests -= 1;
            return None;
        }
        let operation = request[1];
        if request[0] != 0 || !matches!(operation, 1 | 2) {
            return None;
        }
        let epoch = u32::try_from(self.started.elapsed().as_secs()).unwrap_or(u32::MAX);
        let port = state.forwarded_port.to_be_bytes();
        let mut reply = [0u8; 16];
        reply[1] = 128 + operation;
        reply[4..8].copy_from_slice(&epoch.to_be_bytes());
        reply[8..10].copy_from_slice(&port);
        reply[10..12].copy_from_slice(&port);
        reply[12..16].copy_from_slice(&request[8..12]);
        Some(reply)
    }
}

impl FakeCa {
    fn generate() -> Self {
        let key = KeyPair::generate().expect("fake agent CA key");
        let certificate = ca_params()
            .self_signed(&key)
            .expect("fake agent CA certificate");
        let key_der = Zeroizing::new(key.serialize_der());
        Self {
            certificate_pem: pem::encode_string("CERTIFICATE", LineEnding::LF, certificate.der())
                .expect("PEM CA certificate"),
            key_pem: Zeroizing::new(
                pem::encode_string("PRIVATE KEY", LineEnding::LF, &key_der).expect("PEM CA key"),
            ),
        }
    }

    /// The issuer of the server certificates: the same subject and key as
    /// the CA certificate, which is checked.
    fn issuer(&self) -> Issuer<'static, KeyPair> {
        let (label, key_der) =
            pem::decode_vec(self.key_pem.as_bytes()).expect("PEM fake agent CA key");
        let key_der = Zeroizing::new(key_der);
        assert_eq!(label, "PRIVATE KEY", "fake agent CA key");
        let key = KeyPair::try_from(key_der.as_slice()).expect("fake agent CA key");

        let certificate =
            Certificate::from_pem(self.certificate_pem.as_bytes()).expect("PEM fake agent CA");
        let tbs = &certificate.tbs_certificate;
        assert_eq!(
            tbs.subject.to_string(),
            format!("CN={CA_NAME}"),
            "not a fake agent CA"
        );
        assert_eq!(
            tbs.subject_public_key_info.subject_public_key.raw_bytes(),
            key.public_key_raw(),
            "the fake agent CA certificate is not for this key"
        );
        Issuer::new(ca_params(), key)
    }
}

fn ca_params() -> CertificateParams {
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, CA_NAME);
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
}

fn server_config(ca: &FakeCa, domain: &str) -> ServerConfig {
    let key = KeyPair::generate().expect("fake agent key");
    let certificate = CertificateParams::new(vec![domain.to_owned()])
        .expect("fake agent name")
        .signed_by(&key, &ca.issuer())
        .expect("fake agent certificate");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(AnyClientCertificate {
        algorithms: provider.signature_verification_algorithms,
    });
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .expect("fake agent TLS configuration")
}

/// Requires a client certificate and accepts any: only the handshake
/// signature is checked, with the certificate's key.
#[derive(Debug)]
struct AnyClientCertificate {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for AnyClientCertificate {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

async fn accept(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    shared: Arc<Shared>,
    commands: broadcast::Sender<Command>,
) {
    while let Ok((tcp, _)) = listener.accept().await {
        // Subscribed before the handshake, so no command is missed.
        let commands = commands.subscribe();
        let acceptor = acceptor.clone();
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            if let Ok(tls) = acceptor.accept(tcp).await {
                serve_session(tls, &shared, commands).await;
            }
        });
    }
}

async fn serve_session(
    tls: TlsStream<TcpStream>,
    shared: &Shared,
    mut commands: broadcast::Receiver<Command>,
) {
    let Some((client_key, not_before)) = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .and_then(client_identity)
    else {
        return;
    };
    let (session, jail) = shared.open_session(client_key, not_before);
    let (read, mut write) = tokio::io::split(tls);
    let (requests, mut incoming) = mpsc::channel(16);
    let reader = tokio::spawn(read_requests(read, requests));

    let mut features = json!({
        "netshield-level": 0,
        "randomized-nat": true,
        "split-tcp": true,
        "port-forwarding": false,
        "jail": false,
        "bouncing": "0"
    })
    .as_object()
    .cloned()
    .unwrap_or_default();

    if write_message(&mut write, &status(&features, jail.as_ref(), None))
        .await
        .is_ok()
    {
        loop {
            tokio::select! {
                request = incoming.recv() => {
                    let Some(request) = request else { break };
                    shared.record(session, request.clone());
                    if shared.state().hold_replies {
                        continue;
                    }
                    let Some(reply) = answer(&request, &mut features, jail.as_ref(), shared.stats)
                    else {
                        continue;
                    };
                    if write_message(&mut write, &reply).await.is_err() {
                        break;
                    }
                }
                command = commands.recv() => match command {
                    Ok(Command::Raw(bytes)) => {
                        if write.write_all(&bytes).await.is_err() || write.flush().await.is_err() {
                            break;
                        }
                    }
                    Ok(Command::Close) | Err(broadcast::error::RecvError::Closed) => break,
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                },
            }
        }
    }
    let _ = write.shutdown().await;
    reader.abort();
}

/// The Ed25519 key and the `notBefore` of a client certificate.
fn client_identity(certificate: &CertificateDer<'_>) -> Option<([u8; 32], u64)> {
    let certificate = Certificate::from_der(certificate).ok()?;
    let tbs = certificate.tbs_certificate;
    let key = tbs
        .subject_public_key_info
        .subject_public_key
        .raw_bytes()
        .try_into()
        .ok()?;
    Some((key, tbs.validity.not_before.to_unix_duration().as_secs()))
}

/// Sends every JSON message of the client to `requests`, until the client
/// closes or sends something that is not a JSON frame.
async fn read_requests<R: AsyncRead + Unpin>(mut read: R, requests: mpsc::Sender<Value>) {
    loop {
        let Ok(length) = read.read_u32().await else {
            return;
        };
        if length > MAX_MESSAGE_LEN {
            return;
        }
        let mut body = vec![0; length as usize];
        if read.read_exact(&mut body).await.is_err() {
            return;
        }
        let Ok(request) = serde_json::from_slice(&body) else {
            return;
        };
        if requests.send(request).await.is_err() {
            return;
        }
    }
}

/// The reply to a request: the status, with the features merged after a
/// `features-set`, and with NetShield's counters after a `status-get` that
/// asks for them. Nothing for anything else.
fn answer(
    request: &Value,
    features: &mut Map<String, Value>,
    jail: Option<&Jail>,
    stats: (u32, u32, u32),
) -> Option<Value> {
    if let Some(set) = request.get("features-set").and_then(Value::as_object) {
        features.extend(set.clone());
        return Some(status(features, jail, None));
    }
    let get = request.get("status-get")?;
    let statistics = get
        .get("features-statistics")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Some(status(features, jail, statistics.then_some(stats)))
}

fn status(
    features: &Map<String, Value>,
    jail: Option<&Jail>,
    stats: Option<(u32, u32, u32)>,
) -> Value {
    let mut status = match jail {
        Some(jail) => json!({
            "state": "hard-jailed",
            "reason": {
                "code": jail.code,
                "final": jail.is_final,
                "description": format!("jailed by the fake agent, code {}", jail.code)
            }
        }),
        None => json!({
            "state": "connected",
            "features": features,
            "connection-details": {
                "device-ip": DEVICE_IP,
                "device-country": DEVICE_COUNTRY,
                "server-ipv4": SERVER_IPV4
            }
        }),
    };
    if let Some((malware, ads, trackers)) = stats {
        status["features-statistics"] = json!({
            "netshield-level": {"DNSBL/1b": malware, "DNSBL/2a": ads, "DNSBL/2b": trackers}
        });
    }
    json!({ "status": status })
}

async fn write_message<W: AsyncWrite + Unpin>(
    write: &mut W,
    message: &Value,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(message)?;
    let length = u32::try_from(body.len()).expect("a short message");
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    write.write_all(&frame).await?;
    write.flush().await
}

async fn serve_nat_pmp(socket: UdpSocket, shared: Arc<Shared>) {
    let mut datagram = [0u8; 64];
    while let Ok((length, from)) = socket.recv_from(&mut datagram).await {
        let Ok(request) = <[u8; 12]>::try_from(&datagram[..length]) else {
            continue;
        };
        if let Some(reply) = shared.nat_pmp_reply(request) {
            let _ = socket.send_to(&reply, from).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ca_debug_hides_the_key() {
        let ca = FakeCa::generate();
        let debug = format!("{ca:?}");
        assert!(debug.contains("[REDACTED]"), "{debug}");
        for line in ca.key_pem.lines().filter(|line| !line.starts_with("-----")) {
            assert!(!debug.contains(line), "{debug}");
        }
    }

    #[test]
    fn fake_ca_reloads_with_its_key_only() {
        let ca = FakeCa::generate();
        let _ = ca.issuer();

        let other = FakeCa::generate();
        let mixed = FakeCa {
            certificate_pem: ca.certificate_pem.clone(),
            key_pem: other.key_pem.clone(),
        };
        let panic = std::panic::catch_unwind(|| {
            let _ = mixed.issuer();
        });
        assert!(panic.is_err());
    }
}
