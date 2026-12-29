//! The probe flow against a plain-HTTP fake Proton server that runs the server
//! side of proton-srp, so the SRP proofs are real.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::VerifyingKey;
use ed25519_dalek::pkcs8::DecodePublicKey;
use proton_srp::{ServerClientProof, ServerInteraction};
use secrecy::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use velia_api::test_support::signed_certificate;
use velia_api::{APP_REJECTION_CODES, ApiClient, ClientIdentity, HvChallenge, Verdict};
use velia_probe::flow::{HvSolver, ProbeReport, Prompter, StepRecord, run_probe};
use velia_testkit::srp::{SIGNED_MODULUS, SrpAccount};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const USERNAME: &str = "alice-the-user";
const PASSWORD: &str = "correct horse battery staple";
const UID: &str = "uid-0123456789";
const ACCESS_TOKEN: &str = "access-token-abcdef";
const REFRESH_TOKEN: &str = "refresh-token-ghijkl";
const SRP_SESSION: &str = "srp-session-mnopqr";
const TOTP: &str = "123456";
/// Lifetime of the certificates Proton issues, and the time from which it asks
/// for a new one: 24 hours and 6 hours before the end.
const CERTIFICATE_LIFETIME: Duration = Duration::from_secs(24 * 3600);
const CERTIFICATE_REFRESH_AFTER: Duration = Duration::from_secs(18 * 3600);

/// How the fake server behaves.
#[derive(Clone, Default)]
struct Script {
    /// `/auth/info` answers this API code with HTTP 400.
    auth_info_code: Option<u32>,
    /// The first `/auth/info` asks for human verification.
    captcha_first: bool,
    two_factor: bool,
    /// The account's only second factor is a security key (`2FA.Enabled` 2).
    security_key_only: bool,
    /// `/auth/2fa` always answers 8002.
    reject_totp: bool,
    /// `/vpn/v1/certificate` fails.
    certificate_fails: bool,
}

fn error_reply(status: u16, code: u32, text: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"Code": code, "Error": text}))
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

struct AuthInfoReply {
    script: Script,
    calls: AtomicUsize,
    salt: String,
    server_ephemeral: String,
}

impl Respond for AuthInfoReply {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(code) = self.script.auth_info_code {
            return error_reply(400, code, "App version outdated");
        }
        if self.script.captcha_first && call == 0 {
            return ResponseTemplate::new(422).set_body_json(json!({
                "Code": 9001,
                "Error": "Human verification required",
                "Details": {
                    "HumanVerificationToken": "hv-token",
                    "HumanVerificationMethods": ["captcha"]
                }
            }));
        }
        ok(json!({
            "Code": 1000,
            "Version": 4,
            "Modulus": SIGNED_MODULUS,
            "ServerEphemeral": self.server_ephemeral,
            "Salt": self.salt,
            "SRPSession": SRP_SESSION,
        }))
    }
}

struct AuthReply {
    server: Mutex<ServerInteraction>,
    scopes: Vec<&'static str>,
    two_factor_enabled: u32,
}

impl Respond for AuthReply {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let invalid = error_reply(422, 2001, "Invalid input");
        let Ok(body) = serde_json::from_slice::<Value>(&request.body) else {
            return invalid;
        };
        let (Some(ephemeral), Some(proof)) = (
            body["ClientEphemeral"].as_str(),
            body["ClientProof"].as_str(),
        ) else {
            return invalid;
        };
        let Ok(client_proof) = ServerClientProof::new(ephemeral, proof) else {
            return invalid;
        };
        let Ok(server_proof) = self.server.lock().unwrap().verify_proof(&client_proof) else {
            return error_reply(422, 8002, "Incorrect login credentials");
        };
        ok(json!({
            "Code": 1000,
            "UID": UID,
            "AccessToken": ACCESS_TOKEN,
            "RefreshToken": REFRESH_TOKEN,
            "TokenType": "Bearer",
            "Scopes": self.scopes,
            "ServerProof": server_proof.encode_b64(),
            "2FA": {"Enabled": self.two_factor_enabled, "FIDO2": null},
        }))
    }
}

/// Answers like Proton: the fingerprint is derived from the key in the request,
/// and the certificate is an X.509 certificate for that key.
struct CertificateReply;

impl Respond for CertificateReply {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let pem = body["ClientPublicKey"].as_str().unwrap();
        let key = VerifyingKey::from_public_key_pem(pem).unwrap();
        let fingerprint = BASE64.encode(Sha512::digest(key.to_montgomery().to_bytes()));
        let certificate = signed_certificate(
            &key.to_bytes(),
            CERTIFICATE_LIFETIME,
            CERTIFICATE_REFRESH_AFTER,
        );
        ok(json!({
            "Code": 1000,
            "SerialNumber": "154197323",
            "ClientKeyFingerprint": fingerprint,
            "ClientKey": pem,
            "Certificate": certificate.pem,
            "ExpirationTime": certificate.expiration_time,
            "RefreshTime": certificate.refresh_time,
            "Mode": "session",
        }))
    }
}

async fn start(script: Script) -> MockServer {
    let server = MockServer::start().await;

    let account = SrpAccount::new(PASSWORD);
    let (srp, server_ephemeral) = account.new_interaction();

    let scopes = if script.two_factor {
        vec!["twofactor"]
    } else {
        vec!["self", "user", "vpn"]
    };
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok(json!({"Code": 1000})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/info"))
        .respond_with(AuthInfoReply {
            script: script.clone(),
            calls: AtomicUsize::new(0),
            salt: account.salt,
            server_ephemeral,
        })
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth"))
        .respond_with(AuthReply {
            server: Mutex::new(srp),
            scopes,
            two_factor_enabled: if script.security_key_only { 2 } else { 1 },
        })
        .mount(&server)
        .await;
    let totp_reply = if script.reject_totp {
        error_reply(422, 8002, "Incorrect login credentials")
    } else {
        ok(json!({"Code": 1000, "Scopes": ["self", "user", "vpn"]}))
    };
    Mock::given(method("POST"))
        .and(path("/auth/2fa"))
        .respond_with(totp_reply)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/vpn/v2"))
        .respond_with(ok(
            json!({"Code": 1000, "VPN": {"MaxTier": 2, "PlanName": "vpn2022"}}),
        ))
        .mount(&server)
        .await;
    if script.certificate_fails {
        Mock::given(method("POST"))
            .and(path("/vpn/v1/certificate"))
            .respond_with(error_reply(422, 2000, "Certificate refused"))
            .mount(&server)
            .await;
    } else {
        Mock::given(method("POST"))
            .and(path("/vpn/v1/certificate"))
            .respond_with(CertificateReply)
            .mount(&server)
            .await;
    }
    Mock::given(method("DELETE"))
        .and(path("/auth"))
        .respond_with(ok(json!({"Code": 1000})))
        .mount(&server)
        .await;
    server
}

struct FakePrompter {
    totp_calls: usize,
    username: Result<String, String>,
    password: Result<String, String>,
    progress: Vec<String>,
}

impl FakePrompter {
    fn new() -> Self {
        Self {
            totp_calls: 0,
            username: Ok(USERNAME.into()),
            password: Ok(PASSWORD.into()),
            progress: Vec::new(),
        }
    }
}

impl Prompter for FakePrompter {
    fn username(&mut self) -> Result<String, String> {
        self.username.clone()
    }
    fn password(&mut self) -> Result<SecretString, String> {
        self.password.clone().map(SecretString::from)
    }
    fn totp(&mut self) -> Result<String, String> {
        self.totp_calls += 1;
        Ok(TOTP.into())
    }
    fn progress(&mut self, line: &str) {
        self.progress.push(line.to_owned());
    }
}

struct FakeSolver;

impl HvSolver for FakeSolver {
    fn solve(&self, challenge: &HvChallenge) -> Result<(String, String), String> {
        assert_eq!(challenge.token, "hv-token");
        Ok(("tok".into(), "captcha".into()))
    }
}

struct FailingSolver;

impl HvSolver for FailingSolver {
    fn solve(&self, _challenge: &HvChallenge) -> Result<(String, String), String> {
        Err("the CAPTCHA window was closed without a token".into())
    }
}

fn ok_step(name: &'static str) -> StepRecord {
    StepRecord {
        name,
        http_status: None,
        code: None,
        ok: true,
    }
}

fn identity() -> ClientIdentity {
    ClientIdentity::new("0.1.0", "fedora", "45")
}

async fn probe(server: &MockServer) -> (ProbeReport, FakePrompter) {
    let client = ApiClient::new_insecure_for_tests(&server.uri(), identity());
    let mut prompter = FakePrompter::new();
    let report = run_probe(client, &mut prompter, &FakeSolver).await;
    (report, prompter)
}

async fn calls(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect()
}

#[tokio::test]
async fn accepted_flow() {
    let server = start(Script {
        two_factor: true,
        ..Script::default()
    })
    .await;
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (report, prompter) = probe(&server).await;

    assert_eq!(report.verdict, Verdict::Accepted, "{}", report.to_text());
    assert_eq!(report.fingerprint_match, Some(true));
    assert_eq!(report.max_tier, Some(2));
    let expiration = report
        .cert_expiration_time
        .expect("certificate expiration time");
    assert!(expiration >= i64::try_from(started).unwrap() + 24 * 3600);
    assert_eq!(report.cert_refresh_time, Some(expiration - 6 * 3600));
    assert_eq!(prompter.totp_calls, 1);
    assert_eq!(
        calls(&server).await,
        [
            "GET /tests/ping",
            "POST /auth/info",
            "POST /auth",
            "POST /auth/2fa",
            "GET /vpn/v2",
            "POST /vpn/v1/certificate",
            "DELETE /auth",
        ]
    );
    assert!(report.steps.iter().all(|s| s.ok), "{}", report.to_text());
    println!("{}", report.to_text());
}

#[tokio::test]
async fn rejected_on_app_version() {
    let server = start(Script {
        auth_info_code: Some(APP_REJECTION_CODES[0]),
        ..Script::default()
    })
    .await;
    let (report, _) = probe(&server).await;

    assert!(
        matches!(report.verdict, Verdict::Rejected { .. }),
        "{}",
        report.to_text()
    );
    assert_eq!(calls(&server).await, ["GET /tests/ping", "POST /auth/info"]);
}

#[tokio::test]
async fn wrong_totp_retries_three_times() {
    let server = start(Script {
        two_factor: true,
        reject_totp: true,
        ..Script::default()
    })
    .await;
    let (report, prompter) = probe(&server).await;

    assert!(
        matches!(report.verdict, Verdict::Undecided { .. }),
        "{}",
        report.to_text()
    );
    assert_eq!(prompter.totp_calls, 3);
    let refused: Vec<_> = prompter
        .progress
        .iter()
        .filter(|line| line.contains("refused"))
        .collect();
    assert_eq!(refused.len(), 2, "{:?}", prompter.progress);
    let calls = calls(&server).await;
    assert_eq!(calls.iter().filter(|c| *c == "POST /auth/info").count(), 3);
    assert_eq!(calls.iter().filter(|c| *c == "POST /auth/2fa").count(), 3);
    assert!(!calls.contains(&"GET /vpn/v2".to_string()));
}

#[tokio::test]
async fn captcha_then_success() {
    let server = start(Script {
        captcha_first: true,
        ..Script::default()
    })
    .await;
    let (report, prompter) = probe(&server).await;

    assert_eq!(report.verdict, Verdict::Accepted, "{}", report.to_text());
    assert_eq!(
        report.steps[..3],
        [
            ok_step("ping"),
            StepRecord {
                name: "human_verification",
                http_status: None,
                code: Some(9001),
                ok: true,
            },
            ok_step("login"),
        ],
        "{}",
        report.to_text()
    );
    assert!(
        prompter
            .progress
            .iter()
            .any(|line| line.contains("CAPTCHA")),
        "{:?}",
        prompter.progress
    );
    let requests = server.received_requests().await.unwrap();
    let infos: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/auth/info")
        .collect();
    assert_eq!(infos.len(), 2);
    assert!(
        !infos[0]
            .headers
            .contains_key("x-pm-human-verification-token")
    );
    assert_eq!(
        infos[1].headers["x-pm-human-verification-token"]
            .to_str()
            .unwrap(),
        "tok"
    );
    assert_eq!(
        infos[1].headers["x-pm-human-verification-token-type"]
            .to_str()
            .unwrap(),
        "captcha"
    );
}

#[tokio::test]
async fn unreachable_api_is_undecided() {
    // Port 1 on loopback: nothing listens there.
    let client = ApiClient::new_insecure_for_tests("http://127.0.0.1:1", identity());
    let mut prompter = FakePrompter::new();
    let report = run_probe(client, &mut prompter, &FakeSolver).await;

    assert!(
        matches!(report.verdict, Verdict::Undecided { .. }),
        "{}",
        report.to_text()
    );
}

#[tokio::test]
async fn report_has_no_secrets() {
    let server = start(Script {
        two_factor: true,
        ..Script::default()
    })
    .await;
    let (report, _) = probe(&server).await;
    let text = report.to_text();

    for secret in [
        PASSWORD,
        ACCESS_TOKEN,
        REFRESH_TOKEN,
        UID,
        USERNAME,
        "BEGIN CERTIFICATE",
        "END CERTIFICATE",
        "hv-token",
    ] {
        assert!(!text.contains(secret), "{secret} leaked in:\n{text}");
    }
    assert!(text.contains("external-vpn-velia@0.1.0-stable"), "{text}");
}

#[tokio::test]
async fn logout_always_attempted() {
    let server = start(Script {
        certificate_fails: true,
        ..Script::default()
    })
    .await;
    let (report, _) = probe(&server).await;

    assert!(
        matches!(report.verdict, Verdict::Undecided { .. }),
        "{}",
        report.to_text()
    );
    let calls = calls(&server).await;
    assert_eq!(calls.last().unwrap(), "DELETE /auth");
}

#[tokio::test]
async fn unreadable_or_empty_credentials_send_no_request() {
    let cases = [
        (
            Ok(USERNAME.into()),
            Err("no TTY".to_string()),
            "cannot read the password: no TTY",
        ),
        (Ok(USERNAME.into()), Ok(String::new()), "empty password"),
        (Ok(String::new()), Ok(PASSWORD.into()), "empty username"),
        (
            Err("eof".to_string()),
            Ok(PASSWORD.into()),
            "cannot read the username: eof",
        ),
    ];
    for (username, password, expected) in cases {
        let server = start(Script::default()).await;
        let client = ApiClient::new_insecure_for_tests(&server.uri(), identity());
        let mut prompter = FakePrompter::new();
        prompter.username = username;
        prompter.password = password;
        let report = run_probe(client, &mut prompter, &FakeSolver).await;

        let Verdict::Undecided { reason } = &report.verdict else {
            panic!("{}", report.to_text());
        };
        assert!(reason.contains(expected), "{reason}");
        assert!(calls(&server).await.is_empty(), "{expected}");
    }
}

#[tokio::test]
async fn long_retry_after_ends_undecided_with_the_wait() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "3600"))
        .expect(1)
        .mount(&server)
        .await;

    let (report, _) = tokio::time::timeout(Duration::from_secs(10), probe(&server))
        .await
        .expect("the probe must not wait an hour");

    let Verdict::Undecided { reason } = &report.verdict else {
        panic!("{}", report.to_text());
    };
    assert!(reason.contains("3600 s"), "{reason}");
    assert_eq!(
        report.steps,
        [StepRecord {
            name: "ping",
            http_status: Some(503),
            code: None,
            ok: false,
        }]
    );
    server.verify().await;
}

#[tokio::test]
async fn captcha_headers_go_only_on_the_repeated_login() {
    let server = start(Script {
        captcha_first: true,
        two_factor: true,
        ..Script::default()
    })
    .await;
    let (report, _) = probe(&server).await;

    assert_eq!(report.verdict, Verdict::Accepted, "{}", report.to_text());
    let with_token: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.headers.contains_key("x-pm-human-verification-token"))
        .map(|r| format!("{} {}", r.method, r.url.path()))
        .collect();
    assert_eq!(with_token, ["POST /auth/info", "POST /auth"]);
}

#[tokio::test]
async fn unsolved_captcha_is_its_own_failed_step() {
    let server = start(Script {
        captcha_first: true,
        ..Script::default()
    })
    .await;
    let client = ApiClient::new_insecure_for_tests(&server.uri(), identity());
    let mut prompter = FakePrompter::new();
    let report = run_probe(client, &mut prompter, &FailingSolver).await;

    let Verdict::Undecided { reason } = &report.verdict else {
        panic!("{}", report.to_text());
    };
    assert!(reason.contains("closed without a token"), "{reason}");
    assert_eq!(
        report.steps,
        [
            ok_step("ping"),
            StepRecord {
                name: "human_verification",
                http_status: None,
                code: Some(9001),
                ok: false,
            },
        ]
    );
    assert!(
        report
            .to_text()
            .contains("human_verification FAILED (code 9001)"),
        "{}",
        report.to_text()
    );
}

#[tokio::test]
async fn security_key_only_account_is_undecided_without_a_code_prompt() {
    let server = start(Script {
        two_factor: true,
        security_key_only: true,
        ..Script::default()
    })
    .await;
    let (report, prompter) = probe(&server).await;

    assert_eq!(
        report.verdict,
        Verdict::Undecided {
            reason: "security key only: not supported yet".into()
        },
        "{}",
        report.to_text()
    );
    assert_eq!(prompter.totp_calls, 0);
    let calls = calls(&server).await;
    assert!(!calls.contains(&"POST /auth/2fa".to_string()), "{calls:?}");
    assert_eq!(calls.last().unwrap(), "DELETE /auth");
}

/// A TCP proxy in front of `upstream` that closes a connection after `idle`
/// without traffic, as Proton's servers do after about 10 seconds. It runs on
/// its own thread, so a blocked probe cannot stop it.
fn idle_closing_proxy(upstream: SocketAddr, idle: Duration) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let address = listener.local_addr().expect("proxy address");
    listener.set_nonblocking(true).expect("nonblocking proxy");
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("proxy runtime");
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("proxy listener");
            loop {
                let Ok((mut client, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let Ok(mut server) = tokio::net::TcpStream::connect(upstream).await else {
                        return;
                    };
                    let (mut client_read, mut client_write) = client.split();
                    let (mut server_read, mut server_write) = server.split();
                    let mut up = [0u8; 16384];
                    let mut down = [0u8; 16384];
                    loop {
                        tokio::select! {
                            read = client_read.read(&mut up) => match read {
                                Ok(n) if n > 0 => {
                                    if server_write.write_all(&up[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                _ => break,
                            },
                            read = server_read.read(&mut down) => match read {
                                Ok(n) if n > 0 => {
                                    if client_write.write_all(&down[..n]).await.is_err() {
                                        break;
                                    }
                                }
                                _ => break,
                            },
                            () = tokio::time::sleep(idle) => break,
                        }
                    }
                });
            }
        });
    });
    address
}

/// Types the second-factor code after `delay`, blocking the thread as a person
/// at the terminal does.
struct SlowTotpPrompter {
    inner: FakePrompter,
    delay: Duration,
}

impl Prompter for SlowTotpPrompter {
    fn username(&mut self) -> Result<String, String> {
        self.inner.username()
    }
    fn password(&mut self) -> Result<SecretString, String> {
        self.inner.password()
    }
    fn totp(&mut self) -> Result<String, String> {
        std::thread::sleep(self.delay);
        self.inner.totp()
    }
    fn progress(&mut self, line: &str) {
        self.inner.progress(line);
    }
}

/// The server closes the idle connection while the code is typed: the probe
/// must send the code on a new connection.
#[test]
fn server_closes_idle_connection_during_totp_prompt() {
    let runtime = velia_probe::runtime().expect("probe runtime");
    let report = runtime.block_on(async {
        let server = start(Script {
            two_factor: true,
            ..Script::default()
        })
        .await;
        let proxy = idle_closing_proxy(*server.address(), Duration::from_millis(300));
        let client = ApiClient::new_insecure_for_tests(&format!("http://{proxy}"), identity());
        let mut prompter = SlowTotpPrompter {
            inner: FakePrompter::new(),
            delay: Duration::from_millis(1500),
        };
        run_probe(client, &mut prompter, &FakeSolver).await
    });
    assert_eq!(report.verdict, Verdict::Accepted, "{}", report.to_text());
}
