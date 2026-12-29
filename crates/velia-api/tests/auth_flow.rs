//! SRP login, TOTP and logout against a plain-HTTP fake server that runs the
//! server side of proton-srp, so `ClientProof` and `ServerProof` are real.

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use pgp::composed::{ArmorOptions, CleartextSignedMessage, KeyType, SecretKeyParamsBuilder};
use pgp::types::Password;
use proton_srp::{
    ModulusSignatureVerifier, ModulusVerifyError, RawSRPModulus, SRPAuth, SRPVerifierB64,
    ServerClientProof, ServerClientVerifier, ServerInteraction,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use velia_api::auth;
use velia_api::{ApiClient, ApiError, ClientIdentity, Error, Method, SessionTokens};
use wiremock::matchers::{body_json, body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

const USERNAME: &str = "alice";
const PASSWORD: &str = "correct horse battery staple";
const UID: &str = "uid-0123456789";
const ACCESS_TOKEN: &str = "access-token-abcdef";
const REFRESH_TOKEN: &str = "refresh-token-ghijkl";
const SRP_SESSION: &str = "srp-session-mnopqr";

/// An SRP modulus signed by Proton's modulus key (fingerprint
/// 248097092b458509c508dac0350585c4e9518f26).
///
/// Source: ProtonMail/proton-crypto-rs, commit
/// c468e282625206eda9b48d539949e6183b1da32a, `proton-srp/tests/srp.rs`,
/// `TEST_MODULUS_CLEAR_SIGN` in `test_srp_round_trip`.
/// Copyright (c) 2025 Proton AG, MIT License.
const SIGNED_MODULUS: &str = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nW2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\nGO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\nkvNM7qIK\n=q6vu\n-----END PGP SIGNATURE-----";

fn client(server: &MockServer) -> ApiClient {
    ApiClient::new_insecure_for_tests(&server.uri(), ClientIdentity::new("0.1.0", "fedora", "45"))
}

fn password() -> SecretString {
    SecretString::from(PASSWORD)
}

fn tokens(uid: &str, access_token: &str) -> SessionTokens {
    SessionTokens {
        uid: uid.into(),
        access_token: SecretString::from(access_token),
        refresh_token: SecretString::from(REFRESH_TOKEN),
    }
}

/// The text of the SRP error `err`.
fn srp_message(err: &Error) -> &str {
    let Error::Srp(message) = err else {
        panic!("expected an SRP error, got {err}");
    };
    message
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

/// The fake server signs nothing: it reads the modulus without checking it.
struct UncheckedModulus;

impl ModulusSignatureVerifier for UncheckedModulus {
    fn verify_and_extract_modulus(
        &self,
        modulus: &str,
        _server_key: &str,
    ) -> Result<String, ModulusVerifyError> {
        RawSRPModulus::new_with_pgp_modulus(modulus)
            .map(|raw| raw.encode_b64())
            .map_err(|e| ModulusVerifyError::CleartextParse(e.to_string()))
    }
}

/// Server side of one SRP exchange for `USERNAME` with `PASSWORD`.
struct FakeSrp {
    salt: String,
    server_ephemeral: String,
    server: Mutex<ServerInteraction>,
}

impl FakeSrp {
    fn new() -> Arc<Self> {
        let verifier: SRPVerifierB64 =
            SRPAuth::generate_verifier(&UncheckedModulus, PASSWORD, None, SIGNED_MODULUS)
                .expect("SRP verifier")
                .into();
        let modulus = RawSRPModulus::new_with_pgp_modulus(SIGNED_MODULUS).expect("raw modulus");
        let client_verifier = ServerClientVerifier::try_from(&verifier).expect("client verifier");
        let mut server = ServerInteraction::new(&modulus, &client_verifier).expect("SRP server");
        let challenge = server.generate_challenge();
        Arc::new(Self {
            salt: verifier.salt,
            server_ephemeral: challenge.encode_b64(),
            server: Mutex::new(server),
        })
    }

    fn auth_info(&self, version: u32, modulus: &str) -> Value {
        json!({
            "Code": 1000,
            "Version": version,
            "Modulus": modulus,
            "ServerEphemeral": self.server_ephemeral,
            "Salt": self.salt,
            "SRPSession": SRP_SESSION,
        })
    }
}

/// Answers `POST /auth` like Proton: checks the client proof with the SRP
/// server and returns the session with the real server proof.
struct AuthReply {
    srp: Arc<FakeSrp>,
    scopes: Vec<&'static str>,
    two_factor_enabled: u32,
    tamper_server_proof: bool,
}

impl AuthReply {
    fn new(srp: &Arc<FakeSrp>, scopes: &[&'static str], two_factor_enabled: u32) -> Self {
        Self {
            srp: Arc::clone(srp),
            scopes: scopes.to_vec(),
            two_factor_enabled,
            tamper_server_proof: false,
        }
    }
}

impl Respond for AuthReply {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let invalid = ResponseTemplate::new(422)
            .set_body_json(json!({"Code": 2001, "Error": "Invalid input"}));
        let Ok(Value::Object(body)) = serde_json::from_slice::<Value>(&request.body) else {
            return invalid;
        };
        let mut fields: Vec<&str> = body.keys().map(String::as_str).collect();
        fields.sort_unstable();
        if fields != ["ClientEphemeral", "ClientProof", "SRPSession", "Username"] {
            return invalid;
        }
        let (Some(ephemeral), Some(proof)) = (
            body["ClientEphemeral"].as_str(),
            body["ClientProof"].as_str(),
        ) else {
            return invalid;
        };
        let Ok(client_proof) = ServerClientProof::new(ephemeral, proof) else {
            return invalid;
        };
        let Ok(mut server_proof) = self.srp.server.lock().unwrap().verify_proof(&client_proof)
        else {
            return ResponseTemplate::new(422).set_body_json(json!({
                "Code": 8002,
                "Error": "Incorrect login credentials. Please try again."
            }));
        };
        if self.tamper_server_proof {
            server_proof.0[0] ^= 0x01;
        }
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

async fn mount_auth_info(server: &MockServer, reply: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path("/auth/info"))
        .and(body_json(json!({"Username": USERNAME})))
        .respond_with(reply)
        .expect(1)
        .mount(server)
        .await;
}

async fn mount_auth(server: &MockServer, reply: impl Respond + 'static, calls: u64) {
    Mock::given(method("POST"))
        .and(path("/auth"))
        .and(body_partial_json(
            json!({"Username": USERNAME, "SRPSession": SRP_SESSION}),
        ))
        .respond_with(reply)
        .expect(calls)
        .mount(server)
        .await;
}

async fn ping(client: &ApiClient) -> Value {
    client
        .request(Method::GET, "/tests/ping", None)
        .await
        .expect("ping")
}

/// Whether the last request to `/tests/ping` carried a session.
async fn ping_had_session(server: &MockServer) -> bool {
    let requests = server.received_requests().await.expect("recorded requests");
    let ping = requests
        .iter()
        .rev()
        .find(|r| r.url.path() == "/tests/ping")
        .expect("a ping request");
    ping.headers.contains_key("x-pm-uid") || ping.headers.contains_key("authorization")
}

async fn mount_ping(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .respond_with(ok(json!({"Code": 1000})))
        .mount(server)
        .await;
}

#[tokio::test]
async fn login_without_2fa() {
    let server = MockServer::start().await;
    let srp = FakeSrp::new();
    mount_auth_info(&server, ok(srp.auth_info(4, SIGNED_MODULUS))).await;
    mount_auth(
        &server,
        AuthReply::new(&srp, &["self", "user", "loggedin", "vpn"], 0),
        1,
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/tests/ping"))
        .and(header("x-pm-uid", UID))
        .and(header(
            "authorization",
            format!("Bearer {ACCESS_TOKEN}").as_str(),
        ))
        .respond_with(ok(json!({"Code": 1000})))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let session = auth::login(&client, USERNAME, &password()).await.unwrap();

    assert_eq!(session.uid, UID);
    assert_eq!(session.access_token.expose_secret(), ACCESS_TOKEN);
    assert_eq!(session.refresh_token.expose_secret(), REFRESH_TOKEN);
    assert_eq!(session.scopes, ["self", "user", "loggedin", "vpn"]);
    assert_eq!(session.two_factor_enabled, 0);
    assert!(!auth::needs_two_factor(&session));
    assert_eq!(ping(&client).await["Code"], 1000);
    server.verify().await;
}

#[tokio::test]
async fn login_with_totp() {
    let server = MockServer::start().await;
    let srp = FakeSrp::new();
    mount_auth_info(&server, ok(srp.auth_info(4, SIGNED_MODULUS))).await;
    mount_auth(&server, AuthReply::new(&srp, &["twofactor"], 1), 1).await;
    Mock::given(method("POST"))
        .and(path("/auth/2fa"))
        .and(header("x-pm-uid", UID))
        .and(body_json(json!({"TwoFactorCode": "123456"})))
        .respond_with(ok(json!({"Code": 1000, "Scopes": ["self", "user", "vpn"]})))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    let session = auth::login(&client, USERNAME, &password()).await.unwrap();

    assert!(auth::needs_two_factor(&session));
    assert_eq!(session.two_factor_enabled & 1, 1);
    let scopes = auth::submit_totp(&client, "123456").await.unwrap();
    assert_eq!(scopes, ["self", "user", "vpn"]);
    server.verify().await;
}

#[tokio::test]
async fn bad_modulus_signature_is_rejected() {
    // The signature packet is changed and the armor checksum dropped, so the
    // message still parses and only the signature check can refuse it.
    let tampered = SIGNED_MODULUS
        .replace("0uSHKkXa1GIa", "0uSHKkXb1GIa")
        .replace("\n=q6vu", "");
    assert_ne!(tampered, SIGNED_MODULUS);

    let server = MockServer::start().await;
    let srp = FakeSrp::new();
    mount_auth_info(&server, ok(srp.auth_info(4, &tampered))).await;
    mount_auth(&server, AuthReply::new(&srp, &["vpn"], 0), 0).await;

    let client = client(&server);
    let err = auth::login(&client, USERNAME, &password())
        .await
        .unwrap_err();

    let message = srp_message(&err);
    assert!(
        message.contains("signature verification failed"),
        "{message}"
    );
    server.verify().await;
}

/// The modulus of `SIGNED_MODULUS`, clear-signed by a new Ed25519 OpenPGP key
/// that is not Proton's.
fn modulus_signed_by_another_key() -> String {
    let (proton_signed, _) =
        CleartextSignedMessage::from_string(SIGNED_MODULUS).expect("signed modulus");
    let modulus = proton_signed.text().to_owned();

    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Not Proton <modulus@example.invalid>".into());
    let key = params
        .build()
        .expect("key parameters")
        .generate(rand_08::thread_rng())
        .expect("OpenPGP key");
    let signed = CleartextSignedMessage::sign(
        rand_08::thread_rng(),
        &modulus,
        &key.primary_key,
        &Password::empty(),
    )
    .expect("clear-signed modulus");
    signed
        .to_armored_string(ArmorOptions::default())
        .expect("armored modulus")
}

#[tokio::test]
async fn modulus_signed_by_another_key_is_rejected() {
    let other_signed = modulus_signed_by_another_key();
    assert_ne!(other_signed, SIGNED_MODULUS);

    let server = MockServer::start().await;
    let srp = FakeSrp::new();
    mount_auth_info(&server, ok(srp.auth_info(4, &other_signed))).await;
    mount_auth(&server, AuthReply::new(&srp, &["vpn"], 0), 0).await;

    let client = client(&server);
    let err = auth::login(&client, USERNAME, &password())
        .await
        .unwrap_err();

    let message = srp_message(&err);
    assert!(
        message.contains("signature verification failed"),
        "{message}"
    );
    server.verify().await;
}

#[tokio::test]
async fn wrong_server_proof_is_rejected() {
    let server = MockServer::start().await;
    let srp = FakeSrp::new();
    mount_auth_info(&server, ok(srp.auth_info(4, SIGNED_MODULUS))).await;
    let mut reply = AuthReply::new(&srp, &["vpn"], 0);
    reply.tamper_server_proof = true;
    mount_auth(&server, reply, 1).await;
    mount_ping(&server).await;

    let client = client(&server);
    let err = auth::login(&client, USERNAME, &password())
        .await
        .unwrap_err();

    let message = srp_message(&err);
    assert!(message.contains("server proof does not match"), "{message}");
    ping(&client).await;
    assert!(!ping_had_session(&server).await);
    server.verify().await;
}

#[tokio::test]
async fn unsupported_auth_version() {
    let srp = FakeSrp::new();
    for version in [2, 5] {
        let server = MockServer::start().await;
        mount_auth_info(&server, ok(srp.auth_info(version, SIGNED_MODULUS))).await;
        mount_auth(&server, AuthReply::new(&srp, &["vpn"], 0), 0).await;

        let client = client(&server);
        let err = auth::login(&client, USERNAME, &password())
            .await
            .unwrap_err();

        let message = srp_message(&err);
        assert!(
            message.contains(&format!("unsupported auth version {version}")),
            "{message}"
        );
        server.verify().await;
    }
}

#[tokio::test]
async fn captcha_on_auth_info() {
    let server = MockServer::start().await;
    let srp = FakeSrp::new();
    mount_auth_info(
        &server,
        ResponseTemplate::new(422).set_body_json(json!({
            "Code": 9001,
            "Error": "Human verification required",
            "Details": {
                "HumanVerificationToken": "hv-token",
                "HumanVerificationMethods": ["captcha"]
            }
        })),
    )
    .await;
    mount_auth(&server, AuthReply::new(&srp, &["vpn"], 0), 0).await;

    let client = client(&server);
    let err = auth::login(&client, USERNAME, &password())
        .await
        .unwrap_err();

    let Error::HumanVerificationRequired(challenge) = err else {
        panic!("expected human verification, got {err}");
    };
    assert_eq!(challenge.token, "hv-token");
    assert_eq!(challenge.methods, ["captcha"]);
    server.verify().await;
}

#[tokio::test]
async fn wrong_totp_8002() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/auth/2fa"))
        .and(body_json(json!({"TwoFactorCode": "000000"})))
        .respond_with(ResponseTemplate::new(422).set_body_json(json!({
            "Code": 8002,
            "Error": "Incorrect login credentials. Please try again."
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    client.set_session(tokens(UID, ACCESS_TOKEN));
    let err = auth::submit_totp(&client, "000000").await.unwrap_err();

    assert!(
        matches!(
            err,
            Error::Api(ApiError {
                http_status: 422,
                code: Some(8002),
                ..
            })
        ),
        "{err}"
    );
    server.verify().await;
}

// The server no longer knows the session: it refuses the renewal that the
// logout's 401 asks for, and the session counts as ended.
#[tokio::test]
async fn logout_ends_when_the_renewal_is_refused() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/auth"))
        .and(header("x-pm-uid", UID))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"Code": 401, "Error": "Invalid access token"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/auth/refresh"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"Code": 401, "Error": "Invalid refresh token"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    mount_ping(&server).await;

    let client = client(&server);
    client.set_session(tokens(UID, ACCESS_TOKEN));
    auth::logout(&client).await.unwrap();

    ping(&client).await;
    assert!(!ping_had_session(&server).await);
    server.verify().await;
}

#[tokio::test]
async fn logout_ends_the_session() {
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/auth"))
        .and(header("x-pm-uid", UID))
        .respond_with(ok(json!({"Code": 1000})))
        .expect(1)
        .mount(&server)
        .await;
    mount_ping(&server).await;

    let client = client(&server);
    client.set_session(tokens(UID, ACCESS_TOKEN));
    auth::logout(&client).await.unwrap();

    ping(&client).await;
    assert!(!ping_had_session(&server).await);
    server.verify().await;
}

#[tokio::test]
async fn login_after_a_session_starts_without_it() {
    let server = MockServer::start().await;
    let srp = FakeSrp::new();
    mount_auth_info(&server, ok(srp.auth_info(4, SIGNED_MODULUS))).await;
    mount_auth(&server, AuthReply::new(&srp, &["self", "vpn"], 0), 1).await;

    let client = client(&server);
    client.set_session(tokens("stale-uid", "stale-token"));
    auth::login(&client, USERNAME, &password()).await.unwrap();

    let requests = server.received_requests().await.expect("recorded requests");
    let info = requests
        .iter()
        .find(|r| r.url.path() == "/auth/info")
        .expect("an /auth/info request");
    assert!(!info.headers.contains_key("x-pm-uid"));
    assert!(!info.headers.contains_key("authorization"));
    server.verify().await;
}

#[tokio::test]
async fn split_login_matches_login() {
    let server = MockServer::start().await;
    let srp = FakeSrp::new();
    Mock::given(method("POST"))
        .and(path("/auth/info"))
        .and(body_json(json!({"Username": USERNAME})))
        .respond_with(ok(srp.auth_info(4, SIGNED_MODULUS)))
        .expect(2)
        .mount(&server)
        .await;
    mount_auth(
        &server,
        AuthReply::new(&srp, &["self", "user", "loggedin", "vpn"], 0),
        2,
    )
    .await;
    let whole = auth::login(&client(&server), USERNAME, &password())
        .await
        .unwrap();

    let client = client(&server);
    let info = auth::login_info(&client, USERNAME).await.unwrap();
    let info_debug = format!("{info:?}");
    let proofs = auth::prove(&info, USERNAME, &password()).unwrap();
    let proofs_debug = format!("{proofs:?}");
    let split = auth::login_with_proofs(&client, USERNAME, proofs)
        .await
        .unwrap();

    assert_eq!(split.uid, whole.uid);
    assert_eq!(
        split.access_token.expose_secret(),
        whole.access_token.expose_secret()
    );
    assert_eq!(
        split.refresh_token.expose_secret(),
        whole.refresh_token.expose_secret()
    );
    assert_eq!(split.scopes, whole.scopes);
    assert_eq!(split.two_factor_enabled, whole.two_factor_enabled);
    let tokens = client
        .session_tokens()
        .expect("the split login sets the session");
    assert_eq!(tokens.uid, UID);
    assert_eq!(tokens.access_token.expose_secret(), ACCESS_TOKEN);

    assert!(!info_debug.contains(&srp.salt), "{info_debug}");
    assert!(!info_debug.contains("W2z5HBi8RvsfYzZT"), "{info_debug}");
    assert!(proofs_debug.contains("[REDACTED]"), "{proofs_debug}");
    // The proofs, as the server received them, in base64, hex or as a byte
    // array.
    let requests = server.received_requests().await.unwrap();
    let auth_request = requests
        .iter()
        .rev()
        .find(|r| r.url.path() == "/auth")
        .expect("an /auth request");
    let body: Value = serde_json::from_slice(&auth_request.body).unwrap();
    for field in ["ClientProof", "ClientEphemeral"] {
        let value = body[field].as_str().unwrap();
        let bytes = BASE64.decode(value).unwrap();
        let hex: String = bytes[..8].iter().map(|b| format!("{b:02x}")).collect();
        let array = format!("{}, {}, {}", bytes[0], bytes[1], bytes[2]);
        for shown in [&value[..16], hex.as_str(), array.as_str()] {
            assert!(!proofs_debug.contains(shown), "{field}: {proofs_debug}");
        }
    }
    server.verify().await;
}

#[tokio::test]
async fn end_session_uses_the_given_tokens() {
    const ABANDONED_UID: &str = "uid-of-the-abandoned-session";
    const ABANDONED_ACCESS: &str = "access-token-of-the-abandoned-session";
    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/auth"))
        .and(header("x-pm-uid", ABANDONED_UID))
        .and(header(
            "authorization",
            format!("Bearer {ABANDONED_ACCESS}").as_str(),
        ))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"Code": 401, "Error": "Invalid access token"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    // The renewal of the abandoned session, with its own uid: refused, so it
    // counts as ended.
    Mock::given(method("POST"))
        .and(path("/auth/refresh"))
        .and(header("x-pm-uid", ABANDONED_UID))
        .respond_with(
            ResponseTemplate::new(422)
                .set_body_json(json!({"Code": 10013, "Error": "Invalid refresh token"})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let client = client(&server);
    client.set_session(tokens(UID, ACCESS_TOKEN));
    let changes = client.session_changes();
    let before = *changes.borrow();
    auth::end_session(&client, &tokens(ABANDONED_UID, ABANDONED_ACCESS))
        .await
        .unwrap();

    let current = client
        .session_tokens()
        .expect("the client keeps its session");
    assert_eq!(current.uid, UID);
    assert_eq!(current.access_token.expose_secret(), ACCESS_TOKEN);
    assert_eq!(*changes.borrow(), before);
    server.verify().await;
}
