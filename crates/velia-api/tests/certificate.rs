//! `GET /vpn/v2`, `POST /vpn/v1/certificate` and the check of the key inside
//! the certificate, against a plain-HTTP fake server.
//!
//! Field names follow ProtonVPN/python-proton-vpn-api-core, commit
//! 147ef7a2dce81158b6ae660ee4cdd9820401c7a4: `proton/vpn/session/fetcher.py`
//! (`fetch_vpn_info`, `fetch_certificate`, `_convert_features`) and
//! `proton/vpn/session/dataclasses/certificate.py` (`VPNCertificate`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::VerifyingKey;
use ed25519_dalek::pkcs8::DecodePublicKey;
use serde_json::{Value, json};
use velia_api::certificate::check_certificate_key;
use velia_api::keys::VpnKeys;
use velia_api::test_support::{TestCertificate, signed_certificate};
use velia_api::vpn::{self, CertificateFeatures, VpnCertificate, VpnInfo};
use velia_api::{ApiClient, ClientIdentity, Error};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};
use zeroize::Zeroizing;

/// Lifetime of the certificates Proton issues, and the time from which it asks
/// for a new one: 24 hours and 6 hours before the end.
const LIFETIME: Duration = Duration::from_secs(24 * 3600);
const REFRESH_AFTER: Duration = Duration::from_secs(18 * 3600);

/// A certificate Proton issued, and the seed of the key it was issued for.
///
/// Source: ProtonVPN/python-proton-vpn-api-core, commit
/// 147ef7a2dce81158b6ae660ee4cdd9820401c7a4:
/// `tests/python/session/data/api_cert_response.json` (`Certificate`, copied
/// unchanged into `fixtures/proton_certificate.pem`) and
/// `tests/python/session/data/vpn_secrets.json` (`ed25519_privatekey`).
/// Copyright (c) 2023 Proton AG, GPL-3.0-or-later.
const PROTON_FIXTURE_CERTIFICATE: &str = include_str!("fixtures/proton_certificate.pem");
const PROTON_FIXTURE_SEED_B64: &str = "rNW3dL5A3dUrQX3ZKbVAFLjSFJdvDU5JzjrRrnI+cos=";

fn client(server: &MockServer) -> ApiClient {
    ApiClient::new_insecure_for_tests(&server.uri(), ClientIdentity::new("0.1.0", "fedora", "45"))
}

fn now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(elapsed.as_secs()).unwrap()
}

/// The raw Ed25519 public key of `keys`.
fn ed25519_public(keys: &VpnKeys) -> [u8; 32] {
    VerifyingKey::from_public_key_pem(&keys.ed25519_public_pem())
        .expect("SubjectPublicKeyInfo PEM")
        .to_bytes()
}

/// A certificate for `keys` with Proton's lifetime, from now.
fn certificate_for(keys: &VpnKeys) -> TestCertificate {
    signed_certificate(&ed25519_public(keys), LIFETIME, REFRESH_AFTER)
}

/// A `/vpn/v1/certificate` reply shaped like `api_cert_response.json` in
/// python-proton-vpn-api-core, for `keys` but with `fingerprint` and `certificate`.
fn certificate_reply(
    keys: &VpnKeys,
    fingerprint: &str,
    certificate: &TestCertificate,
) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "Code": 1000,
        "SerialNumber": "154197323",
        "ClientKeyFingerprint": fingerprint,
        "ClientKey": keys.ed25519_public_pem(),
        "Certificate": certificate.pem,
        "ExpirationTime": certificate.expiration_time,
        "RefreshTime": certificate.refresh_time,
        "Mode": "session",
        "DeviceName": "",
        "ServerPublicKeyMode": "EC",
        "ServerPublicKey": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEANm3aIvkeaMO9ctcIeEfM4K1ME3bU9feum5sWQ3Sdx+o=\n-----END PUBLIC KEY-----\n"
    }))
}

async fn mount_certificate(server: &MockServer, reply: ResponseTemplate) {
    Mock::given(method("POST"))
        .and(path("/vpn/v1/certificate"))
        .respond_with(reply)
        .expect(1)
        .mount(server)
        .await;
}

async fn certificate_request_json(server: &MockServer) -> Value {
    let requests = server.received_requests().await.expect("recorded requests");
    let request = requests
        .iter()
        .find(|r| r.url.path() == "/vpn/v1/certificate")
        .expect("a certificate request");
    serde_json::from_slice(&request.body).expect("JSON request body")
}

fn proton_fixture_keys() -> VpnKeys {
    let seed: [u8; 32] = BASE64
        .decode(PROTON_FIXTURE_SEED_B64)
        .expect("base64 seed")
        .try_into()
        .expect("32-byte seed");
    VpnKeys::from_ed25519_seed(Zeroizing::new(seed))
}

#[tokio::test]
async fn certificate_request_body() {
    let server = MockServer::start().await;
    let keys = VpnKeys::generate();
    let issued = certificate_for(&keys);
    mount_certificate(
        &server,
        certificate_reply(&keys, &keys.fingerprint(), &issued),
    )
    .await;

    let certificate =
        vpn::request_certificate(&client(&server), &keys, &CertificateFeatures::default())
            .await
            .expect("certificate");

    assert_eq!(
        certificate_request_json(&server).await,
        json!({
            "ClientPublicKey": keys.ed25519_public_pem(),
            "Duration": "10080 min",
        })
    );
    assert_eq!(
        certificate,
        VpnCertificate {
            pem: issued.pem,
            expiration_time: issued.expiration_time,
            refresh_time: issued.refresh_time,
            client_key_fingerprint: keys.fingerprint(),
        }
    );
}

#[tokio::test]
async fn certificate_features_send_only_present_values() {
    let server = MockServer::start().await;
    let keys = VpnKeys::generate();
    let issued = certificate_for(&keys);
    mount_certificate(
        &server,
        certificate_reply(&keys, &keys.fingerprint(), &issued),
    )
    .await;
    let features = CertificateFeatures {
        netshield_level: Some(2),
        split_tcp: Some(false),
        random_nat: None,
        port_forwarding: Some(true),
    };

    vpn::request_certificate(&client(&server), &keys, &features)
        .await
        .expect("certificate");

    assert_eq!(
        certificate_request_json(&server).await,
        json!({
            "ClientPublicKey": keys.ed25519_public_pem(),
            "Duration": "10080 min",
            "Features": {
                "NetShieldLevel": 2,
                "SplitTCP": false,
                "PortForwarding": true,
            },
        })
    );
}

#[tokio::test]
async fn fingerprint_mismatch_is_error() {
    let server = MockServer::start().await;
    let keys = VpnKeys::generate();
    let other = VpnKeys::generate();
    let issued = certificate_for(&keys);
    mount_certificate(
        &server,
        certificate_reply(&keys, &other.fingerprint(), &issued),
    )
    .await;

    let err = vpn::request_certificate(&client(&server), &keys, &CertificateFeatures::default())
        .await
        .unwrap_err();

    assert!(matches!(err, Error::Protocol(_)), "{err}");
}

#[test]
fn own_key_certificate_is_accepted() {
    let keys = VpnKeys::generate();
    let issued = certificate_for(&keys);

    check_certificate_key(&issued.pem, &keys).expect("certificate for this key");
}

#[tokio::test]
async fn certificate_for_another_key_is_refused() {
    let server = MockServer::start().await;
    let keys = VpnKeys::generate();
    let other = VpnKeys::generate();
    // The fingerprint names this client's key; the certificate does not.
    let issued = certificate_for(&other);
    mount_certificate(
        &server,
        certificate_reply(&keys, &keys.fingerprint(), &issued),
    )
    .await;

    let err = vpn::request_certificate(&client(&server), &keys, &CertificateFeatures::default())
        .await
        .unwrap_err();

    let Error::Protocol(message) = &err else {
        panic!("expected a protocol error, got {err}");
    };
    assert!(message.contains("certificate key"), "{message}");
    assert!(check_certificate_key(&issued.pem, &keys).is_err());
}

#[test]
fn proton_fixture_certificate_matches_fixture_key() {
    check_certificate_key(PROTON_FIXTURE_CERTIFICATE, &proton_fixture_keys())
        .expect("Proton's certificate for the fixture key");

    let err = check_certificate_key(PROTON_FIXTURE_CERTIFICATE, &VpnKeys::generate()).unwrap_err();
    assert!(matches!(err, Error::Protocol(_)), "{err}");
}

#[test]
fn unreadable_certificate_is_refused() {
    let keys = VpnKeys::generate();
    for pem in [
        "",
        "-----BEGIN CERTIFICATE-----\nMIIBfakecertificate\n-----END CERTIFICATE-----\n",
        &keys.ed25519_public_pem(),
    ] {
        let err = check_certificate_key(pem, &keys).unwrap_err();
        assert!(matches!(err, Error::Protocol(_)), "{err}");
    }
}

#[tokio::test]
async fn expired_certificate_is_refused() {
    let server = MockServer::start().await;
    let keys = VpnKeys::generate();
    let mut issued = certificate_for(&keys);
    issued.expiration_time = now() - 60;
    issued.refresh_time = now() - 3600;
    mount_certificate(
        &server,
        certificate_reply(&keys, &keys.fingerprint(), &issued),
    )
    .await;

    let err = vpn::request_certificate(&client(&server), &keys, &CertificateFeatures::default())
        .await
        .unwrap_err();

    assert!(matches!(err, Error::Protocol(_)), "{err}");
    assert!(err.to_string().contains("expired"), "{err}");
}

#[test]
fn needs_refresh_follows_refresh_time() {
    let certificate = VpnCertificate {
        pem: String::new(),
        expiration_time: 100_000,
        refresh_time: 78_400,
        client_key_fingerprint: String::new(),
    };
    assert!(!certificate.needs_refresh(78_399));
    assert!(certificate.needs_refresh(78_400));
    assert!(!certificate.is_expired(99_999));
    assert!(certificate.is_expired(100_000));

    // A refresh time later than 5 minutes before the end counts from there.
    let late_refresh = VpnCertificate {
        refresh_time: 99_990,
        ..certificate
    };
    assert!(!late_refresh.needs_refresh(99_699));
    assert!(late_refresh.needs_refresh(99_700));
}

#[tokio::test]
async fn vpn_info_reads_max_tier() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/vpn/v2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "Code": 1000,
            "VPN": {"MaxTier": 0, "PlanName": "free"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let info = vpn::get_vpn_info(&client(&server)).await.expect("VPN info");

    assert_eq!(info.max_tier, 0);
    assert_eq!(
        info,
        VpnInfo {
            max_tier: 0,
            plan_name: Some("free".to_string()),
        }
    );
}
