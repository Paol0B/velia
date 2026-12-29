//! Helpers for tests and fake servers, only with the `insecure-test-transport`
//! feature: the one builder of X.509 test certificates used by the tests of
//! `velia-api`, `velia-probe` and `velia-testkit`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519, PublicKeyData, SignatureAlgorithm,
    date_time_ymd,
};
use x509_cert::der::pem::{self, LineEnding};

/// The resolver interface of the HTTP client, for the stand-in of the system
/// resolver that `ApiClient::set_system_resolver_for_tests` takes.
pub use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// A certificate as `/vpn/v1/certificate` returns it.
pub struct TestCertificate {
    /// The X.509 certificate, PEM.
    pub pem: String,
    /// Unix seconds, also the certificate's `notAfter`.
    pub expiration_time: i64,
    /// Unix seconds.
    pub refresh_time: i64,
}

/// Signs, with a new fake CA, a certificate for `client_public_key`: the
/// Ed25519 public key that [`crate::certificate::check_certificate_key`]
/// compares, as in Proton's certificates. Both times are now plus the given
/// offset.
///
/// # Panics
///
/// If rcgen cannot build the certificate.
pub fn signed_certificate(
    client_public_key: &[u8; 32],
    expires_in: Duration,
    refresh_in: Duration,
) -> TestCertificate {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970");
    let expiration = now + expires_in;
    TestCertificate {
        pem: sign(client_public_key, now, expiration),
        expiration_time: unix_seconds(expiration),
        refresh_time: unix_seconds(now + refresh_in),
    }
}

/// Signs, with a new fake CA, a certificate for `client_public_key` valid
/// from `not_before` to `not_after`, in whole seconds (the fractions are
/// dropped). Both dates may be in the past, for an expired certificate.
/// `refresh_time` is `expiration_time`.
///
/// # Panics
///
/// If a date is before 1970 or rcgen cannot build the certificate.
pub fn signed_certificate_between(
    client_public_key: &[u8; 32],
    not_before: SystemTime,
    not_after: SystemTime,
) -> TestCertificate {
    let not_before = not_before
        .duration_since(UNIX_EPOCH)
        .expect("not_before after 1970");
    let not_after = not_after
        .duration_since(UNIX_EPOCH)
        .expect("not_after after 1970");
    TestCertificate {
        pem: sign(client_public_key, not_before, not_after),
        expiration_time: unix_seconds(not_after),
        refresh_time: unix_seconds(not_after),
    }
}

/// The PEM certificate of `client_public_key`, signed by a new fake CA, with
/// the given validity since the Unix epoch.
fn sign(client_public_key: &[u8; 32], not_before: Duration, not_after: Duration) -> String {
    let ca_key = KeyPair::generate_for(&PKCS_ED25519).expect("Ed25519 CA key");
    let mut ca_params = CertificateParams::default();
    ca_params.distinguished_name = common_name("Velia Test Client Certificate Authority");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = Issuer::new(ca_params, ca_key);

    let epoch = date_time_ymd(1970, 1, 1);
    let mut params = CertificateParams::default();
    params.distinguished_name = common_name("velia-test-client");
    params.not_before = epoch + not_before;
    params.not_after = epoch + not_after;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let certificate = params
        .signed_by(&Ed25519PublicKey(client_public_key), &issuer)
        .expect("test certificate");
    pem::encode_string("CERTIFICATE", LineEnding::LF, certificate.der())
        .expect("PEM test certificate")
}

/// A raw Ed25519 public key, whose private key the test never has.
struct Ed25519PublicKey<'a>(&'a [u8; 32]);

impl PublicKeyData for Ed25519PublicKey<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ED25519
    }
}

fn common_name(name: &str) -> DistinguishedName {
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, name);
    distinguished_name
}

fn unix_seconds(since_epoch: Duration) -> i64 {
    i64::try_from(since_epoch.as_secs()).expect("unix time in i64")
}
