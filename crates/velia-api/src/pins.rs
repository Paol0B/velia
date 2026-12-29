//! Public key pins of the Proton VPN API and of its alternative route, and the
//! rustls verifiers that enforce them.
//!
//! The pin values are copied from Proton code:
//!
//! - Source: ProtonVPN/python-proton-core, commit
//!   9bd4662ddde2d439e4e8c900f0431e23958bd512, `proton/session/environments.py`
//!   lines 67-72 (`ProdEnvironment.tls_pinning_hashes`) and lines 75-81
//!   (`ProdEnvironment.tls_pinning_hashes_ar`), checked by
//!   `proton/session/transports/aiohttp.py` lines 33-63 (`AiohttpCertkeyFingerprint`).
//! - The same three values, labelled "Current", "Hot backup" and "Cold backup",
//!   are in ProtonVPN/win-app, commit bd8380fe92c2b07f07ee6e48858307f12780fcb9,
//!   `src/Configurations/ProtonVPN.Configurations/Defaults/DefaultTlsPinningConfigurationFactory.cs`
//!   lines 42-44.
//! - Copyright (c) 2023 Proton AG. License: GPL-3.0-or-later.

use std::fmt;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, OtherError, RootCertStore,
    SignatureScheme,
};
use sha2::{Digest, Sha256};

use crate::Error;

/// Base64 SHA-256 digests of the DER SubjectPublicKeyInfo of `vpn-api.proton.me`.
pub const PROTON_API_PINS: &[&str] = &[
    "CT56BhOTmj5ZIPgb/xD5mH8rY3BLo/MlhP7oPyJUEDo=",
    "35Dx28/uzN3LeltkCBQ8RHK0tlNSa2kCpCRGNp34Gxc=",
    "qYIukVc63DEITct8sFT7ebIq5qsWmuscaIKeJx+5J5A=",
];

/// Base64 SHA-256 digests of the DER SubjectPublicKeyInfo of the alternative
/// route hosts, the only keys accepted there.
pub const PROTON_AR_PINS: &[&str] = &[
    "EU6TS9MO0L/GsDHvVc9D5fChYLNy5JdGYpJw0ccgetM=",
    "iKPIHPnDNqdkvOnTClQ8zQAIKG0XavaPkcEo0LBAABA=",
    "MSlVrBCdL0hKyczvgYVSRNm88RicyY04Q2y5qrBt0xA=",
    "C2UxW0T1Ckl9s+8cXfjXxlEqwAfPM4HiW2y3UdtBeCw=",
];

/// The pins of [`PROTON_API_PINS`] as raw digests.
pub fn proton_pins() -> Vec<[u8; 32]> {
    decode_pins(PROTON_API_PINS)
}

/// The pins of [`PROTON_AR_PINS`] as raw digests.
pub fn proton_ar_pins() -> Vec<[u8; 32]> {
    decode_pins(PROTON_AR_PINS)
}

fn decode_pins(pins: &[&str]) -> Vec<[u8; 32]> {
    pins.iter()
        .map(|pin| {
            BASE64
                .decode(pin)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .expect("built-in pins are base64 SHA-256 digests")
        })
        .collect()
}

/// The server key is valid for the CA store but is not one of the pins.
#[derive(Debug)]
pub(crate) struct PinMismatch {
    spki_sha256: [u8; 32],
}

impl fmt::Display for PinMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pin mismatch: server public key sha256/{} is not pinned",
            BASE64.encode(self.spki_sha256)
        )
    }
}

impl std::error::Error for PinMismatch {}

/// Builds a rustls client configuration that accepts a server only when its
/// chain is valid for the Mozilla roots plus `extra_roots` and its key is pinned.
pub(crate) fn pinned_client_config(
    pins: Vec<[u8; 32]>,
    extra_roots: Vec<CertificateDer<'static>>,
) -> Result<ClientConfig, Error> {
    if pins.is_empty() {
        return Err(Error::Tls("no public key pins given".into()));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for root in extra_roots {
        roots
            .add(root)
            .map_err(|e| Error::Tls(format!("invalid extra root certificate: {e}")))?;
    }
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| Error::Tls(format!("cannot build certificate verifier: {e}")))?;
    let verifier = Arc::new(PinnedVerifier { webpki, pins });

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Tls(format!("cannot configure TLS: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

/// Builds the rustls client configuration of the alternative route: a server
/// is accepted only when the key of its certificate is in `pins`.
pub(crate) fn alternative_client_config(pins: Vec<[u8; 32]>) -> Result<ClientConfig, Error> {
    if pins.is_empty() {
        return Err(Error::Tls("no alternative route pins given".into()));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(AlternativeVerifier {
        algorithms: provider.signature_verification_algorithms,
        pins,
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Tls(format!("cannot configure TLS: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

/// Returns the pin mismatch text when `err` comes from [`PinnedVerifier`] or
/// [`AlternativeVerifier`].
pub(crate) fn pin_mismatch_message(err: &rustls::Error) -> Option<String> {
    match err {
        rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(inner))) => {
            inner.downcast_ref::<PinMismatch>().map(ToString::to_string)
        }
        _ => None,
    }
}

/// Full WebPKI verification first, then the pin check. There is no path that
/// accepts a certificate without both.
#[derive(Debug)]
struct PinnedVerifier {
    webpki: Arc<WebPkiServerVerifier>,
    pins: Vec<[u8; 32]>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        // Only the end-entity key is compared, as python-proton-core does
        // (`getpeercert` returns the leaf), and the pins are the server's own
        // keys. `intermediates` is whatever the server sent, not the verified
        // path: matching it would let a chain from another CA pass by carrying
        // Proton's public certificate as an extra entry.
        let spki_sha256 = spki_sha256(end_entity)?;
        if self.pins.contains(&spki_sha256) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(PinMismatch { spki_sha256 })),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

/// The verifier of the alternative route: the server is
/// accepted when the SHA-256 digest of its end-entity SubjectPublicKeyInfo is
/// one of the pins, and its handshake signature is checked with that key by the
/// `aws_lc_rs` provider. There is no check of the chain, the name or the dates:
/// only the pinned key decides, as with `AiohttpCertkeyFingerprint`, the
/// `aiohttp.Fingerprint` that python-proton-core uses towards these hosts.
#[derive(Debug)]
struct AlternativeVerifier {
    algorithms: WebPkiSupportedAlgorithms,
    pins: Vec<[u8; 32]>,
}

impl ServerCertVerifier for AlternativeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki_sha256 = spki_sha256(end_entity)?;
        if self.pins.contains(&spki_sha256) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(PinMismatch { spki_sha256 })),
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn spki_sha256(cert: &CertificateDer<'_>) -> Result<[u8; 32], rustls::Error> {
    let cert = webpki::EndEntityCert::try_from(cert)
        .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
    Ok(Sha256::digest(cert.subject_public_key_info().as_ref()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proton_pins_decode_to_sha256_digests() {
        let pins = proton_pins();
        assert_eq!(pins.len(), PROTON_API_PINS.len());
        assert_eq!(pins.len(), 3);
    }

    #[test]
    fn ar_pins_decode() {
        let pins = proton_ar_pins();
        assert_eq!(pins.len(), 4);
        assert_eq!(PROTON_AR_PINS.len(), 4);
        for (pin, text) in pins.iter().zip(PROTON_AR_PINS) {
            assert_eq!(BASE64.encode(pin), *text);
            assert!(!proton_pins().contains(pin), "{text}");
        }
    }

    #[test]
    fn api_configs_offer_post_quantum_key_exchange_first() {
        for config in [
            pinned_client_config(proton_pins(), Vec::new()).unwrap(),
            alternative_client_config(proton_ar_pins()).unwrap(),
        ] {
            assert_eq!(
                config.crypto_provider().kx_groups[0].name(),
                rustls::NamedGroup::X25519MLKEM768
            );
        }
    }

    #[test]
    fn pin_mismatch_message_names_the_key() {
        let msg = PinMismatch {
            spki_sha256: [0u8; 32],
        }
        .to_string();
        assert!(msg.contains("pin mismatch"), "{msg}");
        assert!(
            msg.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            "{msg}"
        );
    }
}
