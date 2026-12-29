//! Check that a VPN certificate was issued for this client's key.
//!
//! Proton's certificates carry the Ed25519 key sent as `ClientPublicKey`, not
//! the X25519 WireGuard key: the certificate in
//! ProtonVPN/python-proton-vpn-api-core, commit
//! 147ef7a2dce81158b6ae660ee4cdd9820401c7a4,
//! `tests/python/session/data/api_cert_response.json` (`Certificate`) has a
//! SubjectPublicKeyInfo with algorithm 1.3.101.112 (Ed25519) and the key of
//! the reply's `ClientKey`. The local agent uses the Ed25519 key to
//! authenticate with this certificate.

use x509_cert::Certificate;
use x509_cert::der::DecodePem;
use x509_cert::spki::ObjectIdentifier;

use crate::error::Error;
use crate::keys::VpnKeys;

/// `id-Ed25519`, RFC 8410 section 3.
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Checks that `pem` is an X.509 certificate whose public key is the Ed25519
/// public key of `keys`. An unreadable certificate, another key type or
/// another key is an [`Error::Protocol`]. The validity dates are not checked
/// here: [`crate::vpn::request_certificate`] checks `ExpirationTime`.
pub fn check_certificate_key(pem: &str, keys: &VpnKeys) -> Result<(), Error> {
    let certificate = Certificate::from_pem(pem.as_bytes())
        .map_err(|e| Error::Protocol(format!("cannot read the VPN certificate: {e}")))?;
    let spki = &certificate.tbs_certificate.subject_public_key_info;
    // RFC 8410 section 3: the parameters of an Ed25519 key are absent.
    if spki.algorithm.oid != ED25519 || spki.algorithm.parameters.is_some() {
        return Err(Error::Protocol(format!(
            "the certificate key is not an Ed25519 key: algorithm {}",
            spki.algorithm.oid
        )));
    }
    if spki.subject_public_key.as_bytes() != Some(keys.ed25519_public().as_slice()) {
        return Err(Error::Protocol(
            "the certificate key is not this client's key".into(),
        ));
    }
    Ok(())
}
