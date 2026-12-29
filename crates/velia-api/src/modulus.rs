//! Checks the OpenPGP signature on the SRP modulus sent by `/auth/info`.
//!
//! Adapted from ProtonMail/proton-crypto-rs, commit
//! c468e282625206eda9b48d539949e6183b1da32a, `proton-srp/src/pgp_modulus.rs`
//! (`RPGPVerifier`). Change: the key must also have the fingerprint of
//! Proton's modulus key. Original license:
//!
//! (The MIT License)
//!
//! Copyright (c) 2025 Proton AG
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in
//! all copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! SOFTWARE.
//!
//! proton-srp's own verifier needs its `pgpinternal` feature, which turns on
//! rPGP's default `bzip2` codec; that codec is not needed here and its license
//! is not in `deny.toml`.

use pgp::composed::{CleartextSignedMessage, Deserializable, SignedPublicKey};
use pgp::types::KeyDetails;
use proton_srp::{ModulusSignatureVerifier, ModulusVerifyError};

/// Fingerprint of Proton's SRP modulus key.
///
/// Source: ProtonMail/python-proton-core, commit
/// 9bd4662ddde2d439e4e8c900f0431e23958bd512, `proton/session/api.py` line 53
/// (`SRP_MODULUS_KEY_FINGERPRINT`). The key itself comes from proton-srp
/// (`resources/server_public_key.asc`), which passes it to the verifier; it is
/// the same key as `SRP_MODULUS_KEY` in python-proton-core.
const MODULUS_KEY_FINGERPRINT: &str = "248097092b458509c508dac0350585c4e9518f26";

/// Verifies the modulus signature with rPGP and returns the base64 modulus.
pub(crate) struct ModulusVerifier;

impl ModulusSignatureVerifier for ModulusVerifier {
    fn verify_and_extract_modulus(
        &self,
        modulus: &str,
        server_key: &str,
    ) -> Result<String, ModulusVerifyError> {
        let (public_key, _) = SignedPublicKey::from_string(server_key)
            .map_err(|err| ModulusVerifyError::KeyImport(err.to_string()))?;
        let fingerprint = format!("{:x}", public_key.fingerprint());
        if fingerprint != MODULUS_KEY_FINGERPRINT {
            return Err(ModulusVerifyError::KeyImport(format!(
                "not Proton's modulus key: fingerprint {fingerprint}"
            )));
        }
        let (modulus_message, _) = CleartextSignedMessage::from_string(modulus)
            .map_err(|err| ModulusVerifyError::CleartextParse(err.to_string()))?;
        modulus_message
            .verify(&public_key)
            .map_err(|err| ModulusVerifyError::SignatureVerification(err.to_string()))?;
        Ok(modulus_message.text().to_owned())
    }
}
