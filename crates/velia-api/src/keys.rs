//! The Ed25519 key pair sent to Proton for a VPN certificate, and the
//! WireGuard (X25519) keys derived from it as libsodium does.
//!
//! The derivation and the fingerprint follow ProtonVPN/python-proton-vpn-api-core,
//! commit 147ef7a2dce81158b6ae660ee4cdd9820401c7a4, `proton/vpn/session/key_mgr.py`
//! (`KeyHandler`).

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePublicKey;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::Error;

/// Length of a WireGuard key in base64: 32 bytes, padded.
const WIREGUARD_KEY_BASE64_LEN: usize = 44;

/// An Ed25519 key pair for VPN certificates and the WireGuard keys derived
/// from it. The private key is zeroed on drop; there is no `Clone`, and
/// `Debug` prints only the fingerprint.
pub struct VpnKeys {
    signing: SigningKey,
}

impl VpnKeys {
    /// A new key pair from a seed read from the operating system's random source.
    ///
    /// # Panics
    ///
    /// If the operating system cannot provide random bytes. [`Self::try_generate`]
    /// returns an error instead.
    pub fn generate() -> Self {
        Self::try_generate().expect("the operating system's random source failed")
    }

    /// A new key pair from a seed read from the operating system's random
    /// source, or [`Error::Random`] when that source fails.
    pub fn try_generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        SysRng
            .try_fill_bytes(&mut seed[..])
            .map_err(|e| Error::Random(format!("cannot read a new key seed: {e}")))?;
        Ok(Self::from_ed25519_seed(seed))
    }

    /// The key pair of a 32-byte Ed25519 seed (the RFC 8032 private key).
    pub fn from_ed25519_seed(seed: Zeroizing<[u8; 32]>) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// The 32-byte Ed25519 seed, to store the key pair and rebuild it with
    /// [`Self::from_ed25519_seed`].
    pub fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }

    /// The Ed25519 public key as SubjectPublicKeyInfo PEM with LF line endings:
    /// the `ClientPublicKey` of `/vpn/v1/certificate`.
    pub fn ed25519_public_pem(&self) -> String {
        self.signing
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("an Ed25519 public key always encodes as PEM")
    }

    /// The raw 32-byte Ed25519 public key.
    pub(crate) fn ed25519_public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// The WireGuard public key: the Ed25519 public key in Montgomery form, as
    /// libsodium `crypto_sign_ed25519_pk_to_curve25519`.
    pub fn x25519_public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_montgomery().to_bytes()
    }

    /// The WireGuard private key, as libsodium
    /// `crypto_sign_ed25519_sk_to_curve25519`: the first 32 bytes of SHA-512
    /// of the seed, clamped.
    pub fn x25519_private(&self) -> WireGuardPrivateKey {
        let mut digest = Sha512::digest(self.signing.as_bytes());
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&digest[..32]);
        digest.as_mut_slice().zeroize();
        key[0] &= 248;
        key[31] &= 127;
        key[31] |= 64;
        WireGuardPrivateKey(key)
    }

    /// `base64(SHA-512(x25519_public))`, the value Proton returns as
    /// `ClientKeyFingerprint` for this key.
    pub fn fingerprint(&self) -> String {
        BASE64.encode(Sha512::digest(self.x25519_public()))
    }
}

impl fmt::Debug for VpnKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VpnKeys")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

/// A WireGuard (X25519) private key. Zeroed on drop; `Debug` never prints it.
pub struct WireGuardPrivateKey(Zeroizing<[u8; 32]>);

impl WireGuardPrivateKey {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The key in base64, the form of WireGuard configurations and of
    /// NetworkManager's `private-key`.
    pub fn to_base64(&self) -> Zeroizing<String> {
        // `encode_string` would go through an unzeroed stack buffer of its
        // own. The key is encoded into a buffer zeroed on drop, then copied
        // into a string allocated once at its final size, so no unzeroed copy
        // is left behind.
        let mut buffer = Zeroizing::new([0u8; WIREGUARD_KEY_BASE64_LEN]);
        let written = BASE64
            .encode_slice(self.0.as_slice(), buffer.as_mut_slice())
            .expect("32 bytes fit 44 base64 characters");
        let mut encoded = Zeroizing::new(String::with_capacity(WIREGUARD_KEY_BASE64_LEN));
        encoded.push_str(std::str::from_utf8(&buffer[..written]).expect("base64 is ASCII"));
        encoded
    }
}

impl fmt::Debug for WireGuardPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WireGuardPrivateKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Seed of RFC 8032, section 7.1, TEST 1.
    const RFC8032_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

    /// Oracle values for `RFC8032_SEED`, computed with libsodium 1.0.22 through
    /// PyNaCl 1.6.2 (Fedora 45): `crypto_sign_ed25519_sk_to_curve25519`,
    /// `crypto_sign_ed25519_pk_to_curve25519`, and
    /// `base64(sha512(x25519 public key))`, the rule of python-proton-vpn-api-core
    /// `KeyHandler.get_proton_fingerprint_from_x25519_pk`.
    const LIBSODIUM_X25519_PRIVATE: &str =
        "307c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de94f";
    const LIBSODIUM_X25519_PUBLIC: &str =
        "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e";
    const PYTHON_FINGERPRINT: &str =
        "XpDNEgRQGoIyqI+Kfu3reruQkMQGu4IwbWKDVK1qzSeVUKun8WCjd4pSLCu5q0ueyukBa5lJOi9ScYS7nq3hbA==";

    /// SubjectPublicKeyInfo PEM of the RFC 8032 TEST 1 public key, in the
    /// layout of Python `cryptography` (`Encoding.PEM`, `SubjectPublicKeyInfo`).
    const RFC8032_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n-----END PUBLIC KEY-----\n";

    /// A key pair and the certificate reply Proton issued for it.
    ///
    /// Source: ProtonVPN/python-proton-vpn-api-core, commit
    /// 147ef7a2dce81158b6ae660ee4cdd9820401c7a4,
    /// `tests/python/session/data/vpn_secrets.json` (`ed25519_privatekey`) and
    /// `tests/python/session/data/api_cert_response.json` (`ClientKey`,
    /// `ClientKeyFingerprint`), checked against each other by
    /// `tests/python/session/test_vpnaccount.py` `test_fingerprints`.
    /// Copyright (c) 2023 Proton AG, GPL-3.0-or-later.
    const PROTON_FIXTURE_SEED_B64: &str = "rNW3dL5A3dUrQX3ZKbVAFLjSFJdvDU5JzjrRrnI+cos=";
    const PROTON_FIXTURE_CLIENT_KEY: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAoqBxaQgj21lzBd9YG0iotoSoHLXQDYS2LdDtiE6Jtk=\n-----END PUBLIC KEY-----";
    const PROTON_FIXTURE_FINGERPRINT: &str =
        "a3CzIFFDKF5w4CtPDaz8mWZWzljRb+SqGTkvktCqznMhUemScDonoinYDz8ncOfQw7WI0Ek5aombSVSITnQDTw==";

    fn hex32(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64, "{hex}");
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex digit");
        }
        out
    }

    fn rfc8032_keys() -> VpnKeys {
        VpnKeys::from_ed25519_seed(Zeroizing::new(hex32(RFC8032_SEED)))
    }

    #[test]
    fn x25519_matches_libsodium() {
        let keys = rfc8032_keys();
        assert_eq!(
            *keys.x25519_private().as_bytes(),
            hex32(LIBSODIUM_X25519_PRIVATE)
        );
        assert_eq!(keys.x25519_public(), hex32(LIBSODIUM_X25519_PUBLIC));
    }

    #[test]
    fn fingerprint_matches_python_rule() {
        assert_eq!(rfc8032_keys().fingerprint(), PYTHON_FINGERPRINT);
    }

    #[test]
    fn pem_is_spki() {
        let pem = rfc8032_keys().ed25519_public_pem();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"), "{pem}");
        assert_eq!(pem, RFC8032_PUBLIC_PEM);
    }

    #[test]
    fn generate_gives_distinct_keys() {
        let a = VpnKeys::generate();
        let b = VpnKeys::generate();
        assert_ne!(a.ed25519_public_pem(), b.ed25519_public_pem());
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_ne!(a.x25519_private().as_bytes(), b.x25519_private().as_bytes());
    }

    #[test]
    fn matches_proton_certificate_fixture() {
        let seed: [u8; 32] = BASE64
            .decode(PROTON_FIXTURE_SEED_B64)
            .expect("base64 seed")
            .try_into()
            .expect("32-byte seed");
        let keys = VpnKeys::from_ed25519_seed(Zeroizing::new(seed));
        assert_eq!(
            keys.ed25519_public_pem().trim_end(),
            PROTON_FIXTURE_CLIENT_KEY
        );
        assert_eq!(keys.fingerprint(), PROTON_FIXTURE_FINGERPRINT);
    }

    #[test]
    fn debug_hides_private_keys() {
        let keys = rfc8032_keys();
        let debug = format!("{keys:?}");
        let seed = format!("{:?}", hex32(RFC8032_SEED));
        let x25519 = format!("{:?}", hex32(LIBSODIUM_X25519_PRIVATE));
        for secret in [
            RFC8032_SEED,
            LIBSODIUM_X25519_PRIVATE,
            &seed[1..seed.len() - 1],
            &x25519[1..x25519.len() - 1],
        ] {
            assert!(!debug.contains(secret), "{debug}");
        }
        assert!(debug.contains(PYTHON_FINGERPRINT), "{debug}");
    }

    #[test]
    fn wireguard_private_key_debug_is_redacted() {
        let key = rfc8032_keys().x25519_private();
        let debug = format!("{key:?}");
        let bytes = format!("{:?}", hex32(LIBSODIUM_X25519_PRIVATE));
        let base64 = key.to_base64();
        for secret in [
            LIBSODIUM_X25519_PRIVATE,
            &bytes[1..bytes.len() - 1],
            base64.as_str(),
        ] {
            assert!(!debug.contains(secret), "{debug}");
        }
        assert_eq!(debug, "WireGuardPrivateKey([REDACTED])");
    }

    #[test]
    fn wireguard_private_key_base64_is_the_wg_format() {
        let key = rfc8032_keys().x25519_private();
        assert_eq!(
            BASE64.decode(key.to_base64().as_bytes()).unwrap(),
            hex32(LIBSODIUM_X25519_PRIVATE)
        );
    }

    #[test]
    fn seed_round_trip() {
        let keys = VpnKeys::generate();
        let again = VpnKeys::from_ed25519_seed(keys.seed());
        assert_eq!(again.fingerprint(), keys.fingerprint());
        assert_eq!(again.ed25519_public_pem(), keys.ed25519_public_pem());
        assert_eq!(*rfc8032_keys().seed(), hex32(RFC8032_SEED));
    }

    #[test]
    fn try_generate_gives_a_key() {
        let keys = VpnKeys::try_generate().unwrap();
        assert_ne!(keys.fingerprint(), VpnKeys::generate().fingerprint());
    }
}
