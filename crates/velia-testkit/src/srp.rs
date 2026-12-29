//! The server side of SRP for fake Proton servers.
//!
//! The signed modulus is from ProtonMail/proton-crypto-rs, commit
//! c468e282625206eda9b48d539949e6183b1da32a, `proton-srp/tests/srp.rs`,
//! `TEST_MODULUS_CLEAR_SIGN` in `test_srp_round_trip`.
//! Copyright (c) 2025 Proton AG, MIT License.

use proton_srp::{
    ModulusSignatureVerifier, ModulusVerifyError, RawSRPModulus, SRPAuth, SRPVerifierB64,
    ServerClientVerifier, ServerInteraction,
};

pub use proton_srp::ServerClientProof;

/// An SRP modulus signed by Proton's modulus key (fingerprint
/// 248097092b458509c508dac0350585c4e9518f26).
pub const SIGNED_MODULUS: &str = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nW2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\nGO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\nkvNM7qIK\n=q6vu\n-----END PGP SIGNATURE-----";

/// The fake server signs nothing: it reads the modulus without checking it.
pub struct UncheckedModulus;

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

/// The SRP data of one account: the salt to send and what is needed to start
/// a server exchange.
pub struct SrpAccount {
    /// Base64 salt for `/auth/info`.
    pub salt: String,
    modulus: RawSRPModulus,
    client_verifier: ServerClientVerifier,
}

impl SrpAccount {
    /// Prepares the verifier of `password` over [`SIGNED_MODULUS`].
    ///
    /// # Panics
    ///
    /// If proton-srp rejects the built-in modulus.
    pub fn new(password: &str) -> Self {
        let verifier: SRPVerifierB64 =
            SRPAuth::generate_verifier(&UncheckedModulus, password, None, SIGNED_MODULUS)
                .expect("SRP verifier")
                .into();
        let modulus = RawSRPModulus::new_with_pgp_modulus(SIGNED_MODULUS).expect("raw modulus");
        let client_verifier = ServerClientVerifier::try_from(&verifier).expect("client verifier");
        Self {
            salt: verifier.salt,
            modulus,
            client_verifier,
        }
    }

    /// Starts a server exchange: the server state, and the base64
    /// `ServerEphemeral` to send.
    ///
    /// # Panics
    ///
    /// If proton-srp cannot start the exchange.
    pub fn new_interaction(&self) -> (ServerInteraction, String) {
        let mut server =
            ServerInteraction::new(&self.modulus, &self.client_verifier).expect("SRP server");
        let challenge = server.generate_challenge().encode_b64();
        (server, challenge)
    }
}
