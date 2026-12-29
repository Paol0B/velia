//! Client for the Proton VPN API used by Velia.
//!
//! This crate holds the pinned-TLS HTTP transport with the session and its
//! renewal, the alternative route over DNS-over-HTTPS, Velia's client
//! identity, the login, key, certificate and server list calls, and the error
//! and verdict types they share.

pub mod auth;
pub mod certificate;
pub mod doh;
mod error;
mod http;
mod identity;
pub mod keys;
mod modulus;
pub mod pins;
pub mod route;
pub mod servers;
#[cfg(feature = "insecure-test-transport")]
pub mod test_support;
pub mod vpn;

pub use error::{APP_REJECTION_CODES, ApiError, Error, HvChallenge, Verdict, classify};
pub use http::{ApiClient, Conditional, SessionTokens};
pub use identity::ClientIdentity;
pub use reqwest::Method;

/// Base URL of the Proton VPN API.
pub const PROTON_VPN_API: &str = "https://vpn-api.proton.me";
