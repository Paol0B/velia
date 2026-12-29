//! VPN account information and the WireGuard certificate.
//!
//! Field names follow ProtonVPN/python-proton-vpn-api-core, commit
//! 147ef7a2dce81158b6ae660ee4cdd9820401c7a4: `proton/vpn/session/fetcher.py`
//! (`fetch_vpn_info`, `fetch_certificate` and the `API_*` feature keys),
//! `proton/vpn/session/dataclasses/settings.py` (`VPNInfo`) and
//! `proton/vpn/session/dataclasses/certificate.py` (`VPNCertificate`).

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::Method;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::certificate::check_certificate_key;
use crate::error::Error;
use crate::http::ApiClient;
use crate::keys::VpnKeys;

/// Certificate lifetime: 7 days, as python-proton-vpn-api-core asks
/// (`VPNPubkeyCredentials.REFRESH_INTERVAL // 60` minutes).
const CERTIFICATE_DURATION: &str = "10080 min";

/// A certificate is renewed at the latest this many seconds before it expires.
const RENEW_BEFORE_EXPIRY_SECS: i64 = 300;

/// The part of the `GET /vpn/v2` reply that Velia reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnInfo {
    /// Highest server tier the account may use; 0 is the free plan.
    pub max_tier: u8,
    pub plan_name: Option<String>,
}

/// Features written into the certificate. `None` is not sent, so the server
/// default applies.
///
/// The API names are `NetShieldLevel`, `SplitTCP`, `RandomNAT` and
/// `PortForwarding`. `RandomNAT: false` asks for moderate NAT, which
/// port forwarding needs. Python sends the opposite value
/// (`proton/vpn/session/fetcher.py:204-205`); Velia follows the API meaning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CertificateFeatures {
    /// `NetShieldLevel`.
    pub netshield_level: Option<u8>,
    /// `SplitTCP`: VPN Accelerator.
    pub split_tcp: Option<bool>,
    /// `RandomNAT`: `false` asks for moderate NAT.
    pub random_nat: Option<bool>,
    /// `PortForwarding`.
    pub port_forwarding: Option<bool>,
}

/// A certificate issued for the public key of a [`VpnKeys`].
#[derive(Clone, PartialEq, Eq)]
pub struct VpnCertificate {
    /// The X.509 certificate, PEM.
    pub pem: String,
    /// Unix time.
    pub expiration_time: i64,
    /// Unix time from which the certificate should be renewed.
    pub refresh_time: i64,
    pub client_key_fingerprint: String,
}

impl VpnCertificate {
    /// Whether to ask for a new certificate at unix time `now`: from
    /// `RefreshTime`, and in any case 5 minutes before the expiration.
    pub fn needs_refresh(&self, now: i64) -> bool {
        let latest = self
            .expiration_time
            .saturating_sub(RENEW_BEFORE_EXPIRY_SECS);
        now >= self.refresh_time || now >= latest
    }

    /// Whether the certificate has expired at unix time `now`.
    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.expiration_time
    }
}

/// The PEM is left out.
impl fmt::Debug for VpnCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VpnCertificate")
            .field("expiration_time", &self.expiration_time)
            .field("refresh_time", &self.refresh_time)
            .field("client_key_fingerprint", &self.client_key_fingerprint)
            .finish_non_exhaustive()
    }
}

/// Reply of `GET /vpn/v2`. It also carries the OpenVPN user name and
/// password, which are never deserialized.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct VpnSettingsReply {
    #[serde(rename = "VPN")]
    vpn: VpnInfoReply,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct VpnInfoReply {
    max_tier: u8,
    plan_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CertificateReply {
    client_key_fingerprint: String,
    certificate: String,
    expiration_time: i64,
    refresh_time: i64,
}

/// `GET /vpn/v2`: the VPN plan of the account. Needs a session on `client`.
pub async fn get_vpn_info(client: &ApiClient) -> Result<VpnInfo, Error> {
    let reply: VpnSettingsReply = client.request(Method::GET, "/vpn/v2", None).await?;
    Ok(VpnInfo {
        max_tier: reply.vpn.max_tier,
        plan_name: reply.vpn.plan_name,
    })
}

/// `POST /vpn/v1/certificate` for the Ed25519 public key of `keys`. It asks for
/// 7 days; Proton gives 1. Needs a session on `client`. A reply whose
/// `ClientKeyFingerprint` is not the fingerprint of `keys`, whose certificate
/// is not for the key of `keys` or whose `ExpirationTime` has passed is an
/// [`Error::Protocol`].
pub async fn request_certificate(
    client: &ApiClient,
    keys: &VpnKeys,
    features: &CertificateFeatures,
) -> Result<VpnCertificate, Error> {
    let mut body = json!({
        "ClientPublicKey": keys.ed25519_public_pem(),
        "Duration": CERTIFICATE_DURATION,
    });
    if let Some(features) = features_json(features) {
        body["Features"] = features;
    }
    let reply: CertificateReply = client
        .request(Method::POST, "/vpn/v1/certificate", Some(&body))
        .await?;

    if reply.client_key_fingerprint != keys.fingerprint() {
        return Err(Error::Protocol(
            "the certificate was issued for another key: ClientKeyFingerprint does not match"
                .into(),
        ));
    }
    check_certificate_key(&reply.certificate, keys)?;
    if reply.expiration_time <= unix_now() {
        return Err(Error::Protocol(format!(
            "the certificate has already expired (ExpirationTime {})",
            reply.expiration_time
        )));
    }
    Ok(VpnCertificate {
        pem: reply.certificate,
        expiration_time: reply.expiration_time,
        refresh_time: reply.refresh_time,
        client_key_fingerprint: reply.client_key_fingerprint,
    })
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The `Features` object with only the values that are set, or `None` when
/// none is set, so that the request leaves `Features` out.
fn features_json(features: &CertificateFeatures) -> Option<Value> {
    let mut map = Map::new();
    if let Some(level) = features.netshield_level {
        map.insert("NetShieldLevel".into(), level.into());
    }
    if let Some(split_tcp) = features.split_tcp {
        map.insert("SplitTCP".into(), split_tcp.into());
    }
    if let Some(random_nat) = features.random_nat {
        map.insert("RandomNAT".into(), random_nat.into());
    }
    if let Some(port_forwarding) = features.port_forwarding {
        map.insert("PortForwarding".into(), port_forwarding.into());
    }
    (!map.is_empty()).then_some(Value::Object(map))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_debug_hides_pem() {
        let certificate = VpnCertificate {
            pem: "-----BEGIN CERTIFICATE-----\nMIIBsecretbody\n-----END CERTIFICATE-----\n".into(),
            expiration_time: 1794130703,
            refresh_time: 1794109103,
            client_key_fingerprint: "fingerprint".into(),
        };
        let debug = format!("{certificate:?}");
        assert!(!debug.contains("MIIBsecretbody"), "{debug}");
        assert!(!debug.contains("CERTIFICATE"), "{debug}");
        assert!(debug.contains("1794130703"), "{debug}");
        assert!(debug.contains("1794109103"), "{debug}");
    }
}
