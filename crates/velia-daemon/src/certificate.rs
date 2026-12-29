//! The VPN certificate of the session's key: the last one, kept for the next
//! connection, a new one from the API, and when to renew it.

use std::sync::{Arc, Mutex, PoisonError};

use velia_api::keys::VpnKeys;
use velia_api::vpn::{self, CertificateFeatures, VpnCertificate};

use crate::Daemon;

/// A certificate and when it came. The last one is kept for the key it was
/// issued to, which its `client_key_fingerprint` names, and the features it
/// was asked with.
#[derive(Clone)]
pub(crate) struct Cached {
    pub(crate) certificate: Arc<VpnCertificate>,
    /// [`Daemon::now`] when it came.
    pub(crate) received_at: i64,
    pub(crate) features: CertificateFeatures,
}

/// The last certificate, for the next connection.
#[derive(Default)]
pub(crate) struct Cache {
    /// Never held across an `.await`.
    last: Mutex<Option<Cached>>,
}

impl Cache {
    fn last(&self) -> Option<Cached> {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn keep(&self, cached: Cached) {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(cached);
    }
}

/// The last certificate if it is for `keys` and `features` and not due for
/// renewal, otherwise a new one.
pub(crate) async fn certificate(
    daemon: &Daemon,
    keys: &VpnKeys,
    features: CertificateFeatures,
) -> Result<Cached, velia_api::Error> {
    if let Some(cached) = daemon.certificates.last()
        && cached.certificate.client_key_fingerprint == keys.fingerprint()
        && cached.features == features
        && !cached.certificate.needs_refresh(daemon.now())
    {
        return Ok(cached);
    }
    request(daemon, keys, features).await
}

/// A new certificate for `keys` with `features`, kept for the next
/// connection. Never cancel it once called: see the crate documentation.
pub(crate) async fn request(
    daemon: &Daemon,
    keys: &VpnKeys,
    features: CertificateFeatures,
) -> Result<Cached, velia_api::Error> {
    let certificate = vpn::request_certificate(&daemon.api, keys, &features).await?;
    let cached = Cached {
        certificate: Arc::new(certificate),
        received_at: daemon.now(),
        features,
    };
    daemon.certificates.keep(cached.clone());
    Ok(cached)
}

/// When to renew `certificate`, which came at `received_at`: at
/// `RefreshTime`, and at the latest 5 minutes before the expiry, but never
/// before half of the life it had when it came. A certificate of Proton is
/// renewed at `RefreshTime`, one of a few seconds at half its life.
pub(crate) fn renew_at(certificate: &VpnCertificate, received_at: i64) -> i64 {
    let expires = certificate.expiration_time;
    let latest = certificate
        .refresh_time
        .min(expires.saturating_sub(RENEW_BEFORE_EXPIRY_SECS));
    let half_life = received_at.saturating_add(expires.saturating_sub(received_at) / 2);
    latest.max(half_life)
}

/// A certificate is renewed at the latest this many seconds before it
/// expires, as velia-api's `VpnCertificate::needs_refresh` says.
const RENEW_BEFORE_EXPIRY_SECS: i64 = 300;

#[cfg(test)]
mod tests {
    use super::*;

    fn issued(expiration_time: i64, refresh_time: i64) -> VpnCertificate {
        VpnCertificate {
            pem: String::new(),
            expiration_time,
            refresh_time,
            client_key_fingerprint: String::new(),
        }
    }

    #[test]
    fn a_day_is_renewed_at_refresh_time() {
        let now = 1_800_000_000;
        let day = issued(now + 86_400, now + 64_800);
        assert_eq!(renew_at(&day, now), now + 64_800);
    }

    #[test]
    fn a_late_refresh_time_gives_way_to_five_minutes_before_expiry() {
        let now = 1_800_000_000;
        let late = issued(now + 86_400, now + 86_400);
        assert_eq!(renew_at(&late, now), now + 86_100);
    }

    #[test]
    fn a_short_life_is_renewed_at_half_life() {
        let now = 1_800_000_000;
        // 5 minutes before the expiry is before it was issued.
        assert_eq!(renew_at(&issued(now + 8, now + 6), now), now + 4);
        assert_eq!(renew_at(&issued(now + 60, now + 45), now), now + 30);
    }

    #[test]
    fn a_refresh_time_before_half_life_waits_for_half_life() {
        let now = 1_800_000_000;
        assert_eq!(renew_at(&issued(now + 3600, now + 2700), now), now + 2700);
        assert_eq!(renew_at(&issued(now + 3600, now + 600), now), now + 1800);
    }

    #[test]
    fn half_life_counts_from_when_it_came() {
        let now = 1_800_000_000;
        // Issued at `now`, received 3 s later.
        assert_eq!(renew_at(&issued(now + 8, now + 6), now + 3), now + 5);
    }

    #[test]
    fn an_expired_certificate_is_due_at_once() {
        let now = 1_800_000_000;
        let expired = issued(now - 10, now - 100);
        assert!(renew_at(&expired, now) <= now);
    }
}
