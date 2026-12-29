//! The features of a connection, NetShield, VPN Accelerator, moderate NAT
//! and port forwarding: as the certificate asks for them and as the
//! server's local agent sets them.

use std::sync::Arc;

use velia_agent::AgentFeatures;
use velia_api::vpn::CertificateFeatures;
use velia_core::settings::{Effective, Overrides, Settings, effective};

/// The `Features` of `POST /vpn/v1/certificate`: only the values
/// that differ from the server's default, as Python's `fetcher.py:197-216`
/// sends them; none on the free plan. `RandomNAT` follows the agent's
/// meaning, `false` for moderate NAT, where Python's certificate branch sends
/// the opposite.
pub fn certificate_features(effective: &Effective, free_plan: bool) -> CertificateFeatures {
    if free_plan {
        return CertificateFeatures::default();
    }
    let netshield = effective.netshield.as_u8();
    CertificateFeatures {
        netshield_level: (netshield != 0).then_some(netshield),
        split_tcp: (!effective.vpn_accelerator).then_some(false),
        random_nat: effective.moderate_nat.then_some(false),
        port_forwarding: effective.port_forwarding.then_some(true),
    }
}

/// The `features-set` of a paid plan, as Python's
/// `localagent_mixin.py:263-274` builds it: every feature, and the label of
/// the physical server as `bouncing`.
pub fn agent_features(effective: &Effective, bouncing: &str) -> AgentFeatures {
    AgentFeatures {
        netshield_level: Some(effective.netshield.as_u8()),
        randomized_nat: Some(!effective.moderate_nat),
        split_tcp: Some(effective.vpn_accelerator),
        port_forwarding: Some(effective.port_forwarding),
        forwarded_port: None,
        jail: None,
        bouncing: Some(bouncing.to_owned()),
    }
}

/// What a tunnel was brought up with. A tunnel taken over at start has none
/// of it: the saved settings and the account's plan stand in.
#[derive(Clone, Debug, Default)]
pub(crate) struct Setup {
    /// The saved settings when the connection started.
    pub(crate) settings: Option<Arc<Settings>>,
    /// What the connection's profile replaces.
    pub(crate) overrides: Overrides,
    /// The plan's highest tier when the connection started.
    pub(crate) max_tier: Option<u8>,
}

impl Setup {
    /// The plan of the tunnel, or `plan`, the account's now, for a tunnel
    /// taken over. `None` while neither is known: never taken as free.
    pub(crate) fn max_tier(&self, plan: Option<u8>) -> Option<u8> {
        self.max_tier.or(plan)
    }

    /// What the tunnel uses with `current` saved: NetShield, VPN
    /// Accelerator, moderate NAT and port forwarding as saved now, since
    /// they reach a running tunnel through the agent, the kill switch,
    /// "Allow LAN" and split tunneling as saved now, since they apply at
    /// once, and the rest, such as the custom DNS, as when the
    /// tunnel came up. `None` while the plan is not known.
    pub(crate) fn effective(&self, current: &Settings, plan: Option<u8>) -> Option<Effective> {
        let max_tier = self.max_tier(plan)?;
        let live = match &self.settings {
            Some(at_start) => Settings {
                netshield: current.netshield,
                vpn_accelerator: current.vpn_accelerator,
                moderate_nat: current.moderate_nat,
                port_forwarding: current.port_forwarding,
                kill_switch: current.kill_switch,
                allow_lan: current.allow_lan,
                split_tunneling: current.split_tunneling,
                split_exclude_apps: current.split_exclude_apps.clone(),
                split_exclude_ips: current.split_exclude_ips.clone(),
                split_include_apps: current.split_include_apps.clone(),
                split_include_ips: current.split_include_ips.clone(),
                ..Settings::clone(at_start)
            },
            None => current.clone(),
        };
        Some(effective(&live, &self.overrides, max_tier))
    }

    /// The `Features` of the tunnel's certificate with `current` saved;
    /// none while the plan is not known.
    pub(crate) fn certificate_features(
        &self,
        current: &Settings,
        plan: Option<u8>,
    ) -> CertificateFeatures {
        match (self.effective(current, plan), self.max_tier(plan)) {
            (Some(effective), Some(max_tier)) => certificate_features(&effective, max_tier == 0),
            _ => CertificateFeatures::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use velia_core::settings::NetShieldLevel;

    use super::*;

    fn paid(settings: &Settings) -> Effective {
        effective(settings, &Overrides::default(), 2)
    }

    #[test]
    fn certificate_features_differ_from_the_default_only() {
        let all = Settings {
            netshield: NetShieldLevel::Malware,
            vpn_accelerator: false,
            moderate_nat: true,
            port_forwarding: true,
            ..Settings::default()
        };
        assert_eq!(
            certificate_features(&paid(&all), false),
            CertificateFeatures {
                netshield_level: Some(1),
                split_tcp: Some(false),
                random_nat: Some(false),
                port_forwarding: Some(true),
            }
        );
        let off = Settings {
            netshield: NetShieldLevel::Off,
            ..Settings::default()
        };
        assert_eq!(
            certificate_features(&paid(&off), false),
            CertificateFeatures::default()
        );
        assert_eq!(
            certificate_features(&paid(&Settings::default()), false),
            CertificateFeatures {
                netshield_level: Some(2),
                ..CertificateFeatures::default()
            }
        );
        assert_eq!(
            certificate_features(&paid(&all), true),
            CertificateFeatures::default()
        );
    }

    #[test]
    fn agent_features_name_every_feature() {
        let settings = Settings {
            netshield: NetShieldLevel::Malware,
            port_forwarding: true,
            ..Settings::default()
        };
        assert_eq!(
            agent_features(&paid(&settings), "3"),
            AgentFeatures {
                netshield_level: Some(1),
                randomized_nat: Some(true),
                split_tcp: Some(true),
                port_forwarding: Some(true),
                forwarded_port: None,
                jail: None,
                bouncing: Some("3".into()),
            }
        );
        let moderate = Settings {
            moderate_nat: true,
            vpn_accelerator: false,
            ..Settings::default()
        };
        let features = agent_features(&paid(&moderate), "");
        assert_eq!(features.randomized_nat, Some(false));
        assert_eq!(features.split_tcp, Some(false));
    }

    #[test]
    fn live_keys_follow_the_settings_and_the_rest_stays() {
        let dns: IpAddr = "1.1.1.1".parse().unwrap();
        let setup = Setup {
            settings: Some(Arc::new(Settings::default())),
            overrides: Overrides::default(),
            max_tier: Some(2),
        };
        let now = Settings {
            netshield: NetShieldLevel::Malware,
            port_forwarding: true,
            custom_dns: vec![dns],
            ..Settings::default()
        };
        let effective = setup.effective(&now, None).unwrap();
        // The custom DNS waits for the next connection: NetShield stays on.
        assert_eq!(effective.netshield, NetShieldLevel::Malware);
        assert!(effective.port_forwarding);
        assert!(effective.custom_dns.is_empty());

        // Taken over: the saved settings, on the account's plan.
        let taken_over = Setup::default();
        assert_eq!(taken_over.effective(&now, None), None);
        assert_eq!(
            taken_over.certificate_features(&now, None),
            CertificateFeatures::default()
        );
        let effective = taken_over.effective(&now, Some(2)).unwrap();
        assert_eq!(effective.netshield, NetShieldLevel::Off);
        assert_eq!(effective.custom_dns, [dns]);
        assert_eq!(
            taken_over.certificate_features(&now, Some(0)),
            CertificateFeatures::default()
        );
    }

    #[test]
    fn protection_keys_follow_the_settings_at_once() {
        use velia_core::settings::{KillSwitchMode, SplitMode};

        let setup = Setup {
            settings: Some(Arc::new(Settings::default())),
            overrides: Overrides::default(),
            max_tier: Some(2),
        };
        let app: velia_core::settings::AppId = "firefox".parse().unwrap();
        let now = Settings {
            kill_switch: KillSwitchMode::Advanced,
            allow_lan: false,
            split_tunneling: SplitMode::Include,
            split_exclude_apps: vec!["org.kde.konsole".parse().unwrap()],
            split_include_apps: vec![app.clone()],
            split_include_ips: vec!["10.0.0.0/8".parse().unwrap()],
            ..Settings::default()
        };
        let effective = setup.effective(&now, None).unwrap();
        assert_eq!(effective.kill_switch, KillSwitchMode::Advanced);
        assert!(!effective.allow_lan);
        assert_eq!(effective.split, SplitMode::Include);
        assert_eq!(effective.split_apps, [app]);
        assert_eq!(effective.split_ips.len(), 1);

        // On the free plan of the tunnel, split tunneling is off.
        let free = Setup {
            max_tier: Some(0),
            ..setup
        };
        let effective = free.effective(&now, Some(2)).unwrap();
        assert_eq!(effective.split, SplitMode::Off);
        assert!(effective.split_apps.is_empty());
        assert_eq!(effective.kill_switch, KillSwitchMode::Advanced);
    }

    #[test]
    fn the_profile_and_the_free_plan_apply() {
        let setup = Setup {
            settings: Some(Arc::new(Settings::default())),
            overrides: Overrides {
                port_forwarding: Some(true),
                ..Overrides::default()
            },
            max_tier: Some(0),
        };
        let effective = setup.effective(&Settings::default(), Some(2)).unwrap();
        assert!(!effective.port_forwarding);
        assert_eq!(effective.netshield, NetShieldLevel::Off);
        let setup = Setup {
            max_tier: Some(2),
            ..setup
        };
        assert!(
            setup
                .effective(&Settings::default(), None)
                .unwrap()
                .port_forwarding
        );
    }
}
