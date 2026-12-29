//! What a `Connect` asks for and where it goes: the target read by the
//! rules of the contract, the profile, the protocol, the server chosen
//! outside the excluded locations and the features, all before the
//! reply.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use velia_api::vpn::CertificateFeatures;
use velia_core::profiles::{ConnectAndGo, Profile, default_profiles};
use velia_core::recents::TargetValue;
use velia_core::select::{Location, ServerQuery, select_query};
use velia_core::settings::{DefaultConnection, Overrides, Protocol, Settings, effective};
use velia_core::{Features, LogicalServer, PhysicalServer, SelectError, pick_physical};
use velia_dbus::{DaemonError, keys};
use zbus::{OwnedVariant, Variant};

use super::CONNECT_WAIT;
use crate::agent::Node;
use crate::features::{Setup, certificate_features};
use crate::profiles::server_query;
use crate::protocol::Peer;
use crate::state::ConnectionDetails;
use crate::variant::{self, string};
use crate::{CatalogView, Daemon};

/// Why a connection that needs Stealth cannot have it.
pub(super) const NO_PLUGIN: &str =
    "Stealth needs Proton's protun plugin (python3-proton-vpn-api-core)";

/// What `Connect` asked for, as its target says it: what a reconnection
/// asks for again. The default is the fastest server, as a tunnel taken
/// over, whose target is not known, has.
#[derive(Clone)]
pub(crate) struct ConnectRequest {
    pub(crate) query: ServerQuery,
    /// The target's `Protocol`, which wins over the profile's and the
    /// setting.
    pub(crate) protocol: Option<Protocol>,
    /// The id of the profile whose target and settings the connection uses.
    pub(crate) profile: Option<String>,
    /// That profile as the last connection used it: a reconnection uses it
    /// once the profile is deleted.
    pub(crate) profile_used: Option<Profile>,
    /// The target as `Connect` gave it, recorded among the recents once a
    /// tunnel for it is `Connected`, and then taken out: a later
    /// reconnection records nothing.
    pub(crate) recent: Option<BTreeMap<String, TargetValue>>,
}

impl Default for ConnectRequest {
    fn default() -> Self {
        Self {
            query: ServerQuery {
                location: Location::Fastest,
                feature: None,
                state: None,
            },
            protocol: None,
            profile: None,
            profile_used: None,
            recent: None,
        }
    }
}

/// What `Connection` shows of the server of a tunnel.
#[derive(Clone, Debug, Default)]
pub(crate) struct Facts {
    exit_ip: Option<String>,
    entry_country: Option<String>,
    city: Option<String>,
    features: Option<u32>,
    load: Option<u32>,
    state: Option<String>,
    city_name: Option<String>,
}

impl Facts {
    /// The facts of `server` of `view`, with the exit address of `physical`
    /// if it is known which physical server the tunnel uses.
    pub(crate) fn of(
        view: &CatalogView,
        server: &LogicalServer,
        physical: Option<&PhysicalServer>,
    ) -> Facts {
        Facts {
            exit_ip: physical.map(|p| p.exit_ip.to_string()),
            entry_country: (server.entry_country != server.exit_country)
                .then(|| server.entry_country.to_string()),
            city: server.city.as_deref().map(str::to_string),
            features: Some(server.features.0),
            load: Some(u32::from(server.load)),
            state: view.list.state(server).map(str::to_string),
            city_name: server
                .city
                .as_deref()
                .and_then(|city| view.names.get(server.exit_country, city))
                .map(str::to_string),
        }
    }

    pub(crate) fn show(self, details: &mut ConnectionDetails) {
        details.exit_ip = self.exit_ip;
        details.entry_country = self.entry_country;
        details.city = self.city;
        details.features = self.features;
        details.load = self.load;
        details.state = self.state;
        details.city_name = self.city_name;
    }
}

/// Where a connection goes, and with what, chosen before `Connect` replies.
pub(super) struct Plan {
    /// What the connection asked for, with the profile it used.
    pub(super) request: ConnectRequest,
    pub(super) peer: Peer,
    pub(super) country: String,
    pub(super) node: Node,
    /// What the connection asks for; Smart may end on either transport.
    pub(super) protocol: Protocol,
    /// The `Features` of the certificate.
    pub(super) features: CertificateFeatures,
    /// The saved settings, the profile's overrides and the plan.
    pub(super) setup: Setup,
    /// Id and name of the profile.
    pub(super) profile: Option<(String, String)>,
    pub(super) connect_and_go: Option<ConnectAndGo>,
    /// What `Connection` shows of the server.
    pub(super) facts: Facts,
}

/// The `Connect` target, by the rules of the contract: `Profile` alone or
/// with `Protocol`, or the keys of a profile's `Target` with `Protocol`.
pub(crate) fn connect_request(
    mut target: HashMap<String, OwnedVariant>,
) -> Result<ConnectRequest, DaemonError> {
    let invalid = |why: String| DaemonError::InvalidArguments(format!("target: {why}"));
    let profile = target
        .remove(keys::PROFILE)
        .map(|value| string(keys::PROFILE, &value))
        .transpose()
        .map_err(invalid)?;
    let protocol = target
        .remove(keys::PROTOCOL)
        .map(|value| variant::protocol(&value))
        .transpose()
        .map_err(invalid)?;
    if profile.is_some() && !target.is_empty() {
        return Err(invalid("Profile goes alone, or with Protocol only".into()));
    }
    let query = server_query(&target).map_err(invalid)?;
    let mut recent = recent_target(&target);
    if let Some(id) = &profile {
        recent.insert(keys::PROFILE.to_string(), TargetValue::Text(id.clone()));
    }
    Ok(ConnectRequest {
        query,
        protocol,
        profile,
        profile_used: None,
        recent: Some(recent),
    })
}

/// A target with `Default` `true` becomes the target of
/// `DefaultConnection`: `{}`, `{Random: true}`, the last connection's
/// target for `{Last: true}` (`{}` while there is none), or the saved
/// target; always `{}` on the free plan. `Default` goes alone (`Switch` is
/// taken out before); `Default` `false` is as if it were missing. The plan
/// is waited for as by `Connect`, so that the free plan is known.
pub(crate) async fn resolve_default(
    daemon: &Daemon,
    mut target: HashMap<String, OwnedVariant>,
) -> Result<HashMap<String, OwnedVariant>, DaemonError> {
    let invalid = |why: String| DaemonError::InvalidArguments(format!("target: {why}"));
    let Some(value) = target.remove(keys::DEFAULT) else {
        return Ok(target);
    };
    if !variant::flag(keys::DEFAULT, &value).map_err(invalid)? {
        return Ok(target);
    }
    if !target.is_empty() {
        return Err(invalid("Default goes alone, or with Switch only".into()));
    }
    let view = daemon.catalog(CONNECT_WAIT).await?;
    let resolved = if view.max_tier == 0 {
        BTreeMap::new()
    } else {
        match &daemon.settings().borrow().default_connection {
            DefaultConnection::Fastest => BTreeMap::new(),
            DefaultConnection::Random => {
                BTreeMap::from([(keys::RANDOM.to_string(), TargetValue::Flag(true))])
            }
            DefaultConnection::Last => daemon
                .state
                .snapshot()
                .recents
                .last()
                .cloned()
                .unwrap_or_default(),
            DefaultConnection::Target(target) => target.clone(),
        }
    };
    resolved
        .into_iter()
        .map(|(key, value)| {
            let value = match value {
                TargetValue::Text(text) => Variant::from(text),
                TargetValue::Flag(flag) => Variant::from(flag),
            };
            let value = OwnedVariant::try_from(value)
                .map_err(|e| DaemonError::Internal(format!("the default connection: {e}")))?;
            Ok((key, value))
        })
        .collect()
}

/// The keys of a valid target, `s` or `b`, as a recent holds them.
fn recent_target(target: &HashMap<String, OwnedVariant>) -> BTreeMap<String, TargetValue> {
    target
        .iter()
        .filter_map(|(key, value)| {
            let value = match String::try_from(value.clone()) {
                Ok(text) => TargetValue::Text(text),
                Err(_) => TargetValue::Flag(bool::try_from(value.clone()).ok()?),
            };
            Some((key.clone(), value))
        })
        .collect()
}

/// The profile `id` of `settings`, or of the defaults while none is saved.
fn find_profile(settings: &Settings, id: &str) -> Option<Profile> {
    match &settings.profiles {
        Some(list) => list.iter().find(|p| p.id == id).cloned(),
        None => default_profiles().into_iter().find(|p| p.id == id),
    }
}

/// The server for `request`, one of its physical servers at random, the
/// protocol and the features, with `settings`. `chosen` is a server chosen
/// already, by name, for the first attempt of a reconnection: it is not
/// chosen again, but it must still be usable.
///
/// A profile is used as it is saved now; once it is deleted, as the last
/// connection used it, if one did.
pub(super) fn plan(
    view: &CatalogView,
    request: &ConnectRequest,
    settings: Arc<Settings>,
    chosen: Option<&str>,
) -> Result<Plan, DaemonError> {
    let profile = match &request.profile {
        None => None,
        // As win-app's `ProfilesPageViewModel.cs:58`.
        Some(_) if view.max_tier == 0 => {
            return Err(DaemonError::InvalidArguments(
                "target: profiles need a paid plan".into(),
            ));
        }
        Some(id) => Some(
            find_profile(&settings, id)
                .or_else(|| request.profile_used.clone())
                .ok_or_else(|| {
                    DaemonError::InvalidArguments(format!("target: no profile has the id {id:?}"))
                })?,
        ),
    };
    let (query, overrides) = match &profile {
        Some(profile) => (&profile.query, profile.overrides.clone()),
        None => (&request.query, Overrides::default()),
    };
    let protocol = request
        .protocol
        .or(overrides.protocol)
        .unwrap_or(settings.protocol);
    let effective = effective(&settings, &overrides, view.max_tier);

    let mut rng = rand::rng();
    let server = match chosen {
        // `select_query` refuses any `Server` on the free plan: it checks
        // the rest, and the plan is checked here.
        Some(name) => {
            let by_name = ServerQuery {
                location: Location::Server(name.to_string()),
                feature: None,
                state: None,
            };
            let server = select_query(
                &view.list,
                &by_name,
                u8::MAX,
                &settings.excluded_locations,
                None,
                &mut rng,
            )
            .map_err(|e| select_failure(view, e))?;
            if server.tier > view.max_tier {
                return Err(DaemonError::InvalidArguments(format!(
                    "{name} is not included in your plan"
                )));
            }
            server
        }
        None => select_query(
            &view.list,
            query,
            view.max_tier,
            &settings.excluded_locations,
            None,
            &mut rng,
        )
        .map_err(|e| select_failure(view, e))?,
    };
    let physical = pick_physical(server, &mut rng);
    let Some((physical, public_key)) =
        physical.and_then(|p| p.x25519_public_key.map(|key| (p, key)))
    else {
        return Err(DaemonError::NoServer(format!(
            "{} has no server to connect to",
            server.name
        )));
    };
    Ok(Plan {
        request: ConnectRequest {
            profile_used: profile.clone(),
            ..request.clone()
        },
        peer: Peer {
            server: server.name.to_string(),
            entry_ip: physical.entry_ip,
            public_key,
            wireguard_port: view.wireguard_port,
            stealth_ports: view.stealth_ports.clone(),
            ipv6: server.features.contains(Features::IPV6) && effective.ipv6,
            dns: effective.custom_dns.clone(),
        },
        country: server.exit_country.to_string(),
        node: Node {
            domain: physical.domain.to_string(),
            label: physical.label.to_string(),
        },
        protocol,
        features: certificate_features(&effective, view.max_tier == 0),
        setup: Setup {
            settings: Some(settings),
            overrides,
            max_tier: Some(view.max_tier),
        },
        profile: profile
            .as_ref()
            .map(|profile| (profile.id.clone(), profile.name.clone())),
        connect_and_go: profile.and_then(|profile| profile.connect_and_go),
        facts: Facts::of(view, server, Some(physical)),
    })
}

/// A choice the plan does not allow is `InvalidArguments`; anything else
/// that finds no server is `NoServer`, excluded locations included.
fn select_failure(view: &CatalogView, error: SelectError) -> DaemonError {
    let over_plan = match &error {
        SelectError::FreePlanFastestOnly => true,
        SelectError::Unavailable { name, .. } => view
            .list
            .servers
            .iter()
            .any(|s| s.name.eq_ignore_ascii_case(name) && s.tier > view.max_tier),
        SelectError::NoServer
        | SelectError::UnknownServer(_)
        | SelectError::Excluded { .. }
        | SelectError::AllExcluded => false,
    };
    if over_plan {
        DaemonError::InvalidArguments(error.to_string())
    } else {
        DaemonError::NoServer(error.to_string())
    }
}
