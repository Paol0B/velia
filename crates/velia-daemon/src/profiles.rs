//! Connection profiles on D-Bus: `ListProfiles`, `SaveProfile` and
//! `DeleteProfile`. They live in `settings.toml` with the settings.

use std::collections::HashMap;
use std::sync::Arc;

use velia_core::profiles::{
    ConnectAndGo, MAX_PROFILES, Profile, ProfileCategory, ProfileColor, default_profiles,
    new_profile_id,
};
use velia_core::select::{FeatureFilter, Location, ServerQuery};
use velia_core::settings::{Overrides, SettingsFile};
use velia_core::{ConnectTarget, CountryCode};
use velia_dbus::{DaemonError, keys};
use zbus::{OwnedVariant, Variant};

use crate::Daemon;
use crate::settings::{self, Edit};
use crate::variant::{flag, netshield, protocol, string, typed};

/// A dictionary of `ListProfiles`.
pub(crate) type Dict = HashMap<&'static str, Variant<'static>>;

/// A city name has at most this many characters.
const MAX_CITY_CHARS: usize = 100;

pub(crate) fn list(daemon: &Daemon) -> Vec<Dict> {
    daemon.profiles().iter().map(profile_dict).collect()
}

fn profile_dict(profile: &Profile) -> Dict {
    Dict::from([
        (keys::ID, Variant::from(profile.id.clone())),
        (keys::NAME, Variant::from(profile.name.clone())),
        (keys::CATEGORY, Variant::from(profile.category.as_str())),
        (keys::COLOR, Variant::from(profile.color.as_str())),
        (keys::TARGET, Variant::from(target_dict(&profile.query))),
        (
            keys::SETTINGS,
            Variant::from(overrides_dict(&profile.overrides)),
        ),
        (
            keys::CONNECT_AND_GO,
            Variant::from(connect_and_go_dict(profile.connect_and_go.as_ref())),
        ),
    ])
}

/// A target dictionary, as `Connect` takes it, without `Profile` and
/// `Protocol`. Empty for the fastest server.
fn target_dict(query: &ServerQuery) -> Dict {
    let mut dict = Dict::new();
    match &query.location {
        Location::Fastest => {}
        Location::Country(country) => {
            dict.insert(keys::COUNTRY, Variant::from(country.to_string()));
        }
        Location::City(country, city) => {
            dict.insert(keys::COUNTRY, Variant::from(country.to_string()));
            dict.insert(keys::CITY, Variant::from(city.to_string()));
        }
        Location::Server(name) => {
            dict.insert(keys::SERVER, Variant::from(name.clone()));
        }
        Location::Random => {
            dict.insert(keys::RANDOM, Variant::from(true));
        }
    }
    if let Some(feature) = query.feature {
        dict.insert(keys::FEATURE, Variant::from(feature.as_str()));
    }
    if let Some(state) = &query.state {
        dict.insert(keys::STATE, Variant::from(state.to_string()));
    }
    dict
}

fn overrides_dict(overrides: &Overrides) -> Dict {
    let mut dict = Dict::new();
    if let Some(protocol) = overrides.protocol {
        dict.insert(keys::PROTOCOL, Variant::from(protocol.as_str()));
    }
    if let Some(level) = overrides.netshield {
        dict.insert(keys::NET_SHIELD, Variant::from(u32::from(level.as_u8())));
    }
    for (key, value) in [
        (keys::VPN_ACCELERATOR, overrides.vpn_accelerator),
        (keys::MODERATE_NAT, overrides.moderate_nat),
        (keys::PORT_FORWARDING, overrides.port_forwarding),
    ] {
        if let Some(value) = value {
            dict.insert(key, Variant::from(value));
        }
    }
    dict
}

fn connect_and_go_dict(go: Option<&ConnectAndGo>) -> Dict {
    match go {
        None => Dict::new(),
        Some(ConnectAndGo::Website(url)) => {
            Dict::from([(keys::WEBSITE, Variant::from(url.clone()))])
        }
        Some(ConnectAndGo::Application(id)) => {
            Dict::from([(keys::APPLICATION, Variant::from(id.clone()))])
        }
    }
}

/// `SaveProfile`: the id of the saved profile.
pub(crate) async fn save(
    daemon: Arc<Daemon>,
    input: HashMap<String, OwnedVariant>,
) -> Result<String, DaemonError> {
    let (id, profile) = read_profile(&input).map_err(DaemonError::InvalidArguments)?;
    settings::change(daemon, move |file| {
        let mut list = profiles_of(file);
        let mut profile = profile.clone();
        let id = match &id {
            Some(id) => {
                let Some(slot) = list.iter_mut().find(|p| p.id == *id) else {
                    return Err(unknown_id(id));
                };
                profile.id = id.clone();
                valid(&profile)?;
                *slot = profile;
                id.clone()
            }
            None => {
                let mut rng = rand::rng();
                let id = loop {
                    let id = new_profile_id(&mut rng);
                    if list.iter().all(|p| p.id != id) {
                        break id;
                    }
                };
                profile.id = id.clone();
                // An invalid profile is refused as such, also on a full list.
                valid(&profile)?;
                if list.len() >= MAX_PROFILES {
                    return Err(DaemonError::InvalidState(format!(
                        "there are already {MAX_PROFILES} profiles, the most allowed: \
                         delete one first"
                    )));
                }
                list.push(profile);
                id
            }
        };
        Ok(Edit {
            value: id,
            keep_old: file.set_profiles(list),
            profiles_changed: true,
        })
    })
    .await
}

/// `DeleteProfile`, then the recents of the profile go.
pub(crate) async fn delete(daemon: Arc<Daemon>, id: String) -> Result<(), DaemonError> {
    let deleted = id.clone();
    settings::change(Arc::clone(&daemon), move |file| {
        let mut list = profiles_of(file);
        let before = list.len();
        list.retain(|p| p.id != id);
        if list.len() == before {
            return Err(unknown_id(&id));
        }
        Ok(Edit {
            value: (),
            keep_old: file.set_profiles(list),
            profiles_changed: true,
        })
    })
    .await?;
    crate::recents::forget_profile(&daemon, &deleted).await;
    Ok(())
}

fn profiles_of(file: &SettingsFile) -> Vec<Profile> {
    file.settings
        .profiles
        .clone()
        .unwrap_or_else(default_profiles)
}

fn unknown_id(id: &str) -> DaemonError {
    DaemonError::InvalidArguments(format!("no profile has the id {id:?}"))
}

fn valid(profile: &Profile) -> Result<(), DaemonError> {
    profile
        .validate()
        .map_err(|e| DaemonError::InvalidArguments(e.to_string()))
}

/// The `Id` of a `SaveProfile` dictionary, if any, and the profile it
/// describes, whose id is still empty.
fn read_profile(
    input: &HashMap<String, OwnedVariant>,
) -> Result<(Option<String>, Profile), String> {
    let mut id = None;
    let mut name = None;
    let mut profile = Profile {
        id: String::new(),
        name: String::new(),
        category: ProfileCategory::Speed,
        color: ProfileColor::Purple,
        query: ServerQuery {
            location: Location::Fastest,
            feature: None,
            state: None,
        },
        overrides: Overrides::default(),
        connect_and_go: None,
    };
    for (key, value) in sorted(input) {
        match key {
            keys::ID => id = Some(string(keys::ID, value)?),
            keys::NAME => name = Some(string(keys::NAME, value)?),
            keys::CATEGORY => {
                let text = string(keys::CATEGORY, value)?;
                profile.category = text
                    .parse()
                    .map_err(|_| format!("unknown Category {text:?}"))?;
            }
            keys::COLOR => {
                let text = string(keys::COLOR, value)?;
                profile.color = text
                    .parse()
                    .map_err(|_| format!("unknown Color {text:?}"))?;
            }
            keys::TARGET => profile.query = server_query(&dict(keys::TARGET, value)?)?,
            keys::SETTINGS => profile.overrides = overrides(&dict(keys::SETTINGS, value)?)?,
            keys::CONNECT_AND_GO => {
                profile.connect_and_go = connect_and_go(&dict(keys::CONNECT_AND_GO, value)?)?;
            }
            other => return Err(format!("unknown key {other} in the profile")),
        }
    }
    profile.name = name.ok_or("the profile needs a Name")?;
    Ok((id, profile))
}

/// The entries of `dict` in the order of their keys, so that the first error
/// named is always the same.
fn sorted(dict: &HashMap<String, OwnedVariant>) -> Vec<(&str, &OwnedVariant)> {
    let mut entries: Vec<_> = dict.iter().map(|(k, v)| (k.as_str(), v)).collect();
    entries.sort_unstable_by_key(|(key, _)| *key);
    entries
}

fn dict(key: &str, value: &OwnedVariant) -> Result<HashMap<String, OwnedVariant>, String> {
    HashMap::try_from(typed(key, value, "a{sv}")?.clone()).map_err(|e| format!("{key}: {e}"))
}

/// A profile's `Target`, by the rules of a `Connect` target without
/// `Profile` and `Protocol`.
pub(crate) fn server_query(target: &HashMap<String, OwnedVariant>) -> Result<ServerQuery, String> {
    let mut country = None;
    let mut city = None;
    let mut state = None;
    let mut server = None;
    let mut random = false;
    let mut feature = None;
    for (key, value) in sorted(target) {
        match key {
            keys::COUNTRY => {
                let text = string(keys::COUNTRY, value)?;
                let code: CountryCode = text.parse().map_err(|_| {
                    format!("Country must be two letters, such as CH, not {text:?}")
                })?;
                country = Some(code);
            }
            keys::CITY => {
                let text = string(keys::CITY, value)?;
                let chars = text.chars().count();
                if chars == 0 || chars > MAX_CITY_CHARS || text.chars().any(char::is_control) {
                    return Err(format!(
                        "City must be 1 to {MAX_CITY_CHARS} characters, without control characters"
                    ));
                }
                city = Some(text);
            }
            keys::STATE => {
                let text = string(keys::STATE, value)?;
                let chars = text.chars().count();
                if chars == 0 || chars > MAX_CITY_CHARS || text.chars().any(char::is_control) {
                    return Err(format!(
                        "State must be 1 to {MAX_CITY_CHARS} characters, without control \
                         characters"
                    ));
                }
                state = Some(text);
            }
            keys::SERVER => {
                let text = string(keys::SERVER, value)?;
                match text.parse() {
                    Ok(ConnectTarget::Server(name)) => server = Some(name),
                    _ => {
                        return Err(format!(
                            "Server must be a server name, such as CH#1, not {text:?}"
                        ));
                    }
                }
            }
            keys::RANDOM => random = flag(keys::RANDOM, value)?,
            keys::FEATURE => {
                let text = string(keys::FEATURE, value)?;
                let filter: FeatureFilter = text.parse().map_err(|_| {
                    format!("Feature must be secure-core, p2p or tor, not {text:?}")
                })?;
                feature = Some(filter);
            }
            other => return Err(format!("unknown key {other} in the target")),
        }
    }
    if city.is_some() && country.is_none() {
        return Err("City needs Country".into());
    }
    if state.is_some() && country.is_none() {
        return Err("State needs Country".into());
    }
    if country.is_some() && server.is_some() {
        return Err("Country and Server exclude each other".into());
    }
    if random && (country.is_some() || server.is_some()) {
        return Err("Random does not go with Country, City or Server".into());
    }
    if feature.is_some() && server.is_some() {
        return Err("Feature does not go with Server".into());
    }
    let location = match (random, server, country, city) {
        (true, ..) => Location::Random,
        (false, Some(name), ..) => Location::Server(name),
        (false, None, Some(country), Some(city)) => Location::City(country, city.into()),
        (false, None, Some(country), None) => Location::Country(country),
        (false, None, None, _) => Location::Fastest,
    };
    Ok(ServerQuery {
        location,
        feature,
        state: state.map(Into::into),
    })
}

fn overrides(settings: &HashMap<String, OwnedVariant>) -> Result<Overrides, String> {
    let mut overrides = Overrides::default();
    for (key, value) in sorted(settings) {
        match key {
            keys::PROTOCOL => overrides.protocol = Some(protocol(value)?),
            keys::NET_SHIELD => overrides.netshield = Some(netshield(value)?),
            keys::VPN_ACCELERATOR => {
                overrides.vpn_accelerator = Some(flag(keys::VPN_ACCELERATOR, value)?);
            }
            keys::MODERATE_NAT => overrides.moderate_nat = Some(flag(keys::MODERATE_NAT, value)?),
            keys::PORT_FORWARDING => {
                overrides.port_forwarding = Some(flag(keys::PORT_FORWARDING, value)?);
            }
            other => {
                return Err(format!(
                    "unknown key {other} in the profile's Settings: only Protocol, NetShield, \
                     VpnAccelerator, ModerateNat and PortForwarding"
                ));
            }
        }
    }
    Ok(overrides)
}

fn connect_and_go(go: &HashMap<String, OwnedVariant>) -> Result<Option<ConnectAndGo>, String> {
    let mut chosen = None;
    for (key, value) in sorted(go) {
        let next = match key {
            keys::WEBSITE => ConnectAndGo::Website(string(keys::WEBSITE, value)?),
            keys::APPLICATION => ConnectAndGo::Application(string(keys::APPLICATION, value)?),
            other => return Err(format!("unknown key {other} in ConnectAndGo")),
        };
        if chosen.replace(next).is_some() {
            return Err("ConnectAndGo holds Website or Application, not both".into());
        }
    }
    Ok(chosen)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(pairs: Vec<(&str, Variant<'static>)>) -> HashMap<String, OwnedVariant> {
        pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), OwnedVariant::try_from(v).unwrap()))
            .collect()
    }

    #[test]
    fn default_profiles_survive_their_dictionaries() {
        for profile in default_profiles() {
            let shown = profile_dict(&profile);
            let back: HashMap<String, OwnedVariant> = shown
                .into_iter()
                .map(|(k, v)| (k.to_string(), OwnedVariant::try_from(v).unwrap()))
                .collect();
            let (id, mut read) = read_profile(&back).unwrap();
            assert_eq!(id.as_deref(), Some(profile.id.as_str()));
            read.id = profile.id.clone();
            assert_eq!(read, profile);
        }
    }

    #[test]
    fn target_rules() {
        let query = |pairs| server_query(&input(pairs));
        assert_eq!(query(vec![]).unwrap().location, Location::Fastest);
        let city = query(vec![
            (keys::COUNTRY, Variant::from("ch")),
            (keys::CITY, Variant::from("Zurich")),
        ])
        .unwrap();
        assert_eq!(
            city.location,
            Location::City("CH".parse().unwrap(), "Zurich".into())
        );
        let random = query(vec![
            (keys::RANDOM, Variant::from(true)),
            (keys::FEATURE, Variant::from("tor")),
        ])
        .unwrap();
        assert_eq!(random.location, Location::Random);
        assert_eq!(random.feature, Some(FeatureFilter::Tor));
        let not_random = query(vec![
            (keys::RANDOM, Variant::from(false)),
            (keys::COUNTRY, Variant::from("SE")),
        ])
        .unwrap();
        assert_eq!(
            not_random.location,
            Location::Country("SE".parse().unwrap())
        );
        assert_eq!(
            query(vec![(keys::SERVER, Variant::from("ch#1"))])
                .unwrap()
                .location,
            Location::Server("CH#1".into())
        );
        for refused in [
            vec![(keys::CITY, Variant::from("Zurich"))],
            vec![
                (keys::COUNTRY, Variant::from("CH")),
                (keys::CITY, Variant::from("")),
            ],
            vec![
                (keys::COUNTRY, Variant::from("CH")),
                (keys::SERVER, Variant::from("CH#1")),
            ],
            vec![
                (keys::RANDOM, Variant::from(true)),
                (keys::SERVER, Variant::from("CH#1")),
            ],
            vec![
                (keys::FEATURE, Variant::from("p2p")),
                (keys::SERVER, Variant::from("CH#1")),
            ],
            vec![(keys::RANDOM, Variant::from("yes"))],
            vec![(keys::PROTOCOL, Variant::from("smart"))],
        ] {
            let shown = format!("{refused:?}");
            assert!(query(refused).is_err(), "{shown}");
        }
    }
}
