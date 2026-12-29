//! Server selection.

use std::str::FromStr;

use rand::{Rng, RngExt};

pub use crate::servers::is_available;
use crate::servers::{CountryCode, Features, LogicalServer, PhysicalServer, ServerList};
use crate::settings::ExcludedLocation;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectTarget {
    Fastest,
    Country(CountryCode),
    Server(String),
}

#[derive(Debug, thiserror::Error)]
#[error(
    "invalid connection target {0:?}: expected nothing, a country code (CH) or a server name (CH#1)"
)]
pub struct TargetParseError(pub String);

impl FromStr for ConnectTarget {
    type Err = TargetParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Ok(ConnectTarget::Fastest);
        }
        let err = || TargetParseError(s.to_owned());
        if let Some((prefix, number)) = s.split_once('#') {
            let valid = !prefix.is_empty()
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit());
            return if valid {
                Ok(ConnectTarget::Server(s.to_ascii_uppercase()))
            } else {
                Err(err())
            };
        }
        s.parse().map(ConnectTarget::Country).map_err(|_| err())
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SelectError {
    #[error("no server available")]
    NoServer,
    #[error("unknown server {0}")]
    UnknownServer(String),
    #[error("server {name} is unavailable: {reason}")]
    Unavailable { name: String, reason: &'static str },
    #[error("the free plan only connects to the fastest server")]
    FreePlanFastestOnly,
    #[error("{name} is in an excluded location")]
    Excluded { name: String },
    #[error("all servers are excluded")]
    AllExcluded,
}

fn chosen_by_name_only(s: &LogicalServer) -> bool {
    s.features.contains(Features::SECURE_CORE) || s.features.contains(Features::TOR)
}

/// Lowest score first, then name.
fn best<'a>(candidates: impl Iterator<Item = &'a LogicalServer>) -> Option<&'a LogicalServer> {
    candidates.min_by(|a, b| {
        a.score
            .total_cmp(&b.score)
            .then_with(|| a.name.cmp(&b.name))
    })
}

pub fn select<'a>(
    list: &'a ServerList,
    target: &ConnectTarget,
    max_tier: u8,
) -> Result<&'a LogicalServer, SelectError> {
    let usable = |s: &&LogicalServer| is_available(s, max_tier) && !chosen_by_name_only(s);
    match target {
        ConnectTarget::Fastest => best(list.servers.iter().filter(usable)),
        ConnectTarget::Country(_) | ConnectTarget::Server(_) if max_tier == 0 => {
            return Err(SelectError::FreePlanFastestOnly);
        }
        ConnectTarget::Country(code) => best(
            list.servers
                .iter()
                .filter(usable)
                .filter(|s| s.exit_country == *code),
        ),
        ConnectTarget::Server(name) => {
            let server = list
                .servers
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(name))
                .ok_or_else(|| SelectError::UnknownServer(name.clone()))?;
            if !server.is_enabled() {
                return Err(SelectError::Unavailable {
                    name: name.clone(),
                    reason: "under maintenance",
                });
            }
            if server.tier > max_tier {
                return Err(SelectError::Unavailable {
                    name: name.clone(),
                    reason: "not included in your plan",
                });
            }
            Some(server)
        }
    }
    .ok_or(SelectError::NoServer)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Location {
    Fastest,
    Country(CountryCode),
    City(CountryCode, Box<str>),
    Server(String),
    Random,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeatureFilter {
    SecureCore,
    P2p,
    Tor,
}

impl FeatureFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            FeatureFilter::SecureCore => "secure-core",
            FeatureFilter::P2p => "p2p",
            FeatureFilter::Tor => "tor",
        }
    }

    fn bit(self) -> Features {
        match self {
            FeatureFilter::SecureCore => Features::SECURE_CORE,
            FeatureFilter::P2p => Features::P2P,
            FeatureFilter::Tor => Features::TOR,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid feature {0:?}: expected secure-core, p2p or tor")]
pub struct FeatureFilterParseError(pub String);

impl FromStr for FeatureFilter {
    type Err = FeatureFilterParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "secure-core" => Ok(FeatureFilter::SecureCore),
            "p2p" => Ok(FeatureFilter::P2p),
            "tor" => Ok(FeatureFilter::Tor),
            _ => Err(FeatureFilterParseError(s.to_owned())),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerQuery {
    pub location: Location,
    pub feature: Option<FeatureFilter>,
    /// With a `Country` or `City` location: only servers of this state,
    /// compared without regard to ASCII case.
    pub state: Option<Box<str>>,
}

impl From<ConnectTarget> for ServerQuery {
    fn from(target: ConnectTarget) -> Self {
        let location = match target {
            ConnectTarget::Fastest => Location::Fastest,
            ConnectTarget::Country(code) => Location::Country(code),
            ConnectTarget::Server(name) => Location::Server(name),
        };
        ServerQuery {
            location,
            feature: None,
            state: None,
        }
    }
}

fn has_keyed_physical(s: &LogicalServer) -> bool {
    s.servers
        .iter()
        .any(|p| p.enabled && p.x25519_public_key.is_some())
}

fn is_excluded(s: &LogicalServer, excluded: &[ExcludedLocation]) -> bool {
    excluded.iter().any(|e| {
        e.country == s.exit_country
            && e.city.as_deref().is_none_or(|city| {
                s.city
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(city))
            })
    })
}

fn in_location(s: &LogicalServer, location: &Location) -> bool {
    match location {
        Location::Fastest | Location::Random | Location::Server(_) => true,
        Location::Country(code) => s.exit_country == *code,
        Location::City(code, city) => {
            s.exit_country == *code
                && s.city
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(city))
        }
    }
}

fn matches_feature(s: &LogicalServer, feature: Option<FeatureFilter>) -> bool {
    match feature {
        None | Some(FeatureFilter::P2p) if chosen_by_name_only(s) => false,
        None => true,
        Some(f) => s.features.contains(f.bit()),
    }
}

/// Extended choice: feature filter, excluded locations, random
/// pick and a server to avoid. Candidates are available servers with an
/// enabled physical server that carries a WireGuard key.
pub fn select_query<'a, R: Rng + ?Sized>(
    list: &'a ServerList,
    query: &ServerQuery,
    max_tier: u8,
    excluded: &[ExcludedLocation],
    avoid: Option<&str>,
    rng: &mut R,
) -> Result<&'a LogicalServer, SelectError> {
    if max_tier == 0 && !matches!(query.location, Location::Fastest | Location::Random) {
        return Err(SelectError::FreePlanFastestOnly);
    }
    if let Location::Server(name) = &query.location {
        let server = list
            .servers
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| SelectError::UnknownServer(name.clone()))?;
        if is_excluded(server, excluded) {
            return Err(SelectError::Excluded { name: name.clone() });
        }
        let reason = if !server.is_enabled() {
            Some("under maintenance")
        } else if server.tier > max_tier {
            Some("not included in your plan")
        } else if !has_keyed_physical(server) {
            Some("no usable physical server")
        } else {
            None
        };
        return match reason {
            Some(reason) => Err(SelectError::Unavailable {
                name: name.clone(),
                reason,
            }),
            None => Ok(server),
        };
    }
    let wholly_excluded = |country: CountryCode, city: Option<&str>| {
        excluded.iter().any(|e| {
            e.country == country
                && e.city
                    .as_deref()
                    .is_none_or(|ec| city.is_some_and(|c| c.eq_ignore_ascii_case(ec)))
        })
    };
    match &query.location {
        Location::Country(code) if wholly_excluded(*code, None) => {
            return Err(SelectError::Excluded {
                name: code.to_string(),
            });
        }
        Location::City(code, city) if wholly_excluded(*code, Some(city)) => {
            return Err(SelectError::Excluded {
                name: format!("{code}/{city}"),
            });
        }
        _ => {}
    }
    let in_state = |s: &LogicalServer| {
        query.state.as_deref().is_none_or(|wanted| {
            list.state(s)
                .is_some_and(|state| state.eq_ignore_ascii_case(wanted))
        })
    };
    let eligible = |s: &&LogicalServer| {
        is_available(s, max_tier)
            && has_keyed_physical(s)
            && matches_feature(s, query.feature)
            && in_location(s, &query.location)
            && in_state(s)
            && !avoid.is_some_and(|a| s.name.eq_ignore_ascii_case(a))
    };
    let allowed = |s: &&LogicalServer| eligible(s) && !is_excluded(s, excluded);
    let found = match query.location {
        Location::Random => {
            let count = list.servers.iter().filter(allowed).count();
            if count == 0 {
                None
            } else {
                list.servers
                    .iter()
                    .filter(allowed)
                    .nth(rng.random_range(0..count))
            }
        }
        _ => best(list.servers.iter().filter(allowed)),
    };
    match found {
        Some(server) => Ok(server),
        None if !excluded.is_empty() && list.servers.iter().any(|s| eligible(&s)) => {
            Err(SelectError::AllExcluded)
        }
        None => Err(SelectError::NoServer),
    }
}

/// One of the enabled physical servers that carry a WireGuard key.
pub fn pick_physical<'a, R: Rng + ?Sized>(
    server: &'a LogicalServer,
    rng: &mut R,
) -> Option<&'a PhysicalServer> {
    let usable = |p: &&PhysicalServer| p.enabled && p.x25519_public_key.is_some();
    let count = server.servers.iter().filter(usable).count();
    if count == 0 {
        return None;
    }
    server
        .servers
        .iter()
        .filter(usable)
        .nth(rng.random_range(0..count))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::settings::ExcludedLocation;

    fn list() -> ServerList {
        ServerList::from_api_json(include_bytes!("../tests/fixtures/logicals.json")).unwrap()
    }

    fn name(r: Result<&LogicalServer, SelectError>) -> String {
        r.map(|s| s.name.to_string())
            .unwrap_or_else(|e| format!("{e:?}"))
    }

    fn cc(s: &str) -> CountryCode {
        s.parse().unwrap()
    }

    #[test]
    fn fastest_takes_lowest_score_within_tier() {
        let l = list();
        // CH#3 is down, IS-CH#1 is Secure Core and IT#1 is Tor.
        assert_eq!(name(select(&l, &ConnectTarget::Fastest, 2)), "CH#2");
        // SE#1 (0.3) beats CH#2 (0.9) once the ceiling admits it.
        assert_eq!(name(select(&l, &ConnectTarget::Fastest, 3)), "SE#1");
    }

    #[test]
    fn secure_core_and_tor_only_when_named() {
        let l = list();
        let t = ConnectTarget::Server("IS-CH#1".into());
        assert_eq!(name(select(&l, &t, 2)), "IS-CH#1");
        let t = ConnectTarget::Server("IT#1".into());
        assert_eq!(name(select(&l, &t, 2)), "IT#1");
        // Neither is picked for a country.
        assert_eq!(
            name(select(&l, &ConnectTarget::Country(cc("IT")), 2)),
            "NoServer"
        );
    }

    #[test]
    fn country_filter_uses_exit_country() {
        let l = list();
        assert_eq!(
            name(select(&l, &ConnectTarget::Country(cc("CH")), 2)),
            "CH#2"
        );
        // IS-CH#1 enters in Iceland but is excluded; nothing exits in IS.
        assert_eq!(
            name(select(&l, &ConnectTarget::Country(cc("IS")), 2)),
            "NoServer"
        );
        assert_eq!(
            name(select(&l, &ConnectTarget::Country(cc("SE")), 3)),
            "SE#1"
        );
        assert_eq!(
            name(select(&l, &ConnectTarget::Country(cc("SE")), 2)),
            "NoServer"
        );
    }

    #[test]
    fn free_plan_gets_fastest_only() {
        let l = list();
        assert_eq!(name(select(&l, &ConnectTarget::Fastest, 0)), "CH#1");
        assert_eq!(
            select(&l, &ConnectTarget::Country(cc("CH")), 0),
            Err(SelectError::FreePlanFastestOnly)
        );
        assert_eq!(
            select(&l, &ConnectTarget::Server("CH#1".into()), 0),
            Err(SelectError::FreePlanFastestOnly)
        );
    }

    #[test]
    fn tier_above_plan_is_unavailable() {
        let l = list();
        assert_eq!(
            select(&l, &ConnectTarget::Server("SE#1".into()), 2),
            Err(SelectError::Unavailable {
                name: "SE#1".into(),
                reason: "not included in your plan"
            })
        );
        assert_eq!(
            select(&l, &ConnectTarget::Server("CH#3".into()), 2),
            Err(SelectError::Unavailable {
                name: "CH#3".into(),
                reason: "under maintenance"
            })
        );
    }

    #[test]
    fn unknown_server_and_empty_list() {
        let l = list();
        assert_eq!(
            select(&l, &ConnectTarget::Server("ZZ#9".into()), 2),
            Err(SelectError::UnknownServer("ZZ#9".into()))
        );
        let empty = ServerList::default();
        assert_eq!(
            select(&empty, &ConnectTarget::Fastest, 2),
            Err(SelectError::NoServer)
        );
        assert_eq!(
            select(&empty, &ConnectTarget::Server("CH#1".into()), 2),
            Err(SelectError::UnknownServer("CH#1".into()))
        );
    }

    #[test]
    fn ties_break_by_name() {
        let mut l = list();
        for s in &mut l.servers {
            s.score = 1.0;
        }
        assert_eq!(name(select(&l, &ConnectTarget::Fastest, 3)), "CH#1");
        l.servers.reverse();
        assert_eq!(name(select(&l, &ConnectTarget::Fastest, 3)), "CH#1");
    }

    #[test]
    fn pick_physical_takes_only_enabled_with_key() {
        let l = list();
        let ch2 = l.servers.iter().find(|s| &*s.name == "CH#2").unwrap();
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..50 {
            let p = pick_physical(ch2, &mut rng).unwrap();
            assert_eq!(p.entry_ip, Ipv4Addr::new(203, 0, 113, 2));
        }
        // Enabled but keyless entries are skipped too.
        let mut server = ch2.clone();
        server.servers[0].x25519_public_key = None;
        assert!(pick_physical(&server, &mut rng).is_none());
        let ch3 = l.servers.iter().find(|s| &*s.name == "CH#3").unwrap();
        assert!(pick_physical(ch3, &mut rng).is_none());

        // With two usable entries, both get picked.
        let mut two = ch2.clone();
        let mut extra = two.servers[0].clone();
        extra.entry_ip = Ipv4Addr::new(203, 0, 113, 99);
        two.servers.push(extra);
        let seen: std::collections::HashSet<_> = (0..100)
            .map(|_| pick_physical(&two, &mut rng).unwrap().entry_ip)
            .collect();
        assert_eq!(seen.len(), 2);
    }

    fn choice_list() -> ServerList {
        ServerList::from_api_json(include_bytes!("../tests/fixtures/logicals_choice.json")).unwrap()
    }

    fn q(location: Location, feature: Option<FeatureFilter>) -> ServerQuery {
        ServerQuery {
            location,
            feature,
            state: None,
        }
    }

    fn ex(items: &[&str]) -> Vec<ExcludedLocation> {
        items.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn run(
        l: &ServerList,
        query: &ServerQuery,
        tier: u8,
        excluded: &[&str],
    ) -> Result<String, SelectError> {
        let mut rng = StdRng::seed_from_u64(1);
        select_query(l, query, tier, &ex(excluded), None, &mut rng).map(|s| s.name.to_string())
    }

    #[test]
    fn fastest_skips_servers_without_keyed_physical() {
        let l = choice_list();
        assert_eq!(
            run(&l, &q(Location::Fastest, None), 2, &[]).unwrap(),
            "CH#2"
        );
    }

    #[test]
    fn feature_filters() {
        let l = choice_list();
        let f = |feat, ex: &[&str]| run(&l, &q(Location::Fastest, Some(feat)), 2, ex).unwrap();
        assert_eq!(f(FeatureFilter::SecureCore, &[]), "IS-CH#1");
        assert_eq!(f(FeatureFilter::Tor, &[]), "IT#1");
        assert_eq!(f(FeatureFilter::P2p, &[]), "CH#2");
        assert_eq!(f(FeatureFilter::P2p, &["CH"]), "NL-P2P#1");
        assert_eq!(
            "secure-core".parse::<FeatureFilter>().unwrap(),
            FeatureFilter::SecureCore
        );
        assert_eq!(FeatureFilter::Tor.as_str(), "tor");
    }

    #[test]
    fn excluded_country_and_city() {
        let l = choice_list();
        let fastest = q(Location::Fastest, None);
        assert_eq!(run(&l, &fastest, 2, &["CH"]).unwrap(), "NL-P2P#1");
        assert_eq!(run(&l, &fastest, 3, &["CH"]).unwrap(), "SE#1");
        assert_eq!(
            run(&l, &q(Location::Server("CH#2".into()), None), 2, &["CH"]),
            Err(SelectError::Excluded {
                name: "CH#2".into()
            })
        );
        assert_eq!(
            run(&l, &q(Location::Country(cc("CH")), None), 2, &["CH/Zurich"]).unwrap(),
            "CH#1"
        );
        assert_eq!(
            run(
                &l,
                &q(Location::City(cc("CH"), "zurich".into()), None),
                2,
                &[]
            )
            .unwrap(),
            "CH#2"
        );
        assert_eq!(
            run(&l, &q(Location::Country(cc("CH")), None), 2, &["CH"]),
            Err(SelectError::Excluded { name: "CH".into() })
        );
        let e = run(
            &l,
            &q(Location::City(cc("CH"), "zurich".into()), None),
            2,
            &["CH/Zurich"],
        )
        .unwrap_err();
        assert_eq!(
            e,
            SelectError::Excluded {
                name: "CH/zurich".into()
            }
        );
        assert!(e.to_string().contains("excluded"));
        // Only part of the country is excluded: the rest is still chosen.
        assert_eq!(
            run(
                &l,
                &q(Location::City(cc("CH"), "Bern".into()), None),
                2,
                &["CH/Zurich"]
            )
            .unwrap(),
            "CH#1"
        );
        // Every eligible server of the country is excluded city by city.
        assert_eq!(
            run(
                &l,
                &q(Location::Country(cc("CH")), None),
                2,
                &["CH/Zurich", "CH/Bern"]
            ),
            Err(SelectError::AllExcluded)
        );
    }

    #[test]
    fn all_excluded() {
        let l = choice_list();
        let all = ["CH", "NL", "SE", "IT", "IS"];
        assert_eq!(
            run(&l, &q(Location::Fastest, None), 3, &all),
            Err(SelectError::AllExcluded)
        );
        assert_eq!(
            run(&l, &q(Location::Random, None), 3, &all),
            Err(SelectError::AllExcluded)
        );
        assert_eq!(
            run(&l, &q(Location::Country(cc("IT")), None), 3, &[]),
            Err(SelectError::NoServer)
        );
    }

    #[test]
    fn random_is_uniform_and_avoids() {
        let l = choice_list();
        let query = q(Location::Random, None);
        let mut rng = StdRng::seed_from_u64(42);
        let mut counts = std::collections::HashMap::new();
        for _ in 0..3000 {
            let s = select_query(&l, &query, 2, &[], Some("NL-FREE#1"), &mut rng).unwrap();
            *counts.entry(s.name.to_string()).or_insert(0u32) += 1;
        }
        assert_eq!(counts.len(), 3, "{counts:?}");
        for (n, c) in &counts {
            assert!((900..=1100).contains(c), "{n}: {c}");
        }
        for _ in 0..500 {
            let s = select_query(&l, &query, 2, &[], Some("CH#2"), &mut rng).unwrap();
            assert_ne!(&*s.name, "CH#2");
        }
    }

    #[test]
    fn free_plan_rules_kept() {
        let l = choice_list();
        assert_eq!(
            run(&l, &q(Location::Random, None), 0, &[]).unwrap(),
            "NL-FREE#1"
        );
        assert_eq!(
            run(&l, &q(Location::Country(cc("CH")), None), 0, &[]),
            Err(SelectError::FreePlanFastestOnly)
        );
        assert_eq!(
            run(&l, &q(Location::Server("CH#1".into()), None), 0, &[]),
            Err(SelectError::FreePlanFastestOnly)
        );
    }

    #[test]
    fn explicit_server_rules() {
        let l = choice_list();
        let s = |n: &str, t| run(&l, &q(Location::Server(n.into()), None), t, &[]);
        assert_eq!(s("is-ch#1", 2).unwrap(), "IS-CH#1");
        assert_eq!(s("ZZ#9", 2), Err(SelectError::UnknownServer("ZZ#9".into())));
        assert!(matches!(s("CH#3", 2), Err(SelectError::Unavailable { .. })));
        assert!(matches!(s("CH#4", 2), Err(SelectError::Unavailable { .. })));
        assert!(matches!(s("SE#1", 2), Err(SelectError::Unavailable { .. })));
    }

    #[test]
    fn select_by_state() {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let server = |id: &str, name: &str, city: &str, state: &str, score: f64| {
            format!(
                r#"{{"ID":"{id}","Name":"{name}","EntryCountry":"US","ExitCountry":"US","City":"{city}","State":"{state}","Tier":2,"Score":{score},"Status":1,"Servers":[{{"EntryIP":"198.51.100.1","X25519PublicKey":"{key}","Status":1}}]}}"#
            )
        };
        let body = format!(
            r#"{{"LogicalServers":[{},{},{}]}}"#,
            server("a", "US-NY#1", "New York", "New York", 3.0),
            server("b", "US-NY#2", "Albany", "New York", 2.0),
            server("c", "US-CA#1", "Los Angeles", "California", 1.0),
        );
        let l = ServerList::from_api_json(body.as_bytes()).unwrap();
        let pick = |location: Location, state: Option<&str>| {
            let query = ServerQuery {
                location,
                feature: None,
                state: state.map(Into::into),
            };
            run(&l, &query, 2, &[])
        };
        let us = || Location::Country(cc("US"));
        let city = |name: &str| Location::City(cc("US"), name.into());
        assert_eq!(pick(us(), None).unwrap(), "US-CA#1");
        assert_eq!(pick(us(), Some("New York")).unwrap(), "US-NY#2");
        assert_eq!(pick(us(), Some("new york")).unwrap(), "US-NY#2");
        assert_eq!(pick(city("New York"), Some("New York")).unwrap(), "US-NY#1");
        assert_eq!(
            pick(city("Los Angeles"), Some("New York")),
            Err(SelectError::NoServer)
        );
        assert_eq!(pick(us(), Some("Texas")), Err(SelectError::NoServer));
    }

    #[test]
    fn query_from_target() {
        assert_eq!(
            ServerQuery::from(ConnectTarget::Fastest),
            q(Location::Fastest, None)
        );
        assert_eq!(
            ServerQuery::from(ConnectTarget::Country(cc("CH"))),
            q(Location::Country(cc("CH")), None)
        );
        assert_eq!(
            ServerQuery::from(ConnectTarget::Server("CH#1".into())),
            q(Location::Server("CH#1".into()), None)
        );
    }

    #[test]
    fn target_parsing() {
        let p = |s: &str| s.parse::<ConnectTarget>();
        assert_eq!(p("").unwrap(), ConnectTarget::Fastest);
        assert_eq!(p("ch").unwrap(), ConnectTarget::Country(cc("CH")));
        assert_eq!(p("ch#1").unwrap(), ConnectTarget::Server("CH#1".into()));
        assert_eq!(
            p("is-ch#1").unwrap(),
            ConnectTarget::Server("IS-CH#1".into())
        );
        for bad in ["C", "CHE", "#", "c h"] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }
}
