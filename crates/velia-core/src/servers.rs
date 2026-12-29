//! Server model parsed from `/vpn/v1/logicals` and `/vpn/v1/loads`.
//!
//! Field names follow `proton/vpn/session/servers/types.py` and `logicals.py`
//! of ProtonVPN/python-proton-vpn-api-core (commit 147ef7a2, GPL-3.0). The
//! JSON is deserialized straight into the compact model, never through
//! `serde_json::Value`.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde::de::{DeserializeOwned, Deserializer, SeqAccess, Visitor};
use serde_json::value::RawValue;

pub const TIER_FREE: u8 = 0;
pub const TIER_PLUS: u8 = 2;
pub const TIER_PM: u8 = 3;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(pub String);

impl From<serde_json::Error> for ParseError {
    fn from(e: serde_json::Error) -> Self {
        ParseError(e.to_string())
    }
}

/// Server feature bits as sent by the API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features(pub u32);

impl Features {
    pub const SECURE_CORE: Features = Features(1);
    pub const TOR: Features = Features(2);
    pub const P2P: Features = Features(4);
    pub const STREAMING: Features = Features(8);
    pub const IPV6: Features = Features(16);

    pub fn contains(self, other: Features) -> bool {
        self.0 & other.0 == other.0
    }
}

/// Two ASCII letters, uppercase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CountryCode([u8; 2]);

impl CountryCode {
    pub fn as_str(&self) -> &str {
        // Invariant: both bytes are ASCII letters.
        std::str::from_utf8(&self.0).unwrap_or("??")
    }
}

#[derive(Debug, thiserror::Error)]
#[error("invalid country code: expected two ASCII letters")]
pub struct CountryCodeError;

impl FromStr for CountryCode {
    type Err = CountryCodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.as_bytes() {
            [a, b] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => Ok(CountryCode([
                a.to_ascii_uppercase(),
                b.to_ascii_uppercase(),
            ])),
            _ => Err(CountryCodeError),
        }
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalServer {
    pub entry_ip: Ipv4Addr,
    /// The address the traffic leaves from (`ExitIP`); the entry address
    /// when the API leaves it out or sends one that is not IPv4.
    pub exit_ip: Ipv4Addr,
    pub domain: Box<str>,
    pub label: Box<str>,
    pub x25519_public_key: Option<[u8; 32]>,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LogicalServer {
    pub id: Box<str>,
    pub name: Box<str>,
    pub entry_country: CountryCode,
    pub exit_country: CountryCode,
    pub city: Option<Box<str>>,
    /// The state of the city (`State`, read with `WithState=true`), by
    /// [`ServerList::state`]. Each state's name is kept once in the list,
    /// so that the field costs a server no room.
    pub state: Option<StateId>,
    pub tier: u8,
    pub features: Features,
    pub load: u8,
    pub score: f64,
    pub status: u8,
    pub servers: Vec<PhysicalServer>,
    /// `Location.Lat` and `Location.Long` in degrees, when both are there
    /// and finite.
    pub location: Option<(f64, f64)>,
}

impl LogicalServer {
    /// `status == 1` and at least one enabled physical server.
    pub fn is_enabled(&self) -> bool {
        self.status == 1 && self.servers.iter().any(|s| s.enabled)
    }
}

/// Enabled and within the plan's tier ceiling.
pub fn is_available(server: &LogicalServer, max_tier: u8) -> bool {
    server.is_enabled() && server.tier <= max_tier
}

#[derive(Clone, Debug, PartialEq)]
pub struct CountrySummary {
    pub code: CountryCode,
    pub servers: u32,
    pub available: u32,
    /// The OR of the feature bits of every server that exits in the
    /// country, Secure Core and Tor included.
    pub features: Features,
    /// The mean of the locations of the country's servers that have one.
    pub location: Option<(f64, f64)>,
}

/// What [`ServerList::countries`] adds up for one country.
#[derive(Default)]
struct Tally {
    servers: u32,
    available: u32,
    features: u32,
    latitude: f64,
    longitude: f64,
    located: u32,
}

/// Names compared with runs of digits as numbers: `CH#2` before `CH#10`,
/// the order of `ListServers`.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        match (a.first(), b.first()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let (digits_a, rest_a) = split_digits(a);
                let (digits_b, rest_b) = split_digits(b);
                let (trimmed_a, trimmed_b) = (trim_zeros(digits_a), trim_zeros(digits_b));
                let order = trimmed_a
                    .len()
                    .cmp(&trimmed_b.len())
                    .then_with(|| trimmed_a.cmp(trimmed_b));
                if order != Ordering::Equal {
                    return order;
                }
                (a, b) = (rest_a, rest_b);
            }
            (Some(x), Some(y)) => {
                if x != y {
                    return x.cmp(y);
                }
                (a, b) = (&a[1..], &b[1..]);
            }
        }
    }
}

fn split_digits(bytes: &[u8]) -> (&[u8], &[u8]) {
    let end = bytes
        .iter()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(bytes.len());
    bytes.split_at(end)
}

fn trim_zeros(digits: &[u8]) -> &[u8] {
    let start = digits
        .iter()
        .position(|b| *b != b'0')
        .unwrap_or(digits.len());
    &digits[start..]
}

#[derive(Clone, Debug, PartialEq)]
pub struct LoadUpdate {
    pub id: Box<str>,
    pub load: u8,
    pub score: f64,
    pub status: u8,
}

#[derive(Clone, Debug, Default)]
pub struct ServerList {
    pub servers: Vec<LogicalServer>,
    /// The names of the states, each once: [`StateId`] counts from 1.
    states: Vec<Box<str>>,
}

/// The state of a [`LogicalServer`] in its [`ServerList`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateId(NonZeroU16);

thread_local! {
    /// The states met by the parse of a list in progress on this thread:
    /// each server's state goes in as it is read, once per name.
    static STATES: RefCell<Vec<Box<str>>> = const { RefCell::new(Vec::new()) };
}

/// The id of `name` among the states of the list being parsed; `None` for an
/// empty name, or past 65535 names.
fn intern_state(name: Box<str>) -> Option<StateId> {
    if name.is_empty() {
        return None;
    }
    STATES.with_borrow_mut(|states| {
        let index = match states.iter().position(|known| *known == name) {
            Some(index) => index,
            None => {
                states.push(name);
                states.len() - 1
            }
        };
        u16::try_from(index + 1)
            .ok()
            .and_then(NonZeroU16::new)
            .map(StateId)
    })
}

fn default_score() -> f64 {
    f64::INFINITY
}

fn saturate_u8(v: u32) -> u8 {
    u8::try_from(v).unwrap_or(u8::MAX)
}

/// What an element of a [`Lenient`] array becomes once read: `None` drops it.
trait FromRaw: Sized {
    type Raw: DeserializeOwned;

    fn from_raw(raw: Self::Raw) -> Option<Self>;
}

/// A JSON array whose elements are deserialized one by one: an element that
/// fails (wrong type, null, out of range) or that [`FromRaw`] drops is
/// skipped and the rest are kept. A value that is not an array is still an
/// error. Each element becomes its model as soon as it is read, and the
/// vector keeps no spare capacity: a parsed list holds only its data.
struct Lenient<T>(Vec<T>);

impl<T> Default for Lenient<T> {
    fn default() -> Self {
        Lenient(Vec::new())
    }
}

impl<'de, T: FromRaw> Deserialize<'de> for Lenient<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeqVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: FromRaw> Visitor<'de> for SeqVisitor<T> {
            type Value = Lenient<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an array")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(raw) = seq.next_element::<&'de RawValue>()? {
                    let item = serde_json::from_str(raw.get()).ok().and_then(T::from_raw);
                    if let Some(item) = item {
                        items.push(item);
                    }
                }
                items.shrink_to_fit();
                Ok(Lenient(items))
            }
        }

        deserializer.deserialize_seq(SeqVisitor(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
struct RawList {
    #[serde(rename = "LogicalServers")]
    logical_servers: Lenient<LogicalServer>,
}

#[derive(Deserialize)]
struct RawLogical {
    #[serde(rename = "ID")]
    id: Box<str>,
    #[serde(rename = "Name")]
    name: Box<str>,
    #[serde(rename = "EntryCountry")]
    entry_country: Box<str>,
    #[serde(rename = "ExitCountry")]
    exit_country: Box<str>,
    #[serde(rename = "City", default)]
    city: Option<Box<str>>,
    #[serde(rename = "State", default)]
    state: Option<Box<str>>,
    #[serde(rename = "Tier", default)]
    tier: u8,
    #[serde(rename = "Features", default)]
    features: u32,
    #[serde(rename = "Load", default)]
    load: u32,
    #[serde(rename = "Score", default = "default_score")]
    score: f64,
    #[serde(rename = "Status", default)]
    status: u8,
    #[serde(rename = "Servers", default)]
    servers: Lenient<PhysicalServer>,
    #[serde(rename = "Location", default)]
    location: Option<Box<RawValue>>,
}

/// `Location` of a logical server. Read on its own, so that a malformed one
/// leaves the location unknown instead of dropping the server.
#[derive(Deserialize)]
struct RawLocation {
    #[serde(rename = "Lat")]
    lat: f64,
    #[serde(rename = "Long")]
    long: f64,
}

/// Latitude and longitude of `raw`, when both are numbers in range.
fn location_of(raw: Option<&RawValue>) -> Option<(f64, f64)> {
    let location: RawLocation = serde_json::from_str(raw?.get()).ok()?;
    let valid = location.lat.is_finite()
        && location.long.is_finite()
        && (-90.0..=90.0).contains(&location.lat)
        && (-180.0..=180.0).contains(&location.long);
    valid.then_some((location.lat, location.long))
}

#[derive(Deserialize)]
struct RawPhysical {
    #[serde(rename = "EntryIP")]
    entry_ip: Box<str>,
    #[serde(rename = "ExitIP", default)]
    exit_ip: Option<Box<str>>,
    #[serde(rename = "Domain", default)]
    domain: Box<str>,
    #[serde(rename = "Label", default)]
    label: Box<str>,
    #[serde(rename = "X25519PublicKey", default)]
    x25519_public_key: Option<Box<str>>,
    #[serde(rename = "Status", default)]
    status: u8,
}

impl RawPhysical {
    /// `None` drops the entry: unparsable address or a key that is not 32 bytes.
    fn into_model(self) -> Option<PhysicalServer> {
        let entry_ip = self.entry_ip.parse().ok()?;
        let exit_ip = self
            .exit_ip
            .and_then(|ip| ip.parse().ok())
            .unwrap_or(entry_ip);
        let x25519_public_key = match self.x25519_public_key.as_deref() {
            None | Some("") => None,
            Some(b64) => Some(STANDARD.decode(b64).ok()?.try_into().ok()?),
        };
        Some(PhysicalServer {
            entry_ip,
            exit_ip,
            domain: self.domain,
            label: self.label,
            x25519_public_key,
            enabled: self.status == 1,
        })
    }
}

impl RawLogical {
    /// `None` drops a server whose country codes are not two ASCII letters.
    fn into_model(self) -> Option<LogicalServer> {
        Some(LogicalServer {
            id: self.id,
            name: self.name,
            entry_country: self.entry_country.parse().ok()?,
            exit_country: self.exit_country.parse().ok()?,
            city: self.city.filter(|c| !c.is_empty()),
            state: self.state.and_then(intern_state),
            tier: self.tier,
            features: Features(self.features),
            load: saturate_u8(self.load),
            score: self.score,
            status: self.status,
            servers: self.servers.0,
            location: location_of(self.location.as_deref()),
        })
    }
}

impl FromRaw for PhysicalServer {
    type Raw = RawPhysical;

    fn from_raw(raw: RawPhysical) -> Option<Self> {
        raw.into_model()
    }
}

impl FromRaw for LogicalServer {
    type Raw = RawLogical;

    fn from_raw(raw: RawLogical) -> Option<Self> {
        raw.into_model()
    }
}

#[derive(Deserialize)]
struct RawLoads {
    #[serde(rename = "LogicalServers")]
    logical_servers: Lenient<RawLoad>,
}

#[derive(Deserialize)]
struct RawLoad {
    #[serde(rename = "ID")]
    id: Box<str>,
    #[serde(rename = "Load", default)]
    load: u32,
    #[serde(rename = "Score", default = "default_score")]
    score: f64,
    #[serde(rename = "Status", default)]
    status: u8,
}

impl FromRaw for RawLoad {
    type Raw = Self;

    fn from_raw(raw: Self) -> Option<Self> {
        Some(raw)
    }
}

/// Parses a `/vpn/v1/loads` body.
pub fn parse_loads(body: &[u8]) -> Result<Vec<LoadUpdate>, ParseError> {
    let raw: RawLoads = serde_json::from_slice(body)?;
    Ok(raw
        .logical_servers
        .0
        .into_iter()
        .map(|l| LoadUpdate {
            id: l.id,
            load: saturate_u8(l.load),
            score: l.score,
            status: l.status,
        })
        .collect())
}

impl ServerList {
    /// Parses a `/vpn/v1/logicals` body. Malformed physical entries and
    /// logical servers with invalid country codes are dropped; a missing
    /// `LogicalServers` array is an error.
    pub fn from_api_json(body: &[u8]) -> Result<ServerList, ParseError> {
        STATES.with_borrow_mut(Vec::clear);
        let raw: Result<RawList, _> = serde_json::from_slice(body);
        let mut states = STATES.take();
        let raw = raw?;
        states.shrink_to_fit();
        Ok(ServerList {
            servers: raw.logical_servers.0,
            states,
        })
    }

    /// The name of the state of `server`, a server of this list.
    pub fn state(&self, server: &LogicalServer) -> Option<&str> {
        let id = server.state?;
        self.states
            .get(usize::from(id.0.get()) - 1)
            .map(|name| &**name)
    }

    /// Updates load, score and status of the servers named in `loads`;
    /// whether any of them changed.
    pub fn apply_loads(&mut self, loads: &[LoadUpdate]) -> bool {
        let by_id: HashMap<&str, &LoadUpdate> = loads.iter().map(|l| (&*l.id, l)).collect();
        let mut changed = false;
        for server in &mut self.servers {
            if let Some(update) = by_id.get(&*server.id) {
                // `to_bits`: a NaN score stays the same score.
                changed |= server.load != update.load
                    || server.score.to_bits() != update.score.to_bits()
                    || server.status != update.status;
                server.load = update.load;
                server.score = update.score;
                server.status = update.status;
            }
        }
        changed
    }

    /// The servers whose name or city holds `text`, without regard to case
    /// (`str::to_lowercase` on both sides), in `country` if given: by
    /// country code, then by name with runs of digits compared as numbers
    /// ([`natural_cmp`]), at most `limit`.
    pub fn query(
        &self,
        text: &str,
        country: Option<CountryCode>,
        limit: usize,
    ) -> Vec<&LogicalServer> {
        self.query_named(text, country, limit, &CityNames::default())
    }

    /// [`ServerList::query`] that also finds the servers whose state, or the
    /// name of whose city in `names`, holds `text`.
    pub fn query_named(
        &self,
        text: &str,
        country: Option<CountryCode>,
        limit: usize,
        names: &CityNames,
    ) -> Vec<&LogicalServer> {
        let text = text.to_lowercase();
        let holds = |field: &str| field.to_lowercase().contains(&text);
        let mut found: Vec<&LogicalServer> = self
            .servers
            .iter()
            .filter(|server| country.is_none_or(|code| server.exit_country == code))
            .filter(|server| {
                holds(&server.name)
                    || server.city.as_deref().is_some_and(|city| {
                        holds(city) || names.get(server.exit_country, city).is_some_and(holds)
                    })
                    || self.state(server).is_some_and(holds)
            })
            .collect();
        found.sort_by(|a, b| {
            a.exit_country
                .cmp(&b.exit_country)
                .then_with(|| natural_cmp(&a.name, &b.name))
        });
        found.truncate(limit);
        found
    }

    /// One entry per exit country, sorted by code. Secure Core and Tor
    /// servers are not counted: they are chosen by name, not by country.
    /// `servers` counts every other logical server of the country, `available`
    /// those usable with `max_tier`.
    ///
    /// `features` and `location` take every server that exits in the
    /// country, Secure Core and Tor included; a country with only such
    /// servers is still not listed.
    pub fn countries(&self, max_tier: u8) -> Vec<CountrySummary> {
        let mut map: BTreeMap<CountryCode, Tally> = BTreeMap::new();
        for s in &self.servers {
            let entry = map.entry(s.exit_country).or_default();
            entry.features |= s.features.0;
            if let Some((latitude, longitude)) = s.location {
                entry.latitude += latitude;
                entry.longitude += longitude;
                entry.located += 1;
            }
            if s.features.contains(Features::SECURE_CORE) || s.features.contains(Features::TOR) {
                continue;
            }
            entry.servers += 1;
            entry.available += u32::from(is_available(s, max_tier));
        }
        map.into_iter()
            .filter(|(_, tally)| tally.servers > 0)
            .map(|(code, tally)| CountrySummary {
                code,
                servers: tally.servers,
                available: tally.available,
                features: Features(tally.features),
                location: (tally.located > 0).then(|| {
                    let count = f64::from(tally.located);
                    (tally.latitude / count, tally.longitude / count)
                }),
            })
            .collect()
    }
}

/// The names of the cities in one language, from `GET
/// /vpn/v1/cities/names` (win-app `LocalizedLocationsResponse`): only the
/// names that differ from the API's, so that a language close to English
/// costs little.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CityNames(BTreeMap<CountryCode, BTreeMap<Box<str>, Box<str>>>);

/// `Cities` of the reply: by country, the API's name and the local one. A
/// country without names comes as `[]`, a name without translation as
/// `null`; anything else that is not a string is skipped.
#[derive(Deserialize)]
struct RawCityNames {
    #[serde(rename = "Cities", default)]
    cities: HashMap<String, serde_json::Value>,
}

impl CityNames {
    /// Reads the reply of `GET /vpn/v1/cities/names`, or the cache that
    /// [`CityNames::to_json`] wrote.
    pub fn from_api_json(body: &[u8]) -> Result<CityNames, ParseError> {
        let raw: RawCityNames = serde_json::from_slice(body)?;
        let mut names = BTreeMap::new();
        for (country, cities) in raw.cities {
            let (Ok(code), Some(cities)) = (country.parse::<CountryCode>(), cities.as_object())
            else {
                continue;
            };
            let local: BTreeMap<Box<str>, Box<str>> = cities
                .iter()
                .filter_map(|(city, name)| {
                    let name = name.as_str()?;
                    (!name.is_empty() && name != city).then(|| (city.as_str().into(), name.into()))
                })
                .collect();
            if !local.is_empty() {
                names.insert(code, local);
            }
        }
        Ok(CityNames(names))
    }

    /// The names in the form of the API's reply, for the cache.
    pub fn to_json(&self) -> Vec<u8> {
        let cities: serde_json::Map<String, serde_json::Value> = self
            .0
            .iter()
            .map(|(code, cities)| {
                let cities = cities
                    .iter()
                    .map(|(city, name)| (city.to_string(), serde_json::Value::from(&**name)))
                    .collect();
                (code.to_string(), serde_json::Value::Object(cities))
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({ "Cities": cities }))
            .expect("a map of strings is JSON")
    }

    /// The local name of `city` of `country`, when it is known and differs
    /// from `city`. `city` is the API's name, compared as it is.
    pub fn get(&self, country: CountryCode, city: &str) -> Option<&str> {
        self.0.get(&country)?.get(city).map(|name| &**name)
    }

    /// How many names are known.
    pub fn len(&self) -> usize {
        self.0.values().map(BTreeMap::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/logicals.json");

    /// `size_of::<LogicalServer>()` of an older version, before `state`: about 15 000
    /// servers make each byte count 15 kB of the daemon's memory.
    const LOGICAL_SERVER_SIZE: usize = 120;

    #[test]
    fn wrongly_typed_entries_are_skipped() {
        let key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let phys = |ip: &str| {
            format!(
                r#"{{"EntryIP":{ip},"Domain":"d","Label":"","X25519PublicKey":"{key}","Status":1}}"#
            )
        };
        let logical = |id: &str, extra: &str, servers: &str| {
            format!(
                r#"{{"ID":"{id}","Name":"{id}","EntryCountry":"CH","ExitCountry":"CH","Status":1,{extra}"Servers":{servers}}}"#
            )
        };
        let good = phys(r#""198.51.100.1""#);
        let body = format!(
            r#"{{"Code":1000,"LogicalServers":[{},{},{},{},{},{}]}}"#,
            logical("ok1", "", &format!("[{good}]")),
            logical("badscore", r#""Score":null,"#, &format!("[{good}]")),
            logical("badtier", r#""Tier":300,"#, &format!("[{good}]")),
            logical("badload", r#""Load":-1,"#, &format!("[{good}]")),
            logical("badservers", "", r#""x""#),
            logical("badip", "", &format!("[{},{good}]", phys("null"))),
        );
        let l = ServerList::from_api_json(body.as_bytes()).unwrap();
        let ids: Vec<_> = l.servers.iter().map(|s| &*s.id).collect();
        assert_eq!(ids, ["ok1", "badip"]);
        assert_eq!(l.servers[1].servers.len(), 1);
        assert_eq!(
            l.servers[1].servers[0].entry_ip,
            Ipv4Addr::new(198, 51, 100, 1)
        );
        // Top-level structure errors stay errors.
        assert!(ServerList::from_api_json(b"not json").is_err());
        assert!(ServerList::from_api_json(br#"{"LogicalServers":{}}"#).is_err());
    }

    #[test]
    fn wrongly_typed_load_entries_are_skipped() {
        let body = br#"{"Code":1000,"LogicalServers":[
            {"ID":"a","Load":1,"Score":0.5,"Status":1},
            {"ID":"b","Load":1,"Score":null,"Status":1},
            {"ID":"c","Load":-4,"Score":1.0,"Status":1},
            {"ID":null,"Load":1,"Score":1.0,"Status":1},
            {"ID":"d","Load":300,"Score":2.0,"Status":1}]}"#;
        let loads = parse_loads(body).unwrap();
        let ids: Vec<_> = loads.iter().map(|l| &*l.id).collect();
        assert_eq!(ids, ["a", "d"]);
        assert_eq!(loads[1].load, 255);
        assert!(parse_loads(br#"{"LogicalServers":5}"#).is_err());
        assert!(parse_loads(b"[").is_err());
    }

    /// `query` on 13 000 servers takes at most 100 ms (release only).
    #[test]
    #[ignore = "release only"]
    fn query_speed() {
        use std::fmt::Write;
        let mut body = String::from(r#"{"Code":1000,"LogicalServers":["#);
        for i in 0..13_000 {
            if i > 0 {
                body.push(',');
            }
            write!(
                body,
                r#"{{"ID":"id-{i}","Name":"CH#{i}","EntryCountry":"CH","ExitCountry":"CH","City":"Basel","Tier":2,"Features":4,"Load":{},"Score":{}.5,"Status":1,"Servers":[{{"ID":"p{i}","EntryIP":"203.0.{}.{}","Domain":"node-{i}.example.net","Label":"","X25519PublicKey":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","Status":1}}]}}"#,
                i % 100,
                i % 7,
                (i / 256) % 256,
                i % 256
            )
            .unwrap();
        }
        body.push_str("]}");
        let l = ServerList::from_api_json(body.as_bytes()).unwrap();
        assert_eq!(l.servers.len(), 13_000);
        let start = std::time::Instant::now();
        let found = l.query("a", None, 200);
        let elapsed = start.elapsed();
        println!("query on 13000 servers: {elapsed:?}, {} found", found.len());
        assert_eq!(found.len(), 200);
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "{elapsed:?}"
        );
    }

    fn list() -> ServerList {
        ServerList::from_api_json(FIXTURE).unwrap()
    }

    fn by_name<'a>(l: &'a ServerList, n: &str) -> &'a LogicalServer {
        l.servers.iter().find(|s| &*s.name == n).unwrap()
    }

    #[test]
    fn parses_proton_fields() {
        let l = list();
        assert_eq!(l.servers.len(), 7);
        let ch2 = by_name(&l, "CH#2");
        assert_eq!(&*ch2.id, "id-ch2");
        assert_eq!(ch2.entry_country.as_str(), "CH");
        assert_eq!(ch2.exit_country.as_str(), "CH");
        assert_eq!(ch2.city.as_deref(), Some("Zurich"));
        assert_eq!(ch2.tier, TIER_PLUS);
        assert!(ch2.features.contains(Features::P2P));
        assert_eq!(ch2.load, 20);
        assert_eq!(ch2.score, 0.9);
        assert_eq!(ch2.status, 1);
        assert_eq!(ch2.servers.len(), 2);
        let p = &ch2.servers[0];
        assert_eq!(p.entry_ip, Ipv4Addr::new(203, 0, 113, 2));
        assert_eq!(&*p.domain, "node-ch-02.example.net");
        assert_eq!(&*p.label, "");
        assert_eq!(p.x25519_public_key.map(|k| k[0]), Some(14));
        assert!(p.enabled);
        assert!(!ch2.servers[1].enabled);
        assert_eq!(&*ch2.servers[1].label, "b1");

        let sc = by_name(&l, "IS-CH#1");
        assert_eq!(sc.entry_country.as_str(), "IS");
        assert_eq!(sc.exit_country.as_str(), "CH");
        assert_eq!(sc.city, None);
        assert!(sc.features.contains(Features::SECURE_CORE));
        assert!(by_name(&l, "IT#1").features.contains(Features::TOR));
        assert_eq!(by_name(&l, "SE#1").tier, TIER_PM);
        assert_eq!(by_name(&l, "NL-FREE#1").tier, TIER_FREE);
        assert!(!by_name(&l, "CH#3").is_enabled());
    }

    #[test]
    fn bad_physical_entries_are_dropped() {
        let good_key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let body = format!(
            r#"{{"Code":1000,"LogicalServers":[
              {{"ID":"a","Name":"XX#1","EntryCountry":"XX","ExitCountry":"XX","Tier":0,"Status":1,
                "Servers":[
                  {{"EntryIP":"not-an-ip","Domain":"d1","Label":"","X25519PublicKey":"{good_key}","Status":1}},
                  {{"EntryIP":"198.51.100.1","Domain":"d2","Label":"","X25519PublicKey":"AAEC","Status":1}},
                  {{"EntryIP":"198.51.100.2","Domain":"d3","Label":"","X25519PublicKey":"{good_key}","Status":1}}
                ]}},
              {{"ID":"b","Name":"XX#2","EntryCountry":"XX","ExitCountry":"XX","Tier":0,"Status":1,
                "Servers":[{{"EntryIP":"not-an-ip","Domain":"d","Label":"","X25519PublicKey":"{good_key}","Status":1}}]}}
            ]}}"#
        );
        let l = ServerList::from_api_json(body.as_bytes()).unwrap();
        assert_eq!(l.servers.len(), 2);
        assert_eq!(l.servers[0].servers.len(), 1);
        assert_eq!(&*l.servers[0].servers[0].domain, "d3");
        assert!(l.servers[0].is_enabled());
        assert!(l.servers[1].servers.is_empty());
        assert!(!l.servers[1].is_enabled());
    }

    #[test]
    fn parsed_list_keeps_no_spare_capacity() {
        let l = list();
        assert_eq!(l.servers.capacity(), l.servers.len());
        for s in &l.servers {
            assert_eq!(s.servers.capacity(), s.servers.len(), "{}", s.name);
        }
    }

    #[test]
    fn missing_server_array_is_error() {
        assert!(ServerList::from_api_json(br#"{"Code":1000}"#).is_err());
        assert!(parse_loads(br#"{"Code":1000}"#).is_err());
    }

    #[test]
    fn loads_update_score_load_and_status() {
        let mut l = list();
        let body = br#"{"Code":1000,"LogicalServers":[
            {"ID":"id-ch3","Load":5,"Score":0.4,"Status":1},
            {"ID":"id-ch2","Load":99,"Score":3.5,"Status":0},
            {"ID":"unknown","Load":1,"Score":1.0,"Status":1}]}"#;
        let loads = parse_loads(body).unwrap();
        assert_eq!(loads.len(), 3);
        assert!(l.apply_loads(&loads));
        assert!(!l.apply_loads(&loads), "the same loads change nothing");
        let ch3 = by_name(&l, "CH#3");
        assert_eq!((ch3.load, ch3.score, ch3.status), (5, 0.4, 1));
        let ch2 = by_name(&l, "CH#2");
        assert_eq!((ch2.load, ch2.score, ch2.status), (99, 3.5, 0));
        assert!(!ch2.is_enabled());
        assert_eq!(by_name(&l, "CH#1").score, 1.5);
    }

    #[test]
    fn query_finds_name_and_city() {
        let l = list();
        let names = |found: Vec<&LogicalServer>| -> Vec<String> {
            found.iter().map(|s| s.name.to_string()).collect()
        };
        assert_eq!(names(l.query("zur", None, 200)), ["CH#1", "CH#2"]);
        assert_eq!(names(l.query("ch#1", None, 200)), ["CH#1", "IS-CH#1"]);
        assert_eq!(names(l.query("MILAN", None, 200)), ["IT#1"]);
        assert_eq!(
            names(l.query("#1", None, 200)),
            ["CH#1", "IS-CH#1", "IT#1", "NL-FREE#1", "SE#1"]
        );
        assert!(l.query("nowhere", None, 200).is_empty());
    }

    /// Two servers in New York (one in Albany), one in Zurich, as the API
    /// gives them with `WithState=true`.
    const STATES: &[u8] = br#"{"LogicalServers":[
        {"ID":"a","Name":"US-NY#1","EntryCountry":"US","ExitCountry":"US","City":"New York","State":"New York","Servers":[]},
        {"ID":"b","Name":"US-NY#2","EntryCountry":"US","ExitCountry":"US","City":"Albany","State":"New York","Servers":[]},
        {"ID":"c","Name":"US-CA#1","EntryCountry":"US","ExitCountry":"US","City":"Los Angeles","State":"California","Servers":[]},
        {"ID":"d","Name":"CH#1","EntryCountry":"CH","ExitCountry":"CH","City":"Zurich","State":"","Servers":[]},
        {"ID":"e","Name":"CH#2","EntryCountry":"CH","ExitCountry":"CH","City":"Geneva","State":null,"Servers":[]}]}"#;

    #[test]
    fn states_are_read_once() {
        let l = ServerList::from_api_json(STATES).unwrap();
        let state = |name: &str| l.state(by_name(&l, name)).map(str::to_string);
        assert_eq!(state("US-NY#1").as_deref(), Some("New York"));
        assert_eq!(state("US-NY#2").as_deref(), Some("New York"));
        assert_eq!(state("US-CA#1").as_deref(), Some("California"));
        assert_eq!(state("CH#1"), None);
        assert_eq!(state("CH#2"), None);
        // Each state is held once, whatever the number of its servers.
        assert_eq!(by_name(&l, "US-NY#1").state, by_name(&l, "US-NY#2").state);
        // The state costs a server no room: it fits in the padding.
        assert_eq!(
            std::mem::size_of::<LogicalServer>(),
            LOGICAL_SERVER_SIZE,
            "a field that grows every server of the list"
        );
    }

    #[test]
    fn query_finds_state_and_city_name() {
        let l = ServerList::from_api_json(STATES).unwrap();
        let names = |found: Vec<&LogicalServer>| -> Vec<String> {
            found.iter().map(|s| s.name.to_string()).collect()
        };
        let none = CityNames::default();
        assert_eq!(
            names(l.query_named("new york", None, 200, &none)),
            ["US-NY#1", "US-NY#2"]
        );
        assert_eq!(names(l.query_named("CALIF", None, 200, &none)), ["US-CA#1"]);
        assert!(l.query_named("zurigo", None, 200, &none).is_empty());
        let italian = CityNames::from_api_json(
            br#"{"Code":1000,"Language":"it","Cities":{"CH":{"Zurich":"Zurigo","Geneva":"Ginevra"},
                "US":{"New York":"New York","Los Angeles":null},"FR":[]},"States":{}}"#,
        )
        .unwrap();
        assert_eq!(
            names(l.query_named("zurigo", None, 200, &italian)),
            ["CH#1"]
        );
        let ch = "CH".parse().unwrap();
        let us = "US".parse().unwrap();
        assert_eq!(italian.get(ch, "Zurich"), Some("Zurigo"));
        assert_eq!(italian.get(ch, "zurich"), None);
        // The same name, or none: no `CityName`.
        assert_eq!(italian.get(us, "New York"), None);
        assert_eq!(italian.get(us, "Los Angeles"), None);
        assert_eq!(italian.len(), 2);
        // The cache holds it as it was read.
        let again = CityNames::from_api_json(&italian.to_json()).unwrap();
        assert_eq!(again, italian);
    }

    #[test]
    fn query_respects_country_and_limit() {
        let l = list();
        let names = |found: Vec<&LogicalServer>| -> Vec<String> {
            found.iter().map(|s| s.name.to_string()).collect()
        };
        let ch = "CH".parse().ok();
        assert_eq!(
            names(l.query("#", ch, 200)),
            ["CH#1", "CH#2", "CH#3", "IS-CH#1"]
        );
        assert_eq!(names(l.query("#1", "SE".parse().ok(), 200)), ["SE#1"]);
        assert_eq!(names(l.query("#", None, 2)), ["CH#1", "CH#2"]);
        // Runs of digits sort as numbers.
        let body = br#"{"LogicalServers":[
            {"ID":"a","Name":"CH#10","EntryCountry":"CH","ExitCountry":"CH","Servers":[]},
            {"ID":"b","Name":"CH#2","EntryCountry":"CH","ExitCountry":"CH","Servers":[]}]}"#;
        let l = ServerList::from_api_json(body).unwrap();
        assert_eq!(names(l.query("ch", None, 200)), ["CH#2", "CH#10"]);
    }

    #[test]
    fn exit_ip_and_location_are_read() {
        let body = br#"{"LogicalServers":[
            {"ID":"a","Name":"CH#1","EntryCountry":"CH","ExitCountry":"CH",
             "Location":{"Lat":47.37,"Long":8.54},
             "Servers":[{"EntryIP":"198.51.100.1","ExitIP":"198.51.100.101","Status":1},
                        {"EntryIP":"198.51.100.2","Status":1},
                        {"EntryIP":"198.51.100.3","ExitIP":"2001:db8::1","Status":1}]},
            {"ID":"b","Name":"CH#2","EntryCountry":"CH","ExitCountry":"CH",
             "Location":{"Lat":"x","Long":8.54},"Servers":[]},
            {"ID":"c","Name":"CH#3","EntryCountry":"CH","ExitCountry":"CH","Servers":[]}]}"#;
        let l = ServerList::from_api_json(body).unwrap();
        assert_eq!(l.servers.len(), 3);
        let ch1 = by_name(&l, "CH#1");
        assert_eq!(ch1.location, Some((47.37, 8.54)));
        let exits: Vec<_> = ch1.servers.iter().map(|p| p.exit_ip).collect();
        assert_eq!(
            exits,
            [
                Ipv4Addr::new(198, 51, 100, 101),
                Ipv4Addr::new(198, 51, 100, 2),
                Ipv4Addr::new(198, 51, 100, 3)
            ]
        );
        assert_eq!(by_name(&l, "CH#2").location, None);
        assert_eq!(by_name(&l, "CH#3").location, None);
    }

    #[test]
    fn countries_have_features_and_location() {
        let body = br#"{"LogicalServers":[
            {"ID":"a","Name":"CH#1","EntryCountry":"CH","ExitCountry":"CH","Features":4,
             "Location":{"Lat":46.0,"Long":8.0},"Servers":[]},
            {"ID":"b","Name":"IS-CH#1","EntryCountry":"IS","ExitCountry":"CH","Features":1,
             "Location":{"Lat":48.0,"Long":10.0},"Servers":[]},
            {"ID":"c","Name":"SE#1","EntryCountry":"SE","ExitCountry":"SE","Servers":[]}]}"#;
        let c = ServerList::from_api_json(body).unwrap().countries(2);
        assert_eq!(c[0].code.as_str(), "CH");
        assert_eq!(c[0].features, Features(5));
        assert_eq!(c[0].location, Some((47.0, 9.0)));
        assert_eq!(c[1].features, Features(0));
        assert_eq!(c[1].location, None);
    }

    #[test]
    fn countries_are_sorted_and_count_availability() {
        let c = list().countries(2);
        let codes: Vec<_> = c.iter().map(|s| s.code.as_str()).collect();
        assert_eq!(codes, ["CH", "NL", "SE"]);
        // CH: CH#1 and CH#2 available, CH#3 down, IS-CH#1 not counted.
        assert_eq!((c[0].servers, c[0].available), (3, 2));
        // IT#1 is Tor, so Italy has no countable server and is not listed.
        assert_eq!((c[2].servers, c[2].available), (1, 0));
    }
}

#[cfg(test)]
mod fuzz {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};

    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/logicals.json");
    const LOADS: &[u8] =
        br#"{"Code":1000,"LogicalServers":[{"ID":"id-ch3","Load":5,"Score":0.4,"Status":1}]}"#;
    const SNIPPETS: &[&str] = &[
        "null",
        "\"x\"",
        "123456789012",
        "[]",
        "{}",
        "-1",
        "1e999",
        "true",
        "\"\"",
        "0.5",
    ];

    fn mutate(base: &[u8], rng: &mut StdRng) -> Vec<u8> {
        let mut v = base.to_vec();
        match rng.random_range(0..4) {
            0 => {
                for _ in 0..rng.random_range(1..8) {
                    let i = rng.random_range(0..v.len());
                    v[i] = rng.random();
                }
            }
            1 => v.truncate(rng.random_range(0..v.len())),
            2 => {
                // Replace a random span with a value of another type.
                let a = rng.random_range(0..v.len());
                let b = (a + rng.random_range(1..12)).min(v.len());
                let snippet = SNIPPETS[rng.random_range(0..SNIPPETS.len())];
                v.splice(a..b, snippet.bytes());
            }
            _ => {
                let i = rng.random_range(0..v.len());
                v.insert(i, rng.random());
            }
        }
        v
    }

    #[test]
    fn random_input_never_panics() {
        let mut rng = StdRng::seed_from_u64(0x7ea1);
        for _ in 0..10_000 {
            let base = if rng.random_bool(0.8) { FIXTURE } else { LOADS };
            let input = mutate(base, &mut rng);
            let _ = ServerList::from_api_json(&input);
            let _ = parse_loads(&input);
        }
    }
}
