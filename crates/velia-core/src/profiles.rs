//! Connection profiles, with the six defaults of win-app's
//! `DefaultProfilesProvider.cs` (commit bd8380fe, GPL-3.0).

use std::collections::HashMap;
use std::str::FromStr;

use rand::{Rng, RngExt};
use toml::{Table, Value};

use crate::select::{FeatureFilter, Location, ServerQuery};
use crate::servers::CountryCode;
use crate::settings::{
    NetShieldLevel, Overrides, Protocol, get_opt_bool, get_opt_netshield, get_opt_protocol,
};

pub const MAX_PROFILES: usize = 100;
const MAX_NAME_CHARS: usize = 60;
const MAX_ID_LEN: usize = 40;
const MAX_URL_LEN: usize = 2048;
const MAX_DESKTOP_ID_LEN: usize = 255;

macro_rules! string_enum {
    ($(#[$m:meta])* $name:ident, $err:ident, $msg:literal, { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
        }

        #[derive(Debug, thiserror::Error)]
        #[error($msg)]
        pub struct $err(pub String);

        impl FromStr for $name {
            type Err = $err;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($text => Ok($name::$variant),)+
                    _ => Err($err(s.to_owned())),
                }
            }
        }
    };
}

string_enum!(ProfileCategory, ProfileCategoryError, "invalid profile category {0:?}", {
    Speed => "speed",
    Streaming => "streaming",
    Protection => "protection",
    Privacy => "privacy",
    Anonymous => "anonymous",
    Terminal => "terminal",
    Gaming => "gaming",
    Download => "download",
    Business => "business",
    Shopping => "shopping",
    Security => "security",
    Browsing => "browsing",
});

string_enum!(ProfileColor, ProfileColorError, "invalid profile color {0:?}", {
    Blue => "blue",
    Purple => "purple",
    Green => "green",
    Red => "red",
    Orange => "orange",
    Yellow => "yellow",
});

/// What to open once connected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectAndGo {
    /// An `http` or `https` URL.
    Website(String),
    /// A desktop file id, `<name>.desktop`.
    Application(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub category: ProfileCategory,
    pub color: ProfileColor,
    pub query: ServerQuery,
    pub overrides: Overrides,
    pub connect_and_go: Option<ConnectAndGo>,
}

#[derive(Debug, thiserror::Error)]
#[error("invalid profile: {0}")]
pub struct ProfileError(pub String);

fn err<T>(msg: impl Into<String>) -> Result<T, ProfileError> {
    Err(ProfileError(msg.into()))
}

/// A "connect and go" website: an `http` or `https` URL of at most 2048
/// characters, without whitespace or control characters.
pub fn valid_url(url: &str) -> bool {
    let rest = ["https://", "http://"].iter().find_map(|p| {
        url.get(..p.len())
            .filter(|head| head.eq_ignore_ascii_case(p))
            .map(|_| &url[p.len()..])
    });
    url.len() <= MAX_URL_LEN
        && rest.is_some_and(|r| !r.is_empty())
        && url.chars().all(|c| !c.is_control() && !c.is_whitespace())
}

/// A "connect and go" application: a desktop file id such as
/// `org.example.App.desktop`, never a path.
pub fn valid_desktop_id(id: &str) -> bool {
    let Some(stem) = id.strip_suffix(".desktop") else {
        return false;
    };
    id.len() <= MAX_DESKTOP_ID_LEN
        && stem.starts_with(|c: char| c.is_ascii_alphanumeric())
        && stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

impl Profile {
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.id.is_empty()
            || self.id.len() > MAX_ID_LEN
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return err("id must be 1 to 40 characters from a-z, 0-9 and -");
        }
        let chars = self.name.chars().count();
        if chars == 0 || chars > MAX_NAME_CHARS || self.name.chars().any(char::is_control) {
            return err("name must be 1 to 60 characters, without control characters");
        }
        match &self.connect_and_go {
            Some(ConnectAndGo::Website(url)) if !valid_url(url) => {
                err("connect-and-go website must be an http(s) URL of at most 2048 characters")
            }
            Some(ConnectAndGo::Application(id)) if !valid_desktop_id(id) => {
                err("connect-and-go application must be a desktop id like org.example.App.desktop")
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn to_value(&self, extra: Option<&Table>) -> Value {
        let mut t = Table::new();
        t.insert("id".into(), Value::String(self.id.clone()));
        t.insert("name".into(), Value::String(self.name.clone()));
        t.insert(
            "category".into(),
            Value::String(self.category.as_str().into()),
        );
        t.insert("color".into(), Value::String(self.color.as_str().into()));

        let mut target = Table::new();
        match &self.query.location {
            Location::Fastest => {}
            Location::Country(c) => {
                target.insert("country".into(), Value::String(c.to_string()));
            }
            Location::City(c, city) => {
                target.insert("country".into(), Value::String(c.to_string()));
                target.insert("city".into(), Value::String(city.to_string()));
            }
            Location::Server(name) => {
                target.insert("server".into(), Value::String(name.clone()));
            }
            Location::Random => {
                target.insert("random".into(), Value::Boolean(true));
            }
        }
        if let Some(f) = self.query.feature {
            target.insert("feature".into(), Value::String(f.as_str().into()));
        }
        if let Some(state) = &self.query.state {
            target.insert("state".into(), Value::String(state.to_string()));
        }
        merge_sub(&mut t, "target", Some(target), extra);

        let o = &self.overrides;
        let mut settings = Table::new();
        if let Some(p) = o.protocol {
            settings.insert("protocol".into(), Value::String(p.as_str().into()));
        }
        if let Some(n) = o.netshield {
            settings.insert("netshield".into(), Value::Integer(n.as_u8().into()));
        }
        for (key, v) in [
            ("vpn_accelerator", o.vpn_accelerator),
            ("moderate_nat", o.moderate_nat),
            ("port_forwarding", o.port_forwarding),
        ] {
            if let Some(v) = v {
                settings.insert(key.into(), Value::Boolean(v));
            }
        }
        merge_sub(&mut t, "settings", Some(settings), extra);

        let go_table = self.connect_and_go.as_ref().map(|go| {
            let mut g = Table::new();
            match go {
                ConnectAndGo::Website(u) => g.insert("website".into(), Value::String(u.clone())),
                ConnectAndGo::Application(a) => {
                    g.insert("application".into(), Value::String(a.clone()))
                }
            };
            g
        });
        merge_sub(&mut t, "connect_and_go", go_table, extra);

        if let Some(extra) = extra {
            for (k, v) in extra {
                if !SUB_TABLES.contains(&k.as_str()) {
                    t.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
        Value::Table(t)
    }
}

const SUB_TABLES: [&str; 3] = ["target", "settings", "connect_and_go"];
const PROFILE_KEYS: [&str; 7] = [
    "id",
    "name",
    "category",
    "color",
    "target",
    "settings",
    "connect_and_go",
];
const TARGET_KEYS: [&str; 6] = ["country", "city", "state", "server", "random", "feature"];
const OVERRIDE_KEYS: [&str; 5] = [
    "protocol",
    "netshield",
    "vpn_accelerator",
    "moderate_nat",
    "port_forwarding",
];
const GO_KEYS: [&str; 2] = ["website", "application"];

fn without(t: &Table, known: &[&str]) -> Table {
    t.iter()
        .filter(|(k, _)| !known.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Writes the sub-table `key` of a profile: what Velia generated plus the
/// unknown keys read from it. A value that was not a table is written back
/// as it was when nothing was generated.
fn merge_sub(t: &mut Table, key: &str, generated: Option<Table>, extra: Option<&Table>) {
    let mut table = generated;
    match extra.and_then(|e| e.get(key)) {
        Some(Value::Table(left)) => {
            let table = table.get_or_insert_with(Table::new);
            for (k, v) in left {
                table.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        Some(raw) if table.as_ref().is_none_or(Table::is_empty) => {
            t.insert(key.into(), raw.clone());
            return;
        }
        _ => {}
    }
    if let Some(table) = table {
        t.insert(key.into(), Value::Table(table));
    }
}

/// The unknown keys of a profile and of its sub-tables, keyed like the
/// profile; a sub-table value that is not a table is kept whole.
fn leftovers(t: &Table) -> Table {
    let mut extra = without(t, &PROFILE_KEYS);
    for (key, known) in [
        ("target", &TARGET_KEYS[..]),
        ("settings", &OVERRIDE_KEYS[..]),
        ("connect_and_go", &GO_KEYS[..]),
    ] {
        match t.get(key) {
            Some(Value::Table(sub)) => {
                let left = without(sub, known);
                if !left.is_empty() {
                    extra.insert(key.into(), Value::Table(left));
                }
            }
            Some(other) => {
                extra.insert(key.into(), other.clone());
            }
            None => {}
        }
    }
    extra
}

fn parse_enum<T: FromStr + Copy>(
    t: &Table,
    key: &str,
    default: T,
    w: &mut Vec<String>,
    who: &str,
) -> T {
    match t.get(key) {
        None => default,
        Some(Value::String(s)) => s.parse().unwrap_or_else(|_| {
            w.push(format!(
                "profiles {who}: {key}: unknown value {s:?}, using the default"
            ));
            default
        }),
        Some(_) => {
            w.push(format!(
                "profiles {who}: {key}: expected a string, using the default"
            ));
            default
        }
    }
}

fn parse_str<'a>(t: &'a Table, key: &str, w: &mut Vec<String>, who: &str) -> Option<&'a str> {
    match t.get(key)? {
        Value::String(s) => Some(s),
        _ => {
            w.push(format!("profiles {who}: {key}: expected a string, ignored"));
            None
        }
    }
}

fn parse_query(t: &Table, w: &mut Vec<String>, who: &str) -> ServerQuery {
    let fastest = ServerQuery {
        location: Location::Fastest,
        feature: None,
        state: None,
    };
    let target = match t.get("target") {
        None => return fastest,
        Some(Value::Table(target)) => target,
        Some(_) => {
            w.push(format!(
                "profiles {who}: target: expected a table, using the default"
            ));
            return fastest;
        }
    };
    let feature = match parse_str(target, "feature", w, who) {
        None => None,
        Some(s) => s.parse::<FeatureFilter>().map(Some).unwrap_or_else(|_| {
            w.push(format!(
                "profiles {who}: target.feature: unknown value {s:?}, ignored"
            ));
            None
        }),
    };
    let country = parse_str(target, "country", w, who).and_then(|s| {
        s.parse::<CountryCode>()
            .map_err(|_| {
                w.push(format!(
                    "profiles {who}: target.country: invalid code {s:?}, ignored"
                ))
            })
            .ok()
    });
    let city = parse_str(target, "city", w, who).filter(|c| !c.is_empty());
    let random = match target.get("random") {
        None => false,
        Some(Value::Boolean(b)) => *b,
        Some(_) => {
            w.push(format!(
                "profiles {who}: target.random: expected true or false, ignored"
            ));
            false
        }
    };
    let location = if let Some(name) = parse_str(target, "server", w, who) {
        Location::Server(name.to_owned())
    } else if random {
        Location::Random
    } else {
        match (country, city) {
            (Some(c), Some(city)) => Location::City(c, city.into()),
            (Some(c), None) => Location::Country(c),
            (None, Some(_)) => {
                w.push(format!(
                    "profiles {who}: target.city: needs a country, ignored"
                ));
                Location::Fastest
            }
            (None, None) => Location::Fastest,
        }
    };
    let state = parse_str(target, "state", w, who).filter(|s| !s.is_empty());
    let state = match (&location, state) {
        (Location::Country(_) | Location::City(..), Some(state)) => Some(state.into()),
        (_, Some(_)) => {
            w.push(format!(
                "profiles {who}: target.state: needs a country, ignored"
            ));
            None
        }
        (_, None) => None,
    };
    ServerQuery {
        location,
        feature,
        state,
    }
}

fn parse_profile(t: &Table, w: &mut Vec<String>) -> Option<Profile> {
    let who = t
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_owned();
    let (Some(id), Some(name)) = (
        t.get("id").and_then(Value::as_str),
        t.get("name").and_then(Value::as_str),
    ) else {
        w.push("profiles: skipping an entry without a text id and name".into());
        return None;
    };
    let overrides = match t.get("settings") {
        None => Overrides::default(),
        Some(Value::Table(s)) => {
            let mut sw = Vec::new();
            let o = Overrides {
                protocol: get_opt_protocol(s, "protocol", &mut sw),
                netshield: get_opt_netshield(s, "netshield", &mut sw),
                vpn_accelerator: get_opt_bool(s, "vpn_accelerator", &mut sw),
                moderate_nat: get_opt_bool(s, "moderate_nat", &mut sw),
                port_forwarding: get_opt_bool(s, "port_forwarding", &mut sw),
            };
            w.extend(
                sw.into_iter()
                    .map(|m| format!("profiles[{who}].settings.{m}")),
            );
            o
        }
        Some(_) => {
            w.push(format!(
                "profiles {who}: settings: expected a table, ignored"
            ));
            Overrides::default()
        }
    };
    let connect_and_go = match t.get("connect_and_go") {
        None => None,
        Some(Value::Table(g)) => {
            match (
                parse_str(g, "website", w, &who),
                parse_str(g, "application", w, &who),
            ) {
                (Some(u), _) => Some(ConnectAndGo::Website(u.to_owned())),
                (None, Some(a)) => Some(ConnectAndGo::Application(a.to_owned())),
                (None, None) => None,
            }
        }
        Some(_) => {
            w.push(format!(
                "profiles {who}: connect_and_go: expected a table, ignored"
            ));
            None
        }
    };
    let profile = Profile {
        id: id.to_owned(),
        name: name.to_owned(),
        category: parse_enum(t, "category", ProfileCategory::Speed, w, &who),
        color: parse_enum(t, "color", ProfileColor::Purple, w, &who),
        query: parse_query(t, w, &who),
        overrides,
        connect_and_go,
    };
    match profile.validate() {
        Ok(()) => Some(profile),
        Err(e) => {
            w.push(format!("profiles {who}: skipped, {e}"));
            None
        }
    }
}

/// What the `profiles` key held. Nothing the user wrote is lost on a
/// rewrite: unknown keys stay in `extras`, rejected entries in `rejected`
/// and a value that is not accepted as a whole in `raw`.
#[derive(Default)]
pub(crate) struct ParsedProfiles {
    /// `None`: the defaults apply.
    pub list: Option<Vec<Profile>>,
    /// Unknown keys per accepted profile id.
    pub extras: HashMap<String, Table>,
    /// Entries skipped, as written.
    pub rejected: Vec<Value>,
    /// The whole value, when it is not an array of at most 100 entries.
    pub raw: Option<Value>,
}

pub(crate) fn parse_profiles(value: &Value, w: &mut Vec<String>) -> ParsedProfiles {
    let mut out = ParsedProfiles::default();
    let Value::Array(items) = value else {
        w.push("profiles: expected an array of tables, using the defaults".into());
        out.raw = Some(value.clone());
        return out;
    };
    if items.len() > MAX_PROFILES {
        w.push(format!(
            "profiles: more than {MAX_PROFILES} entries, using the defaults"
        ));
        out.raw = Some(value.clone());
        return out;
    }
    let mut list = Vec::new();
    for item in items {
        let Value::Table(t) = item else {
            w.push("profiles: skipping an entry that is not a table".into());
            out.rejected.push(item.clone());
            continue;
        };
        match parse_profile(t, w) {
            Some(p) if !out.extras.contains_key(&p.id) => {
                out.extras.insert(p.id.clone(), leftovers(t));
                list.push(p);
            }
            Some(p) => {
                w.push(format!("profiles {}: skipped, repeated id", p.id));
                out.rejected.push(item.clone());
            }
            None => out.rejected.push(item.clone()),
        }
    }
    out.list = Some(list);
    out
}

pub fn default_profiles() -> Vec<Profile> {
    let make = |id: &str,
                name: &str,
                location: Location,
                feature: Option<FeatureFilter>,
                category: ProfileCategory,
                overrides: Overrides| Profile {
        id: id.into(),
        name: name.into(),
        category,
        color: ProfileColor::Purple,
        query: ServerQuery {
            location,
            feature,
            state: None,
        },
        overrides,
        connect_and_go: None,
    };
    let none = Overrides::default;
    vec![
        make(
            "streaming",
            "Streaming US",
            Location::Country(CountryCode::from_str("US").expect("valid code")),
            None,
            ProfileCategory::Streaming,
            none(),
        ),
        make(
            "gaming",
            "Gaming",
            Location::Fastest,
            Some(FeatureFilter::P2p),
            ProfileCategory::Gaming,
            Overrides {
                moderate_nat: Some(true),
                ..none()
            },
        ),
        make(
            "p2p",
            "P2P",
            Location::Fastest,
            Some(FeatureFilter::P2p),
            ProfileCategory::Download,
            Overrides {
                port_forwarding: Some(true),
                ..none()
            },
        ),
        make(
            "max-security",
            "Max security",
            Location::Fastest,
            Some(FeatureFilter::SecureCore),
            ProfileCategory::Protection,
            none(),
        ),
        make(
            "work-school",
            "Work/School",
            Location::Fastest,
            None,
            ProfileCategory::Business,
            Overrides {
                protocol: Some(Protocol::Stealth),
                netshield: Some(NetShieldLevel::Malware),
                moderate_nat: Some(true),
                ..none()
            },
        ),
        make(
            "random",
            "Random connection",
            Location::Random,
            None,
            ProfileCategory::Browsing,
            none(),
        ),
    ]
}

/// `p-` and 16 lowercase hex digits.
pub fn new_profile_id<R: Rng + ?Sized>(rng: &mut R) -> String {
    format!("p-{:016x}", rng.random::<u64>())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::select::{FeatureFilter, Location};
    use crate::settings::{NetShieldLevel, Protocol};

    #[test]
    fn six_default_profiles() {
        let p = default_profiles();
        let ids: Vec<&str> = p.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "streaming",
                "gaming",
                "p2p",
                "max-security",
                "work-school",
                "random"
            ]
        );
        let names: Vec<&str> = p.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Streaming US",
                "Gaming",
                "P2P",
                "Max security",
                "Work/School",
                "Random connection"
            ]
        );
        let by = |id: &str| p.iter().find(|p| p.id == id).unwrap();
        let us = Location::Country("US".parse().unwrap());
        assert_eq!(by("streaming").query.location, us);
        assert_eq!(by("streaming").category, ProfileCategory::Streaming);
        assert_eq!(by("gaming").query.location, Location::Fastest);
        assert_eq!(by("gaming").query.feature, Some(FeatureFilter::P2p));
        assert_eq!(by("gaming").category, ProfileCategory::Gaming);
        assert_eq!(by("gaming").overrides.moderate_nat, Some(true));
        assert_eq!(by("p2p").query.feature, Some(FeatureFilter::P2p));
        assert_eq!(by("p2p").category, ProfileCategory::Download);
        assert_eq!(by("p2p").overrides.port_forwarding, Some(true));
        assert_eq!(
            by("max-security").query.feature,
            Some(FeatureFilter::SecureCore)
        );
        assert_eq!(by("max-security").category, ProfileCategory::Protection);
        let ws = by("work-school");
        assert_eq!(ws.category, ProfileCategory::Business);
        assert_eq!(ws.overrides.protocol, Some(Protocol::Stealth));
        assert_eq!(ws.overrides.netshield, Some(NetShieldLevel::Malware));
        assert_eq!(ws.overrides.moderate_nat, Some(true));
        assert_eq!(by("random").query.location, Location::Random);
        assert_eq!(by("random").category, ProfileCategory::Browsing);
        for profile in &p {
            assert_eq!(profile.color, ProfileColor::Purple);
            assert!(profile.connect_and_go.is_none());
            profile.validate().unwrap();
        }
    }

    fn base() -> Profile {
        default_profiles().remove(0)
    }

    #[test]
    fn profile_validation() {
        let mut p = base();
        p.validate().unwrap();
        let with = |f: &dyn Fn(&mut Profile)| {
            let mut p = base();
            f(&mut p);
            p.validate()
        };
        assert!(with(&|p| p.name = String::new()).is_err());
        assert!(with(&|p| p.name = "x".repeat(61)).is_err());
        assert!(with(&|p| p.name = "x".repeat(60)).is_ok());
        assert!(with(&|p| p.name = "a\nb".into()).is_err());
        assert!(with(&|p| p.name = "a\u{7f}b".into()).is_err());
        for bad in ["", "A", "a_b", "a b", "é"] {
            assert!(with(&|p| p.id = bad.into()).is_err(), "{bad:?}");
        }
        assert!(with(&|p| p.id = "a".repeat(41)).is_err());
        assert!(with(&|p| p.id = "a".repeat(40)).is_ok());
        let web = |u: &str| with(&|p| p.connect_and_go = Some(ConnectAndGo::Website(u.into())));
        assert!(web("https://example.org/x?y=1").is_ok());
        assert!(web("http://example.org").is_ok());
        for bad in [
            "file:///etc/passwd",
            "javascript:x",
            "https://",
            "https://a b",
        ] {
            assert!(web(bad).is_err(), "{bad}");
        }
        assert!(web(&format!("https://example.org/{}", "a".repeat(2048))).is_err());
        let app = |u: &str| with(&|p| p.connect_and_go = Some(ConnectAndGo::Application(u.into())));
        assert!(app("org.example.App.desktop").is_ok());
        assert!(app("firefox.desktop").is_ok());
        for bad in [
            "../x.desktop",
            "x.sh",
            ".desktop",
            "-x.desktop",
            "a/b.desktop",
        ] {
            assert!(app(bad).is_err(), "{bad}");
        }
        assert!(app(&format!("{}.desktop", "a".repeat(250))).is_err());
        p.id = "ok".into();
        p.validate().unwrap();
    }

    #[test]
    fn new_profile_ids_differ() {
        let mut rng = StdRng::seed_from_u64(5);
        let ids: HashSet<String> = (0..1000).map(|_| new_profile_id(&mut rng)).collect();
        assert_eq!(ids.len(), 1000);
        for id in &ids {
            let hex = id.strip_prefix("p-").unwrap();
            assert_eq!(hex.len(), 16);
            assert!(
                hex.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
        }
    }

    #[test]
    fn category_and_color_strings() {
        for c in [
            "speed",
            "streaming",
            "protection",
            "privacy",
            "anonymous",
            "terminal",
            "gaming",
            "download",
            "business",
            "shopping",
            "security",
            "browsing",
        ] {
            assert_eq!(c.parse::<ProfileCategory>().unwrap().as_str(), c);
        }
        for c in ["blue", "purple", "green", "red", "orange", "yellow"] {
            assert_eq!(c.parse::<ProfileColor>().unwrap().as_str(), c);
        }
        assert!("x".parse::<ProfileCategory>().is_err());
    }
}
