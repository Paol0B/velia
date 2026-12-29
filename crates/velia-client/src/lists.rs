//! The rows of the flat list models: the connection list with its tabs, the
//! search, the recents and the profiles. `name` gives the localized name of
//! a country code (`KCountry` in the app, a map in tests).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use velia_core::recents::{Recent, TargetValue};
use velia_dbus::keys;

use crate::client::{ConnectionInfo, CountryRow, ProfileRow, ServerRow, Target};

/// The feature bits of `ListServers`.
const SECURE_CORE: u32 = 1;
const TOR: u32 = 2;
const P2P: u32 = 4;

/// A tab of the connection list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Tab {
    #[default]
    All,
    SecureCore,
    P2p,
    Tor,
}

const TABS: [(Tab, &str); 4] = [
    (Tab::All, "all"),
    (Tab::SecureCore, "secure-core"),
    (Tab::P2p, "p2p"),
    (Tab::Tor, "tor"),
];

impl Tab {
    pub fn as_str(&self) -> &'static str {
        TABS.iter()
            .find(|(tab, _)| tab == self)
            .map(|(_, name)| *name)
            .unwrap_or("all")
    }

    pub fn parse(name: &str) -> Option<Tab> {
        TABS.iter().find(|(_, n)| *n == name).map(|(tab, _)| *tab)
    }

    /// The feature bit and the `Feature` value of `Connect` of the tab.
    fn feature(&self) -> Option<(u32, &'static str)> {
        match self {
            Tab::All => None,
            Tab::SecureCore => Some((SECURE_CORE, "secure-core")),
            Tab::P2p => Some((P2P, "p2p")),
            Tab::Tor => Some((TOR, "tor")),
        }
    }

    /// Whether a server belongs in the tab. Secure Core servers belong only
    /// in their own tab.
    fn holds(&self, features: u32) -> bool {
        match self.feature() {
            Some((SECURE_CORE, _)) => features & SECURE_CORE != 0,
            Some((bit, _)) => features & bit != 0 && features & SECURE_CORE == 0,
            None => features & SECURE_CORE == 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RowKind {
    Fastest,
    Country,
    City,
    Server,
    Profile,
    Recent,
}

impl RowKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            RowKind::Fastest => "fastest",
            RowKind::Country => "country",
            RowKind::City => "city",
            RowKind::Server => "server",
            RowKind::Profile => "profile",
            RowKind::Recent => "recent",
        }
    }
}

/// One row of a list. Texts for people that do not come from the daemon
/// (the title of the fastest row, "via", counts) are the QML's: `title` is
/// empty for the fastest row.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub kind: RowKind,
    /// 0 for a country, 1 for its cities (or its servers when it has one city), 2 for a city's servers.
    pub depth: u8,
    /// The exit country.
    pub code: String,
    /// The entry country of a Secure Core server; empty otherwise.
    pub entry_code: String,
    pub title: String,
    /// A server's city, or the name of a Secure Core server's entry country;
    /// a recent's or profile's country.
    pub subtitle: String,
    pub load: u32,
    pub features: u32,
    /// The plan does not allow it.
    pub locked: bool,
    pub maintenance: bool,
    pub expanded: bool,
    /// The connection goes there.
    pub current: bool,
    pub pinned: bool,
    /// Unique in its list: `fastest`, `country:CH`, `city:CH/Zurich`,
    /// `server:CH#1`, `profile:<id>`, `recent:<target>`. The expanded set
    /// holds country keys.
    pub key: String,
    /// The `Connect` target.
    pub target: Target,
    /// A profile's icon: its category and color; empty otherwise.
    pub category: String,
    pub color: String,
}

impl Row {
    fn new(kind: RowKind, key: String, target: Target) -> Row {
        Row {
            kind,
            depth: 0,
            code: String::new(),
            entry_code: String::new(),
            title: String::new(),
            subtitle: String::new(),
            load: 0,
            features: 0,
            locked: false,
            maintenance: false,
            expanded: false,
            current: false,
            pinned: false,
            key,
            target,
            category: String::new(),
            color: String::new(),
        }
    }
}

/// What the connection list is made of.
pub struct ListInput<'a> {
    pub tab: Tab,
    pub countries: &'a [CountryRow],
    /// The servers of the countries read so far, by exit country.
    pub servers: &'a HashMap<String, Vec<ServerRow>>,
    /// The keys of the open countries.
    pub expanded: &'a BTreeSet<String>,
    pub max_tier: i32,
    pub current: Option<&'a ConnectionInfo>,
    pub name: &'a dyn Fn(&str) -> String,
}

fn text_target(pairs: &[(&str, &str)]) -> Target {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), TargetValue::Text(v.to_string())))
        .collect()
}

/// Compares `CH#2` before `CH#10`.
fn natural(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.chars().peekable(), b.chars().peekable());
    loop {
        match (a.peek().copied(), b.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let take = |it: &mut std::iter::Peekable<std::str::Chars>| {
                    let mut digits = String::new();
                    while let Some(c) = it.peek().copied().filter(char::is_ascii_digit) {
                        digits.push(c);
                        it.next();
                    }
                    digits
                };
                let (x, y) = (take(&mut a), take(&mut b));
                let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                let order = x.len().cmp(&y.len()).then_with(|| x.cmp(y));
                if order != Ordering::Equal {
                    return order;
                }
            }
            (Some(x), Some(y)) => {
                let order = x.to_lowercase().cmp(y.to_lowercase());
                if order != Ordering::Equal {
                    return order;
                }
                a.next();
                b.next();
            }
        }
    }
}

fn by_name(a: &str, b: &str) -> Ordering {
    a.to_lowercase()
        .cmp(&b.to_lowercase())
        .then_with(|| a.cmp(b))
}

/// What every row builder needs.
struct Context<'a> {
    max_tier: i32,
    current: Option<&'a ConnectionInfo>,
    name: &'a dyn Fn(&str) -> String,
}

impl Context<'_> {
    fn free(&self) -> bool {
        self.max_tier == 0
    }

    fn tier_locked(&self, tier: u32) -> bool {
        self.free() || u32::try_from(self.max_tier).is_ok_and(|max| tier > max)
    }

    fn country(&self, country: &CountryRow, feature: Option<&str>) -> Row {
        let mut target = text_target(&[(keys::COUNTRY, &country.code)]);
        if let Some(feature) = feature {
            target.insert(
                keys::FEATURE.to_string(),
                TargetValue::Text(feature.to_string()),
            );
        }
        let mut row = Row::new(
            RowKind::Country,
            format!("country:{}", country.code),
            target,
        );
        row.code = country.code.clone();
        row.title = (self.name)(&country.code);
        row.features = country.features;
        row.locked = self.free();
        row.maintenance = !row.locked && country.servers > 0 && country.available == 0;
        row.current = self
            .current
            .is_some_and(|c| c.country.as_deref() == Some(country.code.as_str()));
        row
    }

    fn city(&self, code: &str, city: &str, servers: &[&ServerRow], feature: Option<&str>) -> Row {
        let mut target = text_target(&[(keys::COUNTRY, code), (keys::CITY, city)]);
        if let Some(feature) = feature {
            target.insert(
                keys::FEATURE.to_string(),
                TargetValue::Text(feature.to_string()),
            );
        }
        let mut row = Row::new(RowKind::City, format!("city:{code}/{city}"), target);
        row.code = code.to_string();
        row.title = city.to_string();
        row.features = servers.iter().fold(0, |bits, s| bits | s.features);
        row.locked = self.free() || servers.iter().all(|s| self.tier_locked(s.tier));
        row.maintenance = !servers.is_empty() && servers.iter().all(|s| !s.enabled);
        row.current = self
            .current
            .is_some_and(|c| c.country.as_deref() == Some(code) && c.city.as_deref() == Some(city));
        row
    }

    fn server(&self, server: &ServerRow) -> Row {
        let target = text_target(&[(keys::SERVER, &server.name)]);
        let mut row = Row::new(RowKind::Server, format!("server:{}", server.name), target);
        row.code = server.exit_country.clone();
        row.title = server.name.clone();
        if server.features & SECURE_CORE != 0 {
            row.entry_code = server.entry_country.clone();
            row.subtitle = (self.name)(&server.entry_country);
        } else {
            row.subtitle = server.city.clone().unwrap_or_default();
        }
        row.load = server.load;
        row.features = server.features;
        row.locked = self.tier_locked(server.tier);
        row.maintenance = !server.enabled;
        row.current = self
            .current
            .is_some_and(|c| c.server.as_deref() == Some(server.name.as_str()));
        row
    }
}

/// The cities of `servers`, by name, each with its servers.
fn cities<'a>(servers: &[&'a ServerRow]) -> Vec<(String, Vec<&'a ServerRow>)> {
    let mut cities: BTreeMap<String, Vec<&ServerRow>> = BTreeMap::new();
    for server in servers {
        if let Some(city) = &server.city {
            cities.entry(city.clone()).or_default().push(server);
        }
    }
    let mut cities: Vec<_> = cities.into_iter().collect();
    cities.sort_by(|a, b| by_name(&a.0, &b.0));
    cities
}

/// The rows of the connection list: on the `All` tab the fastest server
/// first; then the countries of the tab by localized name, each open one
/// followed by its cities (not on the Secure Core tab), each open one
/// followed by its servers; a country with one city lists its servers directly.
pub fn connection_rows(input: &ListInput) -> Vec<Row> {
    let context = Context {
        max_tier: input.max_tier,
        current: input.current,
        name: input.name,
    };
    let feature = input.tab.feature();
    let mut rows = Vec::new();
    if input.tab == Tab::All {
        rows.push(Row::new(
            RowKind::Fastest,
            "fastest".to_string(),
            Target::new(),
        ));
    }
    let mut countries: Vec<(String, &CountryRow)> = input
        .countries
        .iter()
        .filter(|c| feature.is_none_or(|(bit, _)| c.features & bit != 0))
        .map(|c| ((input.name)(&c.code), c))
        .collect();
    countries.sort_by(|a, b| by_name(&a.0, &b.0).then_with(|| a.1.code.cmp(&b.1.code)));
    for (_, country) in countries {
        let mut row = context.country(country, feature.map(|(_, f)| f));
        row.expanded = input.expanded.contains(&row.key);
        let expanded = row.expanded;
        rows.push(row);
        if !expanded {
            continue;
        }
        let mut servers: Vec<&ServerRow> = input
            .servers
            .get(&country.code)
            .map(|list| {
                list.iter()
                    .filter(|s| input.tab.holds(s.features))
                    .collect()
            })
            .unwrap_or_default();
        servers.sort_by(|a, b| natural(&a.name, &b.name));
        let by_city = if input.tab == Tab::SecureCore {
            Vec::new()
        } else {
            cities(&servers)
        };
        // A country with a single city shows its servers right under it.
        let nested = by_city.len() > 1;
        if !nested {
            for server in servers {
                let mut row = context.server(server);
                row.depth = 1;
                rows.push(row);
            }
            continue;
        }
        for (city, in_city) in &by_city {
            let mut row = context.city(&country.code, city, in_city, feature.map(|(_, f)| f));
            row.depth = 1;
            row.expanded = input.expanded.contains(&row.key);
            let open = row.expanded;
            rows.push(row);
            if !open {
                continue;
            }
            for server in in_city {
                let mut row = context.server(server);
                row.depth = 2;
                // The city row above says it.
                row.subtitle.clear();
                rows.push(row);
            }
        }
        // Servers that name no city.
        for server in servers.iter().filter(|s| s.city.is_none()) {
            let mut row = context.server(server);
            row.depth = 1;
            rows.push(row);
        }
    }
    rows
}

/// The rows of a search: the countries whose localized name holds `query`
/// or whose code is `query`, then the cities of `found` that hold it, then
/// every server of `found` (what `ListServers` with `Query` gave).
pub fn search_rows(
    query: &str,
    countries: &[CountryRow],
    found: &[ServerRow],
    max_tier: i32,
    name: &dyn Fn(&str) -> String,
) -> Vec<Row> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return Vec::new();
    }
    let context = Context {
        max_tier,
        current: None,
        name,
    };
    let mut matching: Vec<(String, &CountryRow)> = countries
        .iter()
        .map(|c| (name(&c.code), c))
        .filter(|(title, c)| {
            title.to_lowercase().contains(&query) || c.code.to_lowercase() == query
        })
        .collect();
    matching.sort_by(|a, b| by_name(&a.0, &b.0));
    let mut rows: Vec<Row> = matching
        .into_iter()
        .map(|(_, c)| context.country(c, None))
        .collect();
    let mut cities: BTreeMap<(String, String), Vec<&ServerRow>> = BTreeMap::new();
    for server in found {
        if let Some(city) = &server.city
            && city.to_lowercase().contains(&query)
        {
            cities
                .entry((server.exit_country.clone(), city.clone()))
                .or_default()
                .push(server);
        }
    }
    let mut cities: Vec<_> = cities.into_iter().collect();
    cities.sort_by(|a, b| by_name(&a.0.1, &b.0.1).then_with(|| a.0.0.cmp(&b.0.0)));
    rows.extend(
        cities
            .iter()
            .map(|((code, city), servers)| context.city(code, city, servers, None)),
    );
    rows.extend(found.iter().map(|s| context.server(s)));
    rows
}

fn text<'a>(target: &'a Target, key: &str) -> Option<&'a str> {
    match target.get(key) {
        Some(TargetValue::Text(text)) => Some(text),
        _ => None,
    }
}

fn feature_bits(target: &Target) -> u32 {
    match text(target, keys::FEATURE) {
        Some("secure-core") => SECURE_CORE,
        Some("tor") => TOR,
        Some("p2p") => P2P,
        _ => 0,
    }
}

/// `Country=CH;Feature=p2p`: the same target, the same text.
fn target_key(target: &Target) -> String {
    target
        .iter()
        .map(|(key, value)| match value {
            TargetValue::Text(text) => format!("{key}={text}"),
            TargetValue::Flag(flag) => format!("{key}={flag}"),
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The rows of the recents, in their order. A recent of a profile that is
/// gone gives no row.
pub fn recent_rows(
    recents: &[Recent],
    profiles: &[ProfileRow],
    name: &dyn Fn(&str) -> String,
) -> Vec<Row> {
    recents
        .iter()
        .filter_map(|recent| {
            let mut row = Row::new(
                RowKind::Recent,
                format!("recent:{}", target_key(&recent.target)),
                recent.target.clone(),
            );
            row.pinned = recent.pinned;
            row.features = feature_bits(&recent.target);
            if let Some(id) = text(&recent.target, keys::PROFILE) {
                let profile = profiles.iter().find(|p| p.id == id)?;
                row.title = profile.name.clone();
                row.code = text(&profile.target, keys::COUNTRY)
                    .unwrap_or_default()
                    .to_string();
            } else if let Some(server) = text(&recent.target, keys::SERVER) {
                row.title = server.to_string();
            } else if let Some(country) = text(&recent.target, keys::COUNTRY) {
                row.code = country.to_string();
                row.title = name(country);
                row.subtitle = text(&recent.target, keys::CITY)
                    .unwrap_or_default()
                    .to_string();
            }
            Some(row)
        })
        .collect()
}

/// The rows of the profiles, in their saved order. Profiles are refused on
/// the free plan.
pub fn profile_rows(
    profiles: &[ProfileRow],
    max_tier: i32,
    name: &dyn Fn(&str) -> String,
) -> Vec<Row> {
    profiles
        .iter()
        .map(|profile| {
            let mut row = Row::new(
                RowKind::Profile,
                format!("profile:{}", profile.id),
                text_target(&[(keys::PROFILE, &profile.id)]),
            );
            row.title = profile.name.clone();
            row.category = profile.category.clone();
            row.color = profile.color.clone();
            row.code = text(&profile.target, keys::COUNTRY)
                .unwrap_or_default()
                .to_string();
            if !row.code.is_empty() {
                row.subtitle = name(&row.code);
            }
            row.features = feature_bits(&profile.target);
            row.locked = max_tier == 0;
            row
        })
        .collect()
}
