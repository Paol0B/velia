//! The flat rows of the lists of the app: connection list, search, recents
//! and profiles.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use velia_client::client::{ConnectionInfo, CountryRow, ProfileRow, ServerRow, Target};
use velia_client::lists::{
    ListInput, Row, RowKind, Tab, connection_rows, profile_rows, recent_rows, search_rows,
};
use velia_core::recents::{Recent, TargetValue};

fn name(code: &str) -> String {
    match code {
        "CH" => "Switzerland",
        "IT" => "Italy",
        "SE" => "Sweden",
        "US" => "United States",
        other => other,
    }
    .to_string()
}

fn country(code: &str, features: u32) -> CountryRow {
    CountryRow {
        code: code.to_string(),
        servers: 2,
        available: 2,
        features,
        latitude: None,
        longitude: None,
    }
}

fn countries() -> Vec<CountryRow> {
    vec![
        country("CH", 1 | 4 | 8),
        country("IT", 2),
        country("SE", 4),
        country("US", 8),
    ]
}

fn server(
    name: &str,
    exit: &str,
    entry: &str,
    city: Option<&str>,
    tier: u32,
    features: u32,
) -> ServerRow {
    ServerRow {
        name: name.to_string(),
        exit_country: exit.to_string(),
        entry_country: entry.to_string(),
        city: city.map(str::to_string),
        tier,
        features,
        load: 40,
        score: 1.0,
        enabled: true,
        available: true,
    }
}

fn servers() -> HashMap<String, Vec<ServerRow>> {
    HashMap::from([
        (
            "CH".to_string(),
            vec![
                server("CH#1", "CH", "CH", Some("Zurich"), 0, 0),
                server("CH#2", "CH", "CH", Some("Zurich"), 2, 4),
                server("CH#3", "CH", "CH", Some("Geneva"), 2, 8),
                server("IS-CH#1", "CH", "IS", None, 2, 1),
            ],
        ),
        (
            "SE".to_string(),
            vec![
                server("SE#1", "SE", "SE", Some("Stockholm"), 0, 0),
                server("SE#2", "SE", "SE", Some("Gothenburg"), 2, 4),
            ],
        ),
    ])
}

fn target(pairs: &[(&str, &str)]) -> Target {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), TargetValue::Text(v.to_string())))
        .collect()
}

/// The countries open, and every city of theirs.
fn expanded(codes: &[&str]) -> BTreeSet<String> {
    let mut keys = countries_only(codes);
    for code in codes {
        for server in servers().get(*code).into_iter().flatten() {
            if let Some(city) = &server.city {
                keys.insert(format!("city:{code}/{city}"));
            }
        }
    }
    keys
}

fn countries_only(codes: &[&str]) -> BTreeSet<String> {
    codes.iter().map(|c| format!("country:{c}")).collect()
}

struct Fixture {
    countries: Vec<CountryRow>,
    servers: HashMap<String, Vec<ServerRow>>,
    expanded: BTreeSet<String>,
    max_tier: i32,
    current: Option<ConnectionInfo>,
}

impl Fixture {
    fn new() -> Self {
        Fixture {
            countries: countries(),
            servers: servers(),
            expanded: BTreeSet::new(),
            max_tier: 2,
            current: None,
        }
    }

    fn rows(&self, tab: Tab) -> Vec<Row> {
        connection_rows(&ListInput {
            tab,
            countries: &self.countries,
            servers: &self.servers,
            expanded: &self.expanded,
            max_tier: self.max_tier,
            current: self.current.as_ref(),
            name: &name,
        })
    }
}

fn titles(rows: &[Row], kind: RowKind) -> Vec<String> {
    rows.iter()
        .filter(|r| r.kind == kind)
        .map(|r| r.title.clone())
        .collect()
}

fn find<'a>(rows: &'a [Row], title: &str) -> &'a Row {
    rows.iter()
        .find(|r| r.title == title)
        .unwrap_or_else(|| panic!("no row {title}"))
}

#[test]
fn countries_sorted_by_localized_name() {
    let rows = Fixture::new().rows(Tab::All);
    assert_eq!(
        titles(&rows, RowKind::Country),
        ["Italy", "Sweden", "Switzerland", "United States"]
    );
    let ch = find(&rows, "Switzerland");
    assert_eq!(ch.code, "CH");
    assert_eq!(ch.depth, 0);
    assert_eq!(ch.key, "country:CH");
}

#[test]
fn fastest_row_first_on_all_tab_only() {
    let fixture = Fixture::new();
    let all = fixture.rows(Tab::All);
    assert_eq!(all[0].kind, RowKind::Fastest);
    assert_eq!(all.iter().filter(|r| r.kind == RowKind::Fastest).count(), 1);
    for tab in [Tab::SecureCore, Tab::P2p, Tab::Tor] {
        let rows = fixture.rows(tab);
        assert!(rows.iter().all(|r| r.kind != RowKind::Fastest), "{tab:?}");
    }
}

#[test]
fn tabs_filter_by_feature_bits() {
    let fixture = Fixture::new();
    assert_eq!(
        titles(&fixture.rows(Tab::SecureCore), RowKind::Country),
        ["Switzerland"]
    );
    assert_eq!(titles(&fixture.rows(Tab::Tor), RowKind::Country), ["Italy"]);
    assert_eq!(
        titles(&fixture.rows(Tab::P2p), RowKind::Country),
        ["Sweden", "Switzerland"]
    );
    assert_eq!(Tab::All.as_str(), "all");
    assert_eq!(Tab::SecureCore.as_str(), "secure-core");
    assert_eq!(Tab::P2p.as_str(), "p2p");
    assert_eq!(Tab::Tor.as_str(), "tor");
    assert_eq!(Tab::parse("p2p"), Some(Tab::P2p));
    assert_eq!(Tab::parse("nope"), None);
}

#[test]
fn expanded_country_shows_its_cities_closed() {
    let mut fixture = Fixture::new();
    fixture.expanded = countries_only(&["CH"]);
    let rows = fixture.rows(Tab::All);
    let at = rows.iter().position(|r| r.key == "country:CH").unwrap();
    assert!(rows[at].expanded);
    let children: Vec<(RowKind, &str, u8, bool)> = rows[at + 1..at + 3]
        .iter()
        .map(|r| (r.kind, r.title.as_str(), r.depth, r.expanded))
        .collect();
    assert_eq!(
        children,
        [
            (RowKind::City, "Geneva", 1, false),
            (RowKind::City, "Zurich", 1, false),
        ]
    );
    assert_eq!(rows[at + 3].kind, RowKind::Country);
    assert!(titles(&rows, RowKind::Server).is_empty());
}

#[test]
fn open_city_shows_its_servers_under_it() {
    let mut fixture = Fixture::new();
    fixture.expanded = expanded(&["CH"]);
    let rows = fixture.rows(Tab::All);
    let at = rows.iter().position(|r| r.key == "country:CH").unwrap();
    let children: Vec<(RowKind, &str, u8)> = rows[at + 1..at + 6]
        .iter()
        .map(|r| (r.kind, r.title.as_str(), r.depth))
        .collect();
    assert_eq!(
        children,
        [
            (RowKind::City, "Geneva", 1),
            (RowKind::Server, "CH#3", 2),
            (RowKind::City, "Zurich", 1),
            (RowKind::Server, "CH#1", 2),
            (RowKind::Server, "CH#2", 2),
        ]
    );
    // Secure Core servers belong to their own tab.
    assert!(rows.iter().all(|r| r.title != "IS-CH#1"));
    // The city row says the city: its servers do not repeat it.
    assert_eq!(find(&rows, "CH#3").subtitle, "");
    assert!(find(&rows, "Zurich").expanded);
    // Other countries stay closed.
    assert!(!find(&rows, "Sweden").expanded);
    assert_eq!(titles(&rows, RowKind::Server).len(), 3);
}

#[test]
fn country_with_one_city_lists_its_servers_directly() {
    let mut fixture = Fixture::new();
    fixture.expanded = countries_only(&["CH"]);
    fixture
        .servers
        .get_mut("CH")
        .unwrap()
        .retain(|s| s.city.as_deref() == Some("Zurich") || s.city.is_none());
    let rows = fixture.rows(Tab::All);
    let at = rows.iter().position(|r| r.key == "country:CH").unwrap();
    let children: Vec<(RowKind, &str, u8)> = rows[at + 1..at + 3]
        .iter()
        .map(|r| (r.kind, r.title.as_str(), r.depth))
        .collect();
    assert_eq!(
        children,
        [(RowKind::Server, "CH#1", 1), (RowKind::Server, "CH#2", 1)]
    );
    assert!(titles(&rows, RowKind::City).is_empty());
    assert_eq!(find(&rows, "CH#1").subtitle, "Zurich");
}

#[test]
fn secure_core_rows_name_the_entry_country() {
    let mut fixture = Fixture::new();
    fixture.expanded = expanded(&["CH"]);
    let rows = fixture.rows(Tab::SecureCore);
    assert_eq!(titles(&rows, RowKind::City), Vec::<String>::new());
    assert_eq!(titles(&rows, RowKind::Server), ["IS-CH#1"]);
    let sc = find(&rows, "IS-CH#1");
    assert_eq!(sc.code, "CH");
    assert_eq!(sc.entry_code, "IS");
    assert_eq!(sc.subtitle, name("IS"));
}

#[test]
fn free_plan_locks_every_choice_but_fastest() {
    let mut fixture = Fixture::new();
    fixture.max_tier = 0;
    fixture.expanded = expanded(&["CH", "SE"]);
    let rows = fixture.rows(Tab::All);
    for row in &rows {
        assert_eq!(row.locked, row.kind != RowKind::Fastest, "{}", row.title);
    }
}

#[test]
fn paid_plan_locks_higher_tiers() {
    let mut fixture = Fixture::new();
    fixture.expanded = expanded(&["CH"]);
    fixture
        .servers
        .get_mut("CH")
        .unwrap()
        .push(server("CH#4", "CH", "CH", Some("Bern"), 3, 0));
    fixture.expanded.insert("city:CH/Bern".to_string());
    let rows = fixture.rows(Tab::All);
    assert!(find(&rows, "CH#4").locked);
    assert!(
        find(&rows, "Bern").locked,
        "every server of the city is locked"
    );
    assert!(!find(&rows, "CH#2").locked);
    assert!(!find(&rows, "Zurich").locked);
    assert!(!find(&rows, "Switzerland").locked);
}

#[test]
fn unknown_plan_locks_nothing() {
    let mut fixture = Fixture::new();
    fixture.max_tier = -1;
    fixture.expanded = expanded(&["CH", "SE"]);
    let rows = fixture.rows(Tab::All);
    assert!(rows.iter().all(|r| !r.locked));
}

#[test]
fn maintenance_rows() {
    let mut fixture = Fixture::new();
    fixture.expanded = expanded(&["CH"]);
    for server in fixture.servers.get_mut("CH").unwrap() {
        if server.city.as_deref() == Some("Geneva") {
            server.enabled = false;
            server.available = false;
        }
    }
    fixture.countries[3].available = 0;
    let rows = fixture.rows(Tab::All);
    assert!(find(&rows, "CH#3").maintenance);
    assert!(find(&rows, "Geneva").maintenance);
    assert!(!find(&rows, "CH#1").maintenance);
    assert!(!find(&rows, "Zurich").maintenance);
    assert!(!find(&rows, "Switzerland").maintenance);
    assert!(find(&rows, "United States").maintenance);
}

#[test]
fn current_connection_is_marked() {
    let mut fixture = Fixture::new();
    fixture.expanded = expanded(&["CH"]);
    fixture.current = Some(ConnectionInfo {
        server: Some("CH#1".to_string()),
        country: Some("CH".to_string()),
        city: Some("Zurich".to_string()),
        ..ConnectionInfo::default()
    });
    let rows = fixture.rows(Tab::All);
    let current: Vec<&str> = rows
        .iter()
        .filter(|r| r.current)
        .map(|r| r.title.as_str())
        .collect();
    assert_eq!(current, ["Switzerland", "Zurich", "CH#1"]);
}

#[test]
fn servers_changed_keeps_expansion() {
    let mut fixture = Fixture::new();
    fixture.expanded = expanded(&["CH"]);
    let before = fixture.rows(Tab::All);
    assert!(before.iter().any(|r| r.title == "CH#2"));
    // A refresh: new loads and a new server.
    let ch = fixture.servers.get_mut("CH").unwrap();
    ch[1].load = 90;
    ch.push(server("CH#5", "CH", "CH", Some("Zurich"), 2, 0));
    let after = fixture.rows(Tab::All);
    assert!(find(&after, "Switzerland").expanded);
    assert_eq!(find(&after, "CH#2").load, 90);
    assert!(after.iter().any(|r| r.title == "CH#5"));
    assert_eq!(fixture.expanded, expanded(&["CH"]));
}

#[test]
fn search_matches_names_and_codes() {
    let rows = search_rows("swi", &countries(), &[], 2, &name);
    assert_eq!(titles(&rows, RowKind::Country), ["Switzerland"]);
    let found: Vec<ServerRow> = servers()["CH"].clone();
    let rows = search_rows("ch", &countries(), &found, 2, &name);
    assert_eq!(titles(&rows, RowKind::Country), ["Switzerland"]);
    let servers = titles(&rows, RowKind::Server);
    for name in ["CH#1", "CH#2", "CH#3"] {
        assert!(servers.contains(&name.to_string()), "{name} in {servers:?}");
    }
    assert!(search_rows("", &countries(), &found, 2, &name).is_empty());
}

#[test]
fn search_groups_countries_cities_servers() {
    let found = vec![
        server("SE#1", "SE", "SE", Some("Stockholm"), 0, 0),
        server("CH#3", "CH", "CH", Some("Geneva"), 2, 8),
        server("US-NY#1", "US", "US", Some("New York"), 0, 0),
    ];
    let rows = search_rows("s", &countries(), &found, 2, &name);
    let order: Vec<RowKind> = rows.iter().map(|r| r.kind).collect();
    let rank = |kind: &RowKind| match kind {
        RowKind::Country => 0,
        RowKind::City => 1,
        RowKind::Server => 2,
        _ => 3,
    };
    assert!(
        order.windows(2).all(|w| rank(&w[0]) <= rank(&w[1])),
        "{order:?}"
    );
    assert_eq!(
        titles(&rows, RowKind::Country),
        ["Sweden", "Switzerland", "United States"]
    );
    assert_eq!(titles(&rows, RowKind::City), ["Stockholm"]);
    assert_eq!(titles(&rows, RowKind::Server).len(), 3);
    assert!(rows.iter().all(|r| r.depth == 0));
}

fn profile(id: &str, name: &str, target: Target) -> ProfileRow {
    ProfileRow {
        id: id.to_string(),
        name: name.to_string(),
        category: "speed".to_string(),
        color: "purple".to_string(),
        target,
        ..ProfileRow::default()
    }
}

#[test]
fn recent_rows_follow_recents() {
    let recents = vec![
        Recent {
            target: target(&[("Server", "CH#1")]),
            pinned: true,
        },
        Recent {
            target: target(&[("Country", "SE")]),
            pinned: false,
        },
        Recent {
            target: target(&[("Profile", "gone")]),
            pinned: false,
        },
        Recent {
            target: target(&[("Profile", "work")]),
            pinned: false,
        },
    ];
    let profiles = vec![profile("work", "Work", target(&[("Country", "IT")]))];
    let rows = recent_rows(&recents, &profiles, &name);
    let shown: Vec<(&str, bool)> = rows.iter().map(|r| (r.title.as_str(), r.pinned)).collect();
    assert_eq!(shown, [("CH#1", true), ("Sweden", false), ("Work", false)]);
    assert!(rows.iter().all(|r| r.kind == RowKind::Recent));
    assert_eq!(rows[1].code, "SE");
    assert_eq!(rows[2].code, "IT");
    assert_eq!(rows[2].target, target(&[("Profile", "work")]));
    let keys: BTreeSet<&str> = rows.iter().map(|r| r.key.as_str()).collect();
    assert_eq!(keys.len(), 3, "keys are unique");
}

#[test]
fn targets_of_rows() {
    let mut fixture = Fixture::new();
    fixture.expanded = expanded(&["CH"]);
    let all = fixture.rows(Tab::All);
    assert_eq!(all[0].target, Target::new());
    assert_eq!(
        find(&all, "Switzerland").target,
        target(&[("Country", "CH")])
    );
    assert_eq!(
        find(&all, "Zurich").target,
        target(&[("Country", "CH"), ("City", "Zurich")])
    );
    assert_eq!(find(&all, "CH#2").target, target(&[("Server", "CH#2")]));
    let sc = fixture.rows(Tab::SecureCore);
    assert_eq!(
        find(&sc, "Switzerland").target,
        target(&[("Country", "CH"), ("Feature", "secure-core")])
    );
    assert_eq!(
        find(&sc, "IS-CH#1").target,
        target(&[("Server", "IS-CH#1")])
    );
    let p2p = fixture.rows(Tab::P2p);
    assert_eq!(
        find(&p2p, "Switzerland").target,
        target(&[("Country", "CH"), ("Feature", "p2p")])
    );
    let tor = fixture.rows(Tab::Tor);
    assert_eq!(
        find(&tor, "Italy").target,
        target(&[("Country", "IT"), ("Feature", "tor")])
    );
    let profiles = vec![profile("work", "Work", target(&[("Country", "IT")]))];
    let rows = profile_rows(&profiles, 2, &name);
    assert_eq!(rows[0].kind, RowKind::Profile);
    assert_eq!(rows[0].target, target(&[("Profile", "work")]));
    assert_eq!(rows[0].code, "IT");
    assert!(!rows[0].locked);
    // The icon of the profile: its category and color.
    assert_eq!(
        (rows[0].category.as_str(), rows[0].color.as_str()),
        ("speed", "purple")
    );
    // Profiles are refused on the free plan.
    assert!(profile_rows(&profiles, 0, &name)[0].locked);
    let _: BTreeMap<String, TargetValue> = rows[0].target.clone();
}

#[test]
fn row_kinds_have_names() {
    let names: Vec<&str> = [
        RowKind::Fastest,
        RowKind::Country,
        RowKind::City,
        RowKind::Server,
        RowKind::Profile,
        RowKind::Recent,
    ]
    .iter()
    .map(|k| k.as_str())
    .collect();
    assert_eq!(
        names,
        ["fastest", "country", "city", "server", "profile", "recent"]
    );
}
