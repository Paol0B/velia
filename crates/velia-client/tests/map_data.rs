//! The committed `assets/map/world.json` and the pins. Nothing here needs
//! `third_party/`.

use velia_client::client::CountryRow;
use velia_client::map_data::{is_on_land, map_data, pins};
use velia_core::geo::{MAP_HEIGHT, MAP_WIDTH, project};

fn country(code: &str, latitude: Option<f64>, longitude: Option<f64>) -> CountryRow {
    CountryRow {
        code: code.to_string(),
        servers: 3,
        available: 2,
        latitude,
        longitude,
        ..CountryRow::default()
    }
}

#[test]
fn world_json_is_small() {
    let size = std::fs::metadata(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../velia/assets/map/world.json"
    ))
    .expect("world.json")
    .len();
    assert!(size <= 400 * 1024, "{size} bytes");
}

#[test]
fn zurich_is_on_land() {
    let (x, y) = project(47.37, 8.54);
    assert!(is_on_land(x, y));
}

#[test]
fn atlantic_is_not_land() {
    let (x, y) = project(30.0, -40.0);
    assert!(!is_on_land(x, y));
}

#[test]
fn pins_use_core_projection() {
    let found = pins(&[country("CH", Some(46.8), Some(8.2))]);
    let (x, y) = project(46.8, 8.2);
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].code.as_str(), found[0].x, found[0].y),
        ("CH", x, y)
    );
    assert!(found[0].available);
}

#[test]
fn country_without_coordinates_has_no_pin() {
    let found = pins(&[
        country("XX", None, None),
        country("YY", Some(1.0), None),
        country("CH", Some(46.8), Some(8.2)),
    ]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].code, "CH");
}

#[test]
fn size_matches_core() {
    let data = map_data();
    assert_eq!(data.width, MAP_WIDTH);
    assert_eq!(data.height, MAP_HEIGHT);
    assert!(data.land.starts_with('M') && data.land.ends_with('Z'));
}

#[test]
fn well_known_cities_are_on_land() {
    for (name, latitude, longitude) in [
        ("Rome", 41.9, 12.5),
        ("Washington", 38.9, -77.0),
        ("Tokyo", 35.7, 139.7),
        ("Canberra", -35.3, 149.1),
        ("Brasilia", -15.8, -47.9),
    ] {
        let (x, y) = project(latitude, longitude);
        assert!(is_on_land(x, y), "{name}");
    }
}

#[test]
fn land_has_a_plausible_shape_count() {
    let land = &map_data().land;
    let rings = land.matches('M').count();
    let points = rings + land.matches('L').count();
    assert!((300..700).contains(&rings), "{rings} rings");
    assert!((5_000..16_000).contains(&points), "{points} points");
}
