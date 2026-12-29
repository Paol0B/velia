//! `velia-mapgen --geojson A.geojson [--geojson B.geojson …] --out world.json`

use std::fs;
use std::process::ExitCode;

use serde_json::json;
use velia_core::geo::{MAP_HEIGHT, MAP_WIDTH};
use velia_mapgen::{canvas_rings, encode_path, feature_paths, rings_from_geojson};

/// The commit of win-app the GeoJSON comes from.
const SOURCE_COMMIT: &str = "bd8380fe92c2b07f07ee6e48858307f12780fcb9";
/// Canvas units.
const TOLERANCE: f64 = 1.0;
/// Square canvas units.
const MIN_AREA: f64 = 12.0;
const USAGE: &str = "usage: velia-mapgen --geojson <file> [--geojson <file> ...] [--disputed <file> ...] --out <world.json>";

fn run() -> Result<(), String> {
    let mut inputs = Vec::new();
    let mut disputed = Vec::new();
    let mut out = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let value = args.next().ok_or(USAGE)?;
        match arg.as_str() {
            "--geojson" => inputs.push(value),
            "--disputed" => disputed.push(value),
            "--out" => out = Some(value),
            _ => return Err(USAGE.to_string()),
        }
    }
    let out = out.ok_or(USAGE)?;
    if inputs.is_empty() {
        return Err(USAGE.to_string());
    }
    let mut rings = Vec::new();
    let mut features = Vec::new();
    // Disputed areas stay in the land but are not shapes of a country.
    for (input, is_country) in inputs
        .iter()
        .map(|i| (i, true))
        .chain(disputed.iter().map(|i| (i, false)))
    {
        let text = fs::read_to_string(input).map_err(|e| format!("{input}: {e}"))?;
        let doc: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("{input}: {e}"))?;
        rings.extend(rings_from_geojson(&doc));
        if is_country {
            features.extend(feature_paths(&doc, TOLERANCE, MIN_AREA));
        }
    }
    let land = encode_path(&canvas_rings(&rings, TOLERANCE, MIN_AREA));
    let source = format!(
        "win-app src/Client/Common/ProtonVPN.Client.Common.UI/Assets/Map/Data/{{Map,MapDisputedAreas}}.geojson@{SOURCE_COMMIT}"
    );
    let world = json!({
        "source": source,
        "width": MAP_WIDTH as u32,
        "height": MAP_HEIGHT,
        "land": land,
        "features": features,
    });
    let text = serde_json::to_string(&world).map_err(|e| e.to_string())?;
    fs::write(&out, text + "\n").map_err(|e| format!("{out}: {e}"))
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("velia-mapgen: {message}");
            ExitCode::FAILURE
        }
    }
}
