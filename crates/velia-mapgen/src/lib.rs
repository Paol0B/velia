//! Turns GeoJSON land into one SVG path on the canvas of
//! [`velia_core::geo`]. Run at development time; the result is committed.

use serde_json::Value;
use velia_core::geo::project;

/// A ring of `(x, y)` points.
pub type Ring = Vec<(f64, f64)>;

fn point(value: &Value) -> Option<(f64, f64)> {
    let pair = value.as_array()?;
    Some((pair.first()?.as_f64()?, pair.get(1)?.as_f64()?))
}

fn polygon(value: &Value, rings: &mut Vec<Ring>) {
    for ring in value.as_array().into_iter().flatten() {
        let points: Ring = ring
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(point)
            .collect();
        if !points.is_empty() {
            rings.push(points);
        }
    }
}

fn geometry(geometry: &Value, rings: &mut Vec<Ring>) {
    let coordinates = &geometry["coordinates"];
    match geometry["type"].as_str() {
        Some("Polygon") => polygon(coordinates, rings),
        Some("MultiPolygon") => {
            for part in coordinates.as_array().into_iter().flatten() {
                polygon(part, rings);
            }
        }
        Some("GeometryCollection") => {
            for part in geometry["geometries"].as_array().into_iter().flatten() {
                self::geometry(part, rings);
            }
        }
        _ => {}
    }
}

/// Every ring of the Polygon and MultiPolygon geometries of a GeoJSON
/// document (a FeatureCollection, a Feature or a bare geometry), as
/// `(longitude, latitude)`. Holes come out as rings like the others; the
/// caller decides how to fill them.
pub fn rings_from_geojson(json: &Value) -> Vec<Ring> {
    let mut rings = Vec::new();
    match json["type"].as_str() {
        Some("FeatureCollection") => {
            for feature in json["features"].as_array().into_iter().flatten() {
                geometry(&feature["geometry"], &mut rings);
            }
        }
        Some("Feature") => geometry(&json["geometry"], &mut rings),
        _ => geometry(json, &mut rings),
    }
    rings
}

/// One canvas path per feature of a FeatureCollection, in order, with the
/// same projection, simplification and minimum area as the land. Features
/// left without rings are dropped.
pub fn feature_paths(json: &Value, tolerance: f64, min_area: f64) -> Vec<String> {
    json["features"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|feature| {
            let mut rings = Vec::new();
            geometry(&feature["geometry"], &mut rings);
            let path = encode_path(&canvas_rings(&rings, tolerance, min_area));
            (!path.is_empty()).then_some(path)
        })
        .collect()
}

/// The distance from `p` to the segment `a`-`b`.
fn distance(p: (f64, f64), a: (f64, f64), b: (f64, f64)) -> f64 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let length = dx * dx + dy * dy;
    let t = if length == 0.0 {
        0.0
    } else {
        (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / length).clamp(0.0, 1.0)
    };
    ((p.0 - a.0 - t * dx).hypot(p.1 - a.1 - t * dy)).abs()
}

fn keep(points: &[(f64, f64)], tolerance: f64, kept: &mut [bool]) {
    let (first, last) = (0, points.len() - 1);
    let mut stack = vec![(first, last)];
    while let Some((from, to)) = stack.pop() {
        let mut far = (0.0, None);
        for (i, p) in points.iter().enumerate().take(to).skip(from + 1) {
            let d = distance(*p, points[from], points[to]);
            if d > far.0 {
                far = (d, Some(i));
            }
        }
        if let (d, Some(i)) = far
            && d > tolerance
        {
            kept[i] = true;
            stack.push((from, i));
            stack.push((i, to));
        }
    }
}

/// Douglas-Peucker: the points that stay within `tolerance` of the line.
/// The first and the last point always stay, so a closed ring stays closed.
pub fn simplify(ring: &[(f64, f64)], tolerance: f64) -> Ring {
    if ring.len() < 3 {
        return ring.to_vec();
    }
    let mut kept = vec![false; ring.len()];
    kept[0] = true;
    kept[ring.len() - 1] = true;
    keep(ring, tolerance, &mut kept);
    ring.iter()
        .zip(kept)
        .filter_map(|(p, k)| k.then_some(*p))
        .collect()
}

/// The area of a ring (shoelace), always positive.
pub fn area(ring: &[(f64, f64)]) -> f64 {
    let n = ring.len();
    let twice: f64 = (0..n)
        .map(|i| {
            let (a, b) = (ring[i], ring[(i + 1) % n]);
            a.0 * b.1 - b.0 * a.1
        })
        .sum();
    twice.abs() / 2.0
}

/// Projects `rings` (longitude, latitude), simplifies them by `tolerance`
/// canvas units and drops those whose area is under `min_area` square units
/// (before and after simplifying).
pub fn canvas_rings(rings: &[Ring], tolerance: f64, min_area: f64) -> Vec<Ring> {
    rings
        .iter()
        .filter_map(|ring| {
            let projected: Ring = ring.iter().map(|&(lon, lat)| project(lat, lon)).collect();
            if area(&projected) < min_area {
                return None;
            }
            let simple = simplify(&projected, tolerance);
            (simple.len() >= 4 && area(&simple) >= min_area).then_some(simple)
        })
        .collect()
}

/// `M x y L x y … Z` per ring, one decimal, no spaces around the commands.
/// A last point equal to the first is left out: `Z` closes the ring.
pub fn encode_path(rings: &[Ring]) -> String {
    let mut path = String::new();
    for ring in rings {
        let points = match ring.split_last() {
            Some((last, rest)) if rest.len() > 1 && Some(last) == rest.first() => rest,
            _ => ring.as_slice(),
        };
        for (i, (x, y)) in points.iter().enumerate() {
            path.push(if i == 0 { 'M' } else { 'L' });
            path.push_str(&format!("{x:.1} {y:.1}"));
        }
        if !points.is_empty() {
            path.push('Z');
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn polygon_and_multipolygon_rings() {
        let doc = json!({
            "type": "FeatureCollection",
            "features": [
                {"type": "Feature", "geometry": {"type": "Polygon", "coordinates": [
                    [[0.0, 0.0], [1.0, 0.0], [1.0, 1.0], [0.0, 0.0]],
                    [[0.2, 0.1], [0.5, 0.1], [0.5, 0.4], [0.2, 0.1]]
                ]}},
                {"type": "Feature", "geometry": {"type": "MultiPolygon", "coordinates": [
                    [[[10.0, 10.0], [11.0, 10.0], [11.0, 11.0], [10.0, 10.0]]],
                    [[[20.0, 20.0], [21.0, 20.0], [21.0, 21.0], [20.0, 20.0]]]
                ]}},
                {"type": "Feature", "geometry": {"type": "Point", "coordinates": [5.0, 5.0]}}
            ]
        });
        let rings = rings_from_geojson(&doc);
        assert_eq!(rings.len(), 4);
        assert_eq!(rings[0][1], (1.0, 0.0));
        assert_eq!(rings[3][0], (20.0, 20.0));
    }

    #[test]
    fn simplify_keeps_ring_closed_and_ends() {
        let ring = vec![
            (0.0, 0.0),
            (10.0, 0.0),
            (10.0, 10.0),
            (0.0, 10.0),
            (0.0, 0.0),
        ];
        let simple = simplify(&ring, 0.5);
        assert_eq!(simple.first(), simple.last());
        assert_eq!(simple.first(), Some(&(0.0, 0.0)));
        assert_eq!(simple.len(), 5);
    }

    #[test]
    fn simplify_drops_collinear_points() {
        let ring = vec![
            (0.0, 0.0),
            (5.0, 0.0),
            (10.0, 0.0),
            (10.0, 10.0),
            (5.0, 5.0),
            (0.0, 0.0),
        ];
        let simple = simplify(&ring, 0.1);
        assert_eq!(
            simple,
            vec![(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 0.0)]
        );
    }

    #[test]
    fn tiny_rings_are_dropped() {
        // A 1 x 1 degree square is large; a 0.001 degree one is under 4
        // square canvas units.
        let big = vec![(0.0, 0.0), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0), (0.0, 0.0)];
        let tiny = vec![
            (0.0, 0.0),
            (0.001, 0.0),
            (0.001, 0.001),
            (0.0, 0.001),
            (0.0, 0.0),
        ];
        let kept = canvas_rings(&[big, tiny], 0.75, 4.0);
        assert_eq!(kept.len(), 1);
        assert!(area(&kept[0]) > 100.0);
    }

    #[test]
    fn feature_paths_one_per_feature_in_order() {
        let square = |x: f64| {
            json!({"type": "Feature", "properties": {}, "geometry": {"type": "Polygon", "coordinates": [
                [[x, 0.0], [x + 1.0, 0.0], [x + 1.0, 1.0], [x, 1.0], [x, 0.0]]
            ]}})
        };
        let doc = json!({"type": "FeatureCollection", "features": [
            square(0.0),
            {"type": "Feature", "geometry": {"type": "Point", "coordinates": [5.0, 5.0]}},
            square(10.0)
        ]});
        let paths = feature_paths(&doc, 0.75, 4.0);
        assert_eq!(paths.len(), 2);
        let first = canvas_rings(&rings_from_geojson(&square(0.0)), 0.75, 4.0);
        assert_eq!(paths[0], encode_path(&first));
        assert_ne!(paths[0], paths[1]);
        assert!(paths.iter().all(|p| p.starts_with('M') && p.ends_with('Z')));
    }

    #[test]
    fn path_encoding() {
        let ring = vec![(0.0, 0.0), (10.0, 0.0), (10.0, 10.0)];
        assert_eq!(encode_path(&[ring]), "M0.0 0.0L10.0 0.0L10.0 10.0Z");
        let closed = vec![(0.0, 0.0), (10.0, 0.0), (10.0, 10.0), (0.0, 0.0)];
        assert_eq!(encode_path(&[closed]), "M0.0 0.0L10.0 0.0L10.0 10.0Z");
    }
}
