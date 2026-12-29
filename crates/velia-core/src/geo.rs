//! Web Mercator (EPSG:3857) on a fixed canvas, shared by `velia-mapgen` and
//! the app: the land, the countries' points and the user's point all
//! go through [`project`].
//!
//! The canvas is [`MAP_WIDTH`] wide and spans the latitudes from [`LAT_MIN`]
//! to [`LAT_MAX`], north up: Antarctica is left out, as on win-app's default
//! view.

use std::f64::consts::PI;

/// Width of the canvas: the longitudes from -180 to 180.
pub const MAP_WIDTH: f64 = 4096.0;
/// Height of the canvas: `MAP_WIDTH` times the Mercator span of
/// `[LAT_MIN, LAT_MAX]` over 2π (a test checks the value).
pub const MAP_HEIGHT: f64 = 2_780.776_767_014_488;
/// The southern edge of the canvas, in degrees.
pub const LAT_MIN: f64 = -60.0;
/// The northern edge of the canvas, in degrees.
pub const LAT_MAX: f64 = 84.0;

/// The Mercator ordinate of `latitude` in degrees, in radians.
fn mercator(latitude: f64) -> f64 {
    latitude.to_radians().tan().asinh()
}

/// The point of the canvas for `latitude` and `longitude` in degrees: `x`
/// from 0 (180° W) to `MAP_WIDTH` (180° E), `y` from 0 (`LAT_MAX`) to
/// `MAP_HEIGHT` (`LAT_MIN`). A latitude outside the canvas is clamped to its
/// edge, and so is a longitude outside ±180°.
pub fn project(latitude: f64, longitude: f64) -> (f64, f64) {
    let latitude = latitude.clamp(LAT_MIN, LAT_MAX);
    let longitude = longitude.clamp(-180.0, 180.0);
    let x = (longitude + 180.0) / 360.0 * MAP_WIDTH;
    let y = (mercator(LAT_MAX) - mercator(latitude)) * MAP_WIDTH / (2.0 * PI);
    (x, y)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-9
    }

    #[test]
    fn height_is_the_mercator_span() {
        let span = (mercator(LAT_MAX) - mercator(LAT_MIN)) * MAP_WIDTH / (2.0 * PI);
        assert!(close(MAP_HEIGHT, span), "{span}");
        let (_, top) = project(LAT_MAX, 0.0);
        let (_, bottom) = project(LAT_MIN, 0.0);
        assert!(close(top, 0.0), "{top}");
        assert!(close(bottom, MAP_HEIGHT), "{bottom}");
    }

    #[test]
    fn origin_is_the_middle_of_the_width_on_the_equator() {
        let (x, y) = project(0.0, 0.0);
        assert!(close(x, 2048.0), "{x}");
        // The equator lies where the projection of [LAT_MIN, LAT_MAX] puts
        // 0°, between the two edges.
        let equator = mercator(LAT_MAX) * MAP_WIDTH / (2.0 * PI);
        assert!(close(y, equator), "{y} {equator}");
        assert!(0.0 < y && y < MAP_HEIGHT, "{y}");
    }

    #[test]
    fn latitude_is_clamped() {
        assert_eq!(project(90.0, 0.0), project(84.0, 0.0));
        assert_eq!(project(-90.0, 0.0), project(-60.0, 0.0));
    }

    #[test]
    fn longitude_spans_the_width() {
        for latitude in [-45.0, 0.0, 47.37] {
            assert_eq!(project(latitude, -180.0).0, 0.0);
            assert_eq!(project(latitude, 180.0).0, MAP_WIDTH);
        }
    }

    #[test]
    fn north_is_up() {
        let zurich = project(47.37, 8.54);
        let rome = project(41.9, 12.5);
        assert!(zurich.1 < rome.1, "{zurich:?} {rome:?}");
    }
}
