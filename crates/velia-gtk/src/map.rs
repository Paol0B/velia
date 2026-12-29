//! The world map: the country of the connection and where the user is.
//! Choosing a country opens its page. Everything the map does is in the
//! list of the locations too, so a screen reader gets one sentence.

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use gtk::{gdk, glib, graphene, gsk};
use velia_client::map_data::{CountryShapes, Pin, map_data, pins};
use velia_core::geo::{MAP_HEIGHT, MAP_WIDTH, project};
use velia_dbus::connection_state;

use crate::core::{Change, core};
use crate::{countries, locations, t};

/// The size asked for; beside the state it gets all the room there is.
const WIDTH: i32 = 480;
const HEIGHT: i32 = 220;
const MAX_ZOOM: f64 = 24.0;
/// The zoom on the country of the connection, and on the user's.
const CONNECTED_ZOOM: f64 = 4.0;
const HOME_ZOOM: f64 = 2.0;
const ZOOM_STEP: f64 = 1.5;
const FLIGHT_MS: u32 = 900;
/// How wide the borders are, in pixels.
const BORDER: f32 = 0.8;
/// How near to a dot a click reaches it, in pixels.
const REACH: f64 = 10.0;

/// What the widget shows: the point of the canvas in its middle, and the
/// zoom from the size that fills it.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Look {
    x: f64,
    y: f64,
    zoom: f64,
}

const WORLD: Look = Look {
    x: MAP_WIDTH / 2.0,
    y: MAP_HEIGHT * 0.45,
    zoom: 1.0,
};

/// Pixels per unit of the canvas that make it fill `width` × `height`.
fn fill(width: f64, height: f64) -> f64 {
    (width / MAP_WIDTH).max(height / MAP_HEIGHT)
}

impl Look {
    fn scale(self, width: f64, height: f64) -> f64 {
        fill(width, height) * self.zoom
    }

    /// The same look with nothing beyond the edges of the canvas in sight.
    fn within(self, width: f64, height: f64) -> Look {
        let zoom = self.zoom.clamp(1.0, MAX_ZOOM);
        let scale = fill(width, height) * zoom;
        let inside = |at: f64, seen: f64, all: f64| {
            let half = seen / scale / 2.0;
            if half * 2.0 >= all {
                all / 2.0
            } else {
                at.clamp(half, all - half)
            }
        };
        Look {
            x: inside(self.x, width, MAP_WIDTH),
            y: inside(self.y, height, MAP_HEIGHT),
            zoom,
        }
    }

    /// Between this look (`at` 0) and `to` (`at` 1); the zoom goes evenly to
    /// the eye.
    fn towards(self, to: Look, at: f64) -> Look {
        let mix = |a: f64, b: f64| a + (b - a) * at;
        Look {
            x: mix(self.x, to.x),
            y: mix(self.y, to.y),
            zoom: mix(self.zoom.ln(), to.zoom.ln()).exp(),
        }
    }
}

/// The tones of the map, in the light and in the dark style.
struct Tones {
    sea: gdk::RGBA,
    /// Land without servers for the user, with them, and under the pointer.
    land: gdk::RGBA,
    served: gdk::RGBA,
    hovered: gdk::RGBA,
}

impl Tones {
    fn new(dark: bool) -> Tones {
        let grey = |level: f32| gdk::RGBA::new(level, level, level + 0.01, 1.0);
        let [sea, land, served, hovered] = if dark {
            [0.17, 0.25, 0.38, 0.52]
        } else {
            [0.985, 0.92, 0.80, 0.66]
        };
        Tones {
            sea: grey(sea),
            land: grey(land),
            served: grey(served),
            hovered: grey(hovered),
        }
    }
}

/// A shape of the map and the box around it, in the units of the canvas.
pub struct Shape {
    path: gsk::Path,
    around: graphene::Rect,
}

impl Shape {
    fn parse(path: &str) -> Option<Shape> {
        let path = gsk::Path::parse(path).ok()?;
        let around = path.bounds()?;
        Some(Shape { path, around })
    }
}

mod imp {
    use super::*;

    pub struct WorldMap {
        pub(super) look: Cell<Look>,
        /// Where the look goes: the size of the widget may change on the way.
        pub(super) target: Cell<Look>,
        pub(super) flight: OnceCell<adw::TimedAnimation>,
        pub(super) from: Cell<Look>,
        pub(super) shapes: RefCell<CountryShapes>,
        pub(super) pins: RefCell<Vec<Pin>>,
        /// The country of the connection, and the point the user is at.
        pub(super) current: RefCell<Option<String>>,
        pub(super) home: Cell<Option<(f64, f64)>>,
        pub(super) hovered: RefCell<Option<String>>,
        /// The shapes of the map file.
        pub(super) land: OnceCell<Vec<Shape>>,
        /// The shapes of the countries with servers for the user.
        pub(super) served: RefCell<Vec<(Shape, String)>>,
    }

    impl Default for WorldMap {
        fn default() -> Self {
            Self {
                look: Cell::new(WORLD),
                target: Cell::new(WORLD),
                flight: OnceCell::new(),
                from: Cell::new(WORLD),
                shapes: RefCell::default(),
                pins: RefCell::default(),
                current: RefCell::default(),
                home: Cell::default(),
                hovered: RefCell::default(),
                land: OnceCell::new(),
                served: RefCell::default(),
            }
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for WorldMap {
        const NAME: &'static str = "VeliaWorldMap";
        type Type = super::WorldMap;
        type ParentType = gtk::Widget;

        fn class_init(class: &mut Self::Class) {
            class.set_css_name("worldmap");
            class.set_accessible_role(gtk::AccessibleRole::Img);
        }
    }

    impl ObjectImpl for WorldMap {}

    impl WidgetImpl for WorldMap {
        fn measure(&self, orientation: gtk::Orientation, _for_size: i32) -> (i32, i32, i32, i32) {
            match orientation {
                gtk::Orientation::Horizontal => (0, WIDTH, -1, -1),
                _ => (HEIGHT, HEIGHT, -1, -1),
            }
        }

        fn size_allocate(&self, width: i32, height: i32, baseline: i32) {
            self.parent_size_allocate(width, height, baseline);
            let look = self.look.get();
            self.look.set(look.within(width.into(), height.into()));
        }

        fn query_tooltip(&self, x: i32, y: i32, _keyboard: bool, tooltip: &gtk::Tooltip) -> bool {
            let country = self.obj().country_at(x.into(), y.into());
            tooltip.set_text(country.map(|code| countries::name(&code)).as_deref());
            self.obj().country_at(x.into(), y.into()).is_some()
        }

        fn snapshot(&self, snapshot: &gtk::Snapshot) {
            let map = self.obj();
            let (width, height) = (f64::from(map.width()), f64::from(map.height()));
            let look = self.look.get();
            let scale = look.scale(width, height);
            let style = adw::StyleManager::for_display(&map.display());
            let tones = Tones::new(style.is_dark());
            let accent = style.accent_color_rgba();
            let current = self.current.borrow();
            let hovered = self.hovered.borrow();

            snapshot.append_color(
                &tones.sea,
                &graphene::Rect::new(0.0, 0.0, width as f32, height as f32),
            );
            // What is out of sight is not drawn.
            let seen = graphene::Rect::new(
                (look.x - width / 2.0 / scale) as f32,
                (look.y - height / 2.0 / scale) as f32,
                (width / scale) as f32,
                (height / scale) as f32,
            );
            let border = gsk::Stroke::new(BORDER / scale as f32);
            let draw = |shape: &Shape, color: &gdk::RGBA| {
                if shape.around.intersection(&seen).is_some() {
                    snapshot.append_fill(&shape.path, gsk::FillRule::EvenOdd, color);
                    snapshot.append_stroke(&shape.path, &border, &tones.sea);
                }
            };
            snapshot.save();
            snapshot.translate(&graphene::Point::new(
                (width / 2.0 - look.x * scale) as f32,
                (height / 2.0 - look.y * scale) as f32,
            ));
            snapshot.scale(scale as f32, scale as f32);
            for shape in self.land.get().into_iter().flatten() {
                draw(shape, &tones.land);
            }
            for (shape, code) in &*self.served.borrow() {
                let color = if current.as_ref() == Some(code) {
                    &accent
                } else if hovered.as_ref() == Some(code) {
                    &tones.hovered
                } else {
                    &tones.served
                };
                draw(shape, color);
            }
            snapshot.restore();

            let dot = |x: f64, y: f64, radius: f32, color: &gdk::RGBA| {
                let builder = gsk::PathBuilder::new();
                let at = graphene::Point::new(
                    ((x - look.x) * scale + width / 2.0) as f32,
                    ((y - look.y) * scale + height / 2.0) as f32,
                );
                builder.add_circle(&at, radius);
                snapshot.append_fill(&builder.to_path(), gsk::FillRule::Winding, color);
            };
            for pin in &*self.pins.borrow() {
                if current.as_ref() == Some(&pin.code) {
                    dot(pin.x, pin.y, 8.0, &gdk::RGBA::WHITE);
                    dot(pin.x, pin.y, 5.0, &accent);
                } else if pin.available && self.shapes.borrow().country_path(&pin.code).is_none() {
                    // Too small for a shape of its own.
                    let near = hovered.as_ref() == Some(&pin.code);
                    let tone = if near { &tones.hovered } else { &tones.served };
                    dot(pin.x, pin.y, 4.0, &tones.sea);
                    dot(pin.x, pin.y, 3.0, tone);
                }
            }
            if let Some((x, y)) = self.home.get() {
                dot(x, y, 7.0, &gdk::RGBA::WHITE);
                dot(x, y, 4.0, &gdk::RGBA::new(0.37, 0.36, 0.39, 1.0));
            }
        }
    }
}

glib::wrapper! {
    pub struct WorldMap(ObjectSubclass<imp::WorldMap>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl WorldMap {
    fn new() -> Self {
        let map: Self = glib::Object::builder()
            .property("has-tooltip", true)
            .property("overflow", gtk::Overflow::Hidden)
            .build();
        let land = map_data()
            .features
            .iter()
            .filter_map(|path| Shape::parse(path))
            .collect();
        let _ = map.imp().land.set(land);
        let animation = adw::TimedAnimation::new(
            &map,
            0.0,
            1.0,
            FLIGHT_MS,
            adw::CallbackAnimationTarget::new(glib::clone!(
                #[weak]
                map,
                move |at| {
                    let imp = map.imp();
                    map.set_look(imp.from.get().towards(imp.target.get(), at));
                }
            )),
        );
        animation.set_easing(adw::Easing::EaseInOutCubic);
        let _ = map.imp().flight.set(animation);
        map.follow_pointer();
        map.follow_gestures();
        let style = adw::StyleManager::default();
        style.connect_accent_color_rgba_notify(glib::clone!(
            #[weak]
            map,
            move |_| map.queue_draw()
        ));
        style.connect_dark_notify(glib::clone!(
            #[weak]
            map,
            move |_| map.queue_draw()
        ));
        core().watch(&map, |map, change| {
            if matches!(change, Change::State | Change::Servers) {
                if change == Change::Servers || map.imp().pins.borrow().is_empty() {
                    map.take_countries();
                }
                map.take_state();
            }
        });
        map
    }

    fn size(&self) -> (f64, f64) {
        // Before the first allocation any size does.
        (
            f64::from(self.width().max(1)),
            f64::from(self.height().max(1)),
        )
    }

    fn set_look(&self, look: Look) {
        let (width, height) = self.size();
        self.imp().look.set(look.within(width, height));
        self.queue_draw();
    }

    fn fly(&self, to: Look) {
        let imp = self.imp();
        imp.from.set(imp.look.get());
        imp.target.set(to);
        if let Some(flight) = imp.flight.get() {
            flight.reset();
            if self.is_mapped() {
                flight.play();
            } else {
                self.set_look(to);
            }
        }
    }

    /// The point of the canvas under (`x`, `y`) of the widget.
    fn canvas(&self, x: f64, y: f64) -> (f64, f64) {
        let (width, height) = self.size();
        let look = self.imp().look.get();
        let scale = look.scale(width, height);
        (
            look.x + (x - width / 2.0) / scale,
            look.y + (y - height / 2.0) / scale,
        )
    }

    /// The country under the pointer: a dot near it, or the shape.
    fn country_at(&self, x: f64, y: f64) -> Option<String> {
        let imp = self.imp();
        let (width, height) = self.size();
        let reach = REACH / imp.look.get().scale(width, height);
        let (x, y) = self.canvas(x, y);
        let shapes = imp.shapes.borrow();
        let dot = imp
            .pins
            .borrow()
            .iter()
            .filter(|pin| pin.available && shapes.country_path(&pin.code).is_none())
            .map(|pin| ((pin.x - x).hypot(pin.y - y), pin.code.clone()))
            .filter(|(far, _)| *far <= reach)
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(_, code)| code);
        dot.or_else(|| shapes.country_at(x, y))
    }

    fn take_countries(&self) {
        let imp = self.imp();
        let countries = core().countries();
        let shapes = CountryShapes::assign(&countries);
        let served = countries
            .iter()
            .filter(|country| country.available > 0)
            .filter_map(|country| {
                let shape = Shape::parse(&shapes.country_path(&country.code)?)?;
                Some((shape, country.code.clone()))
            })
            .collect();
        imp.served.replace(served);
        imp.pins.replace(pins(&countries));
        imp.shapes.replace(shapes);
        self.queue_draw();
    }

    /// Flies to the connection, or home, when that changes: what the user
    /// looks at meanwhile stays.
    fn take_state(&self) {
        let imp = self.imp();
        let snapshot = core().snapshot();
        let up = snapshot.connection_state != connection_state::DISCONNECTED;
        let current = snapshot.connection.country.clone().filter(|_| up);
        let home = snapshot
            .location
            .as_ref()
            .filter(|_| !up)
            .and_then(|at| at.latitude.zip(at.longitude))
            .map(|(latitude, longitude)| project(latitude, longitude));
        let place = current.as_ref().and_then(|code| {
            imp.pins
                .borrow()
                .iter()
                .find(|pin| pin.code == *code)
                .map(|pin| (pin.x, pin.y))
        });
        let to = match (place, home) {
            (Some((x, y)), _) => Look {
                x,
                y,
                zoom: CONNECTED_ZOOM,
            },
            (None, Some((x, y))) => Look {
                x,
                y,
                zoom: HOME_ZOOM,
            },
            (None, None) => WORLD,
        };
        let moved = current != *imp.current.borrow() || home != imp.home.get();
        self.update_property(&[gtk::accessible::Property::Label(&match &current {
            Some(code) => t!("World map, connected to %1", countries::name(code)),
            None => t!("World map"),
        })]);
        imp.current.replace(current);
        imp.home.set(home);
        if moved || (imp.target.get() == WORLD && to != WORLD) {
            self.fly(to);
        }
        self.queue_draw();
    }

    /// Zooms by `by` and keeps the point under (`x`, `y`) where it is.
    fn zoom_at(&self, by: f64, x: f64, y: f64) {
        self.stop();
        let before = self.canvas(x, y);
        let look = self.imp().look.get();
        self.set_look(Look {
            zoom: look.zoom * by,
            ..look
        });
        let after = self.canvas(x, y);
        let look = self.imp().look.get();
        self.set_look(Look {
            x: look.x + before.0 - after.0,
            y: look.y + before.1 - after.1,
            ..look
        });
    }

    fn zoom_by(&self, by: f64) {
        let look = self.imp().look.get();
        let (width, height) = self.size();
        self.fly(
            Look {
                zoom: look.zoom * by,
                ..look
            }
            .within(width, height),
        );
    }

    fn stop(&self) {
        if let Some(flight) = self.imp().flight.get() {
            flight.pause();
        }
    }

    fn hover(&self, country: Option<String>) {
        if *self.imp().hovered.borrow() == country {
            return;
        }
        self.set_cursor_from_name(country.is_some().then_some("pointer"));
        self.imp().hovered.replace(country);
        self.queue_draw();
    }

    fn follow_pointer(&self) {
        let motion = gtk::EventControllerMotion::new();
        motion.connect_motion(glib::clone!(
            #[weak(rename_to = map)]
            self,
            move |_, x, y| map.hover(map.country_at(x, y))
        ));
        motion.connect_leave(glib::clone!(
            #[weak(rename_to = map)]
            self,
            move |_| map.hover(None)
        ));
        self.add_controller(motion);

        let click = gtk::GestureClick::new();
        click.connect_released(glib::clone!(
            #[weak(rename_to = map)]
            self,
            move |_, _, x, y| {
                if let Some(code) = map.country_at(x, y) {
                    locations::open_country(&code);
                }
            }
        ));
        self.add_controller(click);

        let scroll = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::VERTICAL);
        scroll.connect_scroll(glib::clone!(
            #[weak(rename_to = map)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |scroll, _, by| {
                // Inside a page that scrolls, only with Control.
                let paged = map.ancestor(gtk::ScrolledWindow::static_type()).is_some();
                let control = scroll
                    .current_event_state()
                    .contains(gdk::ModifierType::CONTROL_MASK);
                if paged && !control {
                    return glib::Propagation::Proceed;
                }
                let (width, height) = map.size();
                let at = scroll
                    .current_event()
                    .and_then(|event| event.position())
                    .and_then(|(x, y)| {
                        let native = map.native()?;
                        let (left, top) = native.surface_transform();
                        let point = graphene::Point::new((x - left) as f32, (y - top) as f32);
                        native.compute_point(map.upcast_ref::<gtk::Widget>(), &point)
                    })
                    .map_or((width / 2.0, height / 2.0), |p| {
                        (p.x().into(), p.y().into())
                    });
                map.zoom_at((-by * 0.15).exp(), at.0, at.1);
                glib::Propagation::Stop
            }
        ));
        self.add_controller(scroll);
    }

    fn follow_gestures(&self) {
        let start = Rc::new(Cell::new(WORLD));
        let drag = gtk::GestureDrag::new();
        drag.connect_drag_begin(glib::clone!(
            #[weak(rename_to = map)]
            self,
            #[strong]
            start,
            move |_, _, _| start.set(map.imp().look.get())
        ));
        drag.connect_drag_update(glib::clone!(
            #[weak(rename_to = map)]
            self,
            #[strong]
            start,
            move |drag, dx, dy| {
                if !map.drag_check_threshold(0, 0, dx as i32, dy as i32)
                    && drag.current_sequence().is_some_and(|s| {
                        drag.sequence_state(&s) != gtk::EventSequenceState::Claimed
                    })
                {
                    return;
                }
                // The click of this press is a move, not a choice.
                drag.set_state(gtk::EventSequenceState::Claimed);
                map.stop();
                let (width, height) = map.size();
                let from = start.get();
                let scale = from.scale(width, height);
                map.set_look(Look {
                    x: from.x - dx / scale,
                    y: from.y - dy / scale,
                    zoom: from.zoom,
                });
            }
        ));
        self.add_controller(drag);

        let pinch = gtk::GestureZoom::new();
        pinch.connect_begin(glib::clone!(
            #[weak(rename_to = map)]
            self,
            #[strong]
            start,
            move |_, _| start.set(map.imp().look.get())
        ));
        pinch.connect_scale_changed(glib::clone!(
            #[weak(rename_to = map)]
            self,
            move |pinch, by| {
                let (width, height) = map.size();
                let (x, y) = pinch
                    .bounding_box_center()
                    .unwrap_or((width / 2.0, height / 2.0));
                let now = map.imp().look.get().zoom;
                map.zoom_at(start.get().zoom * by / now, x, y);
            }
        ));
        self.add_controller(pinch);
    }
}

/// The map with its buttons.
pub fn view() -> gtk::Overlay {
    let map = WorldMap::new();
    let buttons = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .halign(gtk::Align::End)
        .valign(gtk::Align::End)
        .margin_end(12)
        .margin_bottom(12)
        .spacing(6)
        .build();
    for (icon, tooltip, by) in [
        ("list-add-symbolic", t!("Zoom In"), ZOOM_STEP),
        ("list-remove-symbolic", t!("Zoom Out"), 1.0 / ZOOM_STEP),
    ] {
        let button = gtk::Button::builder()
            .icon_name(icon)
            .tooltip_text(tooltip)
            .css_classes(["circular", "osd"])
            .build();
        button.connect_clicked(glib::clone!(
            #[weak]
            map,
            move |_| map.zoom_by(by)
        ));
        buttons.append(&button);
    }
    let view = gtk::Overlay::builder()
        .child(&map)
        .overflow(gtk::Overflow::Hidden)
        .css_classes(["card"])
        .build();
    view.add_overlay(&buttons);
    view
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_look_never_leaves_the_canvas() {
        let far = Look {
            x: -500.0,
            y: 9000.0,
            zoom: 0.2,
        }
        .within(600.0, 260.0);
        assert_eq!(far.zoom, 1.0);
        let scale = far.scale(600.0, 260.0);
        assert!(far.x - 300.0 / scale >= -1e-6);
        assert!(far.y + 130.0 / scale <= MAP_HEIGHT + 1e-6);
        let near = Look {
            zoom: 99.0,
            ..WORLD
        }
        .within(600.0, 260.0);
        assert_eq!(near.zoom, MAX_ZOOM);
    }

    #[test]
    fn a_flight_starts_and_ends_where_it_should() {
        let to = Look {
            x: 100.0,
            y: 200.0,
            zoom: 8.0,
        };
        assert_eq!(WORLD.towards(to, 0.0), WORLD);
        let end = WORLD.towards(to, 1.0);
        assert!((end.zoom - 8.0).abs() < 1e-9 && end.x == 100.0 && end.y == 200.0);
        let half = WORLD.towards(to, 0.5);
        assert!((half.zoom - 8.0_f64.sqrt()).abs() < 1e-9);
    }
}
