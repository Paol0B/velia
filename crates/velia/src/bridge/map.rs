//! The map for QML: `MapData`, the land and the points of the map, and
//! `MapPinModel`, the pins of the countries. Both read `ListCountries` when
//! the session starts and again when the servers change; neither polls.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use super::models::qobject::MapPinModel;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{
    QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QPointF, QString, QVariant, QVector,
};
use velia_core::geo::project;

use super::{CoreEvent, core};
use crate::client::{CountryRow, Event, Reply, Request, RequestId};
use crate::map_data::{CountryShapes, Pin as MapPin, map_data, pins};

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
        include!("cxx-qt-lib/qpointf.h");
        type QPointF = cxx_qt_lib::QPointF;
    }

    // MapData: the canvas, the land, and the points of the countries and of
    // the user.
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(f64, width, READ, CONSTANT)]
        #[qproperty(f64, height, READ, CONSTANT)]
        #[qproperty(QString, land, READ, CONSTANT)]
        #[qproperty(QPointF, home_point, cxx_name = "homePoint", READ, NOTIFY = points_changed)]
        type MapData = super::MapDataRust;

        /// The countries' points or the user's point changed.
        #[qsignal]
        #[cxx_name = "pointsChanged"]
        fn points_changed(self: Pin<&mut MapData>);

        /// The point of the country `code`; (-1, -1) when it has none.
        #[qinvokable]
        #[cxx_name = "pointFor"]
        fn point_for(self: &MapData, code: &QString) -> QPointF;

        /// The code of the country whose shape contains the map point;
        /// empty at sea, on disputed land or for a country without a row.
        #[qinvokable]
        #[cxx_name = "countryAt"]
        fn country_at(self: &MapData, x: f64, y: f64) -> QString;

        /// The SVG path of the shape of the country `code`; empty without one.
        #[qinvokable]
        #[cxx_name = "countryPath"]
        fn country_path(self: &MapData, code: &QString) -> QString;
    }

    impl cxx_qt::Threading for MapData {}
    impl cxx_qt::Initialize for MapData {}
}

/// Whether `event` asks to read the countries again.
fn reload_needed(event: &Event) -> bool {
    match event {
        Event::Appeared(_) | Event::Vanished | Event::ServersChanged => true,
        Event::Changed(_, names) => names.contains(&"SessionState"),
        _ => false,
    }
}

/// Asks for the countries, if there is a session.
fn request_countries() -> Option<RequestId> {
    if core().logged_in() {
        core().request(Request::ListCountries)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------

pub struct MapDataRust {
    width: f64,
    height: f64,
    land: QString,
    home_point: QPointF,
    points: HashMap<String, (f64, f64)>,
    shapes: CountryShapes,
    pending: Option<RequestId>,
    listener: Option<u64>,
}

impl Default for MapDataRust {
    fn default() -> Self {
        let data = map_data();
        Self {
            width: data.width,
            height: data.height,
            land: QString::from(data.land.as_str()),
            home_point: QPointF::new(-1.0, -1.0),
            points: HashMap::new(),
            shapes: CountryShapes::default(),
            pending: None,
            listener: None,
        }
    }
}

impl Drop for MapDataRust {
    fn drop(&mut self) {
        if let Some(id) = self.listener {
            core().unsubscribe(id);
        }
    }
}

/// The user's point from `Location`; (-1, -1) without one.
fn home_point() -> QPointF {
    core()
        .snapshot()
        .location
        .and_then(|l| Some(project(l.latitude?, l.longitude?)))
        .map_or_else(|| QPointF::new(-1.0, -1.0), |(x, y)| QPointF::new(x, y))
}

impl qobject::MapData {
    pub fn point_for(&self, code: &QString) -> QPointF {
        self.points
            .get(&code.to_string())
            .map_or_else(|| QPointF::new(-1.0, -1.0), |&(x, y)| QPointF::new(x, y))
    }

    pub fn country_at(&self, x: f64, y: f64) -> QString {
        self.shapes
            .country_at(x, y)
            .map_or_else(QString::default, |code| QString::from(code.as_str()))
    }

    pub fn country_path(&self, code: &QString) -> QString {
        self.shapes
            .country_path(&code.to_string())
            .map_or_else(QString::default, |path| QString::from(path.as_str()))
    }

    fn refresh_home(mut self: Pin<&mut Self>) {
        let home = home_point();
        if (home.x(), home.y()) != (self.home_point.x(), self.home_point.y()) {
            self.as_mut().rust_mut().home_point = home;
            self.points_changed();
        }
    }

    fn reload(mut self: Pin<&mut Self>) {
        self.as_mut().rust_mut().pending = request_countries();
        if self.pending.is_none() && !self.points.is_empty() {
            self.as_mut().rust_mut().points.clear();
            self.as_mut().rust_mut().shapes = CountryShapes::default();
            self.as_mut().points_changed();
        }
        self.refresh_home();
    }

    fn on_core(mut self: Pin<&mut Self>, event: &CoreEvent) {
        let CoreEvent::Client(event) = event else {
            return;
        };
        let event: &Event = event;
        if reload_needed(event) {
            self.reload();
            return;
        }
        match event {
            Event::Changed(_, names) if names.contains(&"Location") => self.refresh_home(),
            Event::Reply(id, Ok(Reply::Countries(rows))) if self.pending == Some(*id) => {
                let points = pins(rows)
                    .into_iter()
                    .map(|pin| (pin.code, (pin.x, pin.y)))
                    .collect();
                self.as_mut().rust_mut().pending = None;
                self.as_mut().rust_mut().points = points;
                self.as_mut().rust_mut().shapes = CountryShapes::assign(rows);
                self.points_changed();
            }
            _ => {}
        }
    }
}

impl cxx_qt::Initialize for qobject::MapData {
    fn initialize(mut self: Pin<&mut Self>) {
        let thread = self.qt_thread();
        let listener = core().subscribe(Box::new(move |event: &Arc<CoreEvent>| {
            let event = event.clone();
            let _ = thread.queue(move |map| map.on_core(&event));
        }));
        self.as_mut().rust_mut().listener = Some(listener);
        self.reload();
    }
}

// ---------------------------------------------------------------------------

/// A row of the pin model.
#[derive(Clone, Debug, PartialEq)]
struct PinRow {
    pin: MapPin,
    /// The connection leaves from this country.
    current: bool,
    /// `Location` says the user is here.
    home: bool,
}

const USER_ROLE: i32 = 0x0100;
const ROLES: [&str; 7] = ["code", "x", "y", "available", "current", "home", "name"];

#[derive(Default)]
pub struct MapPinModelRust {
    pub(crate) count: i32,
    rows: Vec<PinRow>,
    countries: Vec<CountryRow>,
    pending: Option<RequestId>,
    listener: Option<u64>,
}

impl Drop for MapPinModelRust {
    fn drop(&mut self) {
        if let Some(id) = self.listener {
            core().unsubscribe(id);
        }
    }
}

fn pin_rows(countries: &[CountryRow]) -> Vec<PinRow> {
    let snapshot = core().snapshot();
    let connected = snapshot.connection_state != velia_dbus::connection_state::DISCONNECTED;
    let exit = snapshot.connection.country.filter(|_| connected);
    let home = snapshot.location.map(|l| l.country);
    pins(countries)
        .into_iter()
        .map(|pin| PinRow {
            current: exit.as_deref() == Some(pin.code.as_str()),
            home: home.as_deref() == Some(pin.code.as_str()),
            pin,
        })
        .collect()
}

impl MapPinModel {
    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Some(row) = usize::try_from(index.row())
            .ok()
            .and_then(|i| self.rows.get(i))
        else {
            return QVariant::default();
        };
        match role - USER_ROLE {
            0 => QVariant::from(&QString::from(row.pin.code.as_str())),
            1 => QVariant::from(&row.pin.x),
            2 => QVariant::from(&row.pin.y),
            3 => QVariant::from(&row.pin.available),
            4 => QVariant::from(&row.current),
            5 => QVariant::from(&row.home),
            6 => QVariant::from(&QString::from(core().country_name(&row.pin.code).as_str())),
            _ => QVariant::default(),
        }
    }

    pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
        let mut names = QHash::<QHashPair_i32_QByteArray>::default();
        for (number, name) in (USER_ROLE..).zip(ROLES) {
            names.insert(number, QByteArray::from(name));
        }
        names
    }

    pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
        i32::try_from(self.rows.len()).unwrap_or(i32::MAX)
    }

    /// Moves to the rows of the countries: a different set of pins resets
    /// the model; the same set only tells which rows changed.
    fn rebuild(mut self: Pin<&mut Self>) {
        let new = pin_rows(&self.countries);
        let same_pins =
            new.len() == self.rows.len() && new.iter().zip(&self.rows).all(|(a, b)| a.pin == b.pin);
        if same_pins {
            let changed: Vec<usize> = (0..new.len()).filter(|&i| new[i] != self.rows[i]).collect();
            self.as_mut().rust_mut().rows = new;
            if let (Some(&first), Some(&last)) = (changed.first(), changed.last()) {
                let at = |i: usize| i32::try_from(i).unwrap_or(i32::MAX);
                let root = QModelIndex::default();
                let top = self.index(at(first), 0, &root);
                let bottom = self.index(at(last), 0, &root);
                self.data_changed(&top, &bottom, &QVector::default());
            }
            return;
        }
        self.as_mut().begin_reset_model();
        let count = i32::try_from(new.len()).unwrap_or(i32::MAX);
        self.as_mut().rust_mut().rows = new;
        self.as_mut().end_reset_model();
        if self.count != count {
            self.as_mut().rust_mut().count = count;
            self.count_changed();
        }
    }

    fn reload(mut self: Pin<&mut Self>) {
        match request_countries() {
            Some(id) => self.as_mut().rust_mut().pending = Some(id),
            None => {
                let mut rust = self.as_mut().rust_mut();
                rust.countries.clear();
                rust.pending = None;
                self.rebuild();
            }
        }
    }

    fn on_core(mut self: Pin<&mut Self>, event: &CoreEvent) {
        let CoreEvent::Client(event) = event else {
            return;
        };
        let event: &Event = event;
        if reload_needed(event) {
            self.reload();
            return;
        }
        match event {
            Event::Changed(_, names)
                if names
                    .iter()
                    .any(|n| matches!(*n, "Connection" | "ConnectionState" | "Location")) =>
            {
                self.rebuild();
            }
            Event::Reply(id, Ok(Reply::Countries(rows))) if self.pending == Some(*id) => {
                self.as_mut().rust_mut().pending = None;
                self.as_mut().rust_mut().countries = rows.clone();
                self.rebuild();
            }
            _ => {}
        }
    }
}

impl cxx_qt::Initialize for MapPinModel {
    fn initialize(mut self: Pin<&mut Self>) {
        let thread = self.qt_thread();
        let listener = core().subscribe(Box::new(move |event: &Arc<CoreEvent>| {
            let event = event.clone();
            let _ = thread.queue(move |model| model.on_core(&event));
        }));
        self.as_mut().rust_mut().listener = Some(listener);
        self.reload();
    }
}
