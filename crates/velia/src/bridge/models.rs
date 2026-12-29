//! The flat list models of QML: `ConnectionListModel`, `SearchModel`,
//! `RecentModel` and `ProfileModel`. Their rows come from [`crate::lists`];
//! a change moves only the rows that changed, so a view keeps its place.

use std::collections::{BTreeSet, HashMap};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{
    QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant, QVector,
};

pub use super::apps::AppCatalogRust;
use super::map::MapPinModelRust;
use super::{CoreEvent, VariantMap, core, map_from_target};
use crate::client::{
    CountryRow, Event, ProfileRow, Reply, Request, RequestId, ServerRow, Snapshot, runtime,
};
use crate::lists::{
    ListInput, Row, RowKind, Tab, connection_rows, profile_rows, recent_rows, search_rows,
};

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++Qt" {
        include!(<QtCore/QAbstractListModel>);
        #[qobject]
        type QAbstractListModel;
    }

    unsafe extern "C++" {
        include!("cxx-qt-lib/qhash.h");
        type QHash_i32_QByteArray = cxx_qt_lib::QHash<cxx_qt_lib::QHashPair_i32_QByteArray>;
        include!("cxx-qt-lib/qvariant.h");
        type QVariant = cxx_qt_lib::QVariant;
        include!("cxx-qt-lib/qmodelindex.h");
        type QModelIndex = cxx_qt_lib::QModelIndex;
        include!("cxx-qt-lib/qvector.h");
        type QVector_i32 = cxx_qt_lib::QVector<i32>;
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
        include!("cxx-qt-lib/qmap.h");
        type QMap_QString_QVariant = cxx_qt_lib::QMap<cxx_qt_lib::QMapPair_QString_QVariant>;
    }

    // ConnectionListModel: the countries of a tab, with their cities and
    // servers when open.
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[base = QAbstractListModel]
        #[qproperty(QString, tab, READ, WRITE = set_tab, NOTIFY = tab_changed)]
        #[qproperty(i32, count, READ, NOTIFY = count_changed)]
        #[qproperty(bool, loading, READ, NOTIFY = loading_changed)]
        type ConnectionListModel = super::ConnectionListModelRust;

        #[qsignal]
        #[cxx_name = "tabChanged"]
        fn tab_changed(self: Pin<&mut ConnectionListModel>);
        #[qsignal]
        #[cxx_name = "countChanged"]
        fn count_changed(self: Pin<&mut ConnectionListModel>);
        /// The countries are being read.
        #[qsignal]
        #[cxx_name = "loadingChanged"]
        fn loading_changed(self: Pin<&mut ConnectionListModel>);
        #[cxx_name = "setTab"]
        fn set_tab(self: Pin<&mut ConnectionListModel>, tab: QString);

        /// Opens or closes the country of `row`.
        #[qinvokable]
        fn toggle(self: Pin<&mut ConnectionListModel>, row: i32);
        /// `Connect` to the target of `row`, unless it is locked.
        #[qinvokable]
        #[cxx_name = "connectRow"]
        fn connect_row(self: Pin<&mut ConnectionListModel>, row: i32);

        /// Reads the countries again (the "Try again" of an empty list).
        #[qinvokable]
        fn refresh(self: Pin<&mut ConnectionListModel>);

        /// Opens the country `code` (in the "all" tab when the tab shown
        /// does not hold it); the row of the country, or -1.
        #[qinvokable]
        #[cxx_name = "openCountry"]
        fn open_country(self: Pin<&mut ConnectionListModel>, code: &QString) -> i32;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &ConnectionListModel, index: &QModelIndex, role: i32) -> QVariant;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &ConnectionListModel) -> QHash_i32_QByteArray;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &ConnectionListModel, parent: &QModelIndex) -> i32;
    }

    unsafe extern "RustQt" {
        #[inherit]
        #[cxx_name = "beginInsertRows"]
        fn begin_insert_rows(
            self: Pin<&mut ConnectionListModel>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        #[inherit]
        #[cxx_name = "endInsertRows"]
        fn end_insert_rows(self: Pin<&mut ConnectionListModel>);
        #[inherit]
        #[cxx_name = "beginRemoveRows"]
        fn begin_remove_rows(
            self: Pin<&mut ConnectionListModel>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        #[inherit]
        #[cxx_name = "endRemoveRows"]
        fn end_remove_rows(self: Pin<&mut ConnectionListModel>);
        #[inherit]
        fn index(
            self: &ConnectionListModel,
            row: i32,
            column: i32,
            parent: &QModelIndex,
        ) -> QModelIndex;
        #[inherit]
        #[qsignal]
        #[cxx_name = "dataChanged"]
        fn data_changed(
            self: Pin<&mut ConnectionListModel>,
            top_left: &QModelIndex,
            bottom_right: &QModelIndex,
            roles: &QVector_i32,
        );
    }

    // SearchModel: countries, cities and servers that match `query`.
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[base = QAbstractListModel]
        #[qproperty(QString, query, READ, WRITE = set_query, NOTIFY = query_changed)]
        #[qproperty(i32, count, READ, NOTIFY = count_changed)]
        #[qproperty(bool, searching, READ, NOTIFY = searching_changed)]
        type SearchModel = super::SearchModelRust;

        #[qsignal]
        #[cxx_name = "queryChanged"]
        fn query_changed(self: Pin<&mut SearchModel>);
        #[qsignal]
        #[cxx_name = "countChanged"]
        fn count_changed(self: Pin<&mut SearchModel>);
        #[qsignal]
        #[cxx_name = "searchingChanged"]
        fn searching_changed(self: Pin<&mut SearchModel>);
        #[cxx_name = "setQuery"]
        fn set_query(self: Pin<&mut SearchModel>, query: QString);

        #[qinvokable]
        #[cxx_name = "connectRow"]
        fn connect_row(self: Pin<&mut SearchModel>, row: i32);

        #[qinvokable]
        #[cxx_override]
        fn data(self: &SearchModel, index: &QModelIndex, role: i32) -> QVariant;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &SearchModel) -> QHash_i32_QByteArray;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &SearchModel, parent: &QModelIndex) -> i32;
    }

    unsafe extern "RustQt" {
        #[inherit]
        #[cxx_name = "beginInsertRows"]
        fn begin_insert_rows(
            self: Pin<&mut SearchModel>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        #[inherit]
        #[cxx_name = "endInsertRows"]
        fn end_insert_rows(self: Pin<&mut SearchModel>);
        #[inherit]
        #[cxx_name = "beginRemoveRows"]
        fn begin_remove_rows(
            self: Pin<&mut SearchModel>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        #[inherit]
        #[cxx_name = "endRemoveRows"]
        fn end_remove_rows(self: Pin<&mut SearchModel>);
        #[inherit]
        fn index(self: &SearchModel, row: i32, column: i32, parent: &QModelIndex) -> QModelIndex;
        #[inherit]
        #[qsignal]
        #[cxx_name = "dataChanged"]
        fn data_changed(
            self: Pin<&mut SearchModel>,
            top_left: &QModelIndex,
            bottom_right: &QModelIndex,
            roles: &QVector_i32,
        );
    }

    // RecentModel: the recents of the daemon.
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[base = QAbstractListModel]
        #[qproperty(i32, count, READ, NOTIFY = count_changed)]
        type RecentModel = super::RecentModelRust;

        #[qsignal]
        #[cxx_name = "countChanged"]
        fn count_changed(self: Pin<&mut RecentModel>);

        #[qinvokable]
        #[cxx_name = "connectRow"]
        fn connect_row(self: Pin<&mut RecentModel>, row: i32);
        #[qinvokable]
        fn pin(self: Pin<&mut RecentModel>, row: i32, pinned: bool);
        #[qinvokable]
        fn remove(self: Pin<&mut RecentModel>, row: i32);

        #[qinvokable]
        #[cxx_override]
        fn data(self: &RecentModel, index: &QModelIndex, role: i32) -> QVariant;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &RecentModel) -> QHash_i32_QByteArray;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &RecentModel, parent: &QModelIndex) -> i32;
    }

    unsafe extern "RustQt" {
        #[inherit]
        #[cxx_name = "beginInsertRows"]
        fn begin_insert_rows(
            self: Pin<&mut RecentModel>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        #[inherit]
        #[cxx_name = "endInsertRows"]
        fn end_insert_rows(self: Pin<&mut RecentModel>);
        #[inherit]
        #[cxx_name = "beginRemoveRows"]
        fn begin_remove_rows(
            self: Pin<&mut RecentModel>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        #[inherit]
        #[cxx_name = "endRemoveRows"]
        fn end_remove_rows(self: Pin<&mut RecentModel>);
        #[inherit]
        fn index(self: &RecentModel, row: i32, column: i32, parent: &QModelIndex) -> QModelIndex;
        #[inherit]
        #[qsignal]
        #[cxx_name = "dataChanged"]
        fn data_changed(
            self: Pin<&mut RecentModel>,
            top_left: &QModelIndex,
            bottom_right: &QModelIndex,
            roles: &QVector_i32,
        );
    }

    // ProfileModel: the profiles to connect with.
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[base = QAbstractListModel]
        #[qproperty(i32, count, READ, NOTIFY = count_changed)]
        type ProfileModel = super::ProfileModelRust;

        #[qsignal]
        #[cxx_name = "countChanged"]
        fn count_changed(self: Pin<&mut ProfileModel>);

        #[qinvokable]
        #[cxx_name = "connectRow"]
        fn connect_row(self: Pin<&mut ProfileModel>, row: i32);

        /// Every key of `ListProfiles` of the profile at `row`: `Id`,
        /// `Name`, `Category`, `Color`, `Target`, `Settings`,
        /// `ConnectAndGo`; empty for no row.
        #[qinvokable]
        fn profile(self: &ProfileModel, row: i32) -> QMap_QString_QVariant;

        #[qinvokable]
        #[cxx_override]
        fn data(self: &ProfileModel, index: &QModelIndex, role: i32) -> QVariant;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &ProfileModel) -> QHash_i32_QByteArray;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &ProfileModel, parent: &QModelIndex) -> i32;
    }

    unsafe extern "RustQt" {
        #[inherit]
        #[cxx_name = "beginInsertRows"]
        fn begin_insert_rows(
            self: Pin<&mut ProfileModel>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        #[inherit]
        #[cxx_name = "endInsertRows"]
        fn end_insert_rows(self: Pin<&mut ProfileModel>);
        #[inherit]
        #[cxx_name = "beginRemoveRows"]
        fn begin_remove_rows(
            self: Pin<&mut ProfileModel>,
            parent: &QModelIndex,
            first: i32,
            last: i32,
        );
        #[inherit]
        #[cxx_name = "endRemoveRows"]
        fn end_remove_rows(self: Pin<&mut ProfileModel>);
        #[inherit]
        fn index(self: &ProfileModel, row: i32, column: i32, parent: &QModelIndex) -> QModelIndex;
        #[inherit]
        #[qsignal]
        #[cxx_name = "dataChanged"]
        fn data_changed(
            self: Pin<&mut ProfileModel>,
            top_left: &QModelIndex,
            bottom_right: &QModelIndex,
            roles: &QVector_i32,
        );
    }

    // MapPinModel: one row per country with coordinates.
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[base = QAbstractListModel]
        #[qproperty(i32, count, READ, NOTIFY = count_changed)]
        type MapPinModel = super::MapPinModelRust;

        #[qsignal]
        #[cxx_name = "countChanged"]
        fn count_changed(self: Pin<&mut MapPinModel>);

        #[qinvokable]
        #[cxx_override]
        fn data(self: &MapPinModel, index: &QModelIndex, role: i32) -> QVariant;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &MapPinModel) -> QHash_i32_QByteArray;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &MapPinModel, parent: &QModelIndex) -> i32;
    }

    unsafe extern "RustQt" {
        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut MapPinModel>);
        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut MapPinModel>);
        #[inherit]
        fn index(self: &MapPinModel, row: i32, column: i32, parent: &QModelIndex) -> QModelIndex;
        #[inherit]
        #[qsignal]
        #[cxx_name = "dataChanged"]
        fn data_changed(
            self: Pin<&mut MapPinModel>,
            top_left: &QModelIndex,
            bottom_right: &QModelIndex,
            roles: &QVector_i32,
        );
    }

    impl cxx_qt::Threading for ConnectionListModel {}
    impl cxx_qt::Initialize for ConnectionListModel {}
    impl cxx_qt::Threading for SearchModel {}
    impl cxx_qt::Initialize for SearchModel {}
    impl cxx_qt::Threading for RecentModel {}
    impl cxx_qt::Initialize for RecentModel {}
    impl cxx_qt::Threading for ProfileModel {}
    impl cxx_qt::Initialize for ProfileModel {}
    impl cxx_qt::Threading for MapPinModel {}
    impl cxx_qt::Initialize for MapPinModel {}

    // AppCatalog: the installed apps (its code is in `apps.rs`).
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[base = QAbstractListModel]
        #[qproperty(i32, count, READ, NOTIFY = count_changed)]
        #[qproperty(bool, loading, READ, NOTIFY = loading_changed)]
        #[qproperty(QString, filter, READ, WRITE = set_filter, NOTIFY = filter_changed)]
        type AppCatalog = super::AppCatalogRust;

        #[qsignal]
        #[cxx_name = "countChanged"]
        fn count_changed(self: Pin<&mut AppCatalog>);
        #[qsignal]
        #[cxx_name = "loadingChanged"]
        fn loading_changed(self: Pin<&mut AppCatalog>);
        #[qsignal]
        #[cxx_name = "filterChanged"]
        fn filter_changed(self: Pin<&mut AppCatalog>);
        #[cxx_name = "setFilter"]
        fn set_filter(self: Pin<&mut AppCatalog>, filter: QString);

        /// Reads the installed apps, once per process.
        #[qinvokable]
        fn load(self: Pin<&mut AppCatalog>);

        #[qinvokable]
        #[cxx_override]
        fn data(self: &AppCatalog, index: &QModelIndex, role: i32) -> QVariant;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "roleNames"]
        fn role_names(self: &AppCatalog) -> QHash_i32_QByteArray;
        #[qinvokable]
        #[cxx_override]
        #[cxx_name = "rowCount"]
        fn row_count(self: &AppCatalog, parent: &QModelIndex) -> i32;
    }

    unsafe extern "RustQt" {
        #[inherit]
        #[cxx_name = "beginResetModel"]
        fn begin_reset_model(self: Pin<&mut AppCatalog>);
        #[inherit]
        #[cxx_name = "endResetModel"]
        fn end_reset_model(self: Pin<&mut AppCatalog>);
    }

    impl cxx_qt::Threading for AppCatalog {}
}

/// `Qt::UserRole`.
const USER_ROLE: i32 = 0x0100;

/// The role names, in the order of their numbers from `Qt::UserRole`.
const ROLES: [&str; 17] = [
    "kind",
    "depth",
    "code",
    "entryCode",
    "title",
    "subtitle",
    "load",
    "features",
    "locked",
    "maintenance",
    "expanded",
    "current",
    "pinned",
    "key",
    "target",
    "category",
    "color",
];

/// The wait after the last key before `ListServers` searches.
const SEARCH_DELAY: Duration = Duration::from_millis(150);
/// The longest `Query` of `ListServers`.
const MAX_QUERY: usize = 64;

fn role_names() -> QHash<QHashPair_i32_QByteArray> {
    let mut names = QHash::<QHashPair_i32_QByteArray>::default();
    for (number, name) in (USER_ROLE..).zip(ROLES) {
        names.insert(number, QByteArray::from(name));
    }
    names
}

fn row_data(rows: &[Row], index: &QModelIndex, role: i32) -> QVariant {
    let Some(row) = usize::try_from(index.row()).ok().and_then(|i| rows.get(i)) else {
        return QVariant::default();
    };
    let text = |value: &str| QVariant::from(&QString::from(value));
    match role - USER_ROLE {
        0 => text(row.kind.as_str()),
        1 => QVariant::from(&i32::from(row.depth)),
        2 => text(&row.code),
        3 => text(&row.entry_code),
        4 => text(&row.title),
        5 => text(&row.subtitle),
        6 => QVariant::from(&row.load),
        7 => QVariant::from(&row.features),
        8 => QVariant::from(&row.locked),
        9 => QVariant::from(&row.maintenance),
        10 => QVariant::from(&row.expanded),
        11 => QVariant::from(&row.current),
        12 => QVariant::from(&row.pinned),
        13 => text(&row.key),
        14 => QVariant::from(&map_from_target(&row.target)),
        15 => text(&row.category),
        16 => text(&row.color),
        _ => QVariant::default(),
    }
}

fn count(rows: &[Row]) -> i32 {
    i32::try_from(rows.len()).unwrap_or(i32::MAX)
}

fn row_at(rows: &[Row], row: i32) -> Option<&Row> {
    usize::try_from(row).ok().and_then(|i| rows.get(i))
}

/// The country names of the app.
fn name(code: &str) -> String {
    core().country_name(code)
}

/// The plan as the rows see it: -1 while the daemon is away.
fn max_tier(snapshot: &Snapshot) -> i32 {
    if core().present() {
        snapshot.max_tier
    } else {
        -1
    }
}

/// `Connect` to the target of `row`, unless the plan or maintenance stops
/// it.
fn connect(row: Option<&Row>) {
    if let Some(row) = row
        && !row.locked
        && !row.maintenance
    {
        core().connect(row.target.clone());
    }
}

/// How a list changes: `prefix` rows stay, then `removed` go and `inserted`
/// come; the rest stays.
struct Splice {
    prefix: usize,
    removed: usize,
    inserted: usize,
}

fn splice(old: &[Row], new: &[Row]) -> Splice {
    let prefix = old
        .iter()
        .zip(new)
        .take_while(|(a, b)| a.key == b.key)
        .count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a.key == b.key)
        .count();
    Splice {
        prefix,
        removed: old.len() - prefix - suffix,
        inserted: new.len() - prefix - suffix,
    }
}

/// What every model has: the rows and the boilerplate of the Qt model.
macro_rules! row_model {
    ($model:ident) => {
        impl qobject::$model {
            pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
                row_data(&self.rows, index, role)
            }

            pub fn role_names(&self) -> QHash<QHashPair_i32_QByteArray> {
                role_names()
            }

            pub fn row_count(&self, _parent: &QModelIndex) -> i32 {
                count(&self.rows)
            }

            /// Moves to `new`: removes and inserts only the rows whose key
            /// changed, then tells which of the others changed.
            fn set_rows(mut self: Pin<&mut Self>, new: Vec<Row>) {
                let Splice {
                    prefix,
                    removed,
                    inserted,
                } = splice(&self.rows, &new);
                let root = QModelIndex::default();
                let at = |i: usize| i32::try_from(i).unwrap_or(i32::MAX);
                if removed > 0 {
                    self.as_mut()
                        .begin_remove_rows(&root, at(prefix), at(prefix + removed - 1));
                    self.as_mut()
                        .rust_mut()
                        .rows
                        .drain(prefix..prefix + removed);
                    self.as_mut().end_remove_rows();
                }
                if inserted > 0 {
                    self.as_mut()
                        .begin_insert_rows(&root, at(prefix), at(prefix + inserted - 1));
                    let coming = new[prefix..prefix + inserted].to_vec();
                    self.as_mut().rust_mut().rows.splice(prefix..prefix, coming);
                    self.as_mut().end_insert_rows();
                }
                let changed: Vec<usize> =
                    (0..new.len()).filter(|&i| self.rows[i] != new[i]).collect();
                self.as_mut().rust_mut().rows = new;
                if let (Some(&first), Some(&last)) = (changed.first(), changed.last()) {
                    let top = self.index(at(first), 0, &root);
                    let bottom = self.index(at(last), 0, &root);
                    self.as_mut()
                        .data_changed(&top, &bottom, &QVector::default());
                }
                let rows = count(&self.rows);
                if self.count != rows {
                    self.as_mut().rust_mut().count = rows;
                    self.as_mut().count_changed();
                }
            }

            /// Subscribes to the core; `on_core` gets every event.
            fn listen(mut self: Pin<&mut Self>) {
                let thread = self.qt_thread();
                let listener = core().subscribe(Box::new(move |event: &Arc<CoreEvent>| {
                    let event = event.clone();
                    let _ = thread.queue(move |model| model.on_core(&event));
                }));
                self.as_mut().rust_mut().listener = Some(listener);
            }
        }

        impl cxx_qt::Initialize for qobject::$model {
            fn initialize(mut self: Pin<&mut Self>) {
                self.as_mut().listen();
                self.reload();
            }
        }
    };
}

macro_rules! unsubscribe_on_drop {
    ($rust:ident) => {
        impl Drop for $rust {
            fn drop(&mut self) {
                if let Some(id) = self.listener {
                    core().unsubscribe(id);
                }
            }
        }
    };
}

/// What a model fetched.
enum Fetch {
    Countries,
    Servers(String),
    Profiles,
    Search(u64),
}

/// Whether `event` asks to read the lists again: the daemon appeared, the
/// session changed, or the servers changed.
fn session_or_servers(event: &Event) -> bool {
    match event {
        Event::Appeared(_) | Event::Vanished | Event::ServersChanged => true,
        Event::Changed(_, names) => names.contains(&"SessionState"),
        _ => false,
    }
}

// ---------------------------------------------------------------------------

pub struct ConnectionListModelRust {
    tab: QString,
    count: i32,
    loading: bool,
    rows: Vec<Row>,
    countries: Vec<CountryRow>,
    servers: HashMap<String, Vec<ServerRow>>,
    expanded: BTreeSet<String>,
    pending: HashMap<RequestId, Fetch>,
    listener: Option<u64>,
}

impl Default for ConnectionListModelRust {
    fn default() -> Self {
        Self {
            tab: QString::from(Tab::All.as_str()),
            count: 0,
            loading: false,
            rows: Vec::new(),
            countries: Vec::new(),
            servers: HashMap::new(),
            expanded: BTreeSet::new(),
            pending: HashMap::new(),
            listener: None,
        }
    }
}

unsubscribe_on_drop!(ConnectionListModelRust);
row_model!(ConnectionListModel);

impl qobject::ConnectionListModel {
    pub fn set_tab(mut self: Pin<&mut Self>, tab: QString) {
        let Some(parsed) = Tab::parse(&tab.to_string()) else {
            return;
        };
        if parsed.as_str() == self.tab.to_string() {
            return;
        }
        self.as_mut().rust_mut().tab = QString::from(parsed.as_str());
        self.as_mut().tab_changed();
        self.rebuild();
    }

    pub fn toggle(mut self: Pin<&mut Self>, row: i32) {
        let Some(row) = row_at(&self.rows, row)
            .filter(|r| matches!(r.kind, RowKind::Country | RowKind::City))
            .cloned()
        else {
            return;
        };
        let open = !self.expanded.contains(&row.key);
        if open {
            self.as_mut().rust_mut().expanded.insert(row.key.clone());
            if row.kind == RowKind::Country && !self.servers.contains_key(&row.code) {
                self.as_mut().fetch_servers(&row.code);
            }
        } else {
            self.as_mut().rust_mut().expanded.remove(&row.key);
        }
        self.rebuild();
    }

    pub fn connect_row(self: Pin<&mut Self>, row: i32) {
        connect(row_at(&self.rows, row));
    }

    pub fn refresh(self: Pin<&mut Self>) {
        self.reload();
    }

    pub fn open_country(mut self: Pin<&mut Self>, code: &QString) -> i32 {
        let key = format!("country:{code}");
        let find = |rows: &[Row]| rows.iter().position(|r| r.key == key);
        if find(&self.rows).is_none() && self.countries.iter().any(|c| c.code == code.to_string()) {
            self.as_mut().set_tab(QString::from(Tab::All.as_str()));
        }
        let Some(row) = find(&self.rows) else {
            return -1;
        };
        if !self.expanded.contains(&key) {
            self.as_mut().toggle(i32::try_from(row).unwrap_or(-1));
        }
        find(&self.rows)
            .and_then(|row| i32::try_from(row).ok())
            .unwrap_or(-1)
    }

    fn fetch_servers(mut self: Pin<&mut Self>, code: &str) {
        let request = Request::ListServers {
            country: Some(code.to_string()),
            query: None,
        };
        if let Some(id) = core().request(request) {
            self.as_mut()
                .rust_mut()
                .pending
                .insert(id, Fetch::Servers(code.to_string()));
        }
    }

    /// Reads the countries again, and the servers of the open ones.
    fn reload(mut self: Pin<&mut Self>) {
        if !core().logged_in() {
            let mut rust = self.as_mut().rust_mut();
            rust.countries.clear();
            rust.servers.clear();
            rust.pending.clear();
            self.as_mut().sync_loading();
            self.rebuild();
            return;
        }
        if let Some(id) = core().request(Request::ListCountries) {
            self.as_mut()
                .rust_mut()
                .pending
                .insert(id, Fetch::Countries);
        }
        self.as_mut().sync_loading();
        let open: Vec<String> = self
            .expanded
            .iter()
            .filter_map(|key| key.strip_prefix("country:").map(str::to_string))
            .collect();
        self.as_mut()
            .rust_mut()
            .servers
            .retain(|code, _| open.contains(code));
        for code in open {
            self.as_mut().fetch_servers(&code);
        }
        self.rebuild();
    }

    /// `loading` follows the countries request in flight.
    fn sync_loading(mut self: Pin<&mut Self>) {
        let loading = self.pending.values().any(|f| matches!(f, Fetch::Countries));
        if self.loading != loading {
            self.as_mut().rust_mut().loading = loading;
            self.loading_changed();
        }
    }

    fn rebuild(self: Pin<&mut Self>) {
        let snapshot = core().snapshot();
        let tab = Tab::parse(&self.tab.to_string()).unwrap_or_default();
        let active = snapshot.connection_state != velia_dbus::connection_state::DISCONNECTED;
        let rows = connection_rows(&ListInput {
            tab,
            countries: &self.countries,
            servers: &self.servers,
            expanded: &self.expanded,
            max_tier: max_tier(&snapshot),
            current: active.then_some(&snapshot.connection),
            name: &name,
        });
        self.set_rows(rows);
    }

    fn on_core(mut self: Pin<&mut Self>, event: &CoreEvent) {
        let CoreEvent::Client(event) = event else {
            return;
        };
        let event: &Event = event;
        if session_or_servers(event) {
            self.reload();
            return;
        }
        match event {
            Event::Changed(_, names)
                if names
                    .iter()
                    .any(|n| matches!(*n, "MaxTier" | "Connection" | "ConnectionState")) =>
            {
                self.rebuild();
            }
            Event::Reply(id, result) => {
                let Some(fetch) = self.as_mut().rust_mut().pending.remove(id) else {
                    return;
                };
                self.as_mut().sync_loading();
                match (fetch, result) {
                    (Fetch::Countries, Ok(Reply::Countries(rows))) => {
                        self.as_mut().rust_mut().countries = rows.clone();
                    }
                    (Fetch::Servers(code), Ok(Reply::Servers(rows))) => {
                        self.as_mut().rust_mut().servers.insert(code, rows.clone());
                    }
                    _ => return,
                }
                self.rebuild();
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct SearchModelRust {
    query: QString,
    count: i32,
    searching: bool,
    rows: Vec<Row>,
    countries: Vec<CountryRow>,
    found: Vec<ServerRow>,
    /// Changes at every key: an older search changes nothing.
    generation: u64,
    pending: HashMap<RequestId, Fetch>,
    listener: Option<u64>,
}

unsubscribe_on_drop!(SearchModelRust);
row_model!(SearchModel);

impl qobject::SearchModel {
    pub fn set_query(mut self: Pin<&mut Self>, query: QString) {
        if query == self.query {
            return;
        }
        let generation = self.generation + 1;
        {
            let mut rust = self.as_mut().rust_mut();
            rust.query = query;
            rust.generation = generation;
            rust.found.clear();
        }
        self.as_mut().query_changed();
        let blank = self.query.to_string().trim().is_empty();
        self.as_mut().set_searching(!blank);
        if !blank {
            let thread = self.qt_thread();
            runtime().spawn(async move {
                tokio::time::sleep(SEARCH_DELAY).await;
                let _ = thread.queue(move |model| model.search(generation));
            });
        }
        self.rebuild();
    }

    pub fn connect_row(self: Pin<&mut Self>, row: i32) {
        connect(row_at(&self.rows, row));
    }

    fn set_searching(mut self: Pin<&mut Self>, searching: bool) {
        if self.searching != searching {
            self.as_mut().rust_mut().searching = searching;
            self.searching_changed();
        }
    }

    /// `ListServers` with the query, unless another key came meanwhile.
    fn search(mut self: Pin<&mut Self>, generation: u64) {
        if generation != self.generation {
            return;
        }
        let query: String = self
            .query
            .to_string()
            .trim()
            .chars()
            .take(MAX_QUERY)
            .collect();
        if query.is_empty() || !core().logged_in() {
            self.set_searching(false);
            return;
        }
        let request = Request::ListServers {
            country: None,
            query: Some(query),
        };
        match core().request(request) {
            Some(id) => {
                self.as_mut()
                    .rust_mut()
                    .pending
                    .insert(id, Fetch::Search(generation));
            }
            None => self.set_searching(false),
        }
    }

    fn reload(mut self: Pin<&mut Self>) {
        if !core().logged_in() {
            let mut rust = self.as_mut().rust_mut();
            rust.countries.clear();
            rust.found.clear();
            rust.pending.clear();
            self.as_mut().set_searching(false);
            self.rebuild();
            return;
        }
        if let Some(id) = core().request(Request::ListCountries) {
            self.as_mut()
                .rust_mut()
                .pending
                .insert(id, Fetch::Countries);
        }
        let generation = self.generation;
        self.search(generation);
    }

    fn rebuild(self: Pin<&mut Self>) {
        let snapshot = core().snapshot();
        let rows = search_rows(
            &self.query.to_string(),
            &self.countries,
            &self.found,
            max_tier(&snapshot),
            &name,
        );
        self.set_rows(rows);
    }

    fn on_core(mut self: Pin<&mut Self>, event: &CoreEvent) {
        let CoreEvent::Client(event) = event else {
            return;
        };
        let event: &Event = event;
        if session_or_servers(event) {
            self.reload();
            return;
        }
        match event {
            Event::Changed(_, names) if names.contains(&"MaxTier") => self.rebuild(),
            Event::Reply(id, result) => {
                let Some(fetch) = self.as_mut().rust_mut().pending.remove(id) else {
                    return;
                };
                match fetch {
                    Fetch::Countries => {
                        if let Ok(Reply::Countries(rows)) = result {
                            self.as_mut().rust_mut().countries = rows.clone();
                        }
                    }
                    Fetch::Search(generation) if generation == self.generation => {
                        self.as_mut().rust_mut().found = match result {
                            Ok(Reply::Servers(rows)) => rows.clone(),
                            _ => Vec::new(),
                        };
                        self.as_mut().set_searching(false);
                    }
                    _ => return,
                }
                self.rebuild();
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct RecentModelRust {
    count: i32,
    rows: Vec<Row>,
    profiles: Vec<ProfileRow>,
    pending: HashMap<RequestId, Fetch>,
    listener: Option<u64>,
}

unsubscribe_on_drop!(RecentModelRust);
row_model!(RecentModel);

/// Reads the profiles when logged in; forgets them otherwise.
fn fetch_profiles(pending: &mut HashMap<RequestId, Fetch>, profiles: &mut Vec<ProfileRow>) {
    if core().logged_in() {
        if let Some(id) = core().request(Request::ListProfiles) {
            pending.insert(id, Fetch::Profiles);
        }
    } else {
        profiles.clear();
        pending.clear();
    }
}

/// Whether `event` asks to read the profiles again.
fn session_or_profiles(event: &Event) -> bool {
    match event {
        Event::Appeared(_) | Event::Vanished | Event::ProfilesChanged => true,
        Event::Changed(_, names) => names.contains(&"SessionState"),
        _ => false,
    }
}

/// The profiles of a `ListProfiles` reply that `pending` waits for.
fn profiles_reply(
    pending: &mut HashMap<RequestId, Fetch>,
    id: &RequestId,
    result: &Result<Reply, crate::client::CallError>,
) -> Option<Vec<ProfileRow>> {
    match (pending.remove(id)?, result) {
        (Fetch::Profiles, Ok(Reply::Profiles(rows))) => Some(rows.clone()),
        _ => None,
    }
}

impl qobject::RecentModel {
    pub fn connect_row(self: Pin<&mut Self>, row: i32) {
        connect(row_at(&self.rows, row));
    }

    pub fn pin(self: Pin<&mut Self>, row: i32, pinned: bool) {
        if let Some(row) = row_at(&self.rows, row) {
            core().action("PinRecent", Request::PinRecent(row.target.clone(), pinned));
        }
    }

    pub fn remove(self: Pin<&mut Self>, row: i32) {
        if let Some(row) = row_at(&self.rows, row) {
            core().action("RemoveRecent", Request::RemoveRecent(row.target.clone()));
        }
    }

    fn reload(mut self: Pin<&mut Self>) {
        {
            let mut rust = self.as_mut().rust_mut();
            let rust = &mut *rust;
            fetch_profiles(&mut rust.pending, &mut rust.profiles);
        }
        self.rebuild();
    }

    fn rebuild(self: Pin<&mut Self>) {
        let rows = recent_rows(&core().snapshot().recents, &self.profiles, &name);
        self.set_rows(rows);
    }

    fn on_core(mut self: Pin<&mut Self>, event: &CoreEvent) {
        let CoreEvent::Client(event) = event else {
            return;
        };
        let event: &Event = event;
        if session_or_profiles(event) {
            self.reload();
            return;
        }
        match event {
            Event::Changed(_, names) if names.contains(&"Recents") => self.rebuild(),
            Event::Reply(id, result) => {
                if let Some(profiles) =
                    profiles_reply(&mut self.as_mut().rust_mut().pending, id, result)
                {
                    self.as_mut().rust_mut().profiles = profiles;
                    self.rebuild();
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct ProfileModelRust {
    count: i32,
    rows: Vec<Row>,
    profiles: Vec<ProfileRow>,
    pending: HashMap<RequestId, Fetch>,
    listener: Option<u64>,
}

unsubscribe_on_drop!(ProfileModelRust);
row_model!(ProfileModel);

impl qobject::ProfileModel {
    pub fn connect_row(self: Pin<&mut Self>, row: i32) {
        connect(row_at(&self.rows, row));
    }

    pub fn profile(&self, row: i32) -> VariantMap {
        let Some(id) = row_at(&self.rows, row).and_then(|r| r.key.strip_prefix("profile:")) else {
            return VariantMap::default();
        };
        self.profiles
            .iter()
            .find(|p| p.id == id)
            .map(super::settings::profile_map)
            .unwrap_or_default()
    }

    fn reload(mut self: Pin<&mut Self>) {
        {
            let mut rust = self.as_mut().rust_mut();
            let rust = &mut *rust;
            fetch_profiles(&mut rust.pending, &mut rust.profiles);
        }
        self.rebuild();
    }

    fn rebuild(self: Pin<&mut Self>) {
        let rows = profile_rows(&self.profiles, max_tier(&core().snapshot()), &name);
        self.set_rows(rows);
    }

    fn on_core(mut self: Pin<&mut Self>, event: &CoreEvent) {
        let CoreEvent::Client(event) = event else {
            return;
        };
        let event: &Event = event;
        if session_or_profiles(event) {
            self.reload();
            return;
        }
        match event {
            Event::Changed(_, names) if names.contains(&"MaxTier") => self.rebuild(),
            Event::Reply(id, result) => {
                if let Some(profiles) =
                    profiles_reply(&mut self.as_mut().rust_mut().pending, id, result)
                {
                    self.as_mut().rust_mut().profiles = profiles;
                    self.rebuild();
                }
            }
            _ => {}
        }
    }
}
