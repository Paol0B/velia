//! `AppCatalog`: the installed apps ([`crate::apps`]) for the pickers of
//! split tunneling and "Connect and go". The files are read once per
//! process, on the runtime's blocking threads, at the first `load()`.
//! The QObject is declared in the bridge of `models.rs`, the one bridge of
//! the module that may declare `QAbstractListModel`.

use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QByteArray, QHash, QHashPair_i32_QByteArray, QModelIndex, QString, QVariant};

use super::models::qobject;
use crate::apps::{AppEntry, data_dirs, installed_apps, languages};
use crate::client::runtime;

/// `Qt::UserRole`.
const USER_ROLE: i32 = 0x0100;
const ROLES: [&str; 3] = ["appId", "name", "icon"];

/// The apps of the process, read once.
static APPS: OnceLock<Arc<Vec<AppEntry>>> = OnceLock::new();

#[derive(Default)]
pub struct AppCatalogRust {
    pub(super) count: i32,
    pub(super) loading: bool,
    pub(super) filter: QString,
    rows: Vec<AppEntry>,
}

/// The apps whose name or id holds `filter`, case folded.
fn filtered(apps: &[AppEntry], filter: &str) -> Vec<AppEntry> {
    let filter = filter.trim().to_lowercase();
    apps.iter()
        .filter(|app| {
            filter.is_empty()
                || app.name.to_lowercase().contains(&filter)
                || app.id.to_lowercase().contains(&filter)
        })
        .cloned()
        .collect()
}

impl qobject::AppCatalog {
    pub fn set_filter(mut self: Pin<&mut Self>, filter: QString) {
        if filter == self.filter {
            return;
        }
        self.as_mut().rust_mut().filter = filter;
        self.as_mut().filter_changed();
        self.rebuild();
    }

    pub fn load(mut self: Pin<&mut Self>) {
        if APPS.get().is_some() {
            self.rebuild();
            return;
        }
        if self.loading {
            return;
        }
        self.as_mut().rust_mut().loading = true;
        self.as_mut().loading_changed();
        let thread = self.qt_thread();
        runtime().spawn_blocking(move || {
            let apps = installed_apps(&data_dirs(), &languages());
            let _ = APPS.set(Arc::new(apps));
            let _ = thread.queue(|mut catalog: Pin<&mut qobject::AppCatalog>| {
                catalog.as_mut().rust_mut().loading = false;
                catalog.as_mut().loading_changed();
                catalog.rebuild();
            });
        });
    }

    fn rebuild(mut self: Pin<&mut Self>) {
        let Some(apps) = APPS.get() else {
            return;
        };
        let rows = filtered(apps, &self.filter.to_string());
        self.as_mut().begin_reset_model();
        self.as_mut().rust_mut().rows = rows;
        self.as_mut().end_reset_model();
        let count = i32::try_from(self.rows.len()).unwrap_or(i32::MAX);
        if count != self.count {
            self.as_mut().rust_mut().count = count;
            self.count_changed();
        }
    }

    pub fn data(&self, index: &QModelIndex, role: i32) -> QVariant {
        let Some(app) = usize::try_from(index.row())
            .ok()
            .and_then(|i| self.rows.get(i))
        else {
            return QVariant::default();
        };
        let value = match role - USER_ROLE {
            0 => &app.id,
            1 => &app.name,
            2 => &app.icon,
            _ => return QVariant::default(),
        };
        QVariant::from(&QString::from(value.as_str()))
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
}
