//! `SettingsState`: what each key of `Settings` shows besides its value,
//! as [`crate::settings_view`] works it out; and the conversions of
//! settings and profiles between QML and the client.

use std::collections::{BTreeMap, BTreeSet};
use std::pin::Pin;
use std::sync::Arc;

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QList, QMap, QMapPair_QString_QVariant, QString, QStringList, QVariant};

use super::{CoreEvent, VariantMap, core, map_from_target, target_from_map};
use crate::client::runtime;
use crate::client::{Event, ProfileData, ProfileRow, SettingValue};
use crate::settings_view::{
    KeyStatus, Reason, Refusals, Settling, exclusive_call, key_status, keys_in_flight,
    settings_call,
};

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qmap.h");
        type QMap_QString_QVariant = cxx_qt_lib::QMap<cxx_qt_lib::QMapPair_QString_QVariant>;
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(QMap_QString_QVariant, statuses, READ, NOTIFY = changed)]
        #[qproperty(QMap_QString_QVariant, reasons, READ, NOTIFY = changed)]
        #[qproperty(QMap_QString_QVariant, errors, READ, NOTIFY = changed)]
        #[qproperty(bool, busy, READ, NOTIFY = changed)]
        #[qproperty(QString, busy_call, cxx_name = "busyCall", READ, NOTIFY = changed)]
        #[qproperty(bool, changing, READ, NOTIFY = changed)]
        type SettingsState = super::SettingsStateRust;

        /// `statuses`, `reasons` or `errors` changed.
        #[qsignal]
        fn changed(self: Pin<&mut SettingsState>);
    }

    impl cxx_qt::Threading for SettingsState {}
    impl cxx_qt::Initialize for SettingsState {}
}

/// `statuses`: key → `in-effect`, `applying`, `pending`, `not-in-effect` or
/// `locked`; `reasons`: key → `helper-missing`, `helper-failed`,
/// `not-authorized` or `not-applied` (the service is ready but nothing of
/// the saved value is in place while it should be: send it again; the
/// standard kill switch and split tunneling hold nothing while nothing is
/// engaged, so they are `in-effect` then), for the keys
/// `not-in-effect`; `errors`: key → map
/// with `error` (the D-Bus error name, such as `NotAuthorized`) and
/// `message`, `call` (the refused method: `SetSettings`, `DisableKillSwitch`
/// or `ResetSettings`) and `serial` (grows with each refusal, so that a page
/// made later can leave the older ones out), for the keys whose last change
/// the daemon refused, until its state changes; `busy`:
/// `ResetSettings` or `DisableKillSwitch` runs (`busyCall` names it), so no
/// control may start another change of the settings; `changing`: any call
/// that changes the settings runs.
#[derive(Default)]
pub struct SettingsStateRust {
    statuses: VariantMap,
    reasons: VariantMap,
    errors: VariantMap,
    busy: bool,
    busy_call: QString,
    changing: bool,
    refusals: Refusals,
    settling: Settling,
    /// The keys of the calls in flight at the last look.
    calls: BTreeSet<String>,
    listener: Option<u64>,
}

impl Drop for SettingsStateRust {
    fn drop(&mut self) {
        if let Some(id) = self.listener {
            core().unsubscribe(id);
        }
    }
}

fn text(value: &str) -> QVariant {
    QVariant::from(&QString::from(value))
}

pub(crate) fn status_name(status: KeyStatus) -> (&'static str, Option<&'static str>) {
    match status {
        KeyStatus::InEffect => ("in-effect", None),
        KeyStatus::Applying => ("applying", None),
        KeyStatus::PendingReconnect => ("pending", None),
        KeyStatus::Locked => ("locked", None),
        KeyStatus::NotInEffect(reason) => (
            "not-in-effect",
            Some(match reason {
                Reason::HelperMissing => "helper-missing",
                Reason::HelperFailed => "helper-failed",
                Reason::NotAuthorized => "not-authorized",
                Reason::NotApplied => "not-applied",
            }),
        ),
    }
}

impl qobject::SettingsState {
    /// Works the statuses out again when the earliest wait of `settling`
    /// ends.
    fn look_again(self: Pin<&mut Self>) {
        let Some(end) = self.settling.next_end() else {
            return;
        };
        let thread = self.qt_thread();
        runtime().spawn(async move {
            tokio::time::sleep_until(end.into()).await;
            let _ = thread.queue(|state: Pin<&mut qobject::SettingsState>| state.take());
        });
    }

    fn take(mut self: Pin<&mut Self>) {
        let snapshot = core().snapshot();
        let busy = core().busy();
        let calls = keys_in_flight(&busy, &snapshot);
        let present = core().present();
        let mut in_flight = calls.clone();
        let now = std::time::Instant::now();
        if present {
            // A call that just left `busy` is on its way to the service until
            // its answer says otherwise (its reply comes right after).
            let ended: BTreeSet<String> = self.calls.difference(&calls).cloned().collect();
            if !ended.is_empty() {
                self.as_mut().rust_mut().settling.answered(&ended, now);
                self.as_mut().look_again();
            }
            in_flight.extend(self.as_mut().rust_mut().settling.keys(&snapshot, now));
        } else {
            self.as_mut().rust_mut().settling.clear();
        }
        self.as_mut().rust_mut().calls = calls.clone();
        let mut statuses = VariantMap::default();
        let mut reasons = VariantMap::default();
        if present {
            for key in snapshot.settings.keys() {
                let (status, reason) = status_name(key_status(key, &snapshot, &in_flight));
                statuses.insert(QString::from(key.as_str()), text(status));
                if let Some(reason) = reason {
                    reasons.insert(QString::from(key.as_str()), text(reason));
                }
            }
        }
        let mut rust = self.as_mut().rust_mut();
        if present {
            rust.refusals.started(&calls);
            rust.refusals.follow(&snapshot, now);
        } else {
            rust.refusals.clear();
        }
        let mut errors = VariantMap::default();
        for (key, refusal) in rust.refusals.all() {
            let mut error = VariantMap::default();
            error.insert(QString::from("error"), text(&refusal.name));
            error.insert(QString::from("message"), text(&refusal.message));
            error.insert(QString::from("call"), text(&refusal.call));
            error.insert(QString::from("serial"), QVariant::from(&refusal.serial));
            errors.insert(QString::from(key.as_str()), QVariant::from(&error));
        }
        rust.statuses = statuses;
        rust.reasons = reasons;
        rust.errors = errors;
        let exclusive = exclusive_call(&busy);
        rust.busy = exclusive.is_some();
        rust.busy_call = QString::from(exclusive.unwrap_or(""));
        rust.changing = settings_call(&busy);
        self.changed();
    }

    fn on_core(mut self: Pin<&mut Self>, event: &CoreEvent) {
        match event {
            CoreEvent::Client(event) => {
                if matches!(
                    &**event,
                    Event::Appeared(_) | Event::Changed(..) | Event::Vanished
                ) {
                    self.take();
                }
            }
            CoreEvent::BusyChanged => self.take(),
            CoreEvent::ActionDone {
                method,
                names,
                result,
            } => {
                let snapshot = core().snapshot();
                let keys: BTreeSet<String> = keys_in_flight(names, &snapshot);
                if !keys.is_empty() {
                    let error = result
                        .as_ref()
                        .err()
                        .map(|e| (e.name.as_str(), e.message.as_str()));
                    self.as_mut().rust_mut().refusals.finished(
                        &keys,
                        method,
                        error,
                        &snapshot,
                        std::time::Instant::now(),
                    );
                    if error.is_some() {
                        self.as_mut().rust_mut().settling.forget(&keys);
                    }
                    self.take();
                }
            }
            _ => {}
        }
    }
}

impl cxx_qt::Initialize for qobject::SettingsState {
    fn initialize(mut self: Pin<&mut Self>) {
        let thread = self.qt_thread();
        let listener = core().subscribe(Box::new(move |event: &Arc<CoreEvent>| {
            let event = event.clone();
            let _ = thread.queue(move |state| state.on_core(&event));
        }));
        self.as_mut().rust_mut().listener = Some(listener);
        self.take();
    }
}

/// A value of `Settings` for QML: `bool`, a number, a string, a list of
/// strings or a map.
pub(crate) fn setting_variant(value: &SettingValue) -> QVariant {
    match value {
        SettingValue::Bool(flag) => QVariant::from(flag),
        SettingValue::Uint(number) => QVariant::from(number),
        SettingValue::Text(value) => text(value),
        SettingValue::List(items) => {
            let mut list = QStringList::default();
            for item in items {
                list.append(QString::from(item.as_str()));
            }
            QVariant::from(&list)
        }
        SettingValue::Dict(target) => QVariant::from(&map_from_target(target)),
    }
}

/// A map of settings for QML.
pub(crate) fn settings_map(settings: &BTreeMap<String, SettingValue>) -> VariantMap {
    let mut map = VariantMap::default();
    for (key, value) in settings {
        map.insert(QString::from(key.as_str()), setting_variant(value));
    }
    map
}

fn number(value: &QVariant) -> Option<f64> {
    match value.type_name() {
        "int" | "uint" | "qlonglong" | "qulonglong" | "double" | "float" => {
            Some(value.value_or_default::<f64>())
        }
        _ => None,
    }
}

/// A value from QML: `bool`, a whole number of 0 or more, a string, a list
/// (of strings) or a map (a target); `None` for anything else.
pub(crate) fn setting_from_variant(value: &QVariant) -> Option<SettingValue> {
    match value.type_name() {
        "bool" => Some(SettingValue::Bool(value.value_or_default::<bool>())),
        "QString" => Some(SettingValue::Text(
            value.value_or_default::<QString>().to_string(),
        )),
        "QStringList" => Some(SettingValue::List(
            value
                .value_or_default::<QStringList>()
                .iter()
                .map(|s| s.to_string())
                .collect(),
        )),
        "QVariantList" => {
            let items = value.value_or_default::<QList<QVariant>>();
            let strings: Vec<String> = items
                .iter()
                .filter(|item| item.type_name() == "QString")
                .map(|item| item.value_or_default::<QString>().to_string())
                .collect();
            (strings.len() == items.len() as usize).then_some(SettingValue::List(strings))
        }
        "QVariantMap" => Some(SettingValue::Dict(target_from_map(
            &value.value_or_default::<QMap<QMapPair_QString_QVariant>>(),
        ))),
        _ => {
            let n = number(value)?;
            (n.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&n))
                .then_some(SettingValue::Uint(n as u32))
        }
    }
}

/// The changes of a `setSettings` map; a value of another type is left out.
pub(crate) fn settings_from_map(map: &VariantMap) -> BTreeMap<String, SettingValue> {
    map.iter()
        .filter_map(|(key, value)| Some((key.to_string(), setting_from_variant(value)?)))
        .collect()
}

fn text_map(map: &BTreeMap<String, String>) -> VariantMap {
    let mut out = VariantMap::default();
    for (key, value) in map {
        out.insert(QString::from(key.as_str()), text(value));
    }
    out
}

/// A profile with every key of `ListProfiles`.
pub(crate) fn profile_map(profile: &ProfileRow) -> VariantMap {
    use velia_dbus::keys;
    let mut map = VariantMap::default();
    map.insert(QString::from(keys::ID), text(&profile.id));
    map.insert(QString::from(keys::NAME), text(&profile.name));
    map.insert(QString::from(keys::CATEGORY), text(&profile.category));
    map.insert(QString::from(keys::COLOR), text(&profile.color));
    map.insert(
        QString::from(keys::TARGET),
        QVariant::from(&map_from_target(&profile.target)),
    );
    map.insert(
        QString::from(keys::SETTINGS),
        QVariant::from(&settings_map(&profile.settings)),
    );
    map.insert(
        QString::from(keys::CONNECT_AND_GO),
        QVariant::from(&text_map(&profile.connect_and_go)),
    );
    map
}

/// What `saveProfile` sends: the keys of `ListProfiles`; without `Id` (or
/// with an empty one) the profile is new.
pub(crate) fn profile_from_map(map: &VariantMap) -> ProfileData {
    use velia_dbus::keys;
    let get = |key: &str| map.get(&QString::from(key));
    let string = |key: &str| {
        get(key)
            .map(|v| v.value_or_default::<QString>().to_string())
            .unwrap_or_default()
    };
    let sub_map = |key: &str| {
        get(key)
            .filter(|v| v.type_name() == "QVariantMap")
            .map(|v| v.value_or_default::<QMap<QMapPair_QString_QVariant>>())
            .unwrap_or_default()
    };
    let id = string(keys::ID);
    ProfileData {
        id: (!id.is_empty()).then_some(id),
        name: string(keys::NAME),
        category: string(keys::CATEGORY),
        color: string(keys::COLOR),
        target: target_from_map(&sub_map(keys::TARGET)),
        settings: settings_from_map(&sub_map(keys::SETTINGS)),
        connect_and_go: sub_map(keys::CONNECT_AND_GO)
            .iter()
            .filter(|(_, value)| value.type_name() == "QString")
            .map(|(key, value)| {
                (
                    key.to_string(),
                    value.value_or_default::<QString>().to_string(),
                )
            })
            .collect(),
    }
}
