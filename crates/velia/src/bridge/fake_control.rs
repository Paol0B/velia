//! `FakeControl` (feature `qml-tests` only): drives the fake daemon of the
//! test kit from QML tests. Every method waits for the fake, so a test can
//! check the app's reaction right after the call.

use std::collections::HashMap;
use std::time::Duration;

use cxx_qt_lib::{QList, QMap, QMapPair_QString_QVariant, QString, QStringList, QVariant};
use velia_dbus::app::App1Proxy;
use velia_testkit::{FakeDaemon, FakeHelperMode, Row, Scenario, scenario_country_servers};
use zbus::{OwnedVariant, Variant};

use crate::client::runtime;
use crate::testing::fake;

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
        include!("cxx-qt-lib/qstringlist.h");
        type QStringList = cxx_qt_lib::QStringList;
        include!("cxx-qt-lib/qvariant.h");
        type QVariant = cxx_qt_lib::QVariant;
        include!("cxx-qt-lib/qlist.h");
        type QList_QVariant = cxx_qt_lib::QList<cxx_qt_lib::QVariant>;
        include!("cxx-qt-lib/qmap.h");
        type QMap_QString_QVariant = cxx_qt_lib::QMap<cxx_qt_lib::QMapPair_QString_QVariant>;
    }

    unsafe extern "RustQt" {
        /// What runs at rest under `root` (LayoutCheck's `timers` check):
        /// `timer: <path>` and `animation: <path>`, found through the whole
        /// object tree, hidden items and popups included.
        #[qinvokable]
        #[cxx_name = "runningAtRest"]
        unsafe fn running_at_rest(self: &FakeControl, root: *mut QObject) -> QStringList;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        type FakeControl = super::FakeControlRust;

        /// Every property as the scenario `name` has it (`connected`, …).
        #[qinvokable]
        #[cxx_name = "setScenario"]
        fn set_scenario(self: &FakeControl, name: &QString);

        /// One property of `Daemon1`, converted to the property's D-Bus type.
        #[qinvokable]
        #[cxx_name = "setDaemonProperty"]
        fn set_daemon_property(self: &FakeControl, name: &QString, value: &QVariant);

        /// A property of type `a{sv}` (`Settings`, `Connection`, …): QML
        /// passes an object to a map parameter, not to a QVariant one.
        #[qinvokable]
        #[cxx_name = "setDaemonMap"]
        fn set_daemon_map(self: &FakeControl, name: &QString, value: &QMap_QString_QVariant);

        /// A `reconnecting` tunnel comes back `connected`; `LastError` stays.
        #[qinvokable]
        #[cxx_name = "finishReconnect"]
        fn finish_reconnect(self: &FakeControl);

        /// An administrator ran `velia-helper --recover` (parity scripts
        /// `recovery_clears_protection_applied`,
        /// `standard_kill_switch_while_disconnected`).
        #[qinvokable]
        fn recover(self: &FakeControl);

        #[qinvokable]
        #[cxx_name = "emitServersChanged"]
        fn emit_servers_changed(self: &FakeControl);

        #[qinvokable]
        #[cxx_name = "emitProfilesChanged"]
        fn emit_profiles_changed(self: &FakeControl);

        /// `n` servers in each country of the logged-in scenarios, then
        /// `ServersChanged`, as the daemon after a refresh.
        #[qinvokable]
        #[cxx_name = "setServerCount"]
        fn set_server_count(self: &FakeControl, n: i32);

        /// The rows of `ListProfiles` (maps with `Id`, `Name`, `Category`,
        /// `Color`, `Target`), then `ProfilesChanged`.
        #[qinvokable]
        #[cxx_name = "setProfiles"]
        fn set_profiles(self: &FakeControl, profiles: &QList_QVariant);

        /// The next call of `method` waits `ms` first.
        #[qinvokable]
        fn delay(self: &FakeControl, method: &QString, ms: i32);

        /// The next call of `method` fails with `error` (a short name such
        /// as `NoServer`) and `message`.
        #[qinvokable]
        #[cxx_name = "failNext"]
        fn fail_next(self: &FakeControl, method: &QString, error: &QString, message: &QString);

        /// The methods the fake received, in order.
        #[qinvokable]
        fn calls(self: &FakeControl) -> QStringList;

        /// The text of the file `path`; empty when it cannot be read.
        #[qinvokable]
        #[cxx_name = "readFile"]
        fn read_file(self: &FakeControl, path: &QString) -> QString;

        /// The arguments, in D-Bus text form, of every call of `method`.
        #[qinvokable]
        #[cxx_name = "callArgs"]
        fn call_args(self: &FakeControl, method: &QString) -> QStringList;

        /// The daemon's name goes away.
        #[qinvokable]
        #[cxx_name = "stopDaemon"]
        fn stop_daemon(self: &FakeControl);

        /// The daemon comes back in `scenario`; when it runs, only the
        /// scenario changes.
        #[qinvokable]
        #[cxx_name = "startDaemon"]
        fn start_daemon(self: &FakeControl, scenario: &QString);

        /// The value of the environment variable `name` (for the render
        /// page, `tests/qml/render/Render.qml`); empty when unset.
        #[qinvokable]
        fn environment(self: &FakeControl, name: &QString) -> QString;

        /// `App1.Activate(mode)`, as the daemon calls it for the tray icon.
        #[qinvokable]
        #[cxx_name = "activateApp"]
        fn activate_app(self: &FakeControl, mode: &QString);

        /// What the fake `velia-helper` does from now on: `ready`, `slow`
        /// (takes each policy after `ms`), `refuse-not-authorized`,
        /// `refuse-failed` or `missing`.
        #[qinvokable]
        #[cxx_name = "setHelper"]
        fn set_helper(self: &FakeControl, mode: &QString, ms: i32);

        /// What the CAPTCHA window does: `solved`, `closed`, `timeout`,
        /// `fail` (it cannot open) or `wait` (until cancelled).
        #[qinvokable]
        #[cxx_name = "setCaptchaResult"]
        fn set_captcha_result(self: &FakeControl, result: &QString);
    }
}

#[derive(Default)]
pub struct FakeControlRust;

fn owned<'a>(value: impl Into<Variant<'a>>) -> Option<OwnedVariant> {
    value.into().try_into_owned().ok()
}

fn number(value: &QVariant) -> Option<f64> {
    match value.type_name() {
        "int" | "uint" | "qlonglong" | "qulonglong" | "double" | "float" => {
            Some(value.value_or_default::<f64>())
        }
        _ => None,
    }
}

type Dict = HashMap<String, OwnedVariant>;

fn dict(map: &QMap<QMapPair_QString_QVariant>) -> Dict {
    map.iter()
        .filter_map(|(key, value)| Some((key.to_string(), any(value)?)))
        .collect()
}

/// A value of its own QML type: strings, booleans, whole numbers as `u`,
/// other numbers as `d`, maps as `a{sv}`, lists of maps as `aa{sv}` and
/// other lists as `as`.
fn any(value: &QVariant) -> Option<OwnedVariant> {
    match value.type_name() {
        "QString" => owned(value.value_or_default::<QString>().to_string()),
        "bool" => owned(value.value_or_default::<bool>()),
        "QVariantMap" => owned(dict(
            &value.value_or_default::<QMap<QMapPair_QString_QVariant>>(),
        )),
        "QStringList" => owned(
            value
                .value_or_default::<QStringList>()
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        ),
        "QVariantList" => {
            let items = value.value_or_default::<QList<QVariant>>();
            let maps: Vec<Dict> = items
                .iter()
                .filter(|item| item.type_name() == "QVariantMap")
                .map(|item| dict(&item.value_or_default::<QMap<QMapPair_QString_QVariant>>()))
                .collect();
            if maps.len() == items.len() as usize && !maps.is_empty() {
                owned(maps)
            } else {
                owned(
                    items
                        .iter()
                        .map(|item| item.value_or_default::<QString>().to_string())
                        .collect::<Vec<_>>(),
                )
            }
        }
        _ => {
            let n = number(value)?;
            if n.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&n) {
                owned(n as u32)
            } else {
                owned(n)
            }
        }
    }
}

/// `value` as the D-Bus type `signature` of a property.
fn as_signature(signature: &str, value: &QVariant) -> Option<OwnedVariant> {
    match signature {
        "s" => owned(value.value_or_default::<QString>().to_string()),
        "b" => owned(value.value_or_default::<bool>()),
        "i" => owned(number(value)? as i32),
        "u" => owned(number(value)? as u32),
        "t" => owned(number(value)? as u64),
        "d" => owned(number(value)?),
        "(ss)" => {
            let items = value.value_or_default::<QList<QVariant>>();
            let text = |i: isize| {
                items
                    .get(i)
                    .map(|v| v.value_or_default::<QString>().to_string())
                    .unwrap_or_default()
            };
            owned((text(0), text(1)))
        }
        _ => any(value),
    }
}

fn with_daemon<T>(work: impl FnOnce(&FakeDaemon) -> T) -> Option<T> {
    let guard = fake();
    let daemon = guard.as_ref()?.daemon.as_ref()?;
    Some(work(daemon))
}

fn report(what: &str, result: zbus::Result<()>) {
    if let Err(e) = result {
        eprintln!("FakeControl.{what}: {e}");
    }
}

impl qobject::FakeControl {
    pub fn set_scenario(&self, name: &QString) {
        let Some(scenario) = Scenario::from_name(&name.to_string()) else {
            eprintln!("FakeControl.setScenario: no scenario {name}");
            return;
        };
        let result = with_daemon(|d| runtime().block_on(d.set_scenario(scenario)));
        report("setScenario", result.unwrap_or(Ok(())));
    }

    pub fn set_daemon_property(&self, name: &QString, value: &QVariant) {
        let name = name.to_string();
        let result = with_daemon(|d| {
            let signature = d
                .property(&name)
                .map(|current| current.value_signature().to_string())
                .unwrap_or_default();
            match as_signature(&signature, value) {
                Some(value) => runtime().block_on(d.set_property(&name, value)),
                None => Err(zbus::Error::Failure(format!(
                    "no {signature} value for {name} from {}",
                    value.type_name()
                ))),
            }
        });
        report("setDaemonProperty", result.unwrap_or(Ok(())));
    }

    pub fn set_daemon_map(&self, name: &QString, value: &QMap<QMapPair_QString_QVariant>) {
        let name = name.to_string();
        let result = with_daemon(|d| match owned(dict(value)) {
            Some(value) => runtime().block_on(d.set_property(&name, value)),
            None => Err(zbus::Error::Failure(format!("no a{{sv}} value for {name}"))),
        });
        report("setDaemonMap", result.unwrap_or(Ok(())));
    }

    pub fn finish_reconnect(&self) {
        let result = with_daemon(|d| runtime().block_on(d.finish_reconnect()));
        report("finishReconnect", result.unwrap_or(Ok(())));
    }

    pub fn recover(&self) {
        let result = with_daemon(|d| runtime().block_on(d.recover()));
        report("recover", result.unwrap_or(Ok(())));
    }

    pub fn emit_servers_changed(&self) {
        let result = with_daemon(|d| runtime().block_on(d.emit_servers_changed()));
        report("emitServersChanged", result.unwrap_or(Ok(())));
    }

    pub fn emit_profiles_changed(&self) {
        let result = with_daemon(|d| runtime().block_on(d.emit_profiles_changed()));
        report("emitProfilesChanged", result.unwrap_or(Ok(())));
    }

    pub fn set_server_count(&self, n: i32) {
        let result = with_daemon(|d| {
            d.set_servers(scenario_country_servers(usize::try_from(n).unwrap_or(0), 1));
            runtime().block_on(d.emit_servers_changed())
        });
        report("setServerCount", result.unwrap_or(Ok(())));
    }

    pub fn set_profiles(&self, profiles: &QList<QVariant>) {
        let rows: Vec<Row> = profiles
            .iter()
            .filter(|p| p.type_name() == "QVariantMap")
            .map(|p| dict(&p.value_or_default::<QMap<QMapPair_QString_QVariant>>()))
            .collect();
        let result = with_daemon(|d| {
            d.set_profiles(rows);
            runtime().block_on(d.emit_profiles_changed())
        });
        report("setProfiles", result.unwrap_or(Ok(())));
    }

    pub fn delay(&self, method: &QString, ms: i32) {
        let by = Duration::from_millis(u64::try_from(ms).unwrap_or(0));
        with_daemon(|d| d.delay(&method.to_string(), by));
    }

    pub fn fail_next(&self, method: &QString, error: &QString, message: &QString) {
        with_daemon(|d| {
            d.fail_next(
                &method.to_string(),
                &error.to_string(),
                &message.to_string(),
            )
        });
    }

    pub fn calls(&self) -> QStringList {
        let mut list = QStringList::default();
        for call in with_daemon(FakeDaemon::calls).unwrap_or_default() {
            list.append(QString::from(call.method.as_str()));
        }
        list
    }

    pub fn read_file(&self, path: &QString) -> QString {
        QString::from(
            std::fs::read_to_string(path.to_string())
                .unwrap_or_default()
                .as_str(),
        )
    }

    pub fn call_args(&self, method: &QString) -> QStringList {
        let method = method.to_string();
        let mut list = QStringList::default();
        for call in with_daemon(FakeDaemon::calls).unwrap_or_default() {
            if call.method == method {
                list.append(QString::from(call.args.as_str()));
            }
        }
        list
    }

    pub fn stop_daemon(&self) {
        let daemon = fake().as_mut().and_then(|f| f.daemon.take());
        if let Some(daemon) = daemon {
            report("stopDaemon", runtime().block_on(daemon.stop()));
        }
    }

    pub fn start_daemon(&self, scenario: &QString) {
        let Some(scenario) = Scenario::from_name(&scenario.to_string()) else {
            eprintln!("FakeControl.startDaemon: no scenario {scenario}");
            return;
        };
        let mut guard = fake();
        let Some(state) = guard.as_mut() else {
            return;
        };
        let result = match &state.daemon {
            Some(daemon) => runtime().block_on(daemon.set_scenario(scenario)),
            None => runtime()
                .block_on(FakeDaemon::serve(&state.conn, scenario))
                .map(|daemon| state.daemon = Some(daemon)),
        };
        report("startDaemon", result);
    }

    /// # Safety
    ///
    /// `root` is null or a live QObject, as QML passes it.
    pub unsafe fn running_at_rest(&self, root: *mut cxx_qt::QObject) -> QStringList {
        // SAFETY: as above; the helper only reads the object tree.
        unsafe { crate::bridge::quicktest::ffi::velia_running_at_rest(root) }
    }

    pub fn environment(&self, name: &QString) -> QString {
        QString::from(std::env::var(name.to_string()).unwrap_or_default().as_str())
    }

    pub fn set_helper(&self, mode: &QString, ms: i32) {
        let mode = match mode.to_string().as_str() {
            "ready" => FakeHelperMode::Ready,
            "slow" => FakeHelperMode::Slow(Duration::from_millis(u64::try_from(ms).unwrap_or(0))),
            "refuse-not-authorized" => FakeHelperMode::Refuse("not-authorized"),
            "refuse-failed" => FakeHelperMode::Refuse("failed"),
            "missing" => FakeHelperMode::Missing,
            other => {
                eprintln!("FakeControl.setHelper: no mode {other}");
                return;
            }
        };
        with_daemon(|d| d.set_helper(mode));
    }

    pub fn set_captcha_result(&self, result: &QString) {
        crate::testing::set_captcha_result(&result.to_string());
    }

    pub fn activate_app(&self, mode: &QString) {
        let conn = fake().as_ref().map(|f| f.conn.clone());
        let Some(conn) = conn else {
            return;
        };
        let mode = mode.to_string();
        let result =
            runtime().block_on(async { App1Proxy::new(&conn).await?.activate(&mode).await });
        report("activateApp", result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalars_follow_the_property_type() {
        let five = QVariant::from(&5_i32);
        assert_eq!(
            as_signature("t", &five)
                .unwrap()
                .value_signature()
                .to_string(),
            "t"
        );
        assert_eq!(
            as_signature("i", &five)
                .unwrap()
                .value_signature()
                .to_string(),
            "i"
        );
        let text = QVariant::from(&QString::from("x"));
        assert_eq!(
            as_signature("s", &text)
                .unwrap()
                .value_signature()
                .to_string(),
            "s"
        );
    }
}
