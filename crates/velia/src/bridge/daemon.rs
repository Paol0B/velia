//! `Daemon`: the QML singleton that copies the properties of `Daemon1` and
//! makes its calls.

use std::pin::Pin;
use std::sync::Arc;

use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QString, QStringList, QVariant};
use secrecy::SecretString;

use super::settings::{profile_from_map, settings_from_map, settings_map};
use super::{CoreEvent, VariantMap, core, target_from_map};
use crate::client::{CallError, ConnectionInfo, Event, LoginOutcome, Reply, Request, Snapshot};

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
        include!("cxx-qt-lib/qstringlist.h");
        type QStringList = cxx_qt_lib::QStringList;
        include!("cxx-qt-lib/qmap.h");
        type QMap_QString_QVariant = cxx_qt_lib::QMap<cxx_qt_lib::QMapPair_QString_QVariant>;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(bool, present, READ, NOTIFY = state_changed)]
        #[qproperty(bool, version_mismatch, cxx_name = "versionMismatch", READ, NOTIFY = state_changed)]
        #[qproperty(QString, daemon_version, cxx_name = "daemonVersion", READ, NOTIFY = state_changed)]
        #[qproperty(QString, session_state, cxx_name = "sessionState", READ, NOTIFY = state_changed)]
        #[qproperty(QString, account_name, cxx_name = "accountName", READ, NOTIFY = state_changed)]
        #[qproperty(QString, connection_state, cxx_name = "connectionState", READ, NOTIFY = state_changed)]
        #[qproperty(QMap_QString_QVariant, connection, READ, NOTIFY = state_changed)]
        #[qproperty(QString, last_error_code, cxx_name = "lastErrorCode", READ, NOTIFY = state_changed)]
        #[qproperty(QString, last_error_message, cxx_name = "lastErrorMessage", READ, NOTIFY = state_changed)]
        #[qproperty(i32, max_tier, cxx_name = "maxTier", READ, NOTIFY = state_changed)]
        #[qproperty(i64, change_server_at, cxx_name = "changeServerAt", READ, NOTIFY = state_changed)]
        #[qproperty(bool, kill_switch_active, cxx_name = "killSwitchActive", READ, NOTIFY = state_changed)]
        #[qproperty(QString, kill_switch_mode, cxx_name = "killSwitchMode", READ, NOTIFY = state_changed)]
        #[qproperty(QString, helper_state, cxx_name = "helperState", READ, NOTIFY = state_changed)]
        #[qproperty(QMap_QString_QVariant, location, READ, NOTIFY = state_changed)]
        #[qproperty(bool, stealth_available, cxx_name = "stealthAvailable", READ, NOTIFY = state_changed)]
        #[qproperty(QStringList, busy, READ, NOTIFY = busy_changed)]
        #[qproperty(QMap_QString_QVariant, settings, READ, NOTIFY = state_changed)]
        #[qproperty(QMap_QString_QVariant, protection_applied, cxx_name = "protectionApplied", READ, NOTIFY = state_changed)]
        #[qproperty(QMap_QString_QVariant, wifi, READ, NOTIFY = state_changed)]
        #[qproperty(QStringList, pending_settings, cxx_name = "pendingSettings", READ, NOTIFY = state_changed)]
        type Daemon = super::DaemonRust;

        /// One of the state properties changed.
        #[qsignal]
        #[cxx_name = "stateChanged"]
        fn state_changed(self: Pin<&mut Daemon>);

        #[qsignal]
        #[cxx_name = "busyChanged"]
        fn busy_changed(self: Pin<&mut Daemon>);

        /// `result`: `logged-in`, `two-factor-required`,
        /// `human-verification-required`, `captcha-failed` or
        /// `captcha-not-loaded` (the window's page never loaded); `methods`:
        /// the second factors. With `captcha-failed`, `methods` is empty
        /// when the window closed without a token or ran out of time, and
        /// holds the reason when it could not open.
        #[qsignal]
        #[cxx_name = "loginFinished"]
        fn login_finished(self: Pin<&mut Daemon>, result: QString, methods: QStringList);

        /// A call of `method` (such as `Connect`) failed with the error
        /// `error` (such as `NoServer`, `Timeout`).
        #[qsignal]
        #[cxx_name = "callFailed"]
        fn call_failed(self: Pin<&mut Daemon>, method: QString, error: QString, message: QString);

        #[qinvokable]
        fn login(self: Pin<&mut Daemon>, user: &QString, password: &QString);

        #[qinvokable]
        #[cxx_name = "submitTotp"]
        fn submit_totp(self: Pin<&mut Daemon>, code: &QString);

        /// `Logout` while a login waits.
        #[qinvokable]
        #[cxx_name = "cancelLogin"]
        fn cancel_login(self: Pin<&mut Daemon>);

        #[qinvokable]
        fn logout(self: Pin<&mut Daemon>);

        #[qinvokable]
        #[cxx_name = "connectTo"]
        fn connect_to(self: Pin<&mut Daemon>, target: &QMap_QString_QVariant);

        #[qinvokable]
        #[cxx_name = "disconnectVpn"]
        fn disconnect_vpn(self: Pin<&mut Daemon>);

        #[qinvokable]
        fn reconnect(self: Pin<&mut Daemon>);

        #[qinvokable]
        #[cxx_name = "changeServer"]
        fn change_server(self: Pin<&mut Daemon>);

        #[qinvokable]
        #[cxx_name = "disableKillSwitch"]
        fn disable_kill_switch(self: Pin<&mut Daemon>);

        #[qinvokable]
        #[cxx_name = "pinRecent"]
        fn pin_recent(self: Pin<&mut Daemon>, target: &QMap_QString_QVariant, pinned: bool);

        #[qinvokable]
        #[cxx_name = "removeRecent"]
        fn remove_recent(self: Pin<&mut Daemon>, target: &QMap_QString_QVariant);

        /// D-Bus activation of the daemon.
        #[qinvokable]
        #[cxx_name = "startService"]
        fn start_service(self: Pin<&mut Daemon>);

        /// `SetSettings` with the keys of `changes`; ignored while one of
        /// them is in flight (`busy` shows `SetSettings:<Key>`).
        #[qinvokable]
        #[cxx_name = "setSettings"]
        fn set_settings(self: Pin<&mut Daemon>, changes: &QMap_QString_QVariant);

        #[qinvokable]
        #[cxx_name = "resetSettings"]
        fn reset_settings(self: Pin<&mut Daemon>);

        /// `SaveProfile` with the keys of `ListProfiles`; no `Id` for a new
        /// profile.
        #[qinvokable]
        #[cxx_name = "saveProfile"]
        fn save_profile(self: Pin<&mut Daemon>, profile: &QMap_QString_QVariant);

        #[qinvokable]
        #[cxx_name = "deleteProfile"]
        fn delete_profile(self: Pin<&mut Daemon>, id: &QString);

        #[qinvokable]
        #[cxx_name = "netShieldStats"]
        fn net_shield_stats(self: Pin<&mut Daemon>);

        /// After `human-verification-required`: opens the CAPTCHA window,
        /// then logs in again with its token; the answer comes as
        /// `loginFinished` or `callFailed("Login", …)`.
        #[qinvokable]
        #[cxx_name = "solveCaptcha"]
        fn solve_captcha(self: Pin<&mut Daemon>);

        /// Closes the CAPTCHA window and drops the login waiting for it.
        #[qinvokable]
        #[cxx_name = "cancelCaptcha"]
        fn cancel_captcha(self: Pin<&mut Daemon>);

        /// The reply of `setSettings` (`keys`: the keys it changed) or of
        /// `resetSettings` (`keys` empty); `pending`: the keys that apply
        /// from the next connection.
        #[qsignal]
        #[cxx_name = "settingsSaved"]
        fn settings_saved(self: Pin<&mut Daemon>, keys: QStringList, pending: QStringList);

        #[qsignal]
        #[cxx_name = "profileSaved"]
        fn profile_saved(self: Pin<&mut Daemon>, id: QString);

        /// `Malware`, `Ads` and `Trackers`.
        #[qsignal]
        #[cxx_name = "netShieldStatsArrived"]
        fn net_shield_stats_arrived(self: Pin<&mut Daemon>, stats: QMap_QString_QVariant);
    }

    impl cxx_qt::Threading for Daemon {}
    impl cxx_qt::Initialize for Daemon {}
}

#[derive(Default)]
pub struct DaemonRust {
    present: bool,
    version_mismatch: bool,
    daemon_version: QString,
    session_state: QString,
    account_name: QString,
    connection_state: QString,
    connection: VariantMap,
    last_error_code: QString,
    last_error_message: QString,
    max_tier: i32,
    change_server_at: i64,
    kill_switch_active: bool,
    kill_switch_mode: QString,
    helper_state: QString,
    location: VariantMap,
    stealth_available: bool,
    busy: QStringList,
    settings: VariantMap,
    protection_applied: VariantMap,
    wifi: VariantMap,
    pending_settings: QStringList,
    listener: Option<u64>,
}

impl Drop for DaemonRust {
    fn drop(&mut self) {
        if let Some(id) = self.listener {
            core().unsubscribe(id);
        }
    }
}

fn text(value: &str) -> QString {
    QString::from(value)
}

fn insert_text(map: &mut VariantMap, key: &str, value: &Option<String>) {
    if let Some(value) = value {
        map.insert(text(key), QVariant::from(&text(value)));
    }
}

fn insert_number(map: &mut VariantMap, key: &str, value: Option<f64>) {
    if let Some(value) = value {
        map.insert(text(key), QVariant::from(&value));
    }
}

fn insert_bool(map: &mut VariantMap, key: &str, value: Option<bool>) {
    if let Some(value) = value {
        map.insert(text(key), QVariant::from(&value));
    }
}

/// The keys of `Connection` the daemon sent, with their D-Bus names.
fn connection_map(c: &ConnectionInfo) -> VariantMap {
    use velia_dbus::keys;
    let mut map = VariantMap::default();
    insert_text(&mut map, keys::SERVER, &c.server);
    insert_text(&mut map, keys::COUNTRY, &c.country);
    insert_text(&mut map, keys::ENTRY_COUNTRY, &c.entry_country);
    insert_text(&mut map, keys::CITY, &c.city);
    insert_text(&mut map, keys::ENTRY_IP, &c.entry_ip);
    insert_text(&mut map, keys::EXIT_IP, &c.exit_ip);
    insert_text(&mut map, keys::INTERFACE, &c.interface);
    insert_text(&mut map, keys::PROTOCOL, &c.protocol);
    insert_bool(&mut map, keys::SMART, c.smart);
    insert_number(&mut map, keys::SINCE, c.since.map(|v| v as f64));
    insert_number(&mut map, keys::FEATURES, c.features.map(f64::from));
    insert_number(&mut map, keys::LOAD, c.load.map(f64::from));
    insert_text(&mut map, keys::PROFILE, &c.profile);
    insert_text(&mut map, keys::PROFILE_NAME, &c.profile_name);
    insert_number(
        &mut map,
        keys::FORWARDED_PORT,
        c.forwarded_port.map(f64::from),
    );
    insert_number(&mut map, keys::NET_SHIELD, c.net_shield.map(f64::from));
    insert_number(
        &mut map,
        keys::NEXT_ATTEMPT,
        c.next_attempt.map(|v| v as f64),
    );
    insert_number(&mut map, keys::ATTEMPT, c.attempt.map(f64::from));
    insert_bool(&mut map, keys::IPV6_BLOCKED, c.ipv6_blocked);
    map
}

fn location_map(snapshot: &Snapshot) -> VariantMap {
    use velia_dbus::keys;
    let mut map = VariantMap::default();
    if let Some(l) = &snapshot.location {
        insert_text(&mut map, keys::LOCATION_IP, &Some(l.ip.clone()));
        insert_text(&mut map, keys::COUNTRY, &Some(l.country.clone()));
        insert_text(&mut map, keys::ISP, &l.isp);
        insert_number(&mut map, keys::LATITUDE, l.latitude);
        insert_number(&mut map, keys::LONGITUDE, l.longitude);
    }
    map
}

fn wifi_map(snapshot: &Snapshot) -> VariantMap {
    use velia_dbus::keys;
    let mut map = VariantMap::default();
    if let Some(wifi) = &snapshot.wifi {
        insert_text(&mut map, keys::SSID, &Some(wifi.ssid.clone()));
        insert_bool(&mut map, keys::SECURE, Some(wifi.secure));
        insert_bool(&mut map, keys::TRUSTED, Some(wifi.trusted));
    }
    map
}

fn string_list(items: &[String]) -> QStringList {
    let mut list = QStringList::default();
    for item in items {
        list.append(text(item));
    }
    list
}

impl qobject::Daemon {
    fn take_state(mut self: Pin<&mut Self>, present: bool, snapshot: &Snapshot) {
        let mut rust = self.as_mut().rust_mut();
        rust.present = present;
        rust.version_mismatch = present && snapshot.version != env!("CARGO_PKG_VERSION");
        rust.daemon_version = text(&snapshot.version);
        rust.session_state = text(&snapshot.session_state);
        rust.account_name = text(&snapshot.account_name);
        rust.connection_state = text(&snapshot.connection_state);
        rust.connection = connection_map(&snapshot.connection);
        rust.last_error_code = text(&snapshot.last_error.0);
        rust.last_error_message = text(&snapshot.last_error.1);
        rust.max_tier = if present { snapshot.max_tier } else { -1 };
        rust.change_server_at = i64::try_from(snapshot.change_server_at).unwrap_or(i64::MAX);
        rust.kill_switch_active = snapshot.kill_switch_active;
        rust.kill_switch_mode = text(
            snapshot
                .settings
                .get(velia_dbus::keys::KILL_SWITCH)
                .and_then(crate::client::SettingValue::as_text)
                .unwrap_or_default(),
        );
        rust.helper_state = text(&snapshot.helper_state);
        rust.location = location_map(snapshot);
        rust.stealth_available = snapshot.stealth_available;
        rust.settings = settings_map(&snapshot.settings);
        rust.protection_applied = settings_map(&snapshot.protection_applied);
        rust.wifi = wifi_map(snapshot);
        rust.pending_settings = string_list(&snapshot.pending_settings);
        self.state_changed();
    }

    fn take_busy(mut self: Pin<&mut Self>) {
        self.as_mut().rust_mut().busy = string_list(&core().busy());
        self.busy_changed();
    }

    fn on_core(self: Pin<&mut Self>, event: &CoreEvent) {
        match event {
            CoreEvent::Client(event) => match &**event {
                Event::Appeared(snapshot) | Event::Changed(snapshot, _) => {
                    self.take_state(true, snapshot);
                }
                Event::Vanished => self.take_state(false, &Snapshot::default()),
                _ => {}
            },
            CoreEvent::ActionDone {
                method,
                names,
                result,
            } => self.answer(method, names, result),
            CoreEvent::BusyChanged => self.take_busy(),
            _ => {}
        }
    }

    fn answer(
        self: Pin<&mut Self>,
        method: &str,
        names: &[String],
        result: &Result<Reply, CallError>,
    ) {
        use velia_dbus::keys;
        match result {
            Err(error)
                if method == "SolveCaptcha"
                    && (error.name.starts_with("Captcha") || error.name == "Expired") =>
            {
                let reason = if error.name == "CaptchaFailed" {
                    vec![error.message.clone()]
                } else {
                    Vec::new()
                };
                let result = if error.name == "CaptchaNotLoaded" {
                    "captcha-not-loaded"
                } else {
                    "captcha-failed"
                };
                self.login_finished(text(result), string_list(&reason));
            }
            Err(error) if method == "SolveCaptcha" => {
                // The second `Login` failed: as a login.
                self.call_failed(text("Login"), text(&error.name), text(&error.message));
            }
            Ok(Reply::Pending(pending)) => {
                let keys: Vec<String> = names
                    .iter()
                    .filter_map(|name| name.strip_prefix("SetSettings:"))
                    .map(str::to_string)
                    .collect();
                self.settings_saved(string_list(&keys), string_list(pending));
            }
            Ok(Reply::ProfileId(id)) => self.profile_saved(text(id)),
            Ok(Reply::Stats {
                malware,
                ads,
                trackers,
            }) => {
                let mut stats = VariantMap::default();
                for (key, value) in [
                    (keys::MALWARE, malware),
                    (keys::ADS, ads),
                    (keys::TRACKERS, trackers),
                ] {
                    stats.insert(text(key), QVariant::from(value));
                }
                self.net_shield_stats_arrived(stats);
            }
            Ok(Reply::Login(outcome)) => {
                let (result, methods) = match outcome {
                    LoginOutcome::LoggedIn => (velia_dbus::login_result::LOGGED_IN, Vec::new()),
                    LoginOutcome::TwoFactor { methods } => (
                        velia_dbus::login_result::TWO_FACTOR_REQUIRED,
                        methods.clone(),
                    ),
                    LoginOutcome::HumanVerification => (
                        velia_dbus::login_result::HUMAN_VERIFICATION_REQUIRED,
                        Vec::new(),
                    ),
                };
                self.login_finished(text(result), string_list(&methods));
            }
            Ok(_) => {}
            Err(error) => {
                self.call_failed(text(method), text(&error.name), text(&error.message));
            }
        }
    }

    /// Sends the request of `method` unless it is in flight; `busy` shows
    /// it at once.
    fn act(self: Pin<&mut Self>, method: &'static str, request: Request) {
        if core().action(method, request).is_some() {
            self.take_busy();
        }
    }

    pub fn login(self: Pin<&mut Self>, user: &QString, password: &QString) {
        let request = Request::Login {
            username: user.to_string(),
            password: SecretString::from(password.to_string()),
        };
        self.act("Login", request);
    }

    pub fn submit_totp(self: Pin<&mut Self>, code: &QString) {
        self.act("SubmitTotp", Request::SubmitTotp(code.to_string()));
    }

    pub fn cancel_login(self: Pin<&mut Self>) {
        self.act("Logout", Request::Logout);
    }

    pub fn logout(self: Pin<&mut Self>) {
        self.act("Logout", Request::Logout);
    }

    pub fn connect_to(self: Pin<&mut Self>, target: &VariantMap) {
        if core().connect(target_from_map(target)).is_some() {
            self.take_busy();
        }
    }

    pub fn disconnect_vpn(self: Pin<&mut Self>) {
        self.act("Disconnect", Request::Disconnect);
    }

    pub fn reconnect(self: Pin<&mut Self>) {
        self.act("Reconnect", Request::Reconnect);
    }

    pub fn change_server(self: Pin<&mut Self>) {
        self.act("ChangeServer", Request::ChangeServer);
    }

    pub fn disable_kill_switch(self: Pin<&mut Self>) {
        self.act("DisableKillSwitch", Request::DisableKillSwitch);
    }

    pub fn pin_recent(self: Pin<&mut Self>, target: &VariantMap, pinned: bool) {
        self.act(
            "PinRecent",
            Request::PinRecent(target_from_map(target), pinned),
        );
    }

    pub fn remove_recent(self: Pin<&mut Self>, target: &VariantMap) {
        self.act(
            "RemoveRecent",
            Request::RemoveRecent(target_from_map(target)),
        );
    }

    pub fn start_service(self: Pin<&mut Self>) {
        self.act("StartService", Request::StartService);
    }

    pub fn set_settings(self: Pin<&mut Self>, changes: &VariantMap) {
        let changes = settings_from_map(changes);
        if changes.is_empty() {
            return;
        }
        self.act("SetSettings", Request::SetSettings(changes));
    }

    pub fn reset_settings(self: Pin<&mut Self>) {
        self.act("ResetSettings", Request::ResetSettings);
    }

    pub fn save_profile(self: Pin<&mut Self>, profile: &VariantMap) {
        self.act(
            "SaveProfile",
            Request::SaveProfile(profile_from_map(profile)),
        );
    }

    pub fn delete_profile(self: Pin<&mut Self>, id: &QString) {
        self.act("DeleteProfile", Request::DeleteProfile(id.to_string()));
    }

    pub fn net_shield_stats(self: Pin<&mut Self>) {
        self.act("NetShieldStats", Request::NetShieldStats);
    }

    pub fn solve_captcha(self: Pin<&mut Self>) {
        self.act("SolveCaptcha", Request::SolveCaptcha);
    }

    pub fn cancel_captcha(self: Pin<&mut Self>) {
        // At once, also while a solve is in flight.
        core().forget_login();
        self.act("CancelCaptcha", Request::CancelCaptcha);
    }
}

impl cxx_qt::Initialize for qobject::Daemon {
    fn initialize(mut self: Pin<&mut Self>) {
        let thread = self.qt_thread();
        let listener = core().subscribe(Box::new(move |event: &Arc<CoreEvent>| {
            let event = event.clone();
            let _ = thread.queue(move |daemon| daemon.on_core(&event));
        }));
        self.as_mut().rust_mut().listener = Some(listener);
        let (present, snapshot) = (core().present(), core().snapshot());
        self.as_mut().take_state(present, &snapshot);
        self.take_busy();
    }
}
