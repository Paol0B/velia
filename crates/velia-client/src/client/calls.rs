//! One request, one `Daemon1` call (or `StartServiceByName`), with its time
//! limit and its error name.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use velia_core::recents::TargetValue;
use velia_dbus::client::{CallLimits, password_pipe};
use velia_dbus::{Daemon1Proxy, DaemonError, keys, login_result};
use zbus::{Fd, Variant};

use super::snapshot::{Dict, get_bool, get_f64, get_strings, get_text, get_u32, settings, target};
use super::{
    CallError, CountryRow, LoginOutcome, ProfileData, ProfileRow, Reply, Request, ServerRow,
    SettingValue, Target,
};

/// The busy names of an action: one action at a time per name.
/// `SetSettings:<Key>` for each key of a `SetSettings`, `DeleteProfile:<id>`;
/// the lists, `PinRecent`, `RemoveRecent`, `StartService` and
/// `CancelCaptcha` have none.
pub fn busy_names(request: &Request) -> Vec<String> {
    let name = match request {
        Request::Login { .. } => "Login",
        Request::SubmitTotp(_) => "SubmitTotp",
        Request::Logout => "Logout",
        Request::Connect(_) => "Connect",
        Request::Disconnect => "Disconnect",
        Request::Reconnect => "Reconnect",
        Request::ChangeServer => "ChangeServer",
        Request::DisableKillSwitch => "DisableKillSwitch",
        Request::ResetSettings => "ResetSettings",
        Request::SaveProfile(_) => "SaveProfile",
        Request::NetShieldStats => "NetShieldStats",
        Request::SolveCaptcha => "SolveCaptcha",
        Request::SetSettings(changes) => {
            return changes
                .keys()
                .map(|key| format!("SetSettings:{key}"))
                .collect();
        }
        Request::DeleteProfile(id) => return vec![format!("DeleteProfile:{id}")],
        _ => return Vec::new(),
    };
    vec![name.to_string()]
}

fn limit(limits: &CallLimits, request: &Request) -> Duration {
    match request {
        Request::Login { .. } | Request::SubmitTotp(_) | Request::SolveCaptcha => limits.login,
        Request::Logout => limits.logout,
        Request::Connect(_) => limits.connect,
        Request::Disconnect => limits.disconnect,
        Request::DisableKillSwitch => limits.kill_switch_off,
        Request::NetShieldStats => limits.net_shield_stats,
        _ => limits.call,
    }
}

fn error(name: &str, message: impl Into<String>) -> CallError {
    CallError {
        name: name.to_string(),
        message: message.into(),
    }
}

/// A D-Bus error of the bus or an unknown error name.
fn zbus_error(e: zbus::Error) -> CallError {
    match &e {
        zbus::Error::MethodError(name, description, _) => {
            let name = name.as_str();
            let message = description.clone().unwrap_or_default();
            if let Some(short) = name
                .strip_prefix(velia_core::DAEMON_ERROR_PREFIX)
                .and_then(|rest| rest.strip_prefix('.'))
            {
                error(short, message)
            } else if matches!(
                name,
                "org.freedesktop.DBus.Error.ServiceUnknown"
                    | "org.freedesktop.DBus.Error.NameHasNoOwner"
                    | "org.freedesktop.DBus.Error.Spawn.ServiceNotFound"
            ) {
                error("NoService", message)
            } else {
                error("Unknown", message)
            }
        }
        zbus::Error::FDO(fdo) => match **fdo {
            zbus::fdo::Error::ServiceUnknown(ref m) | zbus::fdo::Error::NameHasNoOwner(ref m) => {
                error("NoService", m.clone())
            }
            ref other => error("Unknown", other.to_string()),
        },
        other => error("Unknown", other.to_string()),
    }
}

fn daemon_error(e: DaemonError) -> CallError {
    let (name, message) = match e {
        DaemonError::ZBus(e) => return zbus_error(e),
        DaemonError::InvalidArguments(m) => ("InvalidArguments", m),
        DaemonError::InvalidState(m) => ("InvalidState", m),
        DaemonError::WrongCredentials(m) => ("WrongCredentials", m),
        DaemonError::WrongTwoFactorCode(m) => ("WrongTwoFactorCode", m),
        DaemonError::ClientRejected(m) => ("ClientRejected", m),
        DaemonError::Network(m) => ("Network", m),
        DaemonError::Api(m) => ("Api", m),
        DaemonError::Protocol(m) => ("Protocol", m),
        DaemonError::NoServer(m) => ("NoServer", m),
        DaemonError::NetworkManager(m) => ("NetworkManager", m),
        DaemonError::Internal(m) => ("Internal", m),
        DaemonError::NotSupported(m) => ("NotSupported", m),
        DaemonError::NotAuthorized(m) => ("NotAuthorized", m),
    };
    error(name, message)
}

fn variants(target: &Target) -> HashMap<&str, Variant<'_>> {
    target
        .iter()
        .map(|(key, value)| {
            let value = match value {
                TargetValue::Text(text) => Variant::from(text.as_str()),
                TargetValue::Flag(flag) => Variant::from(*flag),
            };
            (key.as_str(), value)
        })
        .collect()
}

fn setting_variant(value: &SettingValue) -> Variant<'_> {
    match value {
        SettingValue::Bool(flag) => Variant::from(*flag),
        SettingValue::Uint(number) => Variant::from(*number),
        SettingValue::Text(text) => Variant::from(text.as_str()),
        SettingValue::List(items) => Variant::from(items.clone()),
        SettingValue::Dict(target) => Variant::from(variants(target)),
    }
}

fn setting_variants(changes: &BTreeMap<String, SettingValue>) -> HashMap<&str, Variant<'_>> {
    changes
        .iter()
        .map(|(key, value)| (key.as_str(), setting_variant(value)))
        .collect()
}

fn profile_variants(profile: &ProfileData) -> HashMap<&str, Variant<'_>> {
    let mut map = HashMap::new();
    if let Some(id) = &profile.id {
        map.insert(keys::ID, Variant::from(id.as_str()));
    }
    map.insert(keys::NAME, Variant::from(profile.name.as_str()));
    if !profile.category.is_empty() {
        map.insert(keys::CATEGORY, Variant::from(profile.category.as_str()));
    }
    if !profile.color.is_empty() {
        map.insert(keys::COLOR, Variant::from(profile.color.as_str()));
    }
    map.insert(keys::TARGET, Variant::from(variants(&profile.target)));
    map.insert(
        keys::SETTINGS,
        Variant::from(setting_variants(&profile.settings)),
    );
    let go: HashMap<&str, Variant<'_>> = profile
        .connect_and_go
        .iter()
        .map(|(key, value)| (key.as_str(), Variant::from(value.as_str())))
        .collect();
    map.insert(keys::CONNECT_AND_GO, Variant::from(go));
    map
}

fn login_outcome((result, details): (String, Dict)) -> Result<Reply, CallError> {
    let outcome = match result.as_str() {
        login_result::LOGGED_IN => LoginOutcome::LoggedIn,
        login_result::TWO_FACTOR_REQUIRED => LoginOutcome::TwoFactor {
            methods: get_strings(&details, keys::METHODS),
        },
        login_result::HUMAN_VERIFICATION_REQUIRED => LoginOutcome::HumanVerification,
        other => return Err(error("Unknown", format!("login result {other}"))),
    };
    Ok(Reply::Login(outcome))
}

fn country_row(row: &Dict) -> CountryRow {
    CountryRow {
        code: get_text(row, keys::CODE).unwrap_or_default(),
        servers: get_u32(row, keys::SERVERS).unwrap_or_default(),
        available: get_u32(row, keys::AVAILABLE).unwrap_or_default(),
        features: get_u32(row, keys::FEATURES).unwrap_or_default(),
        latitude: get_f64(row, keys::LATITUDE),
        longitude: get_f64(row, keys::LONGITUDE),
    }
}

fn server_row(row: &Dict) -> ServerRow {
    ServerRow {
        name: get_text(row, keys::NAME).unwrap_or_default(),
        exit_country: get_text(row, keys::EXIT_COUNTRY).unwrap_or_default(),
        entry_country: get_text(row, keys::ENTRY_COUNTRY).unwrap_or_default(),
        city: get_text(row, keys::CITY),
        tier: get_u32(row, keys::TIER).unwrap_or_default(),
        features: get_u32(row, keys::FEATURES).unwrap_or_default(),
        load: get_u32(row, keys::LOAD).unwrap_or_default(),
        score: get_f64(row, keys::SCORE).unwrap_or_default(),
        enabled: get_bool(row, keys::ENABLED).unwrap_or_default(),
        available: get_bool(row, keys::AVAILABLE).unwrap_or_default(),
    }
}

fn profile_row(row: &Dict) -> ProfileRow {
    let target = row
        .get(keys::TARGET)
        .and_then(super::snapshot::dict)
        .map(|d| target(&d))
        .unwrap_or_default();
    let connect_and_go = row
        .get(keys::CONNECT_AND_GO)
        .and_then(super::snapshot::dict)
        .map(|d| {
            d.keys()
                .filter_map(|key| Some((key.clone(), get_text(&d, key)?)))
                .collect()
        })
        .unwrap_or_default();
    ProfileRow {
        id: get_text(row, keys::ID).unwrap_or_default(),
        name: get_text(row, keys::NAME).unwrap_or_default(),
        category: get_text(row, keys::CATEGORY).unwrap_or_default(),
        color: get_text(row, keys::COLOR).unwrap_or_default(),
        target,
        settings: row
            .get(keys::SETTINGS)
            .and_then(super::snapshot::dict)
            .map(|d| settings(&d))
            .unwrap_or_default(),
        connect_and_go,
    }
}

/// `Login`, with the token of a solved CAPTCHA when there is one. With
/// `human-verification-required`, also the challenge: its `Token` and
/// `Methods`.
pub(crate) async fn login(
    proxy: &Daemon1Proxy<'static>,
    limits: &CallLimits,
    username: &str,
    password: &SecretString,
    answer: Option<&SecretString>,
) -> Result<(Reply, Option<(String, Vec<String>)>), CallError> {
    let call = async {
        let pipe = password_pipe(password).map_err(|e| error("InvalidArguments", e.to_string()))?;
        let mut options = HashMap::new();
        if let Some(answer) = answer {
            options.insert(
                keys::HUMAN_VERIFICATION_TOKEN,
                Variant::from(answer.expose_secret()),
            );
            options.insert(
                keys::HUMAN_VERIFICATION_TYPE,
                Variant::from(velia_captcha::TOKEN_TYPE),
            );
        }
        let (result, details) = proxy
            .login(username, Fd::from(&pipe), options)
            .await
            .map_err(daemon_error)?;
        drop(pipe);
        let challenge = (result == login_result::HUMAN_VERIFICATION_REQUIRED).then(|| {
            (
                get_text(&details, keys::TOKEN).unwrap_or_default(),
                get_strings(&details, keys::METHODS),
            )
        });
        Ok((login_outcome((result, details))?, challenge))
    };
    within(limits.login, call).await
}

async fn call(
    conn: &zbus::Connection,
    proxy: &Daemon1Proxy<'static>,
    request: &Request,
) -> Result<Reply, CallError> {
    let done = |r: Result<(), DaemonError>| r.map(|()| Reply::Done).map_err(daemon_error);
    match request {
        Request::Login { username, password } => {
            let limits = CallLimits::default();
            login(proxy, &limits, username, password, None)
                .await
                .map(|(reply, _)| reply)
        }
        Request::SubmitTotp(code) => {
            login_outcome(proxy.submit_totp(code).await.map_err(daemon_error)?)
        }
        Request::Logout => done(proxy.logout().await),
        Request::Connect(target) => proxy
            .connect(variants(target))
            .await
            .map(Reply::Server)
            .map_err(daemon_error),
        Request::Disconnect => done(proxy.disconnect().await),
        Request::Reconnect => done(proxy.reconnect().await),
        Request::ChangeServer => proxy
            .change_server()
            .await
            .map(Reply::Server)
            .map_err(daemon_error),
        Request::DisableKillSwitch => done(proxy.disable_kill_switch().await),
        Request::ListCountries => proxy
            .list_countries()
            .await
            .map(|rows| Reply::Countries(rows.iter().map(country_row).collect()))
            .map_err(daemon_error),
        Request::ListServers { country, query } => {
            let mut filter = HashMap::new();
            if let Some(country) = country {
                filter.insert(keys::COUNTRY, Variant::from(country.as_str()));
            }
            if let Some(query) = query {
                filter.insert(keys::QUERY, Variant::from(query.as_str()));
            }
            proxy
                .list_servers(filter)
                .await
                .map(|rows| Reply::Servers(rows.iter().map(server_row).collect()))
                .map_err(daemon_error)
        }
        Request::ListProfiles => proxy
            .list_profiles()
            .await
            .map(|rows| Reply::Profiles(rows.iter().map(profile_row).collect()))
            .map_err(daemon_error),
        Request::PinRecent(target, pinned) => {
            done(proxy.pin_recent(variants(target), *pinned).await)
        }
        Request::RemoveRecent(target) => done(proxy.remove_recent(variants(target)).await),
        Request::StartService => {
            let dbus = zbus::fdo::DBusProxy::new(conn).await.map_err(zbus_error)?;
            let name = zbus::names::WellKnownName::try_from(velia_core::DAEMON_BUS_NAME)
                .map_err(|e| error("Unknown", e.to_string()))?;
            dbus.start_service_by_name(name, 0)
                .await
                .map(|_| Reply::Done)
                .map_err(|e| zbus_error(e.into()))
        }
        Request::SetSettings(changes) => proxy
            .set_settings(setting_variants(changes))
            .await
            .map(Reply::Pending)
            .map_err(daemon_error),
        Request::ResetSettings => proxy
            .reset_settings()
            .await
            .map(Reply::Pending)
            .map_err(daemon_error),
        Request::SaveProfile(profile) => proxy
            .save_profile(profile_variants(profile))
            .await
            .map(Reply::ProfileId)
            .map_err(daemon_error),
        Request::DeleteProfile(id) => done(proxy.delete_profile(id).await),
        Request::NetShieldStats => proxy
            .net_shield_stats()
            .await
            .map(|stats| Reply::Stats {
                malware: stats.get(keys::MALWARE).copied().unwrap_or_default(),
                ads: stats.get(keys::ADS).copied().unwrap_or_default(),
                trackers: stats.get(keys::TRACKERS).copied().unwrap_or_default(),
            })
            .map_err(daemon_error),
        // The client's task answers these two itself.
        Request::SolveCaptcha | Request::CancelCaptcha => Ok(Reply::Done),
    }
}

/// Runs `request` within its limit.
pub(crate) async fn run(
    conn: &zbus::Connection,
    proxy: &Daemon1Proxy<'static>,
    limits: &CallLimits,
    request: &Request,
) -> Result<Reply, CallError> {
    within(limit(limits, request), call(conn, proxy, request)).await
}

async fn within<T>(
    limit: Duration,
    call: impl Future<Output = Result<T, CallError>>,
) -> Result<T, CallError> {
    tokio::time::timeout(limit, call).await.unwrap_or_else(|_| {
        Err(error(
            "Timeout",
            format!("velia-daemon did not answer within {limit:?}"),
        ))
    })
}

/// The error of a request made while the bus cannot be reached.
pub(crate) fn no_bus(reason: &str) -> CallError {
    error("NoService", reason)
}
