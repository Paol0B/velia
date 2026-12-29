//! Every D-Bus name of the contract derives from the app id in `velia-core`.

use std::path::Path;

use velia_core::{DAEMON_BUS_NAME, DAEMON_ERROR_PREFIX, DAEMON_INTERFACE, DAEMON_OBJECT_PATH};
use velia_dbus::{CONTRACT_XML, Daemon1Proxy, DaemonError};
use zbus::DBusError;
use zbus::proxy::Defaults;

#[test]
fn proxy_names_follow_app_id() {
    let interface = <Daemon1Proxy<'_> as Defaults>::INTERFACE
        .as_ref()
        .expect("default interface");
    let destination = <Daemon1Proxy<'_> as Defaults>::DESTINATION
        .as_ref()
        .expect("default destination");
    let path = <Daemon1Proxy<'_> as Defaults>::PATH
        .as_ref()
        .expect("default path");
    assert_eq!(interface.as_str(), DAEMON_INTERFACE);
    assert_eq!(destination.as_str(), DAEMON_BUS_NAME);
    assert_eq!(path.as_str(), DAEMON_OBJECT_PATH);
}

#[test]
fn error_names_follow_app_id() {
    let message = String::new;
    let errors = [
        (DaemonError::InvalidArguments(message()), "InvalidArguments"),
        (DaemonError::InvalidState(message()), "InvalidState"),
        (DaemonError::WrongCredentials(message()), "WrongCredentials"),
        (
            DaemonError::WrongTwoFactorCode(message()),
            "WrongTwoFactorCode",
        ),
        (DaemonError::ClientRejected(message()), "ClientRejected"),
        (DaemonError::Network(message()), "Network"),
        (DaemonError::Api(message()), "Api"),
        (DaemonError::Protocol(message()), "Protocol"),
        (DaemonError::NoServer(message()), "NoServer"),
        (DaemonError::NetworkManager(message()), "NetworkManager"),
        (DaemonError::Internal(message()), "Internal"),
    ];
    for (error, short) in errors {
        assert_eq!(
            error.name().as_str(),
            format!("{DAEMON_ERROR_PREFIX}.{short}")
        );
    }
}

#[test]
fn not_supported_error_name() {
    let error = DaemonError::NotSupported(String::new());
    assert_eq!(
        error.name().as_str(),
        format!("{DAEMON_ERROR_PREFIX}.NotSupported")
    );
    let reply = zbus::Error::MethodError(
        zbus::names::OwnedErrorName::try_from(format!("{DAEMON_ERROR_PREFIX}.NotSupported"))
            .unwrap(),
        Some("no plugin".to_string()),
        zbus::message::Message::method_call("/", "Ping")
            .build(&())
            .unwrap(),
    );
    match DaemonError::from(reply) {
        DaemonError::NotSupported(message) => assert_eq!(message, "no plugin"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn reply_errors_map_back_to_their_variant() {
    let name = format!("{DAEMON_ERROR_PREFIX}.WrongCredentials");
    let reply = zbus::Error::MethodError(
        zbus::names::OwnedErrorName::try_from(name).unwrap(),
        Some("wrong password".to_string()),
        zbus::message::Message::method_call("/", "Ping")
            .build(&())
            .unwrap(),
    );
    match DaemonError::from(reply) {
        DaemonError::WrongCredentials(message) => assert_eq!(message, "wrong password"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn contract_file_is_named_after_the_interface() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join(format!("{DAEMON_INTERFACE}.xml"));
    let file = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert_eq!(file, CONTRACT_XML, "CONTRACT_XML is not {}", path.display());

    let interfaces: Vec<&str> = CONTRACT_XML
        .split("<interface name=\"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap())
        .collect();
    assert_eq!(interfaces, [DAEMON_INTERFACE]);
}

#[test]
fn helper_names_follow_app_id() {
    use velia_core::APP_ID;
    use velia_dbus::helper::{self, Helper1Proxy, action};

    assert_eq!(helper::BUS_NAME, format!("{APP_ID}.Helper1"));
    assert_eq!(helper::INTERFACE, format!("{APP_ID}.Helper1"));
    assert_eq!(helper::ERROR_PREFIX, format!("{APP_ID}.Helper1.Error"));
    assert_eq!(
        helper::OBJECT_PATH,
        format!("/{}/Helper1", APP_ID.replace('.', "/"))
    );
    let interface = <Helper1Proxy<'_> as Defaults>::INTERFACE
        .as_ref()
        .expect("default interface");
    let destination = <Helper1Proxy<'_> as Defaults>::DESTINATION
        .as_ref()
        .expect("default destination");
    let path = <Helper1Proxy<'_> as Defaults>::PATH
        .as_ref()
        .expect("default path");
    assert_eq!(interface.as_str(), helper::INTERFACE);
    assert_eq!(destination.as_str(), helper::BUS_NAME);
    assert_eq!(path.as_str(), helper::OBJECT_PATH);

    assert_eq!(action::KILL_SWITCH, format!("{APP_ID}.kill-switch"));
    assert_eq!(action::SPLIT_TUNNELING, format!("{APP_ID}.split-tunneling"));
    assert_eq!(
        action::DISABLE_KILL_SWITCH,
        format!("{APP_ID}.disable-kill-switch")
    );
    assert_eq!(helper::VELIA_FWMARK, 0x5645_4C41);
}

#[test]
fn helper_error_names() {
    use velia_dbus::helper::{ERROR_PREFIX, HelperError};

    let message = String::new;
    let errors = [
        (
            HelperError::InvalidArgs(message()),
            "org.freedesktop.DBus.Error.InvalidArgs".to_string(),
        ),
        (
            HelperError::NotAuthorized(message()),
            format!("{ERROR_PREFIX}.NotAuthorized"),
        ),
        (
            HelperError::NotOwner(message()),
            format!("{ERROR_PREFIX}.NotOwner"),
        ),
        (
            HelperError::Failed(message()),
            format!("{ERROR_PREFIX}.Failed"),
        ),
    ];
    for (error, name) in errors {
        assert_eq!(error.name().as_str(), name);
    }
}

fn method_error(name: &str, text: &str) -> zbus::Error {
    zbus::Error::MethodError(
        zbus::names::OwnedErrorName::try_from(name.to_string()).unwrap(),
        Some(text.to_string()),
        zbus::message::Message::method_call("/", "Ping")
            .build(&())
            .unwrap(),
    )
}

#[test]
fn helper_reply_errors_map_back_to_their_variant() {
    use velia_dbus::helper::{ERROR_PREFIX, HelperError};

    let cases = [
        (format!("{ERROR_PREFIX}.NotAuthorized"), "NotAuthorized"),
        (format!("{ERROR_PREFIX}.NotOwner"), "NotOwner"),
        (format!("{ERROR_PREFIX}.Failed"), "Failed"),
        (
            "org.freedesktop.DBus.Error.InvalidArgs".to_string(),
            "InvalidArgs",
        ),
        (format!("{ERROR_PREFIX}.SomethingNew"), "Failed"),
    ];
    for (name, variant) in cases {
        let error = HelperError::from(method_error(&name, "why"));
        let (got, text) = match &error {
            HelperError::InvalidArgs(t) => ("InvalidArgs", t),
            HelperError::NotAuthorized(t) => ("NotAuthorized", t),
            HelperError::NotOwner(t) => ("NotOwner", t),
            HelperError::Failed(t) => ("Failed", t),
            HelperError::Unavailable(t) => ("Unavailable", t),
        };
        assert_eq!(got, variant, "{name}");
        assert!(text.contains("why"), "{name}: {text}");
    }

    let fdo = |e: zbus::fdo::Error| zbus::Error::FDO(Box::new(e));
    assert!(matches!(
        HelperError::from(fdo(zbus::fdo::Error::ServiceUnknown("gone".into()))),
        HelperError::Unavailable(_)
    ));
    assert!(matches!(
        HelperError::from(fdo(zbus::fdo::Error::NameHasNoOwner("gone".into()))),
        HelperError::Unavailable(_)
    ));
    assert!(matches!(
        HelperError::from(fdo(zbus::fdo::Error::InvalidArgs("bad".into()))),
        HelperError::InvalidArgs(m) if m == "bad"
    ));
    assert!(matches!(
        HelperError::from(fdo(zbus::fdo::Error::AccessDenied("no".into()))),
        HelperError::Failed(_)
    ));
    let no_bus = zbus::Error::InputOutput(std::sync::Arc::new(std::io::Error::from(
        std::io::ErrorKind::NotFound,
    )));
    assert!(matches!(
        HelperError::from(no_bus),
        HelperError::Unavailable(_)
    ));
}

#[test]
fn helper_contract_xml_lists_members() {
    use velia_dbus::helper::{CONTRACT_XML, INTERFACE};

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join(format!("{INTERFACE}.xml"));
    let file = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert_eq!(file, CONTRACT_XML, "CONTRACT_XML is not {}", path.display());

    let interfaces: Vec<&str> = CONTRACT_XML
        .split("<interface name=\"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap())
        .collect();
    assert_eq!(interfaces, [INTERFACE]);
    for member in [
        "<method name=\"Apply\"",
        "<method name=\"DisableKillSwitch\"",
        "<property name=\"Version\" type=\"s\" access=\"read\"",
        "<property name=\"State\" type=\"a{sv}\" access=\"read\"",
    ] {
        assert!(CONTRACT_XML.contains(member), "{member}");
    }
    assert_eq!(CONTRACT_XML.matches("<method ").count(), 2);
    assert_eq!(CONTRACT_XML.matches("<property ").count(), 2);
    assert_eq!(CONTRACT_XML.matches("<signal ").count(), 0);
}

#[test]
fn not_authorized_error_name() {
    let error = DaemonError::NotAuthorized(String::new());
    assert_eq!(
        error.name().as_str(),
        format!("{DAEMON_ERROR_PREFIX}.NotAuthorized")
    );
    assert_eq!(
        error.name().as_str(),
        "io.github.paol0b.Velia.Daemon1.Error.NotAuthorized"
    );
    let reply = method_error(
        &format!("{DAEMON_ERROR_PREFIX}.NotAuthorized"),
        "polkit refused",
    );
    match DaemonError::from(reply) {
        DaemonError::NotAuthorized(message) => assert_eq!(message, "polkit refused"),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn protection_values_are_those_of_the_settings() {
    use velia_core::settings::{KillSwitchMode, SplitMode};
    use velia_dbus::{helper_state, keys, kill_switch, last_error, split_tunneling};

    for (constant, mode) in [
        (kill_switch::OFF, KillSwitchMode::Off),
        (kill_switch::STANDARD, KillSwitchMode::Standard),
        (kill_switch::ADVANCED, KillSwitchMode::Advanced),
    ] {
        assert_eq!(constant, mode.as_str());
        assert_eq!(constant.parse::<KillSwitchMode>().unwrap(), mode);
    }
    for (constant, mode) in [
        (split_tunneling::OFF, SplitMode::Off),
        (split_tunneling::EXCLUDE, SplitMode::Exclude),
        (split_tunneling::INCLUDE, SplitMode::Include),
    ] {
        assert_eq!(constant, mode.as_str());
        assert_eq!(constant.parse::<SplitMode>().unwrap(), mode);
    }
    assert_eq!(
        [
            helper_state::UNKNOWN,
            helper_state::READY,
            helper_state::UNAVAILABLE,
            helper_state::NOT_AUTHORIZED,
            helper_state::FAILED,
        ],
        [
            "unknown",
            "ready",
            "unavailable",
            "not-authorized",
            "failed"
        ]
    );
    assert_eq!(
        [last_error::HELPER, last_error::NOT_AUTHORIZED],
        ["helper", "not-authorized"]
    );
    assert_eq!(
        [
            keys::KILL_SWITCH,
            keys::ALLOW_LAN,
            keys::SPLIT_TUNNELING,
            keys::SPLIT_EXCLUDE_APPS,
            keys::SPLIT_EXCLUDE_IPS,
            keys::SPLIT_INCLUDE_APPS,
            keys::SPLIT_INCLUDE_IPS,
            keys::IPV6_BLOCKED,
        ],
        [
            "KillSwitch",
            "AllowLan",
            "SplitTunneling",
            "SplitExcludeApps",
            "SplitExcludeIps",
            "SplitIncludeApps",
            "SplitIncludeIps",
            "Ipv6Blocked",
        ]
    );
}

#[test]
fn app_keys() {
    use velia_dbus::keys;

    let names = [
        (keys::LOCATION_IP, "Ip"),
        (keys::ISP, "Isp"),
        (keys::LATITUDE, "Latitude"),
        (keys::LONGITUDE, "Longitude"),
        (keys::EXIT_IP, "ExitIp"),
        (keys::QUERY, "Query"),
        (keys::PINNED, "Pinned"),
        (keys::SWITCH, "Switch"),
        (keys::ENTRY_COUNTRY, "EntryCountry"),
        (keys::CITY, "City"),
        (keys::FEATURES, "Features"),
        (keys::LOAD, "Load"),
        (keys::TARGET, "Target"),
    ];
    for (key, name) in names {
        assert_eq!(key, name);
    }
}

#[test]
fn client_limits_stay_below_the_connection_timeout() {
    use std::time::Duration;

    use velia_dbus::client::{CONNECTION_METHOD_TIMEOUT, CallLimits};

    let limits = CallLimits::default();
    let all = [
        (limits.call, 30),
        (limits.login, 90),
        (limits.net_shield_stats, 15),
        (limits.connect, 45),
        (limits.logout, 45),
        (limits.disconnect, 45),
        (limits.kill_switch_off, 150),
    ];
    for (limit, seconds) in all {
        assert_eq!(limit, Duration::from_secs(seconds));
        assert!(limit < CONNECTION_METHOD_TIMEOUT);
    }
    assert_eq!(CONNECTION_METHOD_TIMEOUT, Duration::from_secs(155));
}

#[test]
fn password_pipe_holds_the_password() {
    use std::io::Read;

    use secrecy::SecretString;
    use velia_dbus::client::password_pipe;

    let fd = password_pipe(&SecretString::from("hunter2")).unwrap();
    let mut text = String::new();
    std::fs::File::from(fd).read_to_string(&mut text).unwrap();
    assert_eq!(text, "hunter2");
    let long = SecretString::from("x".repeat(16 * 1024 + 1));
    assert!(password_pipe(&long).is_err());
}

#[test]
fn app_names_follow_the_app_id() {
    use velia_core::{APP_BUS_NAME, APP_INTERFACE, APP_OBJECT_PATH};
    use velia_dbus::app::{App1Proxy, CONTRACT_XML, mode};

    let interface = <App1Proxy<'_> as Defaults>::INTERFACE
        .as_ref()
        .expect("default interface");
    let destination = <App1Proxy<'_> as Defaults>::DESTINATION
        .as_ref()
        .expect("default destination");
    let path = <App1Proxy<'_> as Defaults>::PATH
        .as_ref()
        .expect("default path");
    assert_eq!(interface.as_str(), APP_INTERFACE);
    assert_eq!(destination.as_str(), APP_BUS_NAME);
    assert_eq!(path.as_str(), APP_OBJECT_PATH);
    assert!(CONTRACT_XML.contains(&format!("<interface name=\"{APP_INTERFACE}\">")));
    let members = velia_testkit::introspection::members(CONTRACT_XML, APP_INTERFACE);
    assert_eq!(
        members
            .methods
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["Activate", "Quit"]
    );
    assert_eq!((mode::MAIN, mode::COMPACT), ("main", "compact"));
}
