//! The systemd unit and the D-Bus activation file follow the app id.

use std::path::Path;

use velia_core::DAEMON_BUS_NAME;

fn data_file(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// `(section, key, value)` of every assignment, in file order.
fn entries(file: &str) -> Vec<(String, String, String)> {
    let mut section = String::new();
    let mut entries = Vec::new();
    for line in file.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.to_string();
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("not an assignment: {line}"));
        entries.push((
            section.clone(),
            key.trim().to_string(),
            value.trim().to_string(),
        ));
    }
    entries
}

/// The value of `key` in `section`, which must be set exactly once.
fn value<'a>(entries: &'a [(String, String, String)], section: &str, key: &str) -> &'a str {
    let found: Vec<&str> = entries
        .iter()
        .filter(|(s, k, _)| s == section && k == key)
        .map(|(_, _, v)| v.as_str())
        .collect();
    assert_eq!(
        found.len(),
        1,
        "[{section}] {key}= set {} times",
        found.len()
    );
    found[0]
}

#[test]
fn systemd_unit_matches_app_id() {
    let unit = entries(&data_file("velia-daemon.service"));
    let expected = [
        ("Service", "Type", "dbus"),
        ("Service", "BusName", DAEMON_BUS_NAME),
        ("Service", "ExecStart", "@bindir@/velia-daemon"),
        ("Service", "Restart", "on-failure"),
        ("Service", "NoNewPrivileges", "yes"),
        ("Service", "LockPersonality", "yes"),
        ("Service", "RestrictRealtime", "yes"),
        ("Service", "SystemCallArchitectures", "native"),
        ("Service", "MemoryDenyWriteExecute", "yes"),
        ("Service", "UMask", "0077"),
        ("Service", "LimitCORE", "0"),
        // Room for the stop's 75 s wait, whatever the distribution's default.
        ("Service", "TimeoutStopSec", "90"),
        ("Install", "WantedBy", "default.target"),
    ];
    for (section, key, want) in expected {
        assert_eq!(value(&unit, section, key), want, "[{section}] {key}");
    }
}

#[test]
fn dbus_service_file_matches_app_id() {
    let service = entries(&data_file(&format!("{DAEMON_BUS_NAME}.service")));
    let section = "D-BUS Service";
    assert_eq!(value(&service, section, "Name"), DAEMON_BUS_NAME);
    assert_eq!(value(&service, section, "Exec"), "@bindir@/velia-daemon");
    assert_eq!(
        value(&service, section, "SystemdService"),
        "velia-daemon.service"
    );
}

/// No dependency of the daemon has the key
/// `velia-daemon`. With that key `--features velia-daemon/<feature>` names
/// the dependency, not the package, and `cargo build` makes a daemon
/// without the feature, silently (the VM install built one without the
/// test transport). The self dev-dependency's key is `velia_daemon`.
#[test]
fn no_dependency_is_named_after_the_daemon() {
    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("Cargo.toml");
    let named = manifest
        .lines()
        .map(str::trim_start)
        .any(|line| line.starts_with("velia-daemon ") || line.starts_with("velia-daemon="));
    assert!(!named, "a dependency is named velia-daemon in Cargo.toml");
}
