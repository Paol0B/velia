//! `DbusDaemon` against a real `velia-daemon` on a private bus.

use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use tempfile::TempDir;
use velia_api::{ApiClient, ClientIdentity};
use velia_cli::{
    CallLimits, ConnectOptions, DaemonClient, DbusDaemon, LoginReply, ProfileDraft, SplitKind,
    SplitSide, parse_setting_pairs, reconnect_flow_to, settings_text, split_list_text, status_text,
};
use velia_core::{DAEMON_BUS_NAME, DAEMON_OBJECT_PATH};
use velia_daemon::{Config, DaemonBuilder, TunnelProbe, serve};
use velia_net::{BoxFuture, NetError, Tunnel, TunnelHandle, TunnelProfile};
use velia_testkit::{FakeConfig, FakeProton, PrivateBus};
use zbus::OwnedObjectPath;

/// A tunnel that is up while `up` ran and `down` did not.
#[derive(Default)]
struct LocalTunnel {
    current: std::sync::Mutex<Option<TunnelHandle>>,
}

fn object_path(kind: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(format!("/org/freedesktop/NetworkManager/{kind}/1")).unwrap()
}

impl Tunnel for LocalTunnel {
    fn up<'a>(
        &'a self,
        profile: &'a TunnelProfile,
    ) -> BoxFuture<'a, Result<TunnelHandle, NetError>> {
        Box::pin(async move {
            let handle = TunnelHandle {
                connection_id: profile.connection_id(),
                active_connection: object_path("ActiveConnection"),
                settings: object_path("Settings"),
                conn_type: "wireguard".into(),
                interface: Some(velia_net::TUNNEL_INTERFACE.into()),
                certificate_expires: match profile {
                    TunnelProfile::WireGuard(p) => Some(p.certificate_expires),
                    TunnelProfile::Stealth(p) => Some(p.certificate_expires),
                },
                vpn_service: None,
                endpoint: None,
            };
            *self.current.lock().unwrap() = Some(handle.clone());
            Ok(handle)
        })
    }

    fn down<'a>(&'a self, _handle: &'a TunnelHandle) -> BoxFuture<'a, Result<(), NetError>> {
        Box::pin(async move {
            *self.current.lock().unwrap() = None;
            Ok(())
        })
    }

    fn find_existing(&self) -> BoxFuture<'_, Result<Option<TunnelHandle>, NetError>> {
        Box::pin(async move { Ok(self.current.lock().unwrap().clone()) })
    }

    fn wait_down<'a>(&'a self, _handle: &'a TunnelHandle) -> BoxFuture<'a, Result<u32, NetError>> {
        Box::pin(std::future::pending())
    }

    fn set_certificate_expires<'a>(
        &'a self,
        _handle: &'a TunnelHandle,
        _expires: u64,
    ) -> BoxFuture<'a, Result<(), NetError>> {
        Box::pin(async { Ok(()) })
    }

    fn sweep(&self) -> BoxFuture<'_, Result<usize, NetError>> {
        Box::pin(async { Ok(0) })
    }
}

/// A tunnel that always carries traffic: the daemon never probes 10.2.0.1
/// from this computer.
struct PassingProbe;

impl TunnelProbe for PassingProbe {
    fn passes_traffic(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
}

struct Harness {
    _fake: FakeProton,
    _dir: TempDir,
    _bus: PrivateBus,
    d: DbusDaemon,
}

/// A real daemon on a private bus, and a client that is logged in.
async fn start() -> Harness {
    let fake = FakeProton::start(FakeConfig::default()).await;
    let dir = TempDir::new().unwrap();
    let bus = PrivateBus::start().expect("private bus");
    let service = bus.connect().await.expect("daemon connection");
    let config = Config {
        api_base_url: fake.uri(),
        ..Config::for_tests(dir.path())
    };
    let api = ApiClient::new_insecure_for_tests(
        &config.api_base_url,
        ClientIdentity::new("0.1.0", "test", "1"),
    );
    let daemon = DaemonBuilder::new(config, api)
        .tunnel(Arc::new(LocalTunnel::default()))
        .probe(Arc::new(PassingProbe))
        .build();
    serve(&service, daemon).await.expect("serve");
    let d = DbusDaemon::with_connection(bus.connect().await.unwrap())
        .await
        .unwrap();
    Harness {
        _fake: fake,
        _dir: dir,
        _bus: bus,
        d,
    }
}

fn pairs(p: &[(&str, &str)]) -> Vec<(&'static str, velia_cli::SettingValue)> {
    let flat: Vec<String> = p
        .iter()
        .flat_map(|(k, v)| [k.to_string(), v.to_string()])
        .collect();
    parse_setting_pairs(&flat).unwrap()
}

async fn log_in(d: &DbusDaemon) {
    let password = SecretString::from("correct horse battery staple");
    let reply = d.login("velia-test", &password, None).await.unwrap();
    let LoginReply::TwoFactorRequired { methods } = reply else {
        panic!("expected two-factor-required, got {reply:?}");
    };
    assert_eq!(methods, ["totp"]);
    let reply = d.submit_totp("918273").await.unwrap();
    assert!(matches!(reply, LoginReply::LoggedIn), "{reply:?}");
    d.wait_connection_state(&["disconnected"], Duration::from_secs(5))
        .await
        .unwrap();
}

#[tokio::test]
async fn dbus_client_round_trip() {
    let h = start().await;
    let d = &h.d;
    log_in(d).await;
    let status = d.status().await.unwrap();
    assert_eq!(status.session_state, "logged-in");
    assert_eq!(status.account_name, "velia-test");
    assert_eq!(status.max_tier, 2);

    let countries = d.list_countries().await.unwrap();
    assert_eq!(countries.len(), 1);
    assert_eq!(countries[0].code, "CH");
    assert_eq!(countries[0].servers, 1);
    assert_eq!(countries[0].available, 1);
    let servers = d.list_servers("CH").await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].name, "CH#1");
    assert!(servers[0].available);

    let server = d.connect_with(&ConnectOptions::default()).await.unwrap();
    assert_eq!(server, "CH#1");
    let status = d
        .wait_connection_state(&["connected"], Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(status.server.as_deref(), Some("CH#1"));
    assert_eq!(status.country.as_deref(), Some("CH"));

    d.disconnect().await.unwrap();
    assert_eq!(d.status().await.unwrap().connection_state, "disconnected");

    d.logout().await.unwrap();
    assert_eq!(d.status().await.unwrap().session_state, "logged-out");
}

#[tokio::test]
async fn settings_and_profiles_round_trip() {
    let h = start().await;
    let d = &h.d;
    log_in(d).await;
    let pending = d
        .set_settings(pairs(&[
            ("netshield", "1"),
            ("ipv6", "off"),
            ("custom-dns", "1.1.1.1,9.9.9.9"),
            ("protocol", "wireguard"),
        ]))
        .await
        .unwrap();
    assert!(pending.is_empty(), "{pending:?}");
    let s = d.settings().await.unwrap();
    assert_eq!(s.netshield, 1);
    assert!(!s.ipv6);
    assert_eq!(s.custom_dns, ["1.1.1.1", "9.9.9.9"]);
    assert_eq!(s.protocol, "wireguard");
    assert!(s.alternative_routing);

    // Nothing changes when one value is wrong.
    assert!(
        parse_setting_pairs(&["ipv6".into(), "on".into(), "netshield".into(), "3".into()]).is_err()
    );
    assert!(!d.settings().await.unwrap().ipv6);

    d.exclude("RU").await.unwrap();
    d.exclude("us/Miami").await.unwrap();
    assert_eq!(
        d.settings().await.unwrap().excluded_locations,
        ["RU", "US/Miami"]
    );
    d.include("RU").await.unwrap();
    assert_eq!(d.include("RU").await.unwrap_err().name, "InvalidArguments");
    assert_eq!(d.settings().await.unwrap().excluded_locations, ["US/Miami"]);
    d.include("US/MIAMI").await.unwrap();
    assert!(d.settings().await.unwrap().excluded_locations.is_empty());

    let defaults = d.profiles().await.unwrap();
    assert_eq!(defaults.len(), 6, "{defaults:?}");
    assert!(
        defaults
            .iter()
            .all(|r| !r.id.is_empty() && !r.target.is_empty())
    );

    let draft = ProfileDraft {
        name: "Swiss".into(),
        country: Some("CH".into()),
        category: "speed".into(),
        color: "purple".into(),
        protocol: Some("wireguard".into()),
        netshield: Some(1),
        ..ProfileDraft::default()
    };
    let id = d.save_profile(&draft).await.unwrap();
    let rows = d.profiles().await.unwrap();
    let row = rows.iter().find(|r| r.id == id).expect("the new profile");
    assert_eq!((row.name.as_str(), row.target.as_str()), ("Swiss", "CH"));
    let detail = d.profile(&id).await.unwrap();
    assert!(detail.contains("Name: Swiss"), "{detail}");
    assert!(detail.contains("Target: CH"), "{detail}");
    assert!(detail.contains("protocol: wireguard"), "{detail}");
    assert!(detail.contains("netshield: 1"), "{detail}");
    assert_eq!(
        d.profile("nope").await.unwrap_err().name,
        "InvalidArguments"
    );

    d.delete_profile(&id).await.unwrap();
    assert!(d.profiles().await.unwrap().iter().all(|r| r.id != id));
    assert_eq!(
        d.delete_profile(&id).await.unwrap_err().name,
        "InvalidArguments"
    );
    let e = d
        .save_profile(&ProfileDraft {
            name: "Bad".into(),
            category: "no-such-icon".into(),
            color: "purple".into(),
            ..ProfileDraft::default()
        })
        .await
        .unwrap_err();
    assert_eq!(e.name, "InvalidArguments");
}

#[tokio::test]
async fn protection_settings_round_trip() {
    let h = start().await;
    let d = &h.d;
    let before = d.settings().await.unwrap();
    assert_eq!(
        (
            before.kill_switch.as_str(),
            before.allow_lan,
            before.split_tunneling.as_str()
        ),
        ("off", true, "off")
    );
    let pending = d
        .set_settings(pairs(&[
            ("kill-switch", "advanced"),
            ("allow-lan", "off"),
            ("split-tunneling", "exclude"),
        ]))
        .await
        .unwrap();
    assert!(pending.is_empty(), "{pending:?}");
    let text = settings_text(&d.settings().await.unwrap());
    assert!(text.contains("kill-switch: advanced\n"), "{text}");
    assert!(text.contains("allow-lan: off\n"), "{text}");
    assert!(text.contains("split-tunneling: exclude\n"), "{text}");
    let status = d.status().await.unwrap();
    assert_eq!(status.kill_switch, "advanced");
    // Whether the rules stand is the daemon's business: the line
    // says what the properties say.
    let text = status_text(&status, 0);
    let blocking = if status.kill_switch_active {
        "blocking"
    } else {
        "not blocking"
    };
    let expected = format!("Kill switch: advanced, {blocking}");
    assert!(text.contains(&expected), "{text}");
}

#[tokio::test]
async fn auto_connect_settings_round_trip() {
    let h = start().await;
    let d = &h.d;
    let before = d.settings().await.unwrap();
    let pending = d
        .set_settings(pairs(&[
            ("default-connection", "last"),
            ("auto-connect", "on"),
            ("connect-on-untrusted-wifi", "on"),
            ("trusted-networks", "none"),
        ]))
        .await
        .unwrap();
    assert!(pending.is_empty(), "{pending:?}");
    d.trust_change("Casa Mia", true).await.unwrap();
    d.trust_change("Ufficio", true).await.unwrap();
    d.trust_change("Casa Mia", true).await.unwrap();
    d.trust_change("Ufficio", false).await.unwrap();
    let s = d.settings().await.unwrap();
    assert_eq!(s.default_connection, "last");
    assert!(s.auto_connect && s.connect_on_untrusted_wifi);
    assert_eq!(s.trusted_networks, ["Casa Mia"]);
    let text = settings_text(&s);
    assert!(text.contains("default-connection: last\n"), "{text}");
    assert!(text.ends_with("trusted-networks: Casa Mia"), "{text}");
    d.set_settings(pairs(&[("default-connection", "US/Miami")]))
        .await
        .unwrap();
    assert_eq!(d.settings().await.unwrap().default_connection, "US/Miami");
    // A refused value comes back as the daemon's error.
    let e = d
        .set_settings(vec![(
            velia_dbus::keys::TRUSTED_NETWORKS,
            velia_cli::SettingValue::List(vec![String::new()]),
        )])
        .await
        .unwrap_err();
    assert_eq!(e.name, "InvalidArguments", "{e:?}");

    let pending = d.reset_settings().await.unwrap();
    assert!(pending.is_empty(), "{pending:?}");
    assert_eq!(d.settings().await.unwrap(), before);
}

#[tokio::test]
async fn split_add_and_remove_round_trip() {
    let h = start().await;
    let d = &h.d;
    let list = || async { split_list_text(&d.settings().await.unwrap()) };
    assert_eq!(
        list().await,
        "exclude apps: -\nexclude ips: -\ninclude apps: -\ninclude ips: -"
    );
    d.split_change(SplitSide::Exclude, SplitKind::App, "firefox", true)
        .await
        .unwrap();
    d.split_change(SplitSide::Exclude, SplitKind::App, "org.kde.konsole", true)
        .await
        .unwrap();
    d.split_change(SplitSide::Include, SplitKind::Ip, "10.0.0.0/8", true)
        .await
        .unwrap();
    assert_eq!(
        list().await,
        "exclude apps: firefox, org.kde.konsole\nexclude ips: -\n\
         include apps: -\ninclude ips: 10.0.0.0/8"
    );
    // Adding what is there changes nothing, and nor does the desktop file name.
    d.split_change(SplitSide::Exclude, SplitKind::App, "firefox", true)
        .await
        .unwrap();
    d.split_change(SplitSide::Exclude, SplitKind::App, "firefox.desktop", true)
        .await
        .unwrap();
    assert!(
        list()
            .await
            .starts_with("exclude apps: firefox, org.kde.konsole\n")
    );
    // Removing, by the desktop file name too; removing what is absent is fine.
    d.split_change(SplitSide::Exclude, SplitKind::App, "firefox.desktop", false)
        .await
        .unwrap();
    d.split_change(SplitSide::Exclude, SplitKind::App, "firefox", false)
        .await
        .unwrap();
    d.split_change(SplitSide::Include, SplitKind::Ip, "10.0.0.0/8", false)
        .await
        .unwrap();
    d.split_change(SplitSide::Include, SplitKind::Ip, "172.16.0.0/12", false)
        .await
        .unwrap();
    assert_eq!(
        list().await,
        "exclude apps: org.kde.konsole\nexclude ips: -\ninclude apps: -\ninclude ips: -"
    );
    // Only that list changed: the other settings are as they were.
    let s = d.settings().await.unwrap();
    assert_eq!(s.kill_switch, "off");
    assert_eq!(s.split_tunneling, "off");
    // Another spelling of the same network finds it.
    d.split_change(SplitSide::Exclude, SplitKind::Ip, "10.1.0.0/16", true)
        .await
        .unwrap();
    d.split_change(SplitSide::Exclude, SplitKind::Ip, "2001:db8::/32", true)
        .await
        .unwrap();
    d.split_change(SplitSide::Exclude, SplitKind::Ip, "2001:0db8:0::/32", true)
        .await
        .unwrap();
    d.split_change(SplitSide::Exclude, SplitKind::Ip, "2001:DB8::/32", true)
        .await
        .unwrap();
    let shown = list().await;
    assert!(
        shown.contains("exclude ips: 10.1.0.0/16, 2001:db8::/32\n"),
        "{shown}"
    );
    d.split_change(SplitSide::Exclude, SplitKind::Ip, "2001:0DB8:0::/32", false)
        .await
        .unwrap();
    d.split_change(SplitSide::Exclude, SplitKind::Ip, "10.1.0.0/16", false)
        .await
        .unwrap();
    assert!(
        list().await.contains("exclude ips: -\n"),
        "{}",
        list().await
    );
    // A spelling the parser refuses (a leading zero in the prefix) goes
    // through unchanged, and the daemon judges it.
    let e = d
        .split_change(SplitSide::Exclude, SplitKind::Ip, "10.1.0.0/016", true)
        .await
        .unwrap_err();
    assert_eq!(e.name, "InvalidArguments");
    // What the CLI cannot parse goes through unchanged: nothing matches it.
    let e = d
        .split_change(SplitSide::Exclude, SplitKind::Ip, "10.0.0.5/8", true)
        .await
        .unwrap_err();
    assert_eq!(e.name, "InvalidArguments");
    // The daemon refuses what is not valid, and its message comes through.
    let e = d
        .split_change(SplitSide::Exclude, SplitKind::Ip, "0.0.0.0/0", true)
        .await
        .unwrap_err();
    assert_eq!(e.name, "InvalidArguments");
    let e = d
        .split_change(SplitSide::Exclude, SplitKind::App, "../x", true)
        .await
        .unwrap_err();
    assert_eq!(e.name, "InvalidArguments");
    assert_eq!(
        list().await,
        "exclude apps: org.kde.konsole\nexclude ips: -\ninclude apps: -\ninclude ips: -"
    );
}

#[tokio::test]
async fn connect_protocol_status_and_reconnect() {
    let h = start().await;
    let d = &h.d;
    log_in(d).await;

    let options = ConnectOptions {
        protocol: Some("wireguard".into()),
        ..ConnectOptions::default()
    };
    assert_eq!(d.connect_with(&options).await.unwrap(), "CH#1");
    let status = d
        .wait_connection_state(&["connected"], Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(status.protocol.as_deref(), Some("wireguard"));
    assert!(!status.smart);
    let text = velia_cli::status_text(&status, status.since.unwrap());
    assert!(text.contains("Protocol: wireguard"), "{text}");

    // A running connection takes a protocol change only at the next one.
    let pending = d
        .set_settings(pairs(&[("protocol", "stealth")]))
        .await
        .unwrap();
    assert_eq!(pending, ["protocol"]);

    // `Since` has the resolution of a second.
    let before = status.since.unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut out = Vec::new();
    let server = reconnect_flow_to(d, Duration::from_secs(30), &mut out)
        .await
        .unwrap();
    assert_eq!(server, "CH#1");
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "Reconnecting...\nConnected to CH#1.\n"
    );
    let after = d.status().await.unwrap();
    assert_eq!(after.connection_state, "connected");
    assert!(after.since.unwrap() > before, "{before} {:?}", after.since);

    // A paid plan: no change of server, and the plan is known.
    let e = d.change_server().await.unwrap_err();
    assert_eq!(e.name, "InvalidState");
    // NetShield counts nothing here: the agent is not reachable.
    assert_eq!(d.netshield_stats().await.unwrap_err().name, "InvalidState");

    d.disconnect().await.unwrap();
}

#[tokio::test]
async fn wait_connection_state_deadline() {
    let h = start().await;
    log_in(&h.d).await;
    let started = std::time::Instant::now();
    let e =
        h.d.wait_connection_state(&["connected"], Duration::from_millis(400))
            .await
            .unwrap_err();
    assert_eq!(e.name, "timeout");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

/// `Daemon1` where some calls are never answered.
struct Mute {
    answer_version: bool,
}

#[zbus::interface(name = "io.github.paol0b.Velia.Daemon1")]
impl Mute {
    #[zbus(property)]
    async fn version(&self) -> String {
        if self.answer_version {
            env!("CARGO_PKG_VERSION").to_string()
        } else {
            std::future::pending().await
        }
    }

    async fn list_countries(&self) -> Vec<std::collections::HashMap<String, zbus::OwnedVariant>> {
        std::future::pending().await
    }

    async fn list_servers(
        &self,
        _filter: std::collections::HashMap<String, zbus::OwnedVariant>,
    ) -> Vec<std::collections::HashMap<String, zbus::OwnedVariant>> {
        std::future::pending().await
    }

    async fn disconnect(&self) {
        std::future::pending().await
    }

    async fn submit_totp(
        &self,
        _code: String,
    ) -> (
        String,
        std::collections::HashMap<String, zbus::OwnedVariant>,
    ) {
        std::future::pending().await
    }
}

async fn mute_bus(answer_version: bool) -> PrivateBus {
    let bus = PrivateBus::start().expect("private bus");
    let service = bus.connect().await.unwrap();
    service
        .object_server()
        .at(DAEMON_OBJECT_PATH, Mute { answer_version })
        .await
        .unwrap();
    service.request_name(DAEMON_BUS_NAME).await.unwrap();
    // The service connection must live as long as the bus.
    std::mem::forget(service);
    bus
}

#[tokio::test]
async fn call_timeout_is_reported() {
    let bus = mute_bus(false).await;
    let limits = CallLimits {
        call: Duration::from_millis(300),
        ..CallLimits::default()
    };
    let started = std::time::Instant::now();
    let e = DbusDaemon::with_connection_and_limits(bus.connect().await.unwrap(), limits)
        .await
        .err()
        .expect("no answer");
    assert_eq!(e.name, "timeout");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn list_and_totp_calls_are_bounded() {
    let bus = mute_bus(true).await;
    let limits = CallLimits {
        call: Duration::from_millis(300),
        login: Duration::from_millis(300),
        ..CallLimits::default()
    };
    let d = DbusDaemon::with_connection_and_limits(bus.connect().await.unwrap(), limits)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    assert_eq!(d.list_countries().await.unwrap_err().name, "timeout");
    assert_eq!(d.list_servers("CH").await.unwrap_err().name, "timeout");
    assert_eq!(d.submit_totp("123456").await.unwrap_err().name, "timeout");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn disconnect_waits_above_the_daemons_stop_wait() {
    // The daemon may wait 30 s to take the tunnel down.
    assert_eq!(CallLimits::default().disconnect, Duration::from_secs(45));
    let bus = mute_bus(true).await;
    let limits = CallLimits {
        call: Duration::from_millis(100),
        disconnect: Duration::from_millis(1500),
        ..CallLimits::default()
    };
    let d = DbusDaemon::with_connection_and_limits(bus.connect().await.unwrap(), limits)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    assert_eq!(d.disconnect().await.unwrap_err().name, "timeout");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(1400) && waited < Duration::from_secs(5),
        "{waited:?}"
    );
}

/// `Daemon1` that refuses `DisableKillSwitch`, or never answers it.
struct KillSwitchRefused {
    silent: bool,
}

#[zbus::interface(name = "io.github.paol0b.Velia.Daemon1")]
impl KillSwitchRefused {
    #[zbus(property)]
    async fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    async fn disable_kill_switch(&self) -> Result<(), velia_dbus::DaemonError> {
        if self.silent {
            std::future::pending().await
        }
        Err(velia_dbus::DaemonError::NotAuthorized(
            "the administrator did not confirm".into(),
        ))
    }
}

async fn refusing_bus(silent: bool) -> PrivateBus {
    let bus = PrivateBus::start().expect("private bus");
    let service = bus.connect().await.unwrap();
    service
        .object_server()
        .at(DAEMON_OBJECT_PATH, KillSwitchRefused { silent })
        .await
        .unwrap();
    service.request_name(DAEMON_BUS_NAME).await.unwrap();
    std::mem::forget(service);
    bus
}

#[tokio::test]
async fn kill_switch_off_denied_exits_1() {
    let bus = refusing_bus(false).await;
    let d = DbusDaemon::with_connection(bus.connect().await.unwrap())
        .await
        .unwrap();
    let e = d.disable_kill_switch().await.unwrap_err();
    assert_eq!(e.name, "NotAuthorized");
    assert_eq!(
        velia_cli::failure_text(&e).as_deref(),
        Some("Not authorized: the administrator did not confirm")
    );
    // The binary, with the session bus address of this child only pointed
    // at the private bus.
    let address = bus.address().to_string();
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_velia-cli"))
            .args(["kill-switch", "off"])
            .env("DBUS_SESSION_BUS_ADDRESS", address)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        "Not authorized: the administrator did not confirm"
    );
    assert!(out.stdout.is_empty(), "{out:?}");
}

#[tokio::test]
async fn kill_switch_off_waits_for_the_administrator() {
    // The daemon may wait for a password, and its own work around it: the
    // call waits at least 150 s.
    assert!(CallLimits::default().kill_switch_off >= Duration::from_secs(150));
    let bus = refusing_bus(true).await;
    let limits = CallLimits {
        kill_switch_off: Duration::from_millis(1500),
        ..CallLimits::default()
    };
    let d = DbusDaemon::with_connection_and_limits(bus.connect().await.unwrap(), limits)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    assert_eq!(d.disable_kill_switch().await.unwrap_err().name, "timeout");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(1400) && waited < Duration::from_secs(5),
        "{waited:?}"
    );
}
